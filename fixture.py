#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fixture.py — dựng IPA arm64 THẬT (Mach-O + metadata ObjC) để test engine.

Không có bộ test này thì mọi thứ chỉ là "chắc là chạy". Fixture tái hiện đúng
ca của bạn:
  * app ObjC tên AimIPA, bundle id thật `com.aim.ipamod`
  * gate license thật: AIMLicenseManager -isActivated / -validateKey: ,
    AIMKeyChecker +checkKeyFormat:  → đều `return 0` ban đầu
  * chuỗi "AIM-1D-", message "Định dạng Key không hợp lệ! (Ví dụ: AIM-1D-XXXXXX-XXXXXXXX)"
  * endpoint https://api.aimipa.com/v1/license/verify
  * **bẫy y như app thật**: trong Payload có 1 bundle phụ
    Frameworks/MobileHouseArrest.app/Info.plist (bundle id com.apple.mobile.
    MobileHouseArrest) — đây chính là lý do báo cáo cũ in ra bundle id hệ thống.

Dùng:
    python3 fixture.py --out fixtures/AimIPA.ipa
"""
from __future__ import annotations

import argparse
import plistlib
import shutil
import struct
import zipfile
from pathlib import Path
from typing import Dict, List, Sequence, Tuple

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
LC_SEGMENT_64 = 0x19
LC_MAIN = 0x80000028
LC_LOAD_DYLIB = 0xC
MH_EXECUTE = 2

S_REGULAR = 0x0
S_ATTR_PURE_INSTRUCTIONS = 0x80000000
VM_PAGE = 0x4000

ARM64_RET = struct.pack("<I", 0xD65F03C0)
ARM64_MOV_W0_0 = struct.pack("<I", 0x52800000)
ARM64_MOV_X0_0 = struct.pack("<I", 0xD2800000)


def _align(v: int, a: int) -> int:
    return (v + a - 1) // a * a


def _cstr(s: str) -> bytes:
    return s.encode("utf-8") + b"\x00"


class Builder:
    """Lắp 1 file Mach-O arm64 có metadata ObjC."""

    def __init__(self, relative: bool = False) -> None:
        self.relative = relative
        self.text_base = 0x100000000
        self.data_base = 0x100200000
        # __TEXT content
        self.code: List[Tuple[str, bytes]] = []
        self.method_names: List[str] = []
        self.class_names: List[str] = []
        self.cstrings: List[str] = []
        self.methods: List[Tuple[str, str, str, str]] = []  # cls, sel, types, cls_method
        self.categories: List[Tuple[str, str, List[Tuple[str, str, str]]]] = []

    # -- api -------------------------------------------------------------
    def add_method(self, cls: str, sel: str, types: str, cls_method: bool = False,
                   body: bytes = ARM64_MOV_W0_0 + ARM64_RET) -> None:
        self.methods.append((cls, sel, types, "c" if cls_method else "i"))
        self.code.append((f"{cls}{'#' if cls_method else '-'}{sel}", body))
        if cls not in self.class_names:
            self.class_names.append(cls)
        if sel not in self.method_names:
            self.method_names.append(sel)
        if types not in self.method_names:
            self.method_names.append(types)

    def add_category(self, cat: str, cls: str,
                     methods: Sequence[Tuple[str, str, str]]) -> None:
        if cat not in self.method_names:
            self.method_names.append(cat)
        body = []
        for sel, types, kind in methods:
            body.append((sel, types, kind))
        self.categories.append((cat, cls, body))
        for sel, types, kind in methods:
            self.code.append((f"{cls}{'#' if kind == 'c' else '-'}{sel}",
                              ARM64_MOV_W0_0 + ARM64_RET))
        if cls not in self.class_names:
            self.class_names.append(cls)
        for sel, types, _k in methods:
            if sel not in self.method_names:
                self.method_names.append(sel)
            if types not in self.method_names:
                self.method_names.append(types)

    def add_string(self, s: str) -> None:
        if s not in self.cstrings:
            self.cstrings.append(s)

    # -- build -----------------------------------------------------------
    def build(self) -> bytes:
        # ---------- __TEXT ----------
        # section order: __text, __objc_methname, __objc_classname, __cstring
        texts: Dict[str, bytes] = {}
        # __text: mỗi hàm 16 byte
        tb = bytearray()
        self.method_addr: Dict[str, int] = {}
        for name, body in self.code:
            body = (body + b"\x1f\x20\x03\xd5" * 4)[:16]
            self.method_addr[name] = self.text_base + 0x1000 + len(tb)
            tb += body
        texts["__text"] = bytes(tb)
        # __objc_methname
        mb = bytearray()
        self.methname_off: Dict[str, int] = {}
        for s in self.method_names:
            self.methname_off[s] = len(mb)
            mb += _cstr(s)
        texts["__objc_methname"] = bytes(mb)
        # __objc_classname
        cb = bytearray()
        self.classname_off: Dict[str, int] = {}
        for s in self.class_names:
            self.classname_off[s] = len(cb)
            cb += _cstr(s)
        texts["__objc_classname"] = bytes(cb)
        # __cstring
        sb = bytearray()
        self.cstring_off: Dict[str, int] = {}
        for s in self.cstrings:
            self.cstring_off[s] = len(sb)
            sb += _cstr(s)
        texts["__cstring"] = bytes(sb)

        text_order = ["__text", "__objc_methname", "__objc_classname", "__cstring"]
        text_secs: Dict[str, Dict[str, int]] = {}
        cur = 0x1000
        for n in text_order:
            sec_off = _align(cur, 8)
            size = len(texts[n])
            text_secs[n] = {"off": sec_off, "size": size, "addr": self.text_base + sec_off}
            cur = sec_off + size
        text_filesize = _align(cur, VM_PAGE)

        # ---------- __DATA ----------
        # mỗi class: class_t (40B) + ro (72B) + method_list; metaclass riêng
        inst: Dict[str, List[Tuple[str, str, str]]] = {}
        clsm: Dict[str, List[Tuple[str, str, str]]] = {}
        for cls, sel, types, kind in self.methods:
            rec = (cls, sel, types)
            (clsm if kind == "c" else inst).setdefault(cls, []).append(rec)

        all_classes = list(dict.fromkeys(self.class_names))
        # method list sizes
        mlist_size = {c: 8 + 24 * len(v) for c, v in inst.items()}
        cmethod_size = {c: 8 + 24 * len(v) for c, v in clsm.items()}
        dcur = 0
        layout: Dict[str, Dict[str, int]] = {}

        def alloc(sections: Dict[str, int], align: int = 8) -> Dict[str, int]:
            nonlocal dcur
            out = {}
            for name, size in sections.items():
                o = _align(dcur, align)
                out[name] = o
                dcur = o + size
            return out

        classlist_size = 8 * len(all_classes)
        catlist_size = 8 * len(self.categories)
        class_t_size = 40
        ro_size = 72
        meta_size = class_t_size
        plan = {
            "__objc_classlist": classlist_size,
            "__objc_catlist": catlist_size,
        }
        for c in all_classes:
            plan[f"class_{c}"] = class_t_size
            plan[f"meta_{c}"] = meta_size
            plan[f"ro_{c}"] = ro_size
            plan[f"mro_{c}"] = ro_size
            if c in inst:
                plan[f"ml_{c}"] = mlist_size[c]
            if c in clsm:
                plan[f"cml_{c}"] = cmethod_size[c]
        for i, (cat, _cls, ms) in enumerate(self.categories):
            plan[f"cat_{i}"] = 6 * 8
            ninst = sum(1 for m in ms if m[2] == "i")
            ncls = sum(1 for m in ms if m[2] == "c")
            if ninst:
                plan[f"catml_{i}"] = 8 + 24 * ninst
            if ncls:
                plan[f"catcml_{i}"] = 8 + 24 * ncls
        layout = alloc(plan)
        data_filesize = _align(dcur, VM_PAGE)

        db = bytearray(data_filesize)

        def dv(name: str) -> int:
            return self.data_base + layout[name]

        def write_mlist(secname: str, recs: List[Tuple[str, str, str]], key: str) -> None:
            """Ghi method list tuyệt đối hoặc relative (iOS 14+)."""
            if secname not in layout:
                return
            b0 = layout[secname]
            if self.relative:
                struct.pack_into("<II", db, b0, 0x80000000 | 12, len(recs))
            else:
                struct.pack_into("<II", db, b0, 24, len(recs))
            for k, (cc, sel, types) in enumerate(recs):
                name_v = text_secs["__objc_methname"]["addr"] + self.methname_off[sel]
                types_v = text_secs["__objc_methname"]["addr"] + self.methname_off[types]
                imp = self.method_addr[f"{cc}{'#' if key == 'c' else '-'}{sel}"]
                if self.relative:
                    e = b0 + 8 + k * 12
                    e_vaddr = self.data_base + e
                    struct.pack_into("<iii", db, e, name_v - e_vaddr,
                                     types_v - (e_vaddr + 4), imp - (e_vaddr + 8))
                else:
                    struct.pack_into("<QQQ", db, b0 + 8 + k * 24, name_v, types_v, imp)

        def put_ptr(section: str, index: int, value: int) -> None:
            o = layout[section] + index * 8
            struct.pack_into("<Q", db, o, value & 0xFFFFFFFFFFFFFFFF)

        # classlist
        for i, c in enumerate(all_classes):
            put_ptr("__objc_classlist", i, dv(f"class_{c}"))
        for i, _cat in enumerate(self.categories):
            put_ptr("__objc_catlist", i, dv(f"cat_{i}"))

        # class_t + ro
        for c in all_classes:
            cname_v = self.text_base + text_secs["__objc_classname"]["addr"] - self.text_base \
                + self.classname_off[c]
            cname_v = text_secs["__objc_classname"]["addr"] + self.classname_off[c]
            # class_t: isa, superclass, cache, vtable, data
            put_ptr(f"class_{c}", 0, dv(f"meta_{c}"))      # isa → metaclass
            put_ptr(f"class_{c}", 1, 0)                    # superclass
            put_ptr(f"class_{c}", 2, 0)
            put_ptr(f"class_{c}", 3, 0)
            put_ptr(f"class_{c}", 4, dv(f"ro_{c}") | 0x1)  # data (low bit set like real)
            # metaclass
            put_ptr(f"meta_{c}", 0, 0)
            put_ptr(f"meta_{c}", 1, 0)
            put_ptr(f"meta_{c}", 2, 0)
            put_ptr(f"meta_{c}", 3, 0)
            put_ptr(f"meta_{c}", 4, dv(f"mro_{c}") | 0x1)
            # ro: flags(4) instanceStart(4) instanceSize(4) reserved(4) ivarLayout(8)
            #     name(8) baseMethods(8) baseProtocols(8) ivars(8) weak(8) props(8)
            struct.pack_into("<IIII", db, layout[f"ro_{c}"], 1, 8, 8, 0)
            put_ptr(f"ro_{c}", 3, cname_v)      # offset 24
            put_ptr(f"ro_{c}", 4, dv(f"ml_{c}") if c in inst else 0)
            struct.pack_into("<IIII", db, layout[f"mro_{c}"], 1, 8, 8, 0)
            put_ptr(f"mro_{c}", 3, cname_v)
            put_ptr(f"mro_{c}", 4, dv(f"cml_{c}") if c in clsm else 0)
            # method lists
            write_mlist(f"ml_{c}", inst.get(c, []), "i")
            write_mlist(f"cml_{c}", clsm.get(c, []), "c")

        # categories
        for i, (cat, cls, ms) in enumerate(self.categories):
            base = layout[f"cat_{i}"]
            catname_v = text_secs["__objc_methname"]["addr"] + self.methname_off[cat]
            struct.pack_into("<QQ", db, base, catname_v, dv(f"class_{cls}"))
            inst_i = [(cls, m[0], m[1]) for m in ms if m[2] == "i"]
            cls_i = [(cls, m[0], m[1]) for m in ms if m[2] == "c"]
            struct.pack_into("<QQ", db, base + 16,
                             dv(f"catml_{i}") if inst_i else 0,
                             dv(f"catcml_{i}") if cls_i else 0)
            write_mlist(f"catml_{i}", inst_i, "i")
            write_mlist(f"catcml_{i}", cls_i, "c")

        # ---------- load commands ----------
        def seg_cmd(name: str, vmaddr: int, vmsize: int, fileoff: int, filesize: int,
                    initprot: int, secs: List[Tuple[str, int, int, int]]) -> bytes:
            nsects = len(secs)
            size = 72 + 80 * nsects
            raw = bytearray(size)
            struct.pack_into("<II16sQQQQIIII", raw, 0, LC_SEGMENT_64, size,
                             name.encode(), vmaddr, vmsize, fileoff, filesize,
                             initprot, initprot, nsects, 0)
            for i, (sname, addr, sz, off) in enumerate(secs):
                p = 72 + i * 80
                flags = S_ATTR_PURE_INSTRUCTIONS if sname == "__text" else S_REGULAR
                struct.pack_into("<16s16sQQIIIIIIII", raw, p, sname.encode(),
                                 name.encode(), addr, sz, off, 2, 0, 0, flags, 0, 0, 0)
            return bytes(raw)

        text_vmsize = text_filesize
        data_vmsize = data_filesize
        secs_text = [(n, text_secs[n]["addr"], text_secs[n]["size"], text_secs[n]["off"])
                     for n in text_order]
        # __DATA sections: gom theo vùng thật (classlist, catlist, còn lại __objc_data/const)
        dsecs = []
        if classlist_size:
            dsecs.append(("__objc_classlist", self.data_base + layout["__objc_classlist"],
                          classlist_size, text_filesize + layout["__objc_classlist"]))
        if catlist_size:
            dsecs.append(("__objc_catlist", self.data_base + layout["__objc_catlist"],
                          catlist_size, text_filesize + layout["__objc_catlist"]))
        # nhóm còn lại thành 1 section __objc_data (đúng như thật: class/ro/method list nằm rải)
        dsecs.append(("__objc_data", self.data_base, dcur, text_filesize))

        cmds = [seg_cmd("__TEXT", self.text_base, text_vmsize, 0, text_filesize, 5, secs_text),
                seg_cmd("__DATA", self.data_base, data_vmsize, text_filesize, data_filesize, 3, dsecs)]
        # LC_MAIN
        main = bytearray(24)
        struct.pack_into("<IIQQ", main, 0, LC_MAIN, 24, 0x1000, 0)
        cmds.append(bytes(main))
        # LC_LOAD_DYLIB Foundation
        dyl = _cstr("/System/Library/Frameworks/Foundation.framework/Foundation")
        dsz = _align(24 + len(dyl), 8)
        raw = bytearray(dsz)
        struct.pack_into("<IIIIII", raw, 0, LC_LOAD_DYLIB, dsz, 24, 2, 0x10000, 0x10000)
        raw[24:24 + len(dyl)] = dyl
        cmds.append(bytes(raw))

        sizeofcmds = sum(len(c) for c in cmds)
        header = bytearray(32)
        struct.pack_into("<IIIIIIII", header, 0, MH_MAGIC_64, CPU_TYPE_ARM64, 0,
                         MH_EXECUTE, len(cmds), sizeofcmds, 0, 0)
        out = bytearray(text_filesize + data_filesize)
        out[0:32] = header
        p = 32
        for c in cmds:
            out[p:p + len(c)] = c
            p += len(c)
        for n in text_order:
            s = text_secs[n]
            blob = texts[n]
            out[s["off"]:s["off"] + len(blob)] = blob
        out[text_filesize:text_filesize + data_filesize] = db
        return bytes(out)


def build_app(dest: Path, bundle_id: str = "com.aim.ipamod", quick: bool = False,
              relative: bool = False) -> Path:
    app = dest / "AimIPA.app"
    app.mkdir(parents=True, exist_ok=True)
    b = Builder(relative=relative)
    # ── class license thật ──
    b.add_method("AIMLicenseManager", "isActivated", "B16@0:8")     # BOOL
    b.add_method("AIMLicenseManager", "validateKey:", "B24@0:8@16")  # BOOL
    b.add_method("AIMLicenseManager", "machineCode", "@16@0:8",
                 body=ARM64_MOV_X0_0 + ARM64_RET)                   # NSString*
    b.add_method("AIMLicenseManager", "activateWithKey:completion:", "v32@0:8@16@?24",
                 body=ARM64_RET + ARM64_RET)
    b.add_method("AIMKeyChecker", "checkKeyFormat:", "B24@0:8@16", cls_method=True)
    b.add_method("AIMKeyChecker", "isVip", "B16@0:8")
    # category (nhiều app nhét gate vào category)
    b.add_category("AIMAppDelegate_License", "AIMLicenseManager",
                   [("isLicensed", "B16@0:8", "i")])
    for s in ["AIM-1D-", "Định dạng Key không hợp lệ! (Ví dụ: AIM-1D-XXXXXX-XXXXXXXX)",
              "KÍCH HOẠT NGAY", "https://api.aimipa.com/v1/license/verify",
              "https://api.aimipa.com/v1/entitlements", "machine_code_required",
              "key_invalid", "AIMLicenseManager", "isActivated", "checkKeyFormat:",
              "checkLicense", "verifyReceipt"]:
        b.add_string(s)
    binary = b.build()
    (app / "AimIPA").write_bytes(binary)
    # cắt __text cho gọn: fixture không cần chạy được, chỉ cần parse & patch đúng
    info = {
        "CFBundleIdentifier": bundle_id,
        "CFBundleExecutable": "AimIPA",
        "CFBundleName": "AimIPA",
        "CFBundleShortVersionString": "3.2.1",
        "CFBundleVersion": "321",
        "CFBundlePackageType": "APPL",
        "MinimumOSVersion": "15.0",
        "CFBundleSupportedPlatforms": ["iPhoneOS"],
    }
    (app / "Info.plist").write_bytes(plistlib.dumps(info))
    assets = app / "ModAssets"
    assets.mkdir(exist_ok=True)
    for i in range(3):
        (assets / f"mod_{i}.txt").write_text(f"# mod asset {i}\n")
    if quick:
        return app
    # ── bẫy: nested app bundle giả (bundle id hệ thống) ──
    nested = app / "Frameworks" / "MobileHouseArrest.app"
    nested.mkdir(parents=True, exist_ok=True)
    (nested / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundleIdentifier": "com.apple.mobile.MobileHouseArrest",
        "CFBundleExecutable": "MobileHouseArrest",
        "CFBundleName": "MobileHouseArrest",
    }))
    (nested / "MobileHouseArrest").write_bytes(binary[:0x200])
    plug = app / "PlugIns" / "AimExt.appex"
    plug.mkdir(parents=True, exist_ok=True)
    (plug / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundleIdentifier": f"{bundle_id}.ext",
        "CFBundleExecutable": "AimExt",
    }))
    (plug / "AimExt").write_bytes(binary[:0x200])
    return app


def build_ipa(out: Path, quick: bool = False, relative: bool = False) -> Path:
    tmp = out.parent / "_fixture_build"
    if tmp.exists():
        shutil.rmtree(tmp)
    payload = tmp / "Payload"
    app = build_app(payload, quick=quick, relative=relative)
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in sorted(payload.rglob("*")):
            if f.is_file():
                zf.write(f, f.relative_to(tmp))
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="fixtures/AimIPA.ipa")
    ap.add_argument("--quick", action="store_true")
    ap.add_argument("--relative", action="store_true", help="method list kiểu iOS 14+ (relative)")
    a = ap.parse_args()
    p = build_ipa(Path(a.out), quick=a.quick, relative=a.relative)
    print(f"[fixture] {p}  {p.stat().st_size/1024:.1f} KB")


if __name__ == "__main__":
    main()
