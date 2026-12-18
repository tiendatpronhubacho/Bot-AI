#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""objcmeta.py — đọc metadata ObjC trong Mach-O thật (arm64 / arm64e / x86_64).

Đây là phần mà bản 3.1 thiếu: nó chỉ tìm pattern `return 0` trong __text rồi vá
bừa (hoặc chẳng vá gì), nên app vẫn khoá. Muốn phá gate license của app ObjC thì
phải:

    classlist → class_t → class_ro_t → method_list_t → (name, types, imp)

rồi mới biết chính xác hàm `-[AIMLicenseManager isActivated]` nằm ở đâu, kiểu trả
về là BOOL hay object, và vá/khoá đúng 8 byte đầu của nó.

Hỗ trợ:
  * method list tuyệt đối (entries 3 con trỏ) và **relative** (iOS 14+, flag
    0x80000000, 3 x int32) — bản 3.1 hoàn toàn không có.
  * pointer resolution qua LC_DYLD_CHAINED_FIXUPS (iOS 15+ gần như 100%) và qua
    LC_DYLD_INFO (bản cũ), trên cả rebase lẫn auth-pointer arm64e.
  * category (__objc_catlist) — nhiều app nhét check license vào category.
  * metaclass (class method dạng +xxx).

API:
    img  = ObjCImage(binary_bytes)         # hoặc ObjCImage.from_path(p)
    img.ok / img.error
    img.classes -> [{"name","super","methods":[{"sel","types","imp","addr","kind"}]}]
    img.candidates(pattern) -> methods khớp regex, xếp theo điểm
    img.patch_method(method, kind) -> bytes đã vá (bytearray mới) + meta
"""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

try:  # dùng parser Mach-O đã có trong project
    import universal as U
    _MachO = U.MachO
    _parse_slices = U.parse_macho_slices
except Exception:  # pragma: no cover - chạy độc lập
    U = None  # type: ignore
    _MachO = None  # type: ignore
    _parse_slices = None  # type: ignore

MASK64 = (1 << 64) - 1

# kiểu trả về (type encoding) → cách vá
RET_BOOL = "w1"     # BOOL  (mov w0,#1 ; ret)
RET_LONG = "x1"     # NSInteger / int64 (mov x0,#1 ; ret)
RET_OBJ = "obj"     # object  → không vá tĩnh, đi hook
RET_VOID = "void"


# ═══════════════════════════════════════════════════════════════════════════
# arm64 một vài instruction cần dùng (tự encode, không phụ thuộc keystone)
# ═══════════════════════════════════════════════════════════════════════════
def _insn(word: int) -> bytes:
    return struct.pack("<I", word & 0xFFFFFFFF)


A64_MOV_W0_1 = _insn(0x52800020)   # mov w0, #1
A64_MOV_W0_0 = _insn(0x52800000)   # mov w0, #0
A64_MOV_X0_1 = _insn(0xD2800020)   # mov x0, #1
A64_RET = _insn(0xD65F03C0)        # ret
A64_NOP = _insn(0xD503201F)

PATCH_BOOL = A64_MOV_W0_1 + A64_RET    # 8 byte
PATCH_LONG = A64_MOV_X0_1 + A64_RET
PATCH_VOID = A64_RET + A64_NOP


def _u32(d: bytes, o: int) -> int:
    return struct.unpack_from("<I", d, o)[0]


def _i32(d: bytes, o: int) -> int:
    return struct.unpack_from("<i", d, o)[0]


def _u64(d: bytes, o: int) -> int:
    return struct.unpack_from("<Q", d, o)[0]


def _cstr(d: bytes, o: int, maxlen: int = 512) -> str:
    if o < 0 or o >= len(d):
        return ""
    end = d.find(b"\x00", o, o + maxlen)
    if end < 0:
        end = o + maxlen
    return d[o:end].decode("utf-8", "ignore")


# ═══════════════════════════════════════════════════════════════════════════
# Pointer resolution (chained fixups / dyld_info)
# ═══════════════════════════════════════════════════════════════════════════
class PointerTable:
    """Đổi (vaddr của slot) → (vaddr mà nó trỏ tới).

    Với binary có LC_DYLD_CHAINED_FIXUPS thì pointer trong __DATA không phải
    số tuyệt đối mà là struct nén (target | high8 | next | bind). Bản 3.1 đọc
    thẳng nên ra rác → classlist "không tồn tại" → không có hook nào.
    """

    def __init__(self, data: bytes, m: Any) -> None:
        self.data = data
        self.m = m
        self.chained = bool(getattr(m, "chained", None))
        self.map: Dict[int, int] = {}      # file_off → target vaddr
        self.binds: Dict[int, int] = {}    # file_off → import ordinal
        self.imports: List[str] = []
        self.error = ""
        if self.chained:
            try:
                self._walk_chains()
            except Exception as exc:  # pragma: no cover
                self.error = f"chained fixups: {exc}"

    # -- import table ---------------------------------------------------
    def _read_imports(self) -> None:
        cf = self.m.chained
        base = self.m.base + cf.dataoff
        symbols = base + cf.symbols_offset
        imports = base + cf.imports_offset
        step = {1: 4, 2: 8, 3: 8}.get(cf.imports_format, 4)
        for i in range(min(cf.imports_count, 20000)):
            p = imports + i * step
            if p + step > len(self.data):
                break
            v = _u32(self.data, p)
            name_off = v >> 9 if step == 4 else (v >> 9)
            self.imports.append(_cstr(self.data, symbols + name_off, 256))

    # -- chain walk ------------------------------------------------------
    def _walk_chains(self) -> None:
        cf = self.m.chained
        self._read_imports()
        text = self.m.segment("__TEXT")
        image_base = text.vmaddr if text else 0
        for seg in cf.segments:
            if not seg.get("present"):
                continue
            pfmt = int(seg.get("pointer_format") or 0)
            page_size = int(seg.get("page_size") or 0x4000)
            seg_off = int(seg.get("segment_offset") or 0)
            arm64e = pfmt in (1, 12, 13, 14)
            stride = 8 if (arm64e or pfmt in (2, 3, 6, 7, 9)) else 4
            for pi, pstart in enumerate(seg.get("starts") or []):
                if pstart in (0, 0xFFFF) or (pstart & 0x8000):
                    continue
                cur = image_base + seg_off + pi * page_size + pstart * 4
                guard = 0
                while guard < 500000:
                    guard += 1
                    off = self.m.vaddr_to_off(cur)
                    if off is None or off + 8 > len(self.data):
                        break
                    val = _u64(self.data, off)
                    if arm64e:
                        is_bind = (val >> 62) & 1
                        is_auth = (val >> 63) & 1
                        nxt = (val >> 51) & 0x7FF
                    else:
                        is_bind = (val >> 63) & 1
                        is_auth = 0
                        nxt = (val >> 51) & 0xFFF
                    if is_bind:
                        self.binds[off] = (val & 0xFFFFFF) if not arm64e else (val & 0xFFFFFF)
                    else:
                        if arm64e and is_auth:
                            tgt = val & 0xFFFFFFFF
                        elif arm64e:
                            tgt = (val & ((1 << 43) - 1)) | (((val >> 43) & 0xFF) << 56)
                        else:
                            tgt = (val & ((1 << 36) - 1)) | (((val >> 36) & 0xFF) << 56)
                            if pfmt == 6:      # PTR_64_OFFSET
                                tgt = image_base + (tgt & ((1 << 36) - 1))
                        self.map[off] = tgt
                    if not nxt:
                        break
                    cur += nxt * stride

    # -- public ----------------------------------------------------------
    def get(self, vaddr: int) -> Optional[int]:
        off = self.m.vaddr_to_off(vaddr)
        if off is None or off + 8 > len(self.data):
            return None
        if self.chained:
            if off in self.map:
                return self.map[off]
            if off in self.binds:
                return None
            return None
        val = _u64(self.data, off)
        return val or None

    def name_at(self, vaddr: int) -> str:
        off = self.m.vaddr_to_off(vaddr)
        if off is None:
            return ""
        return _cstr(self.data, off)


# ═══════════════════════════════════════════════════════════════════════════
# Kết quả
# ═══════════════════════════════════════════════════════════════════════════
@dataclass
class Method:
    cls: str
    sel: str
    types: str
    imp: int
    is_class_method: bool = False
    category: str = ""

    @property
    def ret(self) -> str:
        t = self.types[:1]
        if t in ("B", "c"):
            return RET_BOOL
        if t in ("q", "Q", "i", "I", "l", "L", "s", "S"):
            return RET_LONG
        if t == "v":
            return RET_VOID
        if t in ("@", "#", "^"):
            return RET_OBJ
        return RET_LONG

    @property
    def full(self) -> str:
        sign = "+" if self.is_class_method else "-"
        pre = f"{self.category}(" if self.category else ""
        return f"[{pre}{self.cls}{' ' + self.category + ')' if self.category else ''} {sign}{self.sel}]"

    def as_dict(self) -> Dict[str, Any]:
        return {"cls": self.cls, "sel": self.sel, "types": self.types,
                "imp": hex(self.imp), "class_method": self.is_class_method,
                "category": self.category, "ret": self.ret}


# tên trông giống gate bản quyền
SEL_RE = re.compile(
    r"(licen[cs]e|licen[cs]ing|activat|actived|is_?pro|is_?vip|vip|premium|"
    r"unlock|purchase|subscri|entitle|receipt|paywall|trial|verify|validate|"
    r"check_?key|key_?valid|valid_?key|auth(oriz|enticat)|machine_?code|"
    r"device_?id|udid|is_?registered|regcode|serial|crash_?guard|jailbr|"
    r"tamper|integrity|debug)", re.I)
# selector "đáng vá" hơn
SEL_BOOST = re.compile(r"(is|has|can|should|check|valid|verify|activ|unlock)", re.I)


class ObjCImage:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.ok = False
        self.error = ""
        self.macho: Any = None
        self.ptr: Optional[PointerTable] = None
        self.classes: List[Dict[str, Any]] = []
        self.categories: List[Dict[str, Any]] = []
        self.selnames: List[str] = []
        self.strings: List[str] = []
        self._parse()

    # -- helpers ---------------------------------------------------------
    @classmethod
    def from_path(cls, p: Path) -> "ObjCImage":
        return cls(Path(p).read_bytes())

    def _sect(self, name: str) -> Any:
        for s in self.macho.sections:
            if s.sectname == name:
                return s
        return None

    def _cstr_at(self, vaddr: int) -> str:
        off = self.macho.vaddr_to_off(vaddr)
        if off is None:
            return ""
        return _cstr(self.data, off)

    def _method_list(self, vaddr: int, cls_name: str, is_class: bool,
                     category: str = "") -> List[Method]:
        out: List[Method] = []
        off0 = self.macho.vaddr_to_off(vaddr)
        if off0 is None or off0 + 8 > len(self.data):
            return out
        entsize_flags = _u32(self.data, off0)
        count = _u32(self.data, off0 + 4)
        relative = bool(entsize_flags & 0x80000000)
        entsize = entsize_flags & 0xFFFF
        if entsize == 0:
            entsize = 12 if relative else 24
        if count > 100000:
            return out
        for i in range(count):
            e = off0 + 8 + i * entsize
            if e + (12 if relative else 24) > len(self.data):
                break
            if relative:
                # offsets tính từ chính field đó (Apple: relative method list)
                naddr = self.macho.off_to_vaddr(e) + _i32(self.data, e)
                taddr = self.macho.off_to_vaddr(e + 4) + _i32(self.data, e + 4)
                imp = self.macho.off_to_vaddr(e + 8) + _i32(self.data, e + 8)
                sel = self._cstr_at(naddr & MASK64)
                types = self._cstr_at(taddr & MASK64)
            else:
                naddr = self.ptr.get(self.macho.off_to_vaddr(e)) if self.ptr else None
                taddr = self.ptr.get(self.macho.off_to_vaddr(e + 8)) if self.ptr else None
                iaddr = self.ptr.get(self.macho.off_to_vaddr(e + 16)) if self.ptr else None
                if not (naddr and taddr and iaddr):
                    continue
                sel = self._cstr_at(naddr)
                types = self._cstr_at(taddr)
                imp = iaddr
            if not sel:
                continue
            out.append(Method(cls_name, sel, types or "", imp, is_class, category))
        return out

    def _class_ro(self, class_vaddr: int) -> Optional[Dict[str, int]]:
        data_ptr = self.ptr.get(class_vaddr + 32) if self.ptr else None
        if not data_ptr:
            return None
        ro = data_ptr & ~0x7
        off = self.macho.vaddr_to_off(ro)
        if off is None or off + 72 > len(self.data):
            return None
        return {
            "name": ro + 24,          # slot chứa pointer tên
            "methods": ro + 32,       # slot chứa pointer method list
        }

    # -- parse -----------------------------------------------------------
    def _parse(self) -> None:
        if _parse_slices is None:
            self.error = "thiếu parser Mach-O (universal.py)"
            return
        slices = _parse_slices(self.data)
        if not slices:
            self.error = "không phải Mach-O"
            return
        m = None
        for s in slices:
            if s.ok and (s.arch.startswith("arm64") or s.header.get("cputype") == 0x01000007):
                m = s
                break
        if m is None:
            m = slices[0]
        if not m.ok:
            self.error = f"parse Mach-O lỗi: {m.error}"
            return
        self.macho = m
        self.ptr = PointerTable(self.data, m)

        for sec_name, is_cat in (("__objc_classlist", False), ("__objc_catlist", True)):
            sec = self._sect(sec_name)
            if not sec or not sec.size:
                continue
            n = sec.size // 8
            for i in range(min(n, 20000)):
                slot = m.off_to_vaddr(sec.offset + i * 8)
                if slot is None:
                    continue
                target = self.ptr.get(slot)
                if not target:
                    continue
                if is_cat:
                    self._parse_category(target)
                else:
                    self._parse_class(target)
        self.ok = bool(self.classes or self.categories)
        if not self.ok:
            self.error = self.error or "binary không có metadata ObjC (Swift-only / Flutter / đã strip?)"

    def _parse_class(self, class_vaddr: int) -> None:
        ro = self._class_ro(class_vaddr)
        if not ro:
            return
        name_vaddr = self.ptr.get(ro["name"]) if self.ptr else None
        name = self._cstr_at(name_vaddr) if name_vaddr else ""
        if not name:
            return
        methods: List[Method] = []
        ml = self.ptr.get(ro["methods"]) if self.ptr else None
        if ml:
            methods += self._method_list(ml, name, False)
        # metaclass → class method
        meta = self.ptr.get(class_vaddr) if self.ptr else None
        if meta:
            mro = self._class_ro(meta)
            if mro:
                mml = self.ptr.get(mro["methods"]) if self.ptr else None
                if mml:
                    methods += self._method_list(mml, name, True)
        if not methods:
            return
        self.classes.append({"name": name, "addr": class_vaddr,
                             "methods": [x.as_dict() for x in methods],
                             "_methods": methods})

    def _parse_category(self, cat_vaddr: int) -> None:
        # category_t: name, cls, instanceMethods, classMethods, protocols, props
        name_v = self.ptr.get(cat_vaddr) if self.ptr else None
        cls_v = self.ptr.get(cat_vaddr + 8) if self.ptr else None
        if not name_v or not cls_v:
            return
        cat_name = self._cstr_at(name_v)
        cls_ro = self._class_ro(cls_v)
        cls_name = ""
        if cls_ro:
            nv = self.ptr.get(cls_ro["name"]) if self.ptr else None
            cls_name = self._cstr_at(nv) if nv else ""
        methods: List[Method] = []
        for delta, is_cls in ((16, False), (24, True)):
            mlv = self.ptr.get(cat_vaddr + delta) if self.ptr else None
            if mlv:
                methods += self._method_list(mlv, cls_name or cat_name, is_cls, cat_name)
        if methods:
            self.categories.append({"name": cat_name, "cls": cls_name,
                                    "methods": [x.as_dict() for x in methods],
                                    "_methods": methods})

    # -- query -----------------------------------------------------------
    def all_methods(self) -> List[Method]:
        out: List[Method] = []
        for c in self.classes:
            out += c.get("_methods") or []
        for c in self.categories:
            out += c.get("_methods") or []
        return out

    def candidates(self, pattern: re.Pattern = SEL_RE) -> List[Method]:
        scored: List[Tuple[int, Method]] = []
        for m in self.all_methods():
            if not m.sel or m.sel.startswith("."):
                continue
            score = 0
            if pattern.search(m.sel):
                score += 6
            if pattern.search(m.cls):
                score += 4
            if SEL_BOOST.match(m.sel):
                score += 3
            if m.ret == RET_BOOL:
                score += 4
            elif m.ret == RET_LONG:
                score += 2
            elif m.ret == RET_OBJ:
                score -= 1
            if not score:
                continue
            scored.append((score, m))
        scored.sort(key=lambda x: -x[0])
        return [m for _, m in scored]

    def strings_matching(self, regexes: Sequence[str], limit: int = 4000) -> List[str]:
        """Tìm chuỗi ASCII/UTF-8 trong binary khớp regex (key format, message…)."""
        pats = [re.compile(r) for r in regexes]
        found: List[str] = []
        seen = set()
        raw = self.data
        # quét chuỗi in được
        cur = bytearray()
        for i, b in enumerate(raw):
            if 32 <= b < 127:
                cur.append(b)
                continue
            if len(cur) >= 4:
                s = cur.decode("ascii", "ignore")
                for p in pats:
                    if p.search(s) and s not in seen:
                        seen.add(s)
                        found.append(s)
                        break
            cur.clear()
            if len(found) >= limit:
                break
        return found


# ═══════════════════════════════════════════════════════════════════════════
# Vá
# ═══════════════════════════════════════════════════════════════════════════
def patch_bytes_for(kind: str) -> bytes:
    return {"w1": PATCH_BOOL, "x1": PATCH_LONG, "void": PATCH_VOID}.get(kind, PATCH_BOOL)


def patch_method(data: bytearray, m: Any, method: Method, kind: Optional[str] = None,
                 dry_run: bool = False) -> Dict[str, Any]:
    """Vá đầu hàm `method` thành `mov w0,#1 ; ret` (hoặc x1/ret).

    Trả dict: ok, off, vaddr, before, after, kind, error
    """
    kind = kind or method.ret
    if kind == RET_OBJ:
        return {"ok": False, "error": "hàm trả object → không vá tĩnh (dùng hook)",
                "kind": kind, "sel": method.sel}
    off = m.vaddr_to_off(method.imp)
    if off is None:
        return {"ok": False, "error": "imp không nằm trong segment nào", "kind": kind}
    if not m.in_text(off):
        return {"ok": False, "error": "imp không nằm trong __text (không wrap)", "kind": kind}
    if off + 8 > len(data):
        return {"ok": False, "error": "offset vượt file", "kind": kind}
    before = bytes(data[off:off + 8])
    new = patch_bytes_for(kind)
    if not dry_run:
        data[off:off + 8] = new
    return {"ok": True, "off": off, "vaddr": hex(method.imp), "kind": kind,
            "sel": method.sel, "cls": method.cls, "before": before.hex(),
            "after": new.hex(), "class_method": method.is_class_method,
            "category": method.category}


def verify_patch(data: bytes, off: int, expect: bytes) -> bool:
    return bytes(data[off:off + len(expect)]) == expect


def summarize(img: "ObjCImage") -> Dict[str, Any]:
    methods = img.all_methods()
    return {
        "ok": img.ok, "error": img.error,
        "classes": len(img.classes), "categories": len(img.categories),
        "methods": len(methods),
        "bool_methods": sum(1 for x in methods if x.ret == RET_BOOL),
        "chained_fixups": bool(getattr(img.macho, "chained", None)),
        "pointers_resolved": len(img.ptr.map) if img.ptr else 0,
    }


if __name__ == "__main__":  # pragma: no cover
    import sys
    p = Path(sys.argv[1])
    img = ObjCImage.from_path(p)
    print(summarize(img))
    for m in img.candidates()[:40]:
        print(f"  {m.ret:>4} {m.full}  @ {hex(m.imp)}  {m.types}")
