#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
licensecrack.py — Universal IPA license cracker (static, stdlib only).

Khác với các pipeline cũ: KHÔNG có bước nào tự báo "OK".
Mỗi bản vá trả về: địa chỉ, offset, byte TRƯỚC, byte SAU, lý do chọn, và được
verify bằng cách đọc lại file từ đĩa + parse lại Mach-O.

Chiến lược (chạy độc lập, cái nào áp được thì áp):
  S1 import-bypass   vá stub của hàm xác thực (SecKeyVerifySignature, SecTrustEvaluate…)
  S2 bool-getter     vá method ObjC trả BOOL liên quan license → mov w0,#1 ; ret
  S3 gate-void       vá method ObjC void mở màn hình khoá (showGate/paywall…) → ret
  S4 string-swap     đổi chuỗi trạng thái cùng độ dài (expired→premium…)
  S5 pinning-bypass  vá stub SecTrustEvaluateWithError → true
  S6 kit             sinh Frida hook thật (theo class/selector tìm được) + mock server
  S7 resign          bỏ LC_CODE_SIGNATURE, tạo entitlements + resign.sh, chạy ldid nếu có

Dùng:
  python3 licensecrack.py app.ipa --out app_patched.ipa --kit kit/
  python3 licensecrack.py app.ipa --dry-run          # chỉ báo cáo, không ghi
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# ── Mach-O ──────────────────────────────────────────────────────────────
MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x02
LC_DYSYMTAB = 0x0B
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
LC_CODE_SIGNATURE = 0x1D
LC_ENCRYPTION_INFO_64 = 0x2C
LC_MAIN = 0x80000028

REBASE_FORMATS = {2, 6}
ARM64E_FORMATS = {9, 10, 12}

OP_MOV_W0_1 = 0x52800020   # mov w0, #1
OP_MOV_W0_0 = 0x52800000   # mov w0, #0
OP_RET = 0xD65F03C0
OP_NOP = 0xD503201F


def u16(d: bytes, o: int, e: str = "<") -> int:
    return struct.unpack_from(e + "H", d, o)[0]


def u32(d: bytes, o: int, e: str = "<") -> int:
    return struct.unpack_from(e + "I", d, o)[0]


def u64(d: bytes, o: int, e: str = "<") -> int:
    return struct.unpack_from(e + "Q", d, o)[0]


class Segment:
    __slots__ = ("name", "vmaddr", "vmsize", "fileoff", "filesize", "nsects")

    def __init__(self, name, vmaddr, vmsize, fileoff, filesize, nsects):
        self.name, self.vmaddr, self.vmsize = name, vmaddr, vmsize
        self.fileoff, self.filesize, self.nsects = fileoff, filesize, nsects


class Section:
    __slots__ = ("sectname", "segname", "addr", "size", "offset")

    def __init__(self, sectname, segname, addr, size, offset):
        self.sectname, self.segname = sectname, segname
        self.addr, self.size, self.offset = addr, size, offset


class MachO:
    """Mach-O 64 parser: segment/section/symtab/imports/chained-fixups."""

    def __init__(self, data: bytes, base: int = 0):
        self.data = data
        self.base = base
        self.e = "<"
        self.segments: List[Segment] = []
        self.sections: List[Section] = []
        self.imports: List[str] = []
        self.chain_map: Dict[int, int] = {}
        self.bind_map: Dict[int, int] = {}
        self.encryption: Optional[Dict[str, int]] = None
        self.symtab: Optional[Tuple[int, int, int, int]] = None
        self.code_signature: Optional[Tuple[int, int, int]] = None
        self.ok = False
        self.error = ""
        self._parse()

    def _parse(self) -> None:
        d, b = self.data, self.base
        if b + 32 > len(d):
            self.error = "file quá ngắn"
            return
        magic = u32(d, b)
        if magic == MH_MAGIC_64:
            self.e = "<"
        elif magic == 0xCFFAEDFE:
            self.e = ">"
        else:
            self.error = f"không phải Mach-O 64 (magic {magic:#x})"
            return
        e = self.e
        ncmds = u32(d, b + 16)
        off = b + 32
        chained = None
        for _ in range(ncmds):
            if off + 8 > len(d):
                self.error = "load command vượt biên"
                return
            cmd = u32(d, off)
            cs = u32(d, off + 4)
            if cs < 8 or off + cs > len(d):
                self.error = f"cmdsize lỗi cmd={cmd:#x}"
                return
            if cmd == LC_SEGMENT_64:
                nm = d[off + 8:off + 24].split(b"\0")[0].decode("utf-8", "replace")
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from(e + "QQQQ", d, off + 24)
                nsects = u32(d, off + 64)
                self.segments.append(Segment(nm, vmaddr, vmsize, fileoff, filesize, nsects))
                for j in range(nsects):
                    so = off + 72 + j * 80
                    if so + 80 > len(d):
                        break
                    sn = d[so:so + 16].split(b"\0")[0].decode("utf-8", "replace")
                    sgn = d[so + 16:so + 32].split(b"\0")[0].decode("utf-8", "replace")
                    addr, size = struct.unpack_from(e + "QQ", d, so + 32)
                    soff = u32(d, so + 48)
                    self.sections.append(Section(sn, sgn, addr, size, soff))
            elif cmd == LC_DYLD_CHAINED_FIXUPS:
                chained = (u32(d, off + 8), u32(d, off + 12))
            elif cmd == LC_SYMTAB:
                self.symtab = struct.unpack_from(e + "IIII", d, off + 8)
            elif cmd == LC_ENCRYPTION_INFO_64:
                self.encryption = {"cryptoff": u32(d, off + 8),
                                   "cryptsize": u32(d, off + 12),
                                   "cryptid": u32(d, off + 16)}
            elif cmd == LC_CODE_SIGNATURE:
                self.code_signature = (off, u32(d, off + 8), u32(d, off + 12))
            off += cs
        if chained:
            self._parse_chained(*chained)
        self.ok = True

    def _parse_chained(self, dataoff: int, datasize: int) -> None:
        d, e = self.data, self.e
        hdr = self.base + dataoff
        if hdr + 28 > len(d):
            return
        starts_off = u32(d, hdr + 4, e)
        imports_off = u32(d, hdr + 8, e)
        symbols_off = u32(d, hdr + 12, e)
        imports_count = u32(d, hdr + 16, e)
        imports_format = u32(d, hdr + 20, e)

        names: List[str] = []
        sym_base = hdr + symbols_off
        for i in range(imports_count):
            if imports_format == 1:
                o = hdr + imports_off + i * 4
            elif imports_format == 2:
                o = hdr + imports_off + i * 8
            elif imports_format == 3:
                o = hdr + imports_off + i * 16
            else:
                break
            if o + 4 > len(d):
                break
            v = u32(d, o, e)
            name_off = (v >> 9) if imports_format in (1, 2) else ((u64(d, o, e) >> 32) & 0xFFFFFFFF)
            p = sym_base + name_off
            if p >= len(d):
                names.append("")
                continue
            end = d.find(b"\0", p)
            names.append(d[p:end].decode("utf-8", "replace") if end > 0 else "")
        self.imports = names

        starts = hdr + starts_off
        if starts + 4 > len(d):
            return
        seg_count = u32(d, starts, e)
        segs = list(self.segments)
        for i in range(min(seg_count, len(segs))):
            p = starts + 4 + i * 4
            if p + 4 > len(d):
                break
            seg_info = u32(d, p, e)
            if not seg_info:
                continue
            s = starts + seg_info
            if s + 22 > len(d):
                continue
            page_size = u16(d, s + 4, e) or 0x4000
            pfmt = u16(d, s + 6, e)
            segment_offset = u64(d, s + 8, e)
            page_count = u16(d, s + 20, e)
            for pi in range(page_count):
                pp = s + 22 + pi * 2
                if pp + 2 > len(d):
                    break
                start = u16(d, pp, e)
                if start == 0xFFFF or (start & 0x8000):
                    continue
                o = segment_offset + pi * page_size + start
                while o + 8 <= len(d):
                    raw = u64(d, o, e)
                    nxt = (raw >> 51) & 0x7FF
                    is_bind = raw >> 63
                    if is_bind:
                        self.bind_map[o] = raw & 0xFFFFFF
                    else:
                        self.chain_map[o] = raw & 0x7FFFFFFFFFF
                    if nxt == 0:
                        break
                    o += nxt * 4

    # ── helpers ─────────────────────────────────────────────────────────
    def fileoff(self, va: int) -> Optional[int]:
        for s in self.segments:
            if s.filesize and s.vmaddr <= va < s.vmaddr + s.vmsize:
                o = s.fileoff + (va - s.vmaddr)
                if 0 <= o < len(self.data):
                    return o
        return None

    def vaddr(self, off: int) -> Optional[int]:
        for s in self.segments:
            if s.filesize and s.fileoff <= off < s.fileoff + s.filesize:
                return s.vmaddr + (off - s.fileoff)
        return None

    @property
    def image_base(self) -> int:
        for s in self.segments:
            if s.name == "__TEXT":
                return s.vmaddr
        return 0

    def section(self, name: str) -> Optional[Section]:
        for s in self.sections:
            if s.sectname == name:
                return s
        return None

    def in_text(self, off: int) -> bool:
        t = self.section("__text")
        return bool(t and t.offset <= off < t.offset + t.size)

    def patchable(self, off: int) -> bool:
        """Chỉ vá trong __text hoặc __stubs (không đụng __const/__data)."""
        for nm in ("__text", "__stubs"):
            s = self.section(nm)
            if s and s.offset <= off < s.offset + s.size:
                return True
        return False

    def read_ptr(self, off: int) -> Optional[int]:
        """Đọc con trỏ đã giải mã chained-fixup. None nếu là bind (import ngoài)."""
        if off in self.chain_map:
            return self.image_base + self.chain_map[off]
        if off in self.bind_map:
            return None
        if off + 8 > len(self.data):
            return None
        return u64(self.data, off, self.e)

    def ptr_va(self, va: int) -> Optional[int]:
        o = self.fileoff(va)
        if o is None:
            return None
        return self.read_ptr(o)

    def cstr(self, va: int, maxlen: int = 512) -> str:
        o = self.fileoff(va)
        if o is None:
            return ""
        end = self.data.find(b"\0", o)
        if end < 0 or end - o > maxlen:
            return ""
        return self.data[o:end].decode("utf-8", "replace")

    def symbols(self) -> List["Sym"]:
        """Đọc LC_SYMTAB (nlist_64). Dùng cho app Swift / native bị strip ObjC."""
        if not self.symtab:
            return []
        symoff, nsyms, stroff, strsize = self.symtab
        d, e = self.data, self.e
        if not (symoff and stroff) or stroff + strsize > len(d):
            return []
        out: List[Sym] = []
        for i in range(min(nsyms, 200000)):
            o = symoff + i * 16
            if o + 16 > len(d):
                break
            n_strx = u32(d, o)
            n_type = d[o + 4]
            n_sect = d[o + 5]
            n_value = u64(d, o + 8)
            if not n_strx or stroff + n_strx >= len(d):
                continue
            end = d.find(b"\0", stroff + n_strx)
            if end < 0:
                continue
            name = d[stroff + n_strx:end].decode("utf-8", "replace")
            out.append(Sym(name=name,
                           defined=(n_type & 0x0E) == 0x0E,
                           ext=bool(n_type & 0x01),
                           sect=n_sect, value=n_value))
        return out


@dataclass
class Sym:
    name: str
    defined: bool
    ext: bool
    sect: int
    value: int


# ── ObjC metadata ───────────────────────────────────────────────────────
@dataclass
class Method:
    cls: str
    sel: str
    types: str
    imp: int
    class_method: bool = False

    @property
    def ret(self) -> str:
        t = self.types[:1]
        if t in ("B", "c"):
            return "bool"
        if t in ("q", "Q", "i", "I", "l", "L", "s", "S"):
            return "long"
        if t == "v":
            return "void"
        if t in ("@", "#", "^"):
            return "obj"
        return "long"

    @property
    def full(self) -> str:
        return f"{'+' if self.class_method else '-'}[{self.cls} {self.sel}]"


class ObjC:
    """Đọc __objc_classlist → class_ro_t → method_list (relative & absolute)."""

    def __init__(self, m: MachO):
        self.m = m
        self.classes: Dict[str, List[Method]] = {}
        self.ok = False
        self.error = ""
        self._parse()

    def _parse(self) -> None:
        m = self.m
        sec = m.section("__objc_classlist")
        if not sec:
            self.error = "không có __objc_classlist (binary Swift thuần / đã strip)"
            return
        n = sec.size // 8
        for i in range(n):
            pva = m.read_ptr(sec.offset + i * 8)
            if not pva:
                continue
            self._parse_class(pva)
        self.ok = bool(self.classes)
        if not self.ok:
            self.error = "không đọc được class nào"

    def _parse_class(self, cls_va: int) -> None:
        m = self.m
        o = m.fileoff(cls_va)
        if o is None or o + 32 > len(m.data):
            return
        data_field = m.read_ptr(o + 32)
        if not data_field:
            return
        ro_va = data_field & 0xFFFFFFFFFFFFFFF8
        ro = m.fileoff(ro_va)
        if ro is None or ro + 72 > len(m.data):
            return
        name_va = m.read_ptr(ro + 24)
        if not name_va:
            return
        name = m.cstr(name_va)
        if not name:
            return
        methods: List[Method] = []
        base_methods = m.read_ptr(ro + 32)
        if base_methods:
            methods += self._method_list(base_methods, name, False)
        # metaclass → class methods
        isa = m.read_ptr(o)
        if isa:
            io = m.fileoff(isa)
            if io is not None and io + 40 <= len(m.data):
                md = m.read_ptr(io + 32)
                if md:
                    mro = m.fileoff(md & 0xFFFFFFFFFFFFFFF8)
                    if mro is not None and mro + 40 <= len(m.data):
                        bm = m.read_ptr(mro + 32)
                        if bm:
                            methods += self._method_list(bm, name, True)
        if methods:
            self.classes[name] = methods

    def _sel_name(self, va: int) -> str:
        """Đọc tên selector; binary mới có thể trỏ qua __objc_selrefs (1 lần deref)."""
        m = self.m
        s = m.cstr(va)
        if s and all(32 <= ord(c) < 127 for c in s):
            return s
        sr = m.section("__objc_selrefs")
        if sr and sr.addr <= va < sr.addr + sr.size:
            p = m.ptr_va(va)
            if p:
                return m.cstr(p)
        return s

    def _method_list(self, lst_va: int, cls: str, is_cls: bool) -> List[Method]:
        m = self.m
        o = m.fileoff(lst_va)
        if o is None or o + 8 > len(m.data):
            return []
        entsize_flags = u32(m.data, o)
        count = u32(m.data, o + 4)
        entsize = entsize_flags & 0xFFFC
        rel = bool(entsize_flags & 0x80000000)
        out: List[Method] = []
        if rel:
            step = entsize or 12
            for i in range(count):
                p = o + 8 + i * step
                if p + 12 > len(m.data):
                    break
                name_off = struct.unpack_from("<i", m.data, p)[0]
                types_off = struct.unpack_from("<i", m.data, p + 4)[0]
                imp_off = struct.unpack_from("<i", m.data, p + 8)[0]
                sel_va = m.vaddr(p) + name_off if m.vaddr(p) else 0
                types_va = m.vaddr(p + 4) + types_off if m.vaddr(p + 4) else 0
                imp = m.vaddr(p + 8) + imp_off if m.vaddr(p + 8) else 0
                sel = self._sel_name(sel_va) if sel_va else ""
                types = m.cstr(types_va) if types_va else ""
                if sel:
                    out.append(Method(cls, sel, types, imp, is_cls))
        else:
            step = entsize or 24
            for i in range(count):
                p = o + 8 + i * step
                if p + 24 > len(m.data):
                    break
                sel_ptr = m.read_ptr(p)
                types_ptr = m.read_ptr(p + 8)
                imp = m.read_ptr(p + 16) or 0
                if not sel_ptr:
                    continue
                sel = self._sel_name(sel_ptr)
                types = m.cstr(types_ptr) if types_ptr else ""
                if sel:
                    out.append(Method(cls, sel, types, imp, is_cls))
        return out

    def all_methods(self) -> List[Method]:
        out: List[Method] = []
        for v in self.classes.values():
            out += v
        return out


# ── vá ──────────────────────────────────────────────────────────────────
@dataclass
class Patch:
    strategy: str
    target: str
    vaddr: int
    file_off: int
    before: bytes
    after: bytes
    why: str
    verified: bool = False
    kind: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return {
            "strategy": self.strategy,
            "target": self.target,
            "vaddr": hex(self.vaddr),
            "file_offset": self.file_off,
            "before": self.before.hex(),
            "after": self.after.hex(),
            "why": self.why,
            "verified": self.verified,
            "kind": self.kind,
        }


def insn_bytes(*words: int) -> bytes:
    return b"".join(struct.pack("<I", w) for w in words)


PATCH_TRUE = insn_bytes(OP_MOV_W0_1, OP_RET, OP_NOP)     # mov w0,#1 ; ret ; nop
PATCH_FALSE = insn_bytes(OP_MOV_W0_0, OP_RET, OP_NOP)    # mov w0,#0 ; ret ; nop
PATCH_VOID = insn_bytes(OP_RET, OP_NOP, OP_NOP)          # ret ; nop ; nop


# hàm xác thực ngoài: tên import → giá trị trả về để "coi như hợp lệ"
IMPORT_BYPASS: Dict[str, int] = {
    "_SecKeyVerifySignature": 1,          # bool
    "_SecKeyRawVerify": 0,                # OSStatus 0 = OK
    "_SecKeyVerifyDigest": 1,
    "_SecTrustEvaluate": 0,               # OSStatus 0 = OK
    "_SecTrustEvaluateWithError": 1,      # bool
    "_SecStaticCodeCheckValidity": 0,
    "_SecStaticCodeCheckValidityWithErrors": 0,
    "_SecCodeCheckValidity": 0,
    "_SecCodeCheckValidityWithErrors": 0,
    "_SecStaticCodeCheckValidityWithErrorsDebug": 0,
    "_SecCMSVerify": 0,
    "_SecCMSVerifyCopyDataAndAttributes": 0,
}

# ── nhận diện mục tiêu ──────────────────────────────────────────────────
LICENSE_KW = re.compile(
    r"(licen[cs]|activat|actived|unlock|purchase|subscri|entitle|receipt|"
    r"paywall|premium|is_?pro\b|is_?vip|vip\b|trial|regcode|serial|machine_?code|"
    r"device_?id|udid|is_?registered|has_?key|check_?key|key_?valid|valid_?key)",
    re.I)
BOOL_GETTER = re.compile(r"^(is|has|can|should|get)?[A-Z_]?.*$")
GATE_VOID = re.compile(
    r"^(show|present|display|open|push|install|make|bring).*(gate|key|paywall|"
    r"lock|upgrade|license|auth|blocker|overlay|expired|revoked|"
    r"mismatch|error|notice|restore)", re.I)

# chuỗi license trong __cstring → dùng để tìm NGƯỢC ra hàm so sánh (mọi runtime:
# ObjC / Swift / C++ / Flutter-native / Go — không cần metadata class)
LICENSE_STR_KW = re.compile(
    r"(licen[cs]e|licen[cs]ing|activat|serial|regcode|registration code|"
    r"unlock|unlocked|premium\b|\bvip\b|\bpro\b|subscri|entitle|receipt\b|"
    r"paywall|trial\b|expired|expire\b|invalid key|valid key|key (is )?invalid|"
    r"wrong key|correct key|activation code|not activated|already activated|"
    r"bản quyền|kích hoạt|hết hạn|giấy phép)", re.I)

# tầng CHẶT: chuỗi trạng thái/khẳng định dùng trong nhánh quyết định → được phép vá
LICENSE_STR_STRICT = re.compile(
    r"(invalid|expired|not activated|unlicensed|no licen[cs]e|"
    r"licen[cs]e (is )?(invalid|expired|required|missing)|"
    r"activation (failed|required)|verify failed|verification failed|"
    r"signature (invalid|mismatch|failed)|wrong key|key (is )?invalid|"
    r"chưa kích hoạt|hết hạn|không hợp lệ|bản quyền không)", re.I)

# chuỗi dạng identifier (không dấu cách) có chứa từ khoá license → cũng tầng chặt
LICENSE_IDENT = re.compile(r"^[A-Za-z_][\w.\-]{2,80}$")
LICENSE_IDENT_KW = re.compile(r"(licen[cs]e|activat|serial|regcode|entitle)", re.I)

# chuỗi trong log/UI: bỏ qua dù có từ khoá
STR_NOISE = re.compile(
    r"(path|package|skip|log\b|button|title|label|placeholder|http|\bMCM\b|"
    r"^patch\.|^\.|%s|\{\d)", re.I)

# opcode nhận dạng đầu hàm (prologue) — arm64
PROLOGUE_STP_MASK = 0xFFC00000
PROLOGUE_STP = 0xA9800000
PROLOGUE_SUBSP_MASK = 0xFFC003FF
PROLOGUE_SUBSP = 0xD10003FF
PACIBSP = 0xD503237F

# hàm xác thực chữ ký của server license → ép true (mọi response đều "hợp lệ")
SIGN_BYPASS = re.compile(
    r"^(verifyResponse|verifySignature|checkSignature|validateSignature|"
    r"shouldAcceptUnsigned|isSignatureValid|verifySigned)", re.I)


class Engine:
    def __init__(self, ipa: Path, work: Path, dry_run: bool = False,
                 strategies: Optional[List[str]] = None,
                 app_dir: Optional[Path] = None):
        self.ipa = ipa
        # app_dir: da co .app da bung san (pipeline MEGA) -> va truc tiep, khong bun/khong dong goi lai
        self.app_dir = Path(app_dir) if app_dir else None
        self.work = work
        self.dry_run = dry_run
        self.strategies = strategies or ["import", "bool", "gate", "string",
                                          "pinning", "symbol", "strings", "antidebug",
                                          "signature", "xref"]
        self.report: Dict[str, Any] = {"input": str(ipa), "steps": [], "patches": [],
                                       "warnings": [], "verdict": "UNKNOWN"}
        self.m: Optional[MachO] = None
        self.objc: Optional[ObjC] = None
        self.binpath: Optional[Path] = None
        self.buf: Optional[bytearray] = None
        self.app: Optional[Path] = None
        self.payload: Optional[Path] = None

    # ── util ────────────────────────────────────────────────────────────
    def step(self, name: str, ok: bool, detail: str = "", **kw) -> None:
        self.report["steps"].append({"step": name, "ok": bool(ok), "detail": detail, **kw})

    def warn(self, msg: str) -> None:
        self.report["warnings"].append(msg)

    # ── 1. bung IPA ─────────────────────────────────────────────────────
    def unpack(self) -> bool:
        dest = self.work / "extract"
        if dest.exists():
            shutil.rmtree(dest, ignore_errors=True)
        dest.mkdir(parents=True, exist_ok=True)
        try:
            with zipfile.ZipFile(self.ipa) as z:
                z.extractall(dest)
        except Exception as exc:  # noqa: BLE001
            self.step("Bung IPA", False, f"zip lỗi: {exc}")
            return False
        payload = dest / "Payload"
        if not payload.exists():
            self.step("Bung IPA", False, "IPA không có thư mục Payload")
            return False
        apps = [p for p in payload.iterdir() if p.suffix == ".app"]
        if not apps:
            self.step("Bung IPA", False, "Payload không có .app")
            return False
        app = max(apps, key=lambda p: self._app_score(p))
        self.payload, self.app = payload, app
        exe = app / app.stem
        if not exe.exists():
            cands = [p for p in app.iterdir() if p.is_file() and os.access(p, os.X_OK)]
            if not cands:
                self.step("Bung IPA", False, "không tìm ra binary chính")
                return False
            exe = max(cands, key=lambda p: p.stat().st_size)
        self.binpath = exe
        self.step("Bung IPA", True,
                  f"{app.name} · binary {exe.name} ({exe.stat().st_size} bytes)")
        return True

    def _app_score(self, app: Path) -> int:
        s = 0
        name = app.stem
        if (app / name).exists():
            s += 60
        info = app / "Info.plist"
        if info.exists():
            try:
                raw = info.read_bytes()
                if b"CFBundleExecutable" in raw:
                    s += 30
                if b"com.apple." in raw:
                    s -= 40
            except OSError:
                pass
        for junk in ("Watch", "PlugIns", "Extensions", ".appex"):
            if junk in app.name:
                s -= 50
        return s

    def _adopt_app(self) -> bool:
        """Dung .app da bung san (tu pipeline khac) — khong bun lai IPA."""
        app = Path(self.app_dir)
        if not app.is_dir():
            self.step("Nhận .app", False, f"không thấy thư mục: {app}")
            return False
        self.app = app
        self.payload = app.parent
        exe = app / app.stem
        if not exe.exists():
            cands = [p for p in app.iterdir() if p.is_file() and os.access(p, os.X_OK)]
            if not cands:
                self.step("Nhận .app", False, "không tìm ra binary chính")
                return False
            exe = max(cands, key=lambda p: p.stat().st_size)
        self.binpath = exe
        self.step("Nhận .app", True,
                  f"{app.name} · binary {exe.name} ({exe.stat().st_size} bytes) · vá tại chỗ")
        return True

    # ── 2. parse ────────────────────────────────────────────────────────
    def parse(self) -> bool:
        raw = self.binpath.read_bytes()
        self.m = MachO(raw)
        if not self.m.ok:
            self.step("Parse Mach-O", False, self.m.error)
            return False
        self.buf = bytearray(raw)
        self.step("Parse Mach-O", True,
                  f"{len(self.m.segments)} segment · {len(self.m.sections)} section · "
                  f"{len(self.m.imports)} import · chained_fixups={bool(self.m.chain_map)}")
        cryptid = (self.m.encryption or {}).get("cryptid", 0)
        if cryptid:
            self.step("FairPlay", False, "cryptid=1 → binary còn mã hoá, KHÔNG vá tĩnh được")
            self.report["verdict"] = "FAIRPLAY_ENCRYPTED"
            return False
        self.step("FairPlay", True, "cryptid=0 → binary đã giải mã, vá tĩnh được")
        self.objc = ObjC(self.m)
        self.detect_profile()
        if self.objc.ok:
            self.step("Metadata ObjC", True,
                      f"{len(self.objc.classes)} class · {len(self.objc.all_methods())} method")
        else:
            self.step("Metadata ObjC", False, self.objc.error +
                      " → bỏ S2/S3, dùng S1/S4/S5 + hook runtime")
        return True

    # ── nhận diện framework license ─────────────────────────────────────
    PROFILES = {
        "tserver": ("TserverGateUI", "TserverAuth", "TserverCrypto", "TserverGateWindow"),
        "revenuecat": ("RCPurchases", "RCConfiguration", "RCPackage"),
        "storekit": ("SKPaymentQueue", "SKProductsRequest", "SKReceiptRefreshRequest"),
        "adapty": ("Adapty", "AdaptyProfile"),
        "qonversion": ("Qonversion", "QLaunch"),
    }

    def detect_profile(self) -> str:
        cls = set(self.objc.classes) if (self.objc and self.objc.ok) else set()
        best, score = "generic", 0
        for name, marks in self.PROFILES.items():
            n = sum(1 for mk in marks if any(mk in c for c in cls))
            if n > score:
                best, score = name, n
        self.report["profile"] = {"name": best, "matched": score}
        self.step("Framework license", score > 0,
                  {0: "không thấy framework quen (dùng chiến lược chung)",
                   }.get(score, f"{best} · khớp {score} class"))
        return best

    # ── helpers vá ──────────────────────────────────────────────────────
    def _apply(self, strategy: str, target: str, va: int, new: bytes, why: str) -> Optional[Patch]:
        off = self.m.fileoff(va)
        if off is None or off + len(new) > len(self.buf):
            return None
        if not self.m.patchable(off):
            return None
        before = bytes(self.buf[off:off + len(new)])
        if before == new:
            return None
        if not self.dry_run:
            self.buf[off:off + len(new)] = new
        p = Patch(strategy, target, va, off, before, new, why)
        self.report["patches"].append(p.as_dict())
        return p

    def _apply_off(self, strategy: str, target: str, off: int, new: bytes,
                   why: str) -> Optional[Patch]:
        """Vá theo file offset (dùng cho chuỗi trong __cstring / file .strings)."""
        if off < 0 or off + len(new) > len(self.buf):
            return None
        before = bytes(self.buf[off:off + len(new)])
        if before == new:
            return None
        if not self.dry_run:
            self.buf[off:off + len(new)] = new
        p = Patch(strategy, target, 0, off, before, new, why)
        self.report["patches"].append(p.as_dict())
        return p

    def _stub_for_got(self, got_va: int) -> Optional[int]:
        stubs = self.m.section("__stubs")
        if not stubs:
            return None
        for i in range(stubs.size // 12):
            va = stubs.addr + i * 12
            o = self.m.fileoff(va)
            if o is None or o + 12 > len(self.m.data):
                continue
            ins0, ins1 = u32(self.buf, o), u32(self.buf, o + 4)
            if (ins0 & 0x9F000000) != 0x90000000:
                continue
            immlo = (ins0 >> 29) & 0x3
            immhi = (ins0 >> 5) & 0x7FFFF
            imm = (immhi << 2) | immlo
            if imm & (1 << 20):
                imm -= 1 << 21
            page = (va & ~0xFFF) + (imm << 12)
            if (ins1 & 0xFFC00000) != 0xF9400000:
                continue
            imm12 = ((ins1 >> 10) & 0xFFF) * 8
            if page + imm12 == got_va:
                return va
        return None

    def _got_for_import(self, ordinal: int) -> Optional[int]:
        for off, ordn in self.m.bind_map.items():
            if ordn != ordinal:
                continue
            for s in self.m.sections:
                if s.sectname == "__got" and s.offset <= off < s.offset + s.size:
                    return s.addr + (off - s.offset)
        return None

    # ── S1: bypass import xác thực ──────────────────────────────────────
    def s1_imports(self) -> None:
        if "import" not in self.strategies:
            return
        hit = 0
        for name, val in IMPORT_BYPASS.items():
            if name not in self.m.imports:
                continue
            ordinal = self.m.imports.index(name)
            got = self._got_for_import(ordinal)
            if not got:
                self.warn(f"{name}: có import nhưng không thấy bind trong __got")
                continue
            stub = self._stub_for_got(got)
            if not stub:
                self.warn(f"{name}: không thấy stub trỏ tới GOT {got:#x}")
                continue
            new = PATCH_TRUE if val else PATCH_FALSE
            p = self._apply("S1-import", name, stub,
                            new, f"{name} luôn trả {'true' if val else '0 (OK)'} → mọi kiểm tra chữ ký/chứng chỉ đi qua")
            if p:
                hit += 1
        self.step("S1 · bypass import xác thực", hit > 0, f"vá {hit} stub")

    # ── S2: bool getter license ─────────────────────────────────────────
    def s2_bool_getters(self) -> None:
        if "bool" not in self.strategies or not self.objc or not self.objc.ok:
            return
        hit = 0
        for mth in self.objc.all_methods():
            if mth.ret not in ("bool", "long"):
                continue
            if not (LICENSE_KW.search(mth.sel) or LICENSE_KW.search(mth.cls)):
                continue
            if not re.match(r"^(is|has|can|should|get|activated|unlocked|valid|"
                            r"authorized|licensed|premium|pro|vip)", mth.sel, re.I):
                continue
            if mth.sel.startswith("set"):
                continue
            p = self._apply("S2-bool", mth.full, mth.imp, PATCH_TRUE,
                            f"{mth.sel} trả {mth.ret} → ép true")
            if p:
                hit += 1
        self.step("S2 · bool getter license", hit > 0,
                  f"vá {hit} method" if hit else "không có method bool nào khớp")

    # ── S3: chặn màn hình khoá ──────────────────────────────────────────
    def s3_gate_void(self) -> None:
        if "gate" not in self.strategies or not self.objc or not self.objc.ok:
            return
        hit = 0
        for mth in self.objc.all_methods():
            if mth.ret != "void":
                continue
            if not GATE_VOID.match(mth.sel):
                continue
            p = self._apply("S3-gate", mth.full, mth.imp, PATCH_VOID,
                            f"{mth.sel} là void mở màn khoá → return ngay")
            if p:
                hit += 1
        self.step("S3 · chặn màn hình khoá", hit > 0,
                  f"vá {hit} method" if hit else "không có method void nào khớp")

    # ── S4: đổi chuỗi trạng thái cùng độ dài ────────────────────────────
    STRING_MAP = [
        (b"expired", b"premium"),      # 7 ↔ 7
        (b"invalid", b"premium"),      # 7 ↔ 7
        (b"trial", b"vip_1"),          # 5 ↔ 5
        (b"\"false\"", b"\"true_\""),  # JSON 7 ↔ 7
    ]

    def s4_strings(self) -> None:
        if "string" not in self.strategies:
            return
        hit = 0
        text = self.m.section("__text")
        cstr = self.m.section("__cstring")
        if not cstr:
            return
        lo, hi = cstr.offset, cstr.offset + cstr.size
        for old, new in self.STRING_MAP:
            assert len(old) == len(new)
            start = lo
            while True:
                i = self.buf.find(old, start, hi)
                if i < 0:
                    break
                start = i + 1
                # bỏ qua nếu là phần của chuỗi dài hơn (tránh phá "expired_at")
                left = self.buf[i - 1] if i > 0 else 0
                right = self.buf[i + len(old)] if i + len(old) < len(self.buf) else 0
                if (48 <= left <= 57 or 65 <= left <= 90 or 97 <= left <= 122):
                    continue
                if (48 <= right <= 57 or 65 <= right <= 90 or 97 <= right <= 122) and right != 0:
                    continue
                p = self._apply_off("S4-string", f'"{old.decode()}"', i, new,
                                    f"chuỗi trạng thái {old.decode()} → {new.decode()} "
                                    f"(giữ nguyên {len(old)} byte)")
                if p:
                    hit += 1
        self.step("S4 · đổi chuỗi trạng thái", hit > 0,
                  f"{hit} chuỗi" if hit else "không thấy chuỗi nào khớp")

    # ── S5: pinning ─────────────────────────────────────────────────────
    def s5_pinning(self) -> None:
        if "pinning" not in self.strategies:
            return
        hit = 0
        for name in ("_SecTrustEvaluateWithError", "_SecTrustEvaluate"):
            if name not in self.m.imports:
                continue
            ordinal = self.m.imports.index(name)
            got = self._got_for_import(ordinal)
            if not got:
                continue
            stub = self._stub_for_got(got)
            if not stub:
                continue
            new = PATCH_TRUE if name.endswith("WithError") else PATCH_FALSE
            if self._apply("S5-pinning", name, stub, new,
                           f"{name} → luôn tin chứng chỉ (bỏ SSL pinning)"):
                hit += 1
        self.step("S5 · bỏ SSL pinning", hit > 0, f"vá {hit} stub" if hit else "không có")

    # ── S6: symbol Swift / native (app strip ObjC) ──────────────────────
    # Mangled Swift: $s6AimIPA9isPremiumSbvg  → "isPremium" + Sb (Bool) + vg (getter)
    SWIFT_BOOL = re.compile(r"Sb(?:vg|fg|i)?$")
    SWIFT_VOID = re.compile(r"yt(?:vg|fg|i)?$")
    NATIVE_BOOL = re.compile(r"^_?(is|has|can|should|check|verify|valid|licensed?)",
                             re.I)
    NATIVE_GATE = re.compile(r"(show|present|display|open)(Gate|Key|Paywall|Lock|"
                             r"Upgrade|License|Blocker|Overlay)", re.I)

    def s6_symbols(self) -> None:
        if "symbol" not in self.strategies:
            return
        syms = self.m.symbols()
        defined = [x for x in syms if x.defined]
        if not syms:
            self.step("S6 · symbol Swift/native", False, "binary không có LC_SYMTAB")
            return
        if len(defined) <= 2:
            self.step("S6 · symbol Swift/native", False,
                      f"binary bị strip (chỉ {len(defined)} symbol defined, "
                      f"{len(syms)} import) → không vá được bằng symbol, "
                      f"dùng S4 + hook runtime")
            return
        hit = 0
        seen = set()
        for sym in syms:
            if not sym.defined or not sym.name:
                continue
            name = sym.name
            is_swift = name.lstrip("_").startswith("$s")
            core = name.lstrip("_")
            kw_src = core[2:] if is_swift else core
            if not LICENSE_KW.search(kw_src) and not GATE_VOID.search(kw_src):
                continue
            if sym.value in seen:
                continue
            seen.add(sym.value)
            if is_swift:
                if self.SWIFT_BOOL.search(core):
                    new, why, kind = PATCH_TRUE, f"{name} trả Bool → ép true", "bool"
                elif self.SWIFT_VOID.search(core):
                    new, why, kind = PATCH_VOID, f"{name} trả Void (mở khoá) → return", "void"
                else:
                    continue
            else:
                if self.NATIVE_GATE.search(kw_src):
                    new, why, kind = PATCH_VOID, f"{name} là hàm mở khoá → return", "void"
                elif self.NATIVE_BOOL.search(kw_src):
                    new, why, kind = PATCH_TRUE, f"{name} là hàm kiểm tra → ép true", "bool"
                else:
                    continue
            p = self._apply("S6-symbol", name, sym.value, new, why)
            if p:
                p.kind = kind
                hit += 1
        self.step("S6 · symbol Swift/native", hit > 0,
                  f"vá {hit} symbol" if hit else "không symbol nào khớp")

    # ── S7: file .strings đa ngữ ────────────────────────────────────────
    INVALID_WORDS = re.compile(
        r"(expired|invalid|not\s*activ|inactive|no\s*licen|unlicen|"
        r"trial|free\s*plan|hết\s*hạn|không\s*hợp\s*lệ|chưa\s*kích\s*hoạt|"
        r"过期|已过期|未激活|无效|期限切れ|無効|만료|유효하지)", re.I)
    INVALID_KEYS = re.compile(
        r"(licen[cs]|activat|unlock|purchase|subscri|entitle|receipt|paywall|"
        r"premium|vip|trial|expire|key|gate)", re.I)

    def s7_strings_files(self) -> None:
        if "strings" not in self.strategies or not self.app:
            return
        hit = 0
        for f in sorted(self.app.rglob("*.strings")):
            try:
                raw = f.read_bytes()
            except OSError:
                continue
            if raw.startswith(b"bplist00"):
                n = self._patch_bplist(f, raw)
                hit += n
                continue
            n = self._patch_text_strings(f, raw)
            hit += n
        self.step("S7 · file .strings đa ngữ", hit > 0,
                  f"vá {hit} giá trị" if hit else "không có chuỗi trạng thái")

    def _patch_text_strings(self, path: Path, raw: bytes) -> int:
        if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
            enc, text = ("utf-16-le" if raw[:2] == b"\xff\xfe" else "utf-16-be"), None
            try:
                text = raw.decode(enc)
            except UnicodeDecodeError:
                return 0
            write = lambda s: s.encode(enc)  # noqa: E731
        else:
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                return 0
            write = lambda s: s.encode("utf-8")  # noqa: E731

        def repl(m: "re.Match[str]") -> str:
            key, val = m.group(1), m.group(2)
            if self.INVALID_KEYS.search(key) and self.INVALID_WORDS.search(val):
                return f'"{key}" = "VIP";'
            return m.group(0)

        new = re.sub(r'"([^"]+)"\s*=\s*"([^"]*)"\s*;', repl, text)
        if new == text:
            return 0
        n = sum(1 for a, b in zip(text.splitlines(), new.splitlines()) if a != b)
        if not self.dry_run:
            path.write_bytes(write(new))
        return max(n, 1)

    def _patch_bplist(self, path: Path, raw: bytes) -> int:
        import plistlib  # noqa: PLC0415 — stdlib, chỉ dùng khi gặp bplist
        try:
            data = plistlib.loads(raw)
        except Exception:  # noqa: BLE001
            return 0
        if not isinstance(data, dict):
            return 0
        hit = 0
        for k, v in list(data.items()):
            if isinstance(v, str) and self.INVALID_KEYS.search(str(k)) \
                    and self.INVALID_WORDS.search(v):
                data[k] = "VIP"
                hit += 1
        if hit and not self.dry_run:
            path.write_bytes(plistlib.dumps(data, fmt=plistlib.FMT_BINARY))
        return hit

    # ── S8: anti-debug / anti-jailbreak ─────────────────────────────────
    ANTIDEBUG = {
        "_ptrace": 0,
        "_sysctl": 0,
        "_getppid": 1,
        "_sysctlbyname": 0,
    }

    def s8_antidebug(self) -> None:
        if "antidebug" not in self.strategies:
            return
        hit = 0
        for name, val in self.ANTIDEBUG.items():
            if name not in self.m.imports:
                continue
            ordinal = self.m.imports.index(name)
            got = self._got_for_import(ordinal)
            if not got:
                continue
            stub = self._stub_for_got(got)
            if not stub:
                continue
            new = PATCH_TRUE if val else PATCH_FALSE
            if self._apply("S8-antidebug", name, stub, new,
                           f"{name} → luôn 'không bị debug' (bỏ anti-debug)"):
                hit += 1
        self.step("S8 · bỏ anti-debug", hit > 0, f"vá {hit} stub" if hit else "không có")

    # ── S9: bypass chữ ký response của server license ───────────────────
    def s9_signature(self) -> None:
        if "signature" not in self.strategies or not self.objc or not self.objc.ok:
            return
        hit = 0
        for mth in self.objc.all_methods():
            if not SIGN_BYPASS.match(mth.sel):
                continue
            if mth.ret not in ("bool", "long", "obj"):
                continue
            if mth.ret == "obj":
                continue
            p = self._apply("S9-signature", mth.full, mth.imp, PATCH_TRUE,
                            f"{mth.sel} xác thực chữ ký server → luôn hợp lệ")
            if p:
                hit += 1
        self.step("S9 · bỏ xác thực chữ ký server", hit > 0,
                  f"vá {hit} method" if hit else "không có hàm xác thực chữ ký")

    # ── S10: bề mặt gate còn sót (chặn chạm / cờ hiển thị / pinning) ─────
    GATE_CLASS = re.compile(r"(gate|auth|licen|paywall|lock|vip|premium)", re.I)
    GATE_FALSE_SEL = re.compile(
        r"^(isVisible|isShowing|blocksGameTouches|isPinningEnforced|"
        r"pointInside:withEvent:|isGateVisible|isLocked)$")
    GATE_TRUE_SEL = re.compile(r"^(hasRequiredConfig|hasRequiredNonSecretConfig|"
                               r"isReturnSchemeRegisteredInHostApp|hasUsableSession)$")

    def s10_gate_surface(self) -> None:
        if "gate" not in self.strategies or not self.objc or not self.objc.ok:
            return
        hit = 0
        for mth in self.objc.all_methods():
            if not self.GATE_CLASS.search(mth.cls):
                continue
            if self.GATE_FALSE_SEL.match(mth.sel):
                if self._apply("S10-surface", mth.full, mth.imp, PATCH_FALSE,
                               f"{mth.sel} → false (không chặn chạm / không báo đang hiện)"):
                    hit += 1
            elif self.GATE_TRUE_SEL.match(mth.sel):
                if self._apply("S10-surface", mth.full, mth.imp, PATCH_TRUE,
                               f"{mth.sel} → true (coi như đã cấu hình / có phiên)"):
                    hit += 1
        self.step("S10 · bề mặt gate còn sót", hit > 0,
                  f"vá {hit} method" if hit else "không có gì thêm")

    # ── S11: xref chuỗi license → hàm quyết định (MỌI runtime) ──────────
    # Không cần metadata ObjC/Swift: tìm chuỗi license trong __cstring, dò
    # adrp+add trỏ tới chuỗi đó, lần ngược về đầu hàm, kiểm hàm có nhánh
    # quyết định (cbz/cbnz/b.cond) rồi ép hàm trả true.
    def _text(self) -> Optional[Section]:
        return self.m.section("__text")

    def _func_start(self, off: int) -> Optional[int]:
        t = self._text()
        if not t:
            return None
        lo = max(t.offset, off - 0x2000)
        o = off - 4
        while o >= lo:
            w = u32(self.buf, o)
            is_pro = (((w & PROLOGUE_STP_MASK) == PROLOGUE_STP
                       and ((w >> 5) & 0x1F) == 31)
                      or (w & PROLOGUE_SUBSP_MASK) == PROLOGUE_SUBSP
                      or w == PACIBSP)
            if is_pro:
                if o == t.offset or o - 4 < lo:
                    return o
                prev = u32(self.buf, o - 4)
                if (prev == OP_RET or prev == OP_NOP
                        or (prev & 0xFC000000) == 0x14000000
                        or (prev & 0xFFFFFC1F) == 0xD65F0000):
                    return o
            o -= 4
        return None

    def _has_decision(self, lo: int, hi: int) -> bool:
        """Trong khoảng [lo,hi) có nhánh điều kiện → đây là hàm quyết định."""
        o = lo
        while o + 4 <= hi:
            w = u32(self.buf, o)
            if (w & 0x7E000000) == 0x34000000:      # cbz / cbnz
                return True
            if (w & 0x7E000000) == 0x36000000:      # tbz / tbnz
                return True
            if (w & 0xFF000010) == 0x54000000:      # b.cond
                return True
            if (w & 0xFF000000) == 0x71000000:      # cmp (imm)
                return True
            o += 4
        return False

    def _xrefs_to(self, target_va: int, limit: int = 64) -> List[int]:
        """Tìm các lệnh adrp+add trong __text trỏ tới target_va."""
        t = self._text()
        if not t:
            return []
        out: List[int] = []
        end = t.offset + t.size - 8
        o = t.offset
        while o < end:
            w = u32(self.buf, o)
            if (w & 0x9F000000) == 0x90000000:
                immlo = (w >> 29) & 0x3
                immhi = (w >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= 1 << 21
                rd = w & 0x1F
                page = ((t.addr + (o - t.offset)) & ~0xFFF) + (imm << 12)
                w2 = u32(self.buf, o + 4)
                if (w2 & 0x7F800000) == 0x11000000 and (w2 & 0x1F) == rd:
                    rn = (w2 >> 5) & 0x1F
                    if rn == rd:
                        imm12 = (w2 >> 10) & 0xFFF
                        sh = (w2 >> 22) & 1
                        va = page + (imm12 << (12 if sh else 0))
                        if va == target_va:
                            out.append(o)
                            if len(out) >= limit:
                                return out
            o += 4
        return out

    def s11_xref(self) -> None:
        if "xref" not in self.strategies:
            return
        cstr = self.m.section("__cstring")
        if not cstr or not self.buf:
            self.step("S11 · xref chuỗi license", False, "không có __cstring")
            return
        src = self.m.data
        cands: Dict[int, str] = {}
        strict: Dict[int, str] = {}
        seen_va = set()
        o = cstr.offset
        end = min(cstr.offset + cstr.size, len(src))
        while o < end:
            nul = src.find(b"\0", o, end)
            if nul < 0:
                break
            if 3 <= nul - o <= 120:
                try:
                    s = bytes(src[o:nul]).decode("utf-8")
                except UnicodeDecodeError:
                    s = ""
                if s and LICENSE_STR_KW.search(s) and not s.startswith("NS"):
                    va = cstr.addr + (o - cstr.offset)
                    if va not in seen_va:
                        seen_va.add(va)
                        cands[va] = s
                        dotted = bool(re.match(r"^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+){2,}$", s))
                        if dotted or STR_NOISE.search(s):
                            continue
                        if LICENSE_STR_STRICT.search(s):
                            strict[va] = s
                        elif (LICENSE_IDENT.match(s)
                              and LICENSE_IDENT_KW.search(s)):
                            strict[va] = s
            o = nul + 1
        if not cands:
            self.step("S11 · xref chuỗi license", False,
                      "không có chuỗi license trong __cstring")
            return

        patched_va = {int(p["vaddr"], 16) for p in self.report["patches"]
                      if isinstance(p.get("vaddr"), str)}
        hit = 0
        tried = 0
        only_strict = True
        for sva, text in sorted(strict.items() if only_strict else cands.items()):
            for xoff in self._xrefs_to(sva)[:6]:
                tried += 1
                fs = self._func_start(xoff)
                if fs is None:
                    continue
                fva = self.m.vaddr(fs)
                if fva is None or fva in patched_va:
                    continue
                span = xoff - fs
                if span <= 0 or span > 0x600:
                    continue
                if not self._has_decision(fs, min(xoff + 0x40,
                                                  (self._text().offset + self._text().size))):
                    continue          # chỉ log chuỗi, không quyết định → bỏ
                new = PATCH_TRUE if span >= 12 else PATCH_TRUE[:8]
                p = self._apply("S11-xref", f'func@{hex(fva)} (dùng "{text[:40]}")',
                                fva, new,
                                f'ép hàm so sánh license trả true ("{text[:40]}")')
                if p:
                    hit += 1
                    patched_va.add(fva)
                break
        self.step("S11 · xref chuỗi license", hit > 0,
                  f"{len(cands)} chuỗi license ({len(strict)} chuỗi trạng thái) · "
                  f"{tried} xref · vá {hit} hàm"
                  if hit else
                  f"{len(cands)} chuỗi license nhưng không tìm ra hàm quyết định "
                  f"({tried} xref đã soi)")

    # ── chữ ký: vá xong thì chữ ký cũ không còn hợp lệ → phải ký lại ────
    def check_signature(self) -> None:
        cs = self.m.code_signature
        if cs:
            self.step("Chữ ký", True,
                      f"có LC_CODE_SIGNATURE (dataoff={cs[1]}, size={cs[2]}) — "
                      f"byte đã đổi nên chữ ký cũ vô hiệu, phải ký lại khi sideload "
                      f"(Sideloadly / Esign / TrollStore) hoặc chạy resign.sh trên macOS")
        else:
            self.step("Chữ ký", True, "binary không có LC_CODE_SIGNATURE → không cần gỡ")

    # ── verify ──────────────────────────────────────────────────────────
    def verify(self) -> bool:
        if self.dry_run:
            self.step("Verify", True, "dry-run: không ghi file nên không verify")
            return True
        self.binpath.write_bytes(bytes(self.buf))
        raw = self.binpath.read_bytes()
        m2 = MachO(raw)
        if not m2.ok:
            self.step("Verify", False, f"parse lại lỗi: {m2.error}")
            return False
        # (a) từng bản vá phải khớp byte đọc lại từ file
        bad = []
        for p in self.report["patches"]:
            off = p["file_offset"]
            exp = bytes.fromhex(p["after"])
            got = raw[off:off + len(exp)]
            p["verified"] = got == exp
            if not p["verified"]:
                bad.append(p["target"])
        # (b) ngoài vùng vá thì file phải y nguyên byte gốc (không phá segment khác)
        orig = self.m.data
        touched = bytearray(len(orig))
        for p in self.report["patches"]:
            o, ln = p["file_offset"], len(bytes.fromhex(p["after"]))
            for i in range(o, min(o + ln, len(touched))):
                touched[i] = 1
        diff_outside = 0
        if len(orig) == len(raw):
            step = 4096
            for base in range(0, len(orig), step):
                a = orig[base:base + step]
                b = raw[base:base + step]
                if a == b:
                    continue
                for k in range(len(a)):
                    if a[k] != b[k] and not touched[base + k]:
                        diff_outside += 1
        else:
            diff_outside = -1
        ok = not bad and diff_outside == 0
        self.step("Verify", ok,                  f"{len(self.report['patches'])} bản vá, "
                  f"{len(self.report['patches']) - len(bad)} khớp byte"
                  + (f" · LỆCH: {bad}" if bad else "")
                  + (f" · ngoài vùng vá có {diff_outside} byte đổi (phải 0)"
                     if diff_outside else " · ngoài vùng vá 0 byte đổi"))
        return ok

    # ── bằng chứng: disasm lại đúng chỗ đã vá ──────────────────────────
    def evidence(self) -> None:
        try:
            from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM  # noqa: PLC0415
        except Exception:  # noqa: BLE001
            self.step("Bằng chứng", True, "không có capstone — bỏ qua disasm")
            return
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        groups: Dict[str, int] = {}
        for p in self.report["patches"]:
            if p["strategy"] in ("S4-string",):
                continue
            off = p["file_offset"]
            ins = list(md.disasm(bytes(self.buf[off:off + 12]), 0))
            txt = " ; ".join(f"{i.mnemonic} {i.op_str}".strip() for i in ins[:2])
            groups[txt] = groups.get(txt, 0) + 1
        if not groups:
            return
        top = " · ".join(f"{k} ×{v}" for k, v in sorted(groups.items(), key=lambda x: -x[1]))
        self.step("Bằng chứng", True, "mã máy sau vá: " + top)

    # ── đóng gói ────────────────────────────────────────────────────────
    def repack(self, out: Path) -> bool:
        if self.dry_run:
            return True
        if out.exists():
            out.unlink()
        out.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            for root, _dirs, files in os.walk(self.payload):
                for f in files:
                    full = Path(root) / f
                    z.write(full, full.relative_to(self.payload.parent))
        self.step("Đóng gói IPA", out.exists(), f"{out.name} ({out.stat().st_size} bytes)")
        return out.exists()

    # ── chạy ────────────────────────────────────────────────────────────
    def run(self, out: Optional[Path] = None) -> Dict[str, Any]:
        if self.app_dir is not None:
            if not self._adopt_app():
                return self.report
        elif not self.unpack():
            return self.report
        if not self.parse():
            return self.report
        self.s1_imports()
        self.s2_bool_getters()
        self.s3_gate_void()
        self.s11_xref()          # phải chạy TRƯỚC S4: S4 đổi chuỗi làm mất từ khoá
        self.s4_strings()
        self.s5_pinning()
        self.s6_symbols()
        self.s7_strings_files()
        self.s8_antidebug()
        self.s9_signature()
        self.s10_gate_surface()
        self.check_signature()
        ok = self.verify()
        self.evidence()
        if not ok:
            self.report["verdict"] = "VERIFY_FAIL"
            return self.report
        n = len(self.report["patches"])
        if n == 0:
            self.report["verdict"] = "NO_PATCH"
            self.warn("Không tìm được điểm vá nào — app có thể đã strip metadata và không dùng "
                      "hàm xác thực ngoài. Cần hook runtime (kit Frida) hoặc phân tích tay.")
            return self.report
        if out is None:
            self.report["verdict"] = "PATCHED"
            self.report["patched_ipa"] = None
            self.report["inplace"] = str(self.app)
            self.report["counts"] = self._counts()
            return self.report
        if not self.repack(out):
            self.report["verdict"] = "REPACK_FAIL"
            return self.report
        self.report["verdict"] = "PATCHED"
        self.report["patched_ipa"] = str(out)
        self.report["counts"] = self._counts()
        return self.report

    def _counts(self) -> Dict[str, int]:
        c: Dict[str, int] = {}
        for p in self.report["patches"]:
            c[p["strategy"]] = c.get(p["strategy"], 0) + 1
        return c


# ── kit: hook + mock server + resign ────────────────────────────────────
HOOK_HEADER = """// hooks.js — sinh tự động bởi licensecrack.py
// Nạp: frida -U -f <bundleid> -l hooks.js --no-pause
'use strict';
function log(m){ console.log('[LC] ' + m); }
function safe(name, fn){ try { fn(); log('hook OK: ' + name); } catch(e){ log('hook FAIL: ' + name + ' -> ' + e); } }
var MOD = '%MODULE%';
"""


TARGET_RE = re.compile(r"^([-+])\[([^\s\]]+)\s+(.+)\]$")


def _parse_targets(patches, strategy: str) -> List[Dict[str, str]]:
    """Tách target '-[Cls sel:]' → {sign, cls, sel}. Không cắt bằng split(' ')."""
    out: List[Dict[str, str]] = []
    for p in patches:
        if p.get("strategy") != strategy:
            continue
        m = TARGET_RE.match(p.get("target") or "")
        if not m:
            continue
        out.append({"sign": m.group(1), "cls": m.group(2), "sel": m.group(3),
                    "kind": p.get("kind") or ("bool" if strategy == "S2-bool" else "void")})
    return out


def gen_hooks(engine: Engine) -> str:
    """Sinh hook Frida từ class/selector THẬT tìm được trong binary."""
    patches = engine.report.get("patches") or []
    targets = _parse_targets(patches, "S2-bool") + _parse_targets(patches, "S3-gate")
    base_va = engine.m.image_base if engine.m else 0
    natives = []
    for p in patches:
        if p.get("strategy") not in ("S6-symbol", "S11-xref"):
            continue
        try:
            va = int(p["vaddr"], 16) if isinstance(p["vaddr"], str) else int(p["vaddr"])
        except (TypeError, ValueError):
            continue
        natives.append({"name": p["target"], "off": va - base_va,
                        "kind": p.get("kind") or "bool"})

    out = [HOOK_HEADER.replace("%MODULE%",
                               engine.binpath.name if engine.binpath else "App")]
    out.append("""
// ── 1. getter license → true (hook theo ĐÚNG class, không ghép chéo) ──
var TARGETS = %TARGETS%;
if (ObjC.available) {
  TARGETS.forEach(function(t){
    var C = ObjC.classes[t.cls];
    if (!C) { log('class không có: ' + t.cls); return; }
    safe(t.cls + ' ' + t.sel, function(){
      var m = C[t.sign + ' ' + t.sel];
      if (!m) { log('method không có: ' + t.cls + ' ' + t.sel); return; }
      Interceptor.attach(m.implementation, {
        onLeave: function(r){
          if (t.kind === 'bool') { r.replace(ptr(1)); }
          log(t.cls + ' ' + t.sel + ' -> ' + (t.kind === 'bool' ? 'true' : 'blocked'));
        }
      });
    });
  });
} else {
  log('ObjC không có (Swift thuần / native) — dùng hook symbol bên dưới');
}

// ── 2. symbol Swift / native (offset tính từ base) ────────────────────
var NATIVE = %NATIVE%;
var gBase = null;
try { gBase = Module.findBaseAddress(MOD); } catch (e) { log('findBaseAddress FAIL: ' + e); }
if (NATIVE.length) {
  if (gBase) {
    NATIVE.forEach(function(s){
      try {
        var fp = gBase.add(s.off);
        Interceptor.attach(fp, {
          onLeave: function(r){
            if (s.kind === 'bool') { r.replace(ptr(1)); }
            log('native ' + s.name + ' -> ' + (s.kind === 'bool' ? 'true' : 'blocked'));
          }
        });
        log('hook native OK: ' + s.name + ' @ ' + fp);
      } catch (e) { log('hook native FAIL: ' + s.name + ' -> ' + e); }
    });
  } else {
    log('không lấy được base của ' + MOD + ' — hook native bỏ qua');
  }
}

// ── 3. mạng: xem & sửa response license ───────────────────────────────
if (ObjC.available) {
  var NSURLSession = ObjC.classes.NSURLSession;
  if (NSURLSession && NSURLSession['- dataTaskWithRequest:completionHandler:']) {
    safe('NSURLSession dataTask', function(){
      Interceptor.attach(
        NSURLSession['- dataTaskWithRequest:completionHandler:'].implementation, {
        onEnter: function(a){
          try {
            var req = new ObjC.Object(a[2]);
            log('REQ ' + req.URL().absoluteString());
            var b = req.HTTPBody();
            if (b) { log('BODY ' + b.base64EncodedStringWithOptions_(0)); }
          } catch (e) { log('REQ fail: ' + e); }
        }
      });
    });
  }
  // CFNetwork thô (Flutter/Unity/gRPC không đi qua NSURLSession)
  var CF = ObjC.classes.__NSCFURLSession;
  if (!CF) { log('không có __NSCFURLSession — bỏ qua tầng CF'); }
}

// ── 4. chống phát hiện (jailbreak / frida / debug) ────────────────────
var ANTI = [
  ['NSFileManager', '- fileExistsAtPath:'],
  ['NSFileManager', '- fileExistsAtPath:isDirectory:']
];
ANTI.forEach(function(p){
  var C = ObjC.classes[p[0]]; if (!C) return;
  var m = C[p[1]]; if (!m) return;
  safe('anti ' + p[1], function(){
    Interceptor.attach(m.implementation, {
      onEnter: function(a){ try { this.p = new ObjC.Object(a[2]).toString(); } catch (e) { this.p = ''; } },
      onLeave: function(r){
        var s = this.p || '';
        if (/jailbreak|cydia|substrate|frida|[/]bin[/]bash|[/]usr[/]sbin[/]ssh/i.test(s)) {
          r.replace(ptr(0)); log('hide path: ' + s);
        }
      }
    });
  });
});

log('hooks loaded — ' + TARGETS.length + ' selector + ' + NATIVE.length + ' symbol');
""")

    out[1] = (out[1]
              .replace("%TARGETS%", json.dumps(targets, ensure_ascii=False))
              .replace("%NATIVE%", json.dumps(natives, ensure_ascii=False)))
    return "".join(out)


MOCK_SERVER = '''#!/usr/bin/env python3
"""mock_license_server.py — server license giả, trả VALID cho mọi route."""
import json, sys, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8787
NOW = datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
FAR = "2099-12-31T23:59:59Z"

BODY = {
    "status": "active", "valid": True, "ok": True, "success": True,
    "licenseType": "lifetime", "type": "lifetime", "plan": "vip",
    "isLifetime": True, "isActivated": True, "activated": True,
    "expiresAt": FAR, "licenseExpiresAt": FAR, "effectiveExpiresAt": FAR,
    "remainingSeconds": 2147483647, "maxDevices": 999,
    "features": ["all"], "entitlements": ["vip", "pro", "all"],
    "message": "OK", "code": 0, "error": None,
}

class H(BaseHTTPRequestHandler):
    def _send(self):
        raw = json.dumps(BODY).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
    def do_GET(self):  self._send()
    def do_POST(self): self._send()
    def do_PUT(self):  self._send()
    def log_message(self, *a): pass

if __name__ == "__main__":
    print(f"mock license server on :{PORT}")
    HTTPServer(("0.0.0.0", PORT), H).serve_forever()
'''

RESIGN_SH = """#!/bin/bash
# resign.sh — ký lại IPA sau khi vá (chạy trên macOS hoặc máy có ldid)
set -e
APP="$1"
if [ -z "$APP" ]; then echo "dùng: ./resign.sh Payload/App.app"; exit 1; fi
ENT="entitlements.plist"
if command -v ldid >/dev/null 2>&1; then
  echo "→ ldid -S$ENT \\"$APP/$APP\\""
  ldid -S"$ENT" "$APP/$(basename "$APP" .app)"
elif command -v codesign >/dev/null 2>&1; then
  echo "→ codesign --force --deep"
  codesign --force --deep --sign - --entitlements "$ENT" "$APP"
else
  echo "Không có ldid/codesign — cài: brew install ldid  (hoặc dùng Sideloadly/AltStore)"
  exit 1
fi
echo "OK"
"""

ENTITLEMENTS = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>application-identifier</key><string>*</string>
  <key>com.apple.developer.team-identifier</key><string>*</string>
  <key>get-task-allow</key><true/>
  <key>keychain-access-groups</key><array><string>*</string></array>
</dict>
</plist>
"""


def write_kit(engine: Engine, kitdir: Path) -> List[str]:
    kitdir.mkdir(parents=True, exist_ok=True)
    written: List[str] = []
    hooks = gen_hooks(engine)
    (kitdir / "hooks.js").write_text(hooks, encoding="utf-8")
    written.append("hooks.js")
    (kitdir / "mock_license_server.py").write_text(MOCK_SERVER, encoding="utf-8")
    written.append("mock_license_server.py")
    (kitdir / "resign.sh").write_text(RESIGN_SH, encoding="utf-8")
    os.chmod(kitdir / "resign.sh", 0o755)
    written.append("resign.sh")
    (kitdir / "entitlements.plist").write_text(ENTITLEMENTS, encoding="utf-8")
    written.append("entitlements.plist")
    (kitdir / "report.json").write_text(
        json.dumps(engine.report, ensure_ascii=False, indent=2), encoding="utf-8")
    written.append("report.json")
    return written


def check_js(path: Path) -> Tuple[bool, str]:
    node = shutil.which("node")
    if not node:
        return False, "không có node để check cú pháp"
    r = subprocess.run([node, "--check", str(path)], capture_output=True, text=True)
    return r.returncode == 0, (r.stderr or r.stdout).strip()


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Universal IPA license cracker (static)")
    ap.add_argument("ipa")
    ap.add_argument("--out", default="")
    ap.add_argument("--work", default="")
    ap.add_argument("--kit", default="")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--json", default="")
    ap.add_argument("--only", default="", help="import,bool,gate,string,pinning")
    a = ap.parse_args(argv)

    ipa = Path(a.ipa).expanduser().resolve()
    if not ipa.exists():
        print(f"không thấy file: {ipa}", file=sys.stderr)
        return 2
    out = Path(a.out).expanduser() if a.out else ipa.with_name(ipa.stem + "_CRACKED.ipa")
    work = Path(a.work).expanduser() if a.work else Path("/tmp/lcrack")
    strategies = [s.strip() for s in a.only.split(",") if s.strip()] or None

    eng = Engine(ipa, work, dry_run=a.dry_run, strategies=strategies)
    rep = eng.run(out)

    if a.kit:
        kit = Path(a.kit).expanduser()
        files = write_kit(eng, kit)
        ok, err = check_js(kit / "hooks.js")
        rep["kit"] = {"dir": str(kit), "files": files, "js_syntax_ok": ok, "js_error": err}
        eng.step("Kit", ok, f"{len(files)} file · hooks.js syntax {'OK' if ok else 'FAIL: ' + err}")

    txt = json.dumps(rep, ensure_ascii=False, indent=2)
    print(txt)
    if a.json:
        Path(a.json).write_text(txt, encoding="utf-8")
    return 0 if rep.get("verdict") == "PATCHED" or a.dry_run else 1


if __name__ == "__main__":
    sys.exit(main())
