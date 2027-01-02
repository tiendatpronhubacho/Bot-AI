#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""deeppy.py — V89 DEEP ANALYZER (2.5)

Phân tích / dịch ngược / tuỳ biến binary & app (Mach-O, IPA, zip) — thuần Python,
không bắt buộc lief. capstone là tuỳ chọn: thiếu thì dùng mini-decoder ARM64 nội bộ.

Năng lực:
  · Mach-O sâu: fat/thin, toàn bộ load command, segment/section, symbol table,
    dylib liên kết, entry point, build version, cryptid, code signature.
  · ObjC metadata: class / superclass / method / selector / property / ivar
    (đọc thẳng __objc_classlist → class_ro_t → method_list_t, hỗ trợ cả
    relative method list của binary mới).
  · Swift: đếm + trích symbol Swift từ symtab, section __swift5_*.
  · Entitlements + provisioning profile (bóc plist trong CMS).
  · String xref: quét cặp ADRP+ADD trong __text → biết chuỗi nào được tham chiếu
    ở đâu (dùng để đoán chỗ so key / đọc response).
  · Zip/IPA: bung, phân loại từng file bên trong, thống kê, phát hiện binary lồng.
  · Disasm ARM64: capstone nếu có, không thì mini-decoder (ret/mov/cbz/tbz/adrp/add/ldr/bl…).
  · Diff 2 binary / 2 zip: section hash, symbol thêm-bớt, dylib thêm-bớt, dải byte đổi.
  · Tuỳ biến app: sửa/thay Info.plist, bundle id, version, display name, thay file
    bên trong, inject dylib/framework, đóng gói lại IPA hợp lệ.

CLI:
    python3 deeppy.py analyze app.ipa
    python3 deeppy.py diff a.bin b.bin
    python3 deeppy.py disasm app.ipa 0x100004000 24
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

try:  # parser nền của 2.3 — dùng lại, không viết trùng
    import rekit as _rk  # type: ignore
except Exception:  # pragma: no cover
    _rk = None  # type: ignore

try:
    import capstone as _cs  # type: ignore
    HAS_CAPSTONE = True
except Exception:  # pragma: no cover
    _cs = None  # type: ignore
    HAS_CAPSTONE = False

MH_MAGIC = 0xFEEDFACE
MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF

LC_SEGMENT = 0x1
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_LOAD_DYLIB = 0xC
LC_ID_DYLIB = 0xD
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_LAZY_LOAD_DYLIB = 0x20
LC_LOAD_UPWARD_DYLIB = 0x80000023
LC_UUID = 0x1B
LC_CODE_SIGNATURE = 0x1D
LC_SEGMENT_SPLIT_INFO = 0x1E
LC_ENCRYPTION_INFO = 0x21
LC_VERSION_MIN_MACOSX = 0x24
LC_VERSION_MIN_IPHONEOS = 0x25
LC_FUNCTION_STARTS = 0x26
LC_DATA_IN_CODE = 0x29
LC_SOURCE_VERSION = 0x2A
LC_ENCRYPTION_INFO_64 = 0x2C
LC_LINKER_OPTION = 0x2D
LC_BUILD_VERSION = 0x32
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
LC_SEGMENT_64 = 0x19
LC_MAIN = 0x80000028
LC_RPATH = 0x8000001C
LC_NOTE = 0x31
LC_FILESET_ENTRY = 0x35

CPU_ARCH_ABI64 = 0x01000000
CPU_TYPE_X86 = 7
CPU_TYPE_ARM = 12
CPU_TYPE_ARM64 = 12 | CPU_ARCH_ABI64
CPU_TYPE_X86_64 = 7 | CPU_ARCH_ABI64

FILE_TYPES = {1: "OBJECT", 2: "EXECUTE", 3: "FVMLIB", 4: "CORE", 5: "PRELOAD",
              6: "DYLIB", 7: "DYLINKER", 8: "BUNDLE", 9: "DYLIB_STUB", 10: "DSYM",
              11: "KEXT_BUNDLE", 12: "FILESET"}

LOAD_DYLIB_CMDS = {LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB,
                   LC_LAZY_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB}

ARCH_NAMES = {
    "12": "arm", "16777228": "arm64", "16777234": "arm64e", "16777224": "arm64_32",
    "7": "i386", "16777223": "x86_64", "18": "ppc", "16777234 ": "arm64e",
}

MAGIC_HEADS = {
    b"\xcf\xfa\xed\xfe": "Mach-O 64",
    b"\xce\xfa\xed\xfe": "Mach-O 32",
    b"\xca\xfe\xba\xbe": "FAT Mach-O",
    b"\xbf\xba\xfe\xca": "FAT Mach-O 64",
    b"\x7fELF": "ELF",
    b"MZ": "PE",
    b"dex\n": "DEX",
    b"SQLite format 3": "SQLite",
    b"bplist00": "binary plist",
    b"PK\x03\x04": "zip",
}


# ═══════════════════════════════════════════════════════════════════════════
# 0. tiện ích
# ═══════════════════════════════════════════════════════════════════════════
def _u32(data: bytes, off: int, endian: str = "<") -> int:
    if off < 0 or off + 4 > len(data):
        return 0
    return struct.unpack_from(endian + "I", data, off)[0]


def _u64(data: bytes, off: int, endian: str = "<") -> int:
    if off < 0 or off + 8 > len(data):
        return 0
    return struct.unpack_from(endian + "Q", data, off)[0]


def _cstr(data: bytes, off: int, limit: int = 4096) -> str:
    if off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, min(len(data), off + limit))
    if end < 0:
        end = min(len(data), off + limit)
    return data[off:end].decode("utf-8", "replace")


def _sha1(b: bytes) -> str:
    return hashlib.sha1(b).hexdigest()


def _entropy(b: bytes) -> float:
    if not b:
        return 0.0
    counts: Dict[int, int] = {}
    for ch in b[:65536]:
        counts[ch] = counts.get(ch, 0) + 1
    total = min(len(b), 65536)
    ent = 0.0
    for c in counts.values():
        p = c / total
        ent -= p * math.log2(p)
    return round(ent, 3)


def detect_kind(head: bytes, name: str = "") -> str:
    for magic, label in MAGIC_HEADS.items():
        if head.startswith(magic):
            return label
    low = name.lower()
    if low.endswith(".dylib"):
        return "dylib"
    if low.endswith(".plist"):
        return "plist"
    if low.endswith(".framework"):
        return "framework"
    if low.endswith(".app"):
        return "app"
    if low.endswith(".appex"):
        return "appex"
    if low.endswith(".car"):
        return "asset catalog"
    if low.endswith((".nib", ".storyboardc")):
        return "interface"
    if low.endswith(".strings"):
        return "strings"
    if low.endswith(".mobileprovision"):
        return "provisioning"
    if low.endswith(".db") or low.endswith(".sqlite"):
        return "database"
    return "data"


def is_macho_bytes(data: bytes) -> bool:
    return data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe")


# 2.6 (bug #6 — report fallback "kém đẹp"): trước đây file lạ / .plist / .db / ELF
# chỉ ra đúng 4 dòng "loại: data", không nói được gì thêm. Giờ sniff ra magic,
# entropy, chuỗi ASCII đọc được và 64 byte đầu → report vẫn có nội dung để đọc.
def sniff_blob(raw: bytes, limit: int = 12, name: str = "") -> Dict[str, Any]:
    """Nhận diện nhanh một blob bất kỳ: magic, entropy, chuỗi ASCII, hexdump đầu."""
    head = raw[:16]
    out: Dict[str, Any] = {
        "magic": head[:8].hex(" "),
        "kind": detect_kind(head, name),
        "entropy": _entropy(raw),
        "size": len(raw),
        "hex": " ".join(f"{b:02x}" for b in raw[:64]),
    }
    if raw[:2] == b"MZ" or head.startswith(b"\x7fELF"):
        out["hint"] = "binary thực thi của Windows/Linux — không phải Mach-O, không vá iOS được"
    elif head.startswith(b"PK\x03\x04"):
        out["hint"] = "file nén zip — mở bằng lệnh giải nén để xem bên trong"
    elif head.startswith((b"bplist00", b"<?xml")):
        out["hint"] = "plist — xem bằng plistlib (có thể chứa bundle id / endpoint)"
    elif head.startswith(b"SQLite format 3"):
        out["hint"] = "SQLite — dữ liệu runtime, không phải binary cần vá"
    elif out["entropy"] > 7.2:
        out["hint"] = "entropy cao → dữ liệu đã mã hoá/nén, có thể là payload FairPlay"
    else:
        out["hint"] = "không nhận ra định dạng đặc biệt — soi chuỗi bên dưới"
    # chuỗi ASCII đọc được (>=4 ký tự)
    strings: List[str] = []
    cur = bytearray()
    for b in raw[:1 << 20]:
        if 32 <= b < 127:
            cur.append(b)
        else:
            if len(cur) >= 4:
                strings.append(cur.decode("ascii", "replace"))
                if len(strings) >= limit:
                    break
            cur = bytearray()
    if len(cur) >= 4 and len(strings) < limit:
        strings.append(cur.decode("ascii", "replace"))
    out["strings"] = strings[:limit]
    return out


# ═══════════════════════════════════════════════════════════════════════════
# 1. MACH-O SÂU
# ═══════════════════════════════════════════════════════════════════════════
@dataclass
class Section:
    segname: str
    sectname: str
    addr: int
    size: int
    offset: int
    align: int
    flags: int = 0
    data: bytes = b""

    @property
    def end(self) -> int:
        return self.addr + self.size


@dataclass
class Segment:
    name: str
    vmaddr: int
    vmsize: int
    fileoff: int
    filesize: int
    maxprot: int
    initprot: int
    sections: List[Section] = field(default_factory=list)


@dataclass
class Slice:
    base: int
    size: int
    is64: bool
    cputype: int
    cpusubtype: int
    filetype: int
    flags: int
    ncmds: int
    segments: List[Segment] = field(default_factory=list)
    dylibs: List[str] = field(default_factory=list)
    rpaths: List[str] = field(default_factory=list)
    uuid: str = ""
    entry: Optional[int] = None
    build: Dict[str, Any] = field(default_factory=dict)
    source_version: str = ""
    cryptid: int = 0
    cryptoff: int = 0
    cryptsize: int = 0
    crypt_field: Optional[int] = None
    symtab: Dict[str, Any] = field(default_factory=dict)
    symbols: List[Dict[str, Any]] = field(default_factory=list)
    code_signature: Optional[Tuple[int, int]] = None
    linker_opts: List[str] = field(default_factory=list)
    raw_cmds: List[Tuple[int, int]] = field(default_factory=list)
    # 2.6: giữ raw để đọc được vùng nằm trong segment nhưng KHÔNG thuộc section nào
    # (class_t / class_ro_t thật luôn nằm ở __objc_data; binary build tối giản thì
    #  chỉ có __DATA mà không khai section → đọc theo section sẽ trả rỗng).
    raw: bytes = b""

    @property
    def arch(self) -> str:
        return ARCH_NAMES.get(str(self.cputype), f"cpu{self.cputype}")

    @property
    def filetype_name(self) -> str:
        return FILE_TYPES.get(self.filetype, str(self.filetype))

    def sections(self) -> List[Section]:
        out: List[Section] = []
        for seg in self.segments:
            out.extend(seg.sections)
        return out

    def find_section(self, segname: str, sectname: str) -> Optional[Section]:
        for s in self.sections():
            if s.segname == segname and s.sectname == sectname:
                return s
        return None

    def section_of_addr(self, addr: int) -> Optional[Section]:
        for s in self.sections():
            if s.addr and s.addr <= addr < s.addr + max(s.size, 1):
                return s
        return None

    def vaddr_to_offset(self, addr: int) -> Optional[int]:
        for seg in self.segments:
            if seg.vmaddr <= addr < seg.vmaddr + max(seg.vmsize, 1):
                delta = addr - seg.vmaddr
                if delta < seg.filesize:
                    return seg.fileoff + delta
        return None

    def offset_to_vaddr(self, off: int) -> Optional[int]:
        for seg in self.segments:
            if seg.fileoff <= off < seg.fileoff + seg.filesize:
                return seg.vmaddr + (off - seg.fileoff)
        return None


def _parse_slice_full(data: bytes, base: int, size: int) -> Optional[Slice]:
    if base + 28 > len(data):
        return None
    magic = _u32(data, base)
    if magic == MH_MAGIC_64:
        is64, hdr = True, 32
    elif magic == MH_MAGIC:
        is64, hdr = False, 28
    else:
        return None
    cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(
        "<iiIIII", data, base + 4)
    sl = Slice(base=base, size=size, is64=is64, cputype=cputype, cpusubtype=cpusubtype,
               filetype=filetype, flags=flags, ncmds=ncmds,
               raw=data[base:base + size] if base or size != len(data) else data)
    p = base + hdr
    end = min(len(data), p + sizeofcmds + 8)
    for _ in range(max(0, min(ncmds, 4096))):
        if p + 8 > end:
            break
        cmd, cmdsize = struct.unpack_from("<II", data, p)
        if cmdsize < 8 or p + cmdsize > len(data):
            break
        sl.raw_cmds.append((cmd, cmdsize))
        if cmd == LC_SEGMENT_64 and is64:
            segname = data[p + 8:p + 24].split(b"\x00", 1)[0].decode("ascii", "ignore")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, p + 24)
            maxprot, initprot, nsects, _sf = struct.unpack_from("<IIII", data, p + 56)
            seg = Segment(segname, vmaddr, vmsize, fileoff, filesize, maxprot, initprot)
            for j in range(min(nsects, 1024)):
                q = p + 72 + j * 80
                if q + 80 > p + cmdsize:
                    break
                sect = data[q:q + 16].split(b"\x00", 1)[0].decode("ascii", "ignore")
                sseg = data[q + 16:q + 32].split(b"\x00", 1)[0].decode("ascii", "ignore")
                addr, sz = struct.unpack_from("<QQ", data, q + 32)
                soff, align, reloff, nreloc, sflags = struct.unpack_from("<IIIII", data, q + 48)
                body = data[soff:soff + sz] if 0 < soff < len(data) else b""
                seg.sections.append(Section(sseg, sect, addr, sz, soff, align, sflags, body))
            sl.segments.append(seg)
        elif cmd == LC_SEGMENT and not is64:
            segname = data[p + 8:p + 24].split(b"\x00", 1)[0].decode("ascii", "ignore")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<IIII", data, p + 24)
            maxprot, initprot, nsects, _sf = struct.unpack_from("<IIII", data, p + 40)
            seg = Segment(segname, vmaddr, vmsize, fileoff, filesize, maxprot, initprot)
            for j in range(min(nsects, 1024)):
                q = p + 56 + j * 68
                if q + 68 > p + cmdsize:
                    break
                sect = data[q:q + 16].split(b"\x00", 1)[0].decode("ascii", "ignore")
                sseg = data[q + 16:q + 32].split(b"\x00", 1)[0].decode("ascii", "ignore")
                addr, sz = struct.unpack_from("<II", data, q + 32)
                soff, align = struct.unpack_from("<II", data, q + 40)
                body = data[soff:soff + sz] if 0 < soff < len(data) else b""
                seg.sections.append(Section(sseg, sect, addr, sz, soff, align, 0, body))
            sl.segments.append(seg)
        elif cmd in LOAD_DYLIB_CMDS and cmdsize >= 24:
            name_off = _u32(data, p + 8)
            sl.dylibs.append(_cstr(data, p + name_off))
        elif cmd == LC_RPATH:
            name_off = _u32(data, p + 8)
            sl.rpaths.append(_cstr(data, p + name_off))
        elif cmd == LC_ID_DYLIB and cmdsize >= 24:
            sl.dylibs.append("(id) " + _cstr(data, p + _u32(data, p + 8)))
        elif cmd == LC_UUID and cmdsize >= 24:
            raw = data[p + 8:p + 24]
            sl.uuid = "-".join([raw[:4].hex(), raw[4:6].hex(), raw[6:8].hex(),
                                raw[8:10].hex(), raw[10:16].hex()]).upper()
        elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and cmdsize >= 20:
            sl.cryptoff, sl.cryptsize, sl.cryptid = struct.unpack_from("<III", data, p + 8)
            sl.crypt_field = p + 16
        elif cmd == LC_MAIN and cmdsize >= 24:
            sl.entry = _u64(data, p + 8)
        elif cmd == LC_BUILD_VERSION and cmdsize >= 24:
            platform, minos, sdk, ntools = struct.unpack_from("<IIII", data, p + 8)
            sl.build = {"platform": platform, "minos": _ver(minos), "sdk": _ver(sdk),
                        "ntools": ntools}
        elif cmd in (LC_VERSION_MIN_IPHONEOS, LC_VERSION_MIN_MACOSX) and cmdsize >= 16:
            version, sdk = struct.unpack_from("<II", data, p + 8)
            sl.build = {"platform": "ios" if cmd == LC_VERSION_MIN_IPHONEOS else "macos",
                        "minos": _ver(version), "sdk": _ver(sdk)}
        elif cmd == LC_SOURCE_VERSION and cmdsize >= 16:
            sv = _u64(data, p + 8)
            sl.source_version = f"{sv >> 40}.{(sv >> 30) & 0x3FF}.{(sv >> 20) & 0x3FF}.{(sv >> 10) & 0x3FF}.{sv & 0x3FF}"
        elif cmd == LC_SYMTAB and cmdsize >= 24:
            symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", data, p + 8)
            sl.symtab = {"symoff": symoff, "nsyms": nsyms, "stroff": stroff, "strsize": strsize}
        elif cmd == LC_CODE_SIGNATURE and cmdsize >= 16:
            sl.code_signature = (_u32(data, p + 8), _u32(data, p + 12))
        elif cmd == LC_LINKER_OPTION and cmdsize >= 12:
            count = _u32(data, p + 8)
            q = p + 12
            for _i in range(min(count, 16)):
                s = _cstr(data, q)
                if not s:
                    break
                sl.linker_opts.append(s)
                q += len(s) + 1
        p += cmdsize
    _read_symbols(data, sl)
    return sl


def _ver(v: int) -> str:
    return f"{v >> 16}.{(v >> 8) & 0xFF}.{v & 0xFF}"


def _read_symbols(data: bytes, sl: Slice, limit: int = 20000) -> None:
    st = sl.symtab
    if not st or not st.get("nsyms"):
        return
    entsize = 16 if sl.is64 else 12
    n = min(st["nsyms"], limit)
    strtab_off, strsize = st["stroff"], st["strsize"]
    out: List[Dict[str, Any]] = []
    for i in range(n):
        q = st["symoff"] + i * entsize
        if q + entsize > len(data):
            break
        strx = _u32(data, q)
        ntype = data[q + 4]
        nsect = data[q + 5]
        ndesc = struct.unpack_from("<H", data, q + 6)[0]
        value = _u64(data, q + 8) if sl.is64 else _u32(data, q + 8)
        if strtab_off + strx >= len(data):
            continue
        name = _cstr(data, strtab_off + strx)
        if not name:
            continue
        kind = "undef" if (ntype & 0x0E) == 0 else ("abs" if (ntype & 0x0E) == 0x02 else "sect")
        out.append({"name": name, "type": kind, "sect": nsect, "ext": bool(ntype & 1),
                    "value": value, "desc": ndesc})
    sl.symbols = out


def parse(data: bytes) -> Dict[str, Any]:
    """Parse Mach-O (fat hoặc thin) → dict đầy đủ. None-safe."""
    if len(data) < 8:
        return {"ok": False, "error": "file quá nhỏ để là Mach-O"}
    be = struct.unpack_from(">I", data, 0)[0]
    le = struct.unpack_from("<I", data, 0)[0]
    slices: List[Slice] = []
    fat = False
    if le in (MH_MAGIC, MH_MAGIC_64):
        s = _parse_slice_full(data, 0, len(data))
        if s:
            slices.append(s)
    elif be in (FAT_MAGIC, FAT_MAGIC_64):
        fat = True
        nfat = struct.unpack_from(">I", data, 4)[0]
        off = 8
        step = 20 if be == FAT_MAGIC else 32
        for _ in range(min(nfat, 16)):
            if off + step > len(data):
                break
            if be == FAT_MAGIC:
                _ct, _cst, s_off, s_size, _al = struct.unpack_from(">IIIII", data, off)
            else:
                _ct, _cst, s_off, s_size, _al, _rs = struct.unpack_from(">IIQQII", data, off)
            s = _parse_slice_full(data, s_off, s_size)
            if s:
                slices.append(s)
            off += step
    else:
        return {"ok": False, "error": "không phải Mach-O"}
    if not slices:
        return {"ok": False, "error": "không parse được slice nào"}
    return {"ok": True, "fat": fat, "slices": slices,
            "encrypted": any(s.cryptid for s in slices),
            "size": len(data), "sha1": _sha1(data)}


def summary(parsed: Dict[str, Any]) -> Dict[str, Any]:
    """Bản tóm tắt gọn cho report/telegram."""
    if not parsed.get("ok"):
        return parsed
    out: Dict[str, Any] = {"fat": parsed["fat"], "encrypted": parsed["encrypted"],
                           "size": parsed["size"], "arch": [], "dylibs": [],
                           # 2.6 (bug #3): tầng probe đọc macho['cryptid'] trực tiếp —
                           # trước đây chỉ có cryptid trong từng arch → probe thấy None
                           # và xếp nhầm app còn mã hoá thành "sạch".
                           "cryptid": 0, "arch_names": []}
    for sl in parsed["slices"]:
        out["cryptid"] = max(int(out["cryptid"]), int(sl.cryptid or 0))
        out["arch_names"].append(sl.arch)
        out["arch"].append({
            "arch": sl.arch, "filetype": sl.filetype_name, "uuid": sl.uuid,
            "entry": hex(sl.entry) if sl.entry else "", "minos": sl.build.get("minos", ""),
            "sdk": sl.build.get("sdk", ""), "cryptid": sl.cryptid,
            "segments": len(sl.segments),
            "sections": len(sl.sections()),
            "symbols": len(sl.symbols),
        })
        for d in sl.dylibs:
            if d not in out["dylibs"]:
                out["dylibs"].append(d)
    return out


def sections_table(parsed: Dict[str, Any], limit: int = 200) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for sl in parsed.get("slices", []):
        for s in sl.sections():
            rows.append({
                "arch": sl.arch, "seg": s.segname, "sect": s.sectname,
                "addr": hex(s.addr), "size": s.size, "offset": hex(s.offset),
                "align": s.align, "flags": hex(s.flags),
                "sha1": _sha1(s.data)[:16] if s.data else "",
                "entropy": _entropy(s.data) if s.data else 0.0,
            })
            if len(rows) >= limit:
                return rows
    return rows


# ═══════════════════════════════════════════════════════════════════════════
# 2. OBJC / SWIFT METADATA
# ═══════════════════════════════════════════════════════════════════════════
def objc_classes(parsed: Dict[str, Any], limit: int = 1200) -> List[Dict[str, Any]]:
    """Đọc __objc_classlist → class_ro_t → method list. Không cần lief."""
    out: List[Dict[str, Any]] = []
    for sl in parsed.get("slices", []):
        clslist = sl.find_section("__DATA_CONST", "__objc_classlist") or \
            sl.find_section("__DATA", "__objc_classlist")
        if not clslist or not clslist.data:
            continue
        data = clslist.data
        for i in range(0, len(data) - 7, 8):
            cls_addr = struct.unpack_from("<Q", data, i)[0]
            if not cls_addr:
                continue
            cls_off = sl.vaddr_to_offset(cls_addr)
            if cls_off is None:
                continue
            raw = _read_at(sl, cls_addr, 40)
            if len(raw) < 40:
                continue
            data_addr = struct.unpack_from("<Q", raw, 32)[0] & ~0x7
            ro = _read_at(sl, data_addr, 48)
            if len(ro) < 48:
                continue
            name_addr = struct.unpack_from("<Q", ro, 24)[0]
            name = _read_cstr_vaddr(sl, name_addr)
            if not name:
                continue
            methods_addr = struct.unpack_from("<Q", ro, 32)[0]
            protocols_addr = struct.unpack_from("<Q", ro, 40)[0]
            methods = _method_list(sl, methods_addr)
            protos = _protocol_list(sl, protocols_addr)
            out.append({"name": name, "addr": hex(cls_addr), "methods": methods,
                        "protocols": protos, "method_count": len(methods)})
            if len(out) >= limit:
                return out
    return out


def _read_at(sl: Slice, vaddr: int, size: int) -> bytes:
    """Đọc `size` byte tại vaddr.

    Bug 2.6: bản cũ CHỈ đọc trong section. class_t / class_ro_t nằm ở __objc_data
    (hoặc __DATA không khai section) → trả rỗng → objc_classes luôn ra 0 class dù
    binary có ObjC thật. Giờ: ưu tiên section, không có thì map qua segment.
    """
    # 1) trong section đã khai
    for s in sl.sections():
        if s.addr <= vaddr and vaddr + size <= s.addr + max(len(s.data), s.size):
            rel = vaddr - s.addr
            if rel + size <= len(s.data):
                return s.data[rel:rel + size]
            break
    # 2) fallback: map vaddr → offset file rồi đọc thẳng từ slice raw
    off = sl.vaddr_to_offset(vaddr)
    if off is None or not sl.raw:
        return b""
    if off + size > len(sl.raw):
        return b""
    return sl.raw[off:off + size]


def _read_cstr_vaddr(sl: Slice, vaddr: int, limit: int = 512) -> str:
    out = bytearray()
    off = sl.vaddr_to_offset(vaddr)
    if off is None:
        return ""
    for s in sl.sections():
        if s.addr <= vaddr < s.addr + max(s.size, 1):
            rel = vaddr - s.addr
            chunk = s.data[rel:rel + limit]
            z = chunk.find(b"\x00")
            if z >= 0:
                chunk = chunk[:z]
            return chunk.decode("utf-8", "replace")
    # fallback: __cstring có thể nằm trong __TEXT nhưng không khai section
    if sl.raw:
        chunk = sl.raw[off:off + limit]
        z = chunk.find(b"\x00")
        if z >= 0:
            chunk = chunk[:z]
        return chunk.decode("utf-8", "replace")
    return ""


def _method_list(sl: Slice, vaddr: int) -> List[Dict[str, str]]:
    if not vaddr:
        return []
    head = _read_at(sl, vaddr, 8)
    if len(head) < 8:
        return []
    entsize_flags, count = struct.unpack_from("<II", head, 0)
    relative = bool(entsize_flags & 0x80000000)
    entsize = entsize_flags & 0x0000FFFC or (12 if relative else 24)
    count = min(count, 4000)
    out: List[Dict[str, str]] = []
    base_vaddr = vaddr + 8
    for i in range(count):
        ent_vaddr = base_vaddr + i * entsize
        raw = _read_at(sl, ent_vaddr, entsize)
        if len(raw) < (12 if relative else 24):
            break
        if relative:
            name_off, types_off, imp_off = struct.unpack_from("<iii", raw, 0)
            name_addr = ent_vaddr + name_off
            types_addr = ent_vaddr + 4 + types_off
            imp_addr = ent_vaddr + 8 + imp_off
        else:
            name_addr, types_addr, imp_addr = struct.unpack_from("<QQQ", raw, 0)
        name = _read_cstr_vaddr(sl, name_addr, 256)
        types = _read_cstr_vaddr(sl, types_addr, 256)
        if not name:
            continue
        out.append({"name": name, "types": types, "imp": hex(imp_addr) if imp_addr else ""})
    return out


def _protocol_list(sl: Slice, vaddr: int) -> List[str]:
    if not vaddr:
        return []
    head = _read_at(sl, vaddr, 8)
    if len(head) < 8:
        return []
    _flags, count = struct.unpack_from("<II", head, 0)
    out: List[str] = []
    for i in range(min(count, 256)):
        raw = _read_at(sl, vaddr + 8 + i * 8, 8)
        if len(raw) < 8:
            break
        p = struct.unpack_from("<Q", raw, 0)[0]
        ro = _read_at(sl, p + 8, 8)
        if len(ro) < 8:
            continue
        naddr = struct.unpack_from("<Q", ro, 0)[0]
        n = _read_cstr_vaddr(sl, naddr, 256)
        if n:
            out.append(n)
    return out


def swift_summary(parsed: Dict[str, Any], limit: int = 400) -> Dict[str, Any]:
    secs: List[str] = []
    syms: List[str] = []
    for sl in parsed.get("slices", []):
        for s in sl.sections():
            if s.sectname.startswith("__swift5_"):
                secs.append(f"{s.segname},{s.sectname} ({s.size}B)")
        for sym in sl.symbols:
            n = sym["name"]
            if "_$s" in n or n.startswith("$s") or "__swift_" in n:
                if len(syms) < limit:
                    syms.append(n)
    return {"sections": sorted(set(secs)), "symbol_count": len(syms),
            "symbols": syms}


def objc_dump_text(classes: List[Dict[str, Any]], max_classes: int = 60,
                   max_methods: int = 25) -> str:
    lines: List[str] = []
    for cls in classes[:max_classes]:
        lines.append(f"@interface {cls['name']}  ({cls['method_count']} method)")
        for m in cls["methods"][:max_methods]:
            lines.append(f"  - {m['name']}   ; {m['types'][:60]}")
        if cls["method_count"] > max_methods:
            lines.append(f"  … +{cls['method_count'] - max_methods} method")
    if len(classes) > max_classes:
        lines.append(f"… tổng {len(classes)} class")
    return "\n".join(lines)


# ═══════════════════════════════════════════════════════════════════════════
# 3. ENTITLEMENTS / PROVISIONING
# ═══════════════════════════════════════════════════════════════════════════
def entitlements(parsed: Dict[str, Any]) -> Dict[str, Any]:
    for sl in parsed.get("slices", []):
        if not sl.code_signature:
            continue
        off, size = sl.code_signature
        blob = _read_abs(parsed, sl, off, size)
        if not blob:
            continue
        ent = _superblob_entitlements(blob)
        if ent:
            return {"ok": True, "entitlements": ent}
    return {"ok": False, "entitlements": {}}


def _read_abs(parsed: Dict[str, Any], sl: Slice, off: int, size: int) -> bytes:
    src = parsed.get("_raw")
    if src:
        return src[sl.base + off: sl.base + off + size]
    # ghép từ sections nếu không có raw
    for seg in sl.segments:
        if seg.fileoff <= off < seg.fileoff + seg.filesize:
            for s in seg.sections:
                if s.offset <= off < s.offset + len(s.data):
                    rel = off - s.offset
                    return s.data[rel:rel + size]
    return b""


def _superblob_entitlements(blob: bytes) -> Dict[str, Any]:
    if len(blob) < 12:
        return {}
    magic, length, count = struct.unpack_from(">III", blob, 0)
    if magic not in (0xFADE0CC0, 0xFADE0C02):
        # đôi khi blob bắt đầu lệch — quét plist trực tiếp
        return _plist_in_blob(blob)
    for i in range(min(count, 64)):
        q = 12 + i * 8
        if q + 8 > len(blob):
            break
        btype, boff = struct.unpack_from(">II", blob, q)
        if btype in (5, 7):  # entitlements / DER entitlements
            sub = blob[boff:]
            found = _plist_in_blob(sub)
            if found:
                return found
    return _plist_in_blob(blob)


def _plist_in_blob(blob: bytes) -> Dict[str, Any]:
    start = blob.find(b"<?xml")
    if start < 0:
        return {}
    end = blob.find(b"</plist>", start)
    if end < 0:
        return {}
    try:
        obj = plistlib.loads(blob[start:end + 8])
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def provisioning(app_dir: Path) -> Dict[str, Any]:
    p = Path(app_dir) / "embedded.mobileprovision"
    if not p.exists():
        return {"ok": False, "error": "không có embedded.mobileprovision"}
    raw = p.read_bytes()
    start = raw.find(b"<?xml")
    end = raw.find(b"</plist>", start) if start >= 0 else -1
    if start < 0 or end < 0:
        return {"ok": False, "error": "không bóc được plist trong profile", "size": len(raw)}
    try:
        obj = plistlib.loads(raw[start:end + 8])
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"plist lỗi: {exc}"}
    return {
        "ok": True, "name": obj.get("Name", ""), "app_id": obj.get("AppIDName", ""),
        "team": (obj.get("TeamIdentifier") or [""])[0],
        "uuid": obj.get("UUID", ""), "expires": str(obj.get("ExpirationDate", "")),
        "provisions_all_devices": obj.get("ProvisionsAllDevices", False),
        "entitlements": obj.get("Entitlements", {}),
        "devices_count": len(obj.get("ProvisionedDevices") or []),
        "certs_count": len(obj.get("DeveloperCertificates") or []),
    }


# ═══════════════════════════════════════════════════════════════════════════
# 4. STRING XREF (ADRP+ADD scan) + DISASM
# ═══════════════════════════════════════════════════════════════════════════
def string_xrefs(parsed: Dict[str, Any], limit: int = 600) -> List[Dict[str, Any]]:
    """Quét __text tìm cặp ADRP+ADD trỏ vào __cstring → (chuỗi, địa chỉ lệnh)."""
    out: List[Dict[str, Any]] = []
    for sl in parsed.get("slices", []):
        text = sl.find_section("__TEXT", "__text")
        if not text or not text.data:
            continue
        cstr = sl.find_section("__TEXT", "__cstring")
        if not cstr:
            continue
        blob = text.data
        base = text.addr
        last_adrp: Dict[int, int] = {}
        for i in range(0, len(blob) - 7, 4):
            insn = struct.unpack_from("<I", blob, i)[0]
            pc = base + i
            if (insn & 0x9F000000) == 0x90000000:
                rd = insn & 0x1F
                immlo = (insn >> 29) & 0x3
                immhi = (insn >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= 1 << 21
                last_adrp[rd] = (pc & ~0xFFF) + (imm << 12)
            elif (insn & 0xFFC00000) == 0x91000000:
                rn = (insn >> 5) & 0x1F
                rd = insn & 0x1F
                if rn in last_adrp:
                    imm12 = (insn >> 10) & 0xFFF
                    shift = (insn >> 22) & 0x3
                    if shift == 1:
                        imm12 <<= 12
                    target = last_adrp[rn] + imm12
                    if cstr.addr <= target < cstr.addr + max(cstr.size, 1):
                        rel = target - cstr.addr
                        chunk = cstr.data[rel:rel + 200]
                        z = chunk.find(b"\x00")
                        if z > 0:
                            s = chunk[:z].decode("utf-8", "replace")
                            if s and s.isprintable() and len(s) >= 3:
                                out.append({"string": s, "insn": hex(pc), "target": hex(target)})
                    if rd != rn:
                        last_adrp.pop(rn, None)
            if len(out) >= limit:
                return out
    return out


def grep_xrefs(parsed: Dict[str, Any], needle: str, limit: int = 40) -> List[Dict[str, Any]]:
    n = needle.lower()
    return [x for x in string_xrefs(parsed, limit=4000) if n in x["string"].lower()][:limit]


# ── mini ARM64 decoder (fallback khi không có capstone) ──
def _mini_arm64(insn: int, pc: int) -> str:
    if insn == 0xD65F03C0:
        return "ret"
    if insn == 0xD503201F:
        return "nop"
    if (insn & 0xFFE0001F) == 0xD4200000:
        return f"brk #{((insn >> 5) & 0xFFFF):#x}"
    if (insn & 0x7F800000) == 0x52800000:  # movz w
        rd = insn & 0x1F
        imm = (insn >> 5) & 0xFFFF
        hw = (insn >> 21) & 0x3
        return f"mov {'x' if insn >> 31 else 'w'}{rd}, #{imm << (16 * hw):#x}"
    if (insn & 0x7F800000) == 0x12800000:  # movn
        rd = insn & 0x1F
        imm = (insn >> 5) & 0xFFFF
        return f"mov {'x' if insn >> 31 else 'w'}{rd}, #~{imm:#x}"
    if (insn & 0x7F000000) == 0x71000000:  # subs imm (cmp)
        rn = (insn >> 5) & 0x1F
        imm = (insn >> 10) & 0xFFF
        return f"cmp {'x' if insn >> 31 else 'w'}{rn}, #{imm:#x}"
    if (insn & 0xFC000000) == 0x14000000:  # b
        off = insn & 0x3FFFFFF
        if off & (1 << 25):
            off -= 1 << 26
        return f"b {pc + off * 4:#x}"
    if (insn & 0xFC000000) == 0x94000000:  # bl
        off = insn & 0x3FFFFFF
        if off & (1 << 25):
            off -= 1 << 26
        return f"bl {pc + off * 4:#x}"
    if (insn & 0x7E000000) == 0x34000000:  # cbz / cbnz (bit24 = op)
        rd = insn & 0x1F
        off = (insn >> 5) & 0x7FFFF
        if off & (1 << 18):
            off -= 1 << 19
        # Bug 2.6: so cả 0xFF000000 thì bit sf lẫn vào phép so → cbz bị đọc thành cbnz.
        mn = "cbnz" if (insn >> 24) & 1 else "cbz"
        return f"{mn} {'x' if insn >> 31 else 'w'}{rd}, {pc + off * 4:#x}"
    if (insn & 0x7E000000) == 0x36000000:  # tbz / tbnz (bit24 = op)
        bit = ((insn >> 31) << 5) | ((insn >> 19) & 0x1F)
        rd = insn & 0x1F
        off = (insn >> 5) & 0x3FFF
        if off & (1 << 13):
            off -= 1 << 14
        mn = "tbz" if not (insn & 0x01000000) else "tbnz"
        return f"{mn} x{rd}, #{bit}, {pc + off * 4:#x}"
    if (insn & 0x9F000000) == 0x90000000:  # adrp
        rd = insn & 0x1F
        immlo = (insn >> 29) & 3
        immhi = (insn >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= 1 << 21
        return f"adrp x{rd}, {(pc & ~0xFFF) + (imm << 12):#x}"
    if (insn & 0xFFC00000) == 0x91000000:  # add imm
        rd, rn = insn & 0x1F, (insn >> 5) & 0x1F
        imm = (insn >> 10) & 0xFFF
        sh = (insn >> 22) & 3
        return f"add x{rd}, x{rn}, #{imm << (12 if sh == 1 else 0):#x}"
    if (insn & 0xFFC00000) == 0xF9400000:  # ldr x
        rt, rn = insn & 0x1F, (insn >> 5) & 0x1F
        imm = ((insn >> 10) & 0xFFF) * 8
        return f"ldr x{rt}, [x{rn}, #{imm:#x}]"
    if (insn & 0xFFC00000) == 0xF9000000:  # str x
        rt, rn = insn & 0x1F, (insn >> 5) & 0x1F
        imm = ((insn >> 10) & 0xFFF) * 8
        return f"str x{rt}, [x{rn}, #{imm:#x}]"
    if (insn & 0xFFC00000) == 0xB9400000:  # ldr w
        # Bug 2.6: mask cũ 0xFFE00C00 khớp cả bit imm → hầu hết ldr w rơi vào .word
        rt, rn = insn & 0x1F, (insn >> 5) & 0x1F
        imm = ((insn >> 10) & 0xFFF) * 4
        return f"ldr w{rt}, [x{rn}, #{imm:#x}]"
    if (insn & 0xFFC00000) == 0xB9000000:  # str w
        rt, rn = insn & 0x1F, (insn >> 5) & 0x1F
        imm = ((insn >> 10) & 0xFFF) * 4
        return f"str w{rt}, [x{rn}, #{imm:#x}]"
    if (insn & 0xFFC00000) == 0x39400000:  # ldrb w
        rt, rn = insn & 0x1F, (insn >> 5) & 0x1F
        imm = (insn >> 10) & 0xFFF
        return f"ldrb w{rt}, [x{rn}, #{imm:#x}]"
    if (insn & 0xFFC00000) == 0x39000000:  # strb w
        rt, rn = insn & 0x1F, (insn >> 5) & 0x1F
        imm = (insn >> 10) & 0xFFF
        return f"strb w{rt}, [x{rn}, #{imm:#x}]"
    if (insn & 0xFFC00000) == 0xF8400000:  # ldur x (offset âm, không scale)
        rt, rn = insn & 0x1F, (insn >> 5) & 0x1F
        imm = (insn >> 12) & 0x1FF
        if imm & 0x100:
            imm -= 0x200
        return f"ldur x{rt}, [x{rn}, #{imm}]"
    if (insn & 0xFFC00000) == 0xF8000000:  # stur x
        rt, rn = insn & 0x1F, (insn >> 5) & 0x1F
        imm = (insn >> 12) & 0x1FF
        if imm & 0x100:
            imm -= 0x200
        return f"stur x{rt}, [x{rn}, #{imm}]"
    if (insn & 0xFFC00000) == 0xD1000000:  # sub x imm
        rd, rn = insn & 0x1F, (insn >> 5) & 0x1F
        imm = (insn >> 10) & 0xFFF
        sh = (insn >> 22) & 3
        return f"sub x{rd}, x{rn}, #{imm << (12 if sh == 1 else 0):#x}"
    if (insn & 0xFFC00000) == 0x51000000:  # sub w imm
        rd, rn = insn & 0x1F, (insn >> 5) & 0x1F
        imm = (insn >> 10) & 0xFFF
        sh = (insn >> 22) & 3
        return f"sub w{rd}, w{rn}, #{imm << (12 if sh == 1 else 0):#x}"
    if (insn & 0xFFE0FFE0) == 0xAA0003E0:  # mov x, x (orr xD, xzr, xM)
        rd, rm = insn & 0x1F, (insn >> 16) & 0x1F
        return f"mov x{rd}, x{rm}"
    if (insn & 0xFFE0FFE0) == 0x2A0003E0:  # mov w, w
        rd, rm = insn & 0x1F, (insn >> 16) & 0x1F
        return f"mov w{rd}, w{rm}"
    if (insn & 0xFFFFFC1F) == 0xD63F0000:
        return f"blr x{(insn >> 5) & 0x1F}"
    if (insn & 0xFFFFFC1F) == 0xD61F0000:
        return f"br x{(insn >> 5) & 0x1F}"
    return ".word " + f"{insn:#010x}"


def disasm_slice(sl: Slice, addr: int, count: int = 24, raw: bytes = b"") -> List[Dict[str, str]]:
    off = sl.vaddr_to_offset(addr)
    if off is None:
        return []
    src = raw if raw else sl.find_section("__TEXT", "__text").data if sl.find_section("__TEXT", "__text") else b""
    if not src:
        return []
    if _rk is not None:
        # map lại theo section chứa addr
        pass
    base_off = None
    sec = sl.section_of_addr(addr)
    if sec is None:
        return []
    rel = addr - sec.addr
    chunk = sec.data[rel:rel + count * 4]
    out: List[Dict[str, str]] = []
    if HAS_CAPSTONE:
        md = _cs.Cs(_cs.CS_ARCH_ARM64, _cs.CS_MODE_ARM)  # type: ignore[attr-defined]
        for ins in md.disasm(chunk, addr):
            out.append({"addr": hex(ins.address), "bytes": ins.bytes.hex(), "asm": f"{ins.mnemonic} {ins.op_str}".strip()})
        return out
    for i in range(0, len(chunk) - 3, 4):
        insn = struct.unpack_from("<I", chunk, i)[0]
        pc = addr + i
        out.append({"addr": hex(pc), "bytes": f"{insn:08x}", "asm": _mini_arm64(insn, pc)})
    return out


def disasm_text(parsed: Dict[str, Any], addr: int, count: int = 24) -> str:
    for sl in parsed.get("slices", []):
        rows = disasm_slice(sl, addr, count)
        if rows:
            return "\n".join(f"{r['addr']}  {r['bytes']:>8}  {r['asm']}" for r in rows)
    return ""


# ═══════════════════════════════════════════════════════════════════════════
# 5. ZIP / IPA
# ═══════════════════════════════════════════════════════════════════════════
def analyze_zip(path: Path, sample: int = 24) -> Dict[str, Any]:
    path = Path(path)
    if not zipfile.is_zipfile(path):
        return {"ok": False, "error": "không phải zip"}
    rows: List[Dict[str, Any]] = []
    kinds: Dict[str, int] = {}
    total = 0
    with zipfile.ZipFile(path) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            total += info.file_size
            head = b""
            try:
                with zf.open(info) as fh:
                    head = fh.read(8)
            except Exception:
                pass
            kind = detect_kind(head, info.filename)
            kinds[kind] = kinds.get(kind, 0) + 1
            rows.append({"name": info.filename, "size": info.file_size,
                         "compressed": info.compress_size, "kind": kind})
    rows.sort(key=lambda r: -r["size"])
    payload_apps = [r["name"] for r in rows if "/Payload/" in "/" + r["name"] and ".app/" in r["name"]
                    and r["name"].count("/") <= 2]
    return {"ok": True, "count": len(rows), "total": total,
            "kinds": dict(sorted(kinds.items(), key=lambda kv: -kv[1])),
            "largest": rows[:sample], "apps": sorted(set(payload_apps))[:8],
            "files": rows}


def classify_ipa(ipa: Path) -> Dict[str, Any]:
    """Thông tin IPA không cần bung ra đĩa: app name, bundle, frameworks, dylibs."""
    ipa = Path(ipa)
    if not zipfile.is_zipfile(ipa):
        return {"ok": False, "error": "không phải IPA/zip"}
    with zipfile.ZipFile(ipa) as zf:
        names = [n for n in zf.namelist() if not n.endswith("/")]
        app_dirs = sorted({n.split("/")[1] for n in names
                           if n.startswith("Payload/") and len(n.split("/")) > 2})
        info: Dict[str, Any] = {"ok": True, "apps": app_dirs, "files": len(names)}
        if not app_dirs:
            return {"ok": False, "error": "không có Payload/*.app", "apps": []}
        app = app_dirs[0]
        plist_name = f"Payload/{app}/Info.plist"
        if plist_name in names:
            try:
                info["info"] = plistlib.loads(zf.read(plist_name))
            except Exception:
                info["info"] = {}
        info["bundle_id"] = str((info.get("info") or {}).get("CFBundleIdentifier", ""))
        info["version"] = str((info.get("info") or {}).get("CFBundleShortVersionString", ""))
        info["build"] = str((info.get("info") or {}).get("CFBundleVersion", ""))
        info["executable"] = str((info.get("info") or {}).get("CFBundleExecutable", ""))
        info["frameworks"] = sorted({n.split("/")[3] for n in names
                                     if n.startswith(f"Payload/{app}/Frameworks/")
                                     and len(n.split("/")) > 4})
        info["dylibs"] = [n for n in names if n.endswith(".dylib")]
        info["appex"] = sorted({n.split("/")[3] for n in names
                                if n.startswith(f"Payload/{app}/PlugIns/") and len(n.split("/")) > 4})
        info["has_provision"] = f"Payload/{app}/embedded.mobileprovision" in names
        info["has_watch"] = any("/Watch/" in n for n in names)
        return info


# ═══════════════════════════════════════════════════════════════════════════
# 6. ANALYZE (full report)
# ═══════════════════════════════════════════════════════════════════════════
def analyze(path: Path, deep: bool = True, xref_limit: int = 200,
            work: Optional[Path] = None) -> Dict[str, Any]:
    """Phân tích 1 file: IPA / Mach-O / zip / ELF / bất kỳ.

    Bug 2.5 (đỏ): nhánh IPA trước đây chỉ liệt kê nội dung zip + đọc Info.plist,
    KHÔNG hề bung binary nên report trống (không Mach-O, không ObjC, không Swift).
    Giờ .ipa đi thẳng vào _ipa_analyze() (bung → parse binary → metadata) rồi gộp
    thêm danh sách zip; lỗi bung thì fallback về đọc zip nhưng nói rõ lý do.
    """
    path = Path(path)
    if not path.exists():
        return {"ok": False, "error": f"không thấy file: {path}"}
    head = path.read_bytes()[:16]
    kind = detect_kind(head, path.name)
    is_ipa = path.suffix.lower() == ".ipa" and zipfile.is_zipfile(path)
    res: Dict[str, Any] = {"ok": True, "path": str(path), "name": path.name,
                           "size": path.stat().st_size, "kind": kind,
                           "sha1": _sha1(path.read_bytes()[:1 << 20])}

    if is_ipa:
        deep_res: Dict[str, Any] = {}
        try:
            deep_res = _ipa_analyze(path, work=work)
        except Exception as exc:  # noqa: BLE001
            deep_res = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        if deep_res.get("ok"):
            for k, v in deep_res.items():
                if k in ("ok", "_parsed"):
                    continue
                res[k] = v
            res["ipa_deep"] = True
            if deep_res.get("_parsed") is not None:
                res["parsed"] = deep_res["_parsed"]
        else:
            res["ipa_deep"] = False
            res["ipa_error"] = deep_res.get("error", "không bung được IPA")
        res["zip"] = analyze_zip(path, sample=12)
        if (res["zip"] or {}).get("apps"):
            res["ipa"] = classify_ipa(path)
        return res

    if kind in ("zip", "Mach-O 64") and zipfile.is_zipfile(path):
        res["zip"] = analyze_zip(path, sample=12)
        if (res["zip"] or {}).get("apps"):
            res["ipa"] = classify_ipa(path)
    if kind in ("Mach-O 64", "Mach-O 32", "FAT Mach-O", "FAT Mach-O 64", "dylib") or is_macho_bytes(head):
        raw = path.read_bytes()
        parsed = parse(raw)
        parsed["_raw"] = raw
        res["macho"] = summary(parsed)
        res["sections"] = sections_table(parsed)
        if deep:
            res["symbols"] = [s["name"] for s in parsed["slices"][0].symbols[:400]] if parsed.get("slices") else []
            res["objc"] = objc_classes(parsed, limit=200)
            res["swift"] = swift_summary(parsed)
            res["entitlements"] = entitlements(parsed)
            res["string_xrefs"] = string_xrefs(parsed, limit=xref_limit)
            res["parsed"] = parsed
    elif kind == "zip":
        res["zip"] = analyze_zip(path)
    # 2.6 (bug #6): file không phải Mach-O/zip/IPA vẫn phải có nội dung trong report
    if not res.get("macho") and not res.get("zip"):
        try:
            _raw = path.read_bytes()
            res["sniff"] = sniff_blob(_raw, limit=16 if deep else 8, name=path.name)
            if res["sniff"].get("kind") == "plist":
                try:
                    _pl = plistlib.loads(_raw)
                    if isinstance(_pl, dict):
                        keep = ("CFBundleIdentifier", "CFBundleExecutable", "CFBundleShortVersionString",
                                "CFBundleVersion", "MinimumOSVersion", "DTPlatformVersion",
                                "CFBundleURLTypes", "NSAppTransportSecurity", "UIFileSharingEnabled")
                        res["plist"] = {k: _pl[k] for k in keep if k in _pl}
                except Exception:
                    pass
        except Exception as exc:  # noqa: BLE001
            res["sniff"] = {"hint": f"không đọc được nội dung: {exc}"}
    return res


def _ipa_analyze(path: Path, work: Optional[Path] = None) -> Dict[str, Any]:
    """Phân tích sâu IPA: bung ra đĩa → app dir → binary → metadata + provisioning."""
    if _rk is None:
        return {"ok": False, "error": "thiếu rekit.py (module nền)"}
    # Bug 2.6 (rò rỉ temp): mỗi lần analyze một IPA là bung ra /tmp rồi bỏ đó → đầy đĩa
    # sau vài chục lần. Giờ tự dọn khi thư mục do chính hàm này tạo (work=None).
    own_tmp = work is None
    tmp = Path(work or tempfile.mkdtemp(prefix="deeppy_"))
    un = Path(tempfile.mkdtemp(prefix="un_", dir=str(tmp)))
    try:
        res = _ipa_analyze_inner(path, un)
    finally:
        if own_tmp:
            shutil.rmtree(str(tmp), ignore_errors=True)
    if own_tmp and isinstance(res, dict):
        res["temp_cleaned"] = True
    return res


def _ipa_analyze_inner(path: Path, un: Path) -> Dict[str, Any]:
    out = _rk.unpack_ipa(Path(path), un)
    if not out.get("ok"):
        return {"ok": False, "error": out.get("error")}
    app: Path = out["app"]
    binary: Optional[Path] = out["binary"]
    res: Dict[str, Any] = {"ok": True, "app": str(app), "binary": str(binary) if binary else ""}
    try:
        with open(app / "Info.plist", "rb") as fh:
            res["info"] = plistlib.load(fh)
    except Exception:
        res["info"] = {}
    res["provisioning"] = provisioning(app)
    res["frameworks"] = sorted(p.name for p in (app / "Frameworks").glob("*")) if (app / "Frameworks").exists() else []
    res["plugins"] = sorted(p.name for p in (app / "PlugIns").glob("*")) if (app / "PlugIns").exists() else []
    res["bundles"] = sorted(p.name for p in app.rglob("*.bundle"))[:30]
    res["dylibs"] = sorted(p.name for p in app.rglob("*.dylib"))[:60]
    res["tree_size"] = sum(f.stat().st_size for f in app.rglob("*") if f.is_file())
    if binary and binary.exists():
        raw = binary.read_bytes()
        parsed = parse(raw)
        parsed["_raw"] = raw
        res["macho"] = summary(parsed)
        res["sections"] = sections_table(parsed)
        res["objc"] = objc_classes(parsed, limit=300)
        res["swift"] = swift_summary(parsed)
        res["entitlements"] = entitlements(parsed)
        res["string_xrefs"] = string_xrefs(parsed, limit=300)
        res["_parsed"] = parsed
        res["strings_hot"] = [x["string"] for x in res["string_xrefs"][:60]]
    res["tree"] = str(app)
    return res


# ═══════════════════════════════════════════════════════════════════════════
# 7. REPORT
# ═══════════════════════════════════════════════════════════════════════════
def report_md(res: Dict[str, Any]) -> str:
    if not res.get("ok"):
        return f"# LỖI\n{res.get('error')}"
    L: List[str] = []
    L.append(f"# BÁO CÁO PHÂN TÍCH SÂU — {res.get('name') or Path(res.get('path', '')).name}")
    L.append("")
    L.append(f"- file: `{res.get('path')}`")
    L.append(f"- kích thước: {res.get('size')} bytes")
    L.append(f"- loại: {res.get('kind')}")
    L.append(f"- sha1 (1MB đầu): `{res.get('sha1')}`")
    macho = res.get("macho") or {}
    if macho:
        L.append("")
        L.append("## Mach-O")
        L.append(f"- fat binary: {macho.get('fat')}")
        L.append(f"- FairPlay (mã hoá): {macho.get('encrypted')}")
        for a in macho.get("arch", []):
            L.append(f"- **{a['arch']}** · {a['filetype']} · uuid `{a['uuid']}` · "
                     f"entry `{a['entry']}` · minOS {a['minos']} · sdk {a['sdk']} · "
                     f"cryptid {a['cryptid']} · {a['segments']} segment · {a['sections']} section · "
                     f"{a['symbols']} symbol")
        if macho.get("dylibs"):
            L.append("")
            L.append("### Dylib liên kết")
            for d in macho["dylibs"][:60]:
                L.append(f"- `{d}`")
    if res.get("sections"):
        L.append("")
        L.append("## Section (20 lớn nhất)")
        L.append("")
        L.append("| seg | sect | addr | size | entropy |")
        L.append("|---|---|---|---|---|")
        for s in sorted(res["sections"], key=lambda x: -x["size"])[:20]:
            L.append(f"| {s['seg']} | {s['sect']} | {s['addr']} | {s['size']} | {s['entropy']} |")
    ipa = res.get("ipa") or {}
    if ipa:
        L.append("")
        L.append("## IPA")
        L.append(f"- app: {', '.join(ipa.get('apps') or [])}")
        L.append(f"- bundle id: `{ipa.get('bundle_id')}` · version {ipa.get('version')} ({ipa.get('build')})")
        L.append(f"- framework: {len(ipa.get('frameworks') or [])} · dylib: {len(ipa.get('dylibs') or [])}"
                 f" · appex: {len(ipa.get('appex') or [])}")
        if ipa.get("frameworks"):
            L.append(f"- {', '.join((ipa.get('frameworks') or [])[:20])}")
    prov = res.get("provisioning") or {}
    if prov.get("ok"):
        L.append("")
        L.append("## Provisioning")
        L.append(f"- name: {prov.get('name')} · team: {prov.get('team')} · uuid: {prov.get('uuid')}")
        L.append(f"- hết hạn: {prov.get('expires')} · device: {prov.get('devices_count')}")
        ent = prov.get("entitlements") or {}
        if ent.get("application-identifier"):
            L.append(f"- app-identifier: `{ent.get('application-identifier')}`")
        if ent.get("get-task-allow") is not None:
            L.append(f"- get-task-allow: {ent.get('get-task-allow')}")
    ent2 = (res.get("entitlements") or {})
    if ent2.get("ok") and ent2.get("entitlements"):
        L.append("")
        L.append("## Entitlements (từ code signature)")
        for k, v in list((ent2.get("entitlements") or {}).items())[:20]:
            L.append(f"- `{k}` = {str(v)[:120]}")
    objc = res.get("objc") or []
    if objc:
        L.append("")
        L.append(f"## ObjC ({len(objc)} class)")
        L.append("```objc")
        L.append(objc_dump_text(objc, max_classes=40, max_methods=18))
        L.append("```")
    sw = res.get("swift") or {}
    if sw.get("sections"):
        L.append("")
        L.append(f"## Swift — {sw.get('symbol_count', 0)} symbol")
        for s in sw["sections"]:
            L.append(f"- `{s}`")
        for s in (sw.get("symbols") or [])[:15]:
            L.append(f"  - `{s[:110]}`")
    xr = res.get("string_xrefs") or []
    if xr:
        L.append("")
        L.append(f"## String xref ({len(xr)} — mẫu)")
        for x in xr[:40]:
            L.append(f"- `{x['string'][:90]}` ← {x['insn']}")
    z = res.get("zip") or {}
    if z.get("ok"):
        L.append("")
        L.append(f"## Zip ({z.get('count')} file, {z.get('total')} bytes)")
        for k, v in (z.get("kinds") or {}).items():
            L.append(f"- {k}: {v}")
        L.append("")
        L.append("### File lớn nhất")
        for f in (z.get("largest") or [])[:12]:
            L.append(f"- `{f['name']}` — {f['size']} B ({f['kind']})")
    pl = res.get("plist") or {}
    if pl:
        L.append("")
        L.append("## Plist")
        for k, v in pl.items():
            L.append(f"- `{k}` = {str(v)[:160]}")
    sn = res.get("sniff") or {}
    if sn:
        L.append("")
        L.append("## Nhận diện nhanh (file không phải Mach-O/IPA)")
        L.append(f"- định dạng: **{sn.get('kind')}** · entropy {sn.get('entropy')} · {sn.get('size')} bytes")
        L.append(f"- magic: `{sn.get('magic')}`")
        if sn.get("hint"):
            L.append(f"- nhận xét: {sn.get('hint')}")
        if sn.get("strings"):
            L.append("")
            L.append("### Chuỗi đọc được (mẫu)")
            for s in sn["strings"][:16]:
                L.append(f"- `{s[:110]}`")
        if sn.get("hex"):
            L.append("")
            L.append("### 64 byte đầu")
            L.append("```")
            L.append(sn["hex"])
            L.append("```")
    L.append("")
    L.append("---")
    L.append("_deeppy.py · V89 Deep Analyzer_")
    return "\n".join(L)


def report_json(res: Dict[str, Any]) -> str:
    safe = {k: v for k, v in res.items() if k not in ("parsed", "_parsed", "files")}
    if "sections" in safe:
        safe["sections"] = safe["sections"]
    try:
        return json.dumps(safe, ensure_ascii=False, indent=1, default=str)
    except Exception:
        return json.dumps({"ok": res.get("ok")}, ensure_ascii=False)


# ═══════════════════════════════════════════════════════════════════════════
# 8. DIFF
# ═══════════════════════════════════════════════════════════════════════════
def diff_files(a: Path, b: Path, label_a: str = "A", label_b: str = "B") -> Dict[str, Any]:
    a, b = Path(a), Path(b)
    for p in (a, b):
        if not p.exists():
            return {"ok": False, "error": f"không thấy {p}"}
    ra, rb = a.read_bytes(), b.read_bytes()
    out: Dict[str, Any] = {"ok": True, "a": {"name": label_a, "size": len(ra), "sha1": _sha1(ra)},
                           "b": {"name": label_b, "size": len(rb), "sha1": _sha1(rb)},
                           "same": ra == rb}
    if zipfile.is_zipfile(a) and zipfile.is_zipfile(b):
        out["mode"] = "zip"
        za, zb = analyze_zip(a), analyze_zip(b)
        ma = {f["name"]: f for f in za.get("files", [])}
        mb = {f["name"]: f for f in zb.get("files", [])}
        out["added"] = sorted(set(mb) - set(ma))[:200]
        out["removed"] = sorted(set(ma) - set(mb))[:200]
        common = set(ma) & set(mb)
        changed = []
        with zipfile.ZipFile(a) as xa, zipfile.ZipFile(b) as xb:
            for n in sorted(common):
                try:
                    if hashlib.sha1(xa.read(n)).hexdigest() != hashlib.sha1(xb.read(n)).hexdigest():
                        changed.append(n)
                except Exception:
                    changed.append(n)
        out["changed"] = changed[:200]
        return out
    pa, pb = parse(ra), parse(rb)
    if pa.get("ok") and pb.get("ok"):
        out["mode"] = "macho"
        sa, sb = pa["slices"][0], pb["slices"][0]
        out["uuid"] = {"a": sa.uuid, "b": sb.uuid, "changed": sa.uuid != sb.uuid}
        out["dylibs_added"] = sorted(set(sb.dylibs) - set(sa.dylibs))
        out["dylibs_removed"] = sorted(set(sa.dylibs) - set(sb.dylibs))
        na = {s["name"] for s in sa.symbols}
        nb = {s["name"] for s in sb.symbols}
        out["symbols_added"] = sorted(nb - na)[:200]
        out["symbols_removed"] = sorted(na - nb)[:200]
        ha = {f"{s.segname},{s.sectname}": _sha1(s.data) for s in sa.sections()}
        hb = {f"{s.segname},{s.sectname}": _sha1(s.data) for s in sb.sections()}
        out["sections_changed"] = sorted(k for k in set(ha) & set(hb) if ha[k] != hb[k])
        out["sections_added"] = sorted(set(hb) - set(ha))
        out["sections_removed"] = sorted(set(ha) - set(hb))
        out["cryptid"] = {"a": sa.cryptid, "b": sb.cryptid}
    # dải byte thay đổi
    n = min(len(ra), len(rb))
    ranges: List[Tuple[int, int]] = []
    start = None
    step = 1
    for i in range(0, n, step):
        if ra[i] != rb[i]:
            if start is None:
                start = i
        elif start is not None:
            ranges.append((start, i))
            start = None
        if len(ranges) >= 2000:
            break
    if start is not None:
        ranges.append((start, n))
    out["byte_ranges"] = [{"start": hex(s), "end": hex(e), "len": e - s} for s, e in ranges[:200]]
    out["byte_ranges_count"] = len(ranges)
    return out


def diff_md(d: Dict[str, Any]) -> str:
    if not d.get("ok"):
        return f"# LỖI\n{d.get('error')}"
    L = ["# BÁO CÁO DIFF", ""]
    L.append(f"- A: `{d['a']['name']}` · {d['a']['size']} B · sha1 `{d['a']['sha1'][:16]}`")
    L.append(f"- B: `{d['b']['name']}` · {d['b']['size']} B · sha1 `{d['b']['sha1'][:16]}`")
    L.append(f"- giống hệt: **{d['same']}**")
    if d.get("mode") == "zip":
        L.append("")
        L.append(f"- thêm: {len(d.get('added') or [])} · bớt: {len(d.get('removed') or [])} · đổi: {len(d.get('changed') or [])}")
        for k in ("added", "removed", "changed"):
            if d.get(k):
                L.append(f"\n## {k}")
                for n in d[k][:40]:
                    L.append(f"- `{n}`")
        return "\n".join(L)
    if d.get("mode") == "macho":
        L.append("")
        L.append(f"- uuid: `{d['uuid']['a']}` → `{d['uuid']['b']}`")
        L.append(f"- cryptid: {d['cryptid']['a']} → {d['cryptid']['b']}")
        for k in ("dylibs_added", "dylibs_removed", "symbols_added", "symbols_removed",
                  "sections_changed", "sections_added", "sections_removed"):
            items = d.get(k) or []
            if items:
                L.append("")
                L.append(f"## {k} ({len(items)})")
                for i in items[:30]:
                    L.append(f"- `{i}`")
    L.append("")
    L.append(f"## Dải byte đổi: {d.get('byte_ranges_count', 0)}")
    for r in (d.get("byte_ranges") or [])[:40]:
        L.append(f"- {r['start']} → {r['end']} ({r['len']} B)")
    return "\n".join(L)


# ═══════════════════════════════════════════════════════════════════════════
# 9. TUỲ BIẾN APP (Info.plist / bundle id / version / file / dylib / framework)
# ═══════════════════════════════════════════════════════════════════════════
def _load_plist(path: Path) -> Dict[str, Any]:
    with open(path, "rb") as fh:
        obj = plistlib.load(fh)
    return obj if isinstance(obj, dict) else {}


def customize(ipa: Path, work: Path, *, bundle_id: str = "", version: str = "",
              build: str = "", display_name: str = "", min_os: str = "",
              replace: Optional[Dict[str, bytes]] = None,
              dylib: Optional[Path] = None, framework: Optional[Path] = None,
              out_name: str = "") -> Dict[str, Any]:
    """Sửa IPA: bundle id / version / tên hiển thị / min OS / thay file bên trong /
    inject dylib hoặc framework → đóng gói IPA mới. Luôn backup trước khi ghi."""
    if _rk is None:
        return {"ok": False, "error": "thiếu rekit.py"}
    ipa = Path(ipa)
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    un = work / f"custom_{int(__import__('time').time())}"
    res = _rk.unpack_ipa(ipa, un)
    if not res.get("ok"):
        return {"ok": False, "error": res.get("error")}
    app: Path = res["app"]
    binary: Optional[Path] = res["binary"]
    info_path = app / "Info.plist"
    notes: List[str] = []
    changes: Dict[str, Any] = {}
    try:
        info = _load_plist(info_path)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"Info.plist lỗi: {exc}"}
    before = dict(info)
    if bundle_id:
        info["CFBundleIdentifier"] = bundle_id
        changes["CFBundleIdentifier"] = bundle_id
    if version:
        info["CFBundleShortVersionString"] = version
        changes["CFBundleShortVersionString"] = version
    if build:
        info["CFBundleVersion"] = build
        changes["CFBundleVersion"] = build
    if display_name:
        info["CFBundleDisplayName"] = display_name
        info["CFBundleName"] = display_name
        changes["CFBundleDisplayName"] = display_name
    if min_os:
        info["MinimumOSVersion"] = min_os
        changes["MinimumOSVersion"] = min_os
    if changes:
        backups = work / "backup"
        backups.mkdir(parents=True, exist_ok=True)
        (backups / f"Info.plist.{int(__import__('time').time())}.bak").write_bytes(info_path.read_bytes())
        info_path.write_bytes(plistlib.dumps(info))
        notes.append(f"Info.plist: {', '.join(changes)}")
    if replace:
        for inner, data in replace.items():
            target = app / inner.lstrip("/")
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists():
                with contextlib.suppress(Exception):
                    shutil_copy(target, work / "backup")
            target.write_bytes(data)
            notes.append(f"thay file {inner} ({len(data)} B)")
    if dylib and Path(dylib).exists():
        inj = _inject_dylib_raw(ipa, Path(dylib), work)
        if inj.get("ok"):
            notes.append(f"inject dylib {Path(dylib).name}")
            return {"ok": True, "ipa": inj.get("artifact"), "notes": notes, "changes": changes,
                    "app": str(app), "binary": str(binary or "")}
        notes.append(f"inject dylib lỗi: {inj.get('error')}")
    if framework and Path(framework).exists():
        dst = app / "Frameworks" / Path(framework).name
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.exists():
            shutil_rm(dst)
        shutil_copytree(Path(framework), dst)
        notes.append(f"copy framework {Path(framework).name} vào Frameworks/")
    out = work / (out_name or f"{ipa.stem}_custom.ipa")
    _rk.rezip_ip_unchecked(un, out)
    return {"ok": True, "ipa": str(out), "notes": notes, "changes": changes,
            "before": {k: before.get(k) for k in changes}, "app": str(app),
            "binary": str(binary or "")}


def shutil_copy(src: Path, dst_dir: Path) -> None:
    import shutil
    dst_dir.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(Exception):
        shutil.copy2(src, dst_dir / src.name)


def shutil_rm(p: Path) -> None:
    import shutil
    with contextlib.suppress(Exception):
        shutil.rmtree(p) if p.is_dir() else p.unlink()


def shutil_copytree(src: Path, dst: Path) -> None:
    import shutil
    with contextlib.suppress(Exception):
        shutil.copytree(src, dst, dirs_exist_ok=True)


def _inject_dylib_raw(ipa: Path, dylib: Path, work: Path) -> Dict[str, Any]:
    """Inject dylib: ưu tiên rekit_vip (đã test), fallback copy + ghi chú."""
    try:
        import rekit_vip as _vip  # type: ignore
        if hasattr(_vip, "inject_dylib"):
            return _vip.inject_dylib(ipa, dylib, work)
    except Exception:
        pass
    return {"ok": False, "error": "không có rekit_vip.inject_dylib"}


# ═══════════════════════════════════════════════════════════════════════════
# 10. CLI
# ═══════════════════════════════════════════════════════════════════════════
def _main(argv: Optional[List[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print(__doc__)
        return 0
    cmd = argv[0]
    if cmd == "analyze" and len(argv) > 1:
        p = Path(argv[1])
        if p.suffix.lower() == ".ipa":
            res = _ipa_analyze(p)
        else:
            res = analyze(p)
        print(report_md(res))
        return 0 if res.get("ok") else 1
    if cmd == "diff" and len(argv) > 2:
        d = diff_files(Path(argv[1]), Path(argv[2]), "A", "B")
        print(diff_md(d))
        return 0 if d.get("ok") else 1
    if cmd == "disasm" and len(argv) > 2:
        raw = Path(argv[1]).read_bytes()
        parsed = parse(raw)
        addr = int(argv[2], 0)
        count = int(argv[3]) if len(argv) > 3 else 24
        print(disasm_text(parsed, addr, count))
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    raise SystemExit(_main())
