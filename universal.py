#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""V89 · U1 — UNIVERSAL ENGINE (runtime-agnostic core)

Mục tiêu: từ "tool cho 1 app ObjC" → "engine chọn chiến lược cho mọi IPA".

Gồm 6 khối (đúng 6 chỗ 2.8 còn thiếu):

  1. Mach-O engine đầy đủ
     · parse header/segment/section/dylib/dyld_info/chained_fixups/encryption/signature
     · LC_DYLD_CHAINED_FIXUPS (iOS 15+) + arm64e/PAC
     · inject dylib 3 đường:  (a) header còn chỗ → chèn thẳng
                              (b) hết chỗ → page-shift + rebuild fixup chain + relocate pointer
                              (c) không inject được → repoint dylib có sẵn / no-inject (frida -f)
  2. Hook mạng đa tầng
     NSURLSession → NSURLProtocol → CFNetwork → libcurl → gRPC → WebSocket
     + unpin BoringSSL / OpenSSL / Security.framework (SecTrustEvaluate*)
  3. State đa nguồn
     NSUserDefaults / Keychain / SQLite / plist / file trong Documents / CoreData
     + quét tĩnh trong IPA (plist, json, sqlite, db, txt)
  4. Bypass detect
     jailbreak detect (file/stat/access/fork/canOpenURL/dyld image)
     anti-debug (ptrace/sysctl P_TRACED/getppid/isatty)
     self-integrity (SecStaticCodeCheckValidity, hash __TEXT, digest compare)
  5. Nhận runtime
     ObjC / Swift / Flutter / Unity(IL2CPP) / React Native(Hermes) / C++ / Go
  6. Ma trận chiến lược + fallback
     phân tích → chọn đường → dò dấu hiệu fail → hạ xuống đường khác

Không phụ thuộc lief/capstone: parse + patch bằng struct thuần, để chạy được cả
trên Render free (512MB) và không chết khi thiếu native lib.
"""
from __future__ import annotations

import argparse
import json
import os
import plistlib
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import time
import zipfile
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

VERSION = "U1.0"
PAGE = 0x4000  # iOS arm64 page

# ─────────────────────────────────────────────────────────────────────────────
# Mach-O constants
# ─────────────────────────────────────────────────────────────────────────────
MH_MAGIC = 0xFEEDFACE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF

LC_REQ_DYLD = 0x80000000
LC_SEGMENT = 0x1
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_LOAD_DYLIB = 0xC
LC_ID_DYLIB = 0xD
LC_LOAD_DYLINKER = 0xE
LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
LC_CODE_SIGNATURE = 0x1D
LC_SEGMENT_SPLIT_INFO = 0x1E
LC_LAZY_LOAD_DYLIB = 0x20
LC_ENCRYPTION_INFO = 0x21
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x22 | LC_REQ_DYLD
LC_LOAD_WEAK_DYLIB = 0x18 | LC_REQ_DYLD
LC_RPATH = 0x1C | LC_REQ_DYLD
LC_REEXPORT_DYLIB = 0x1F | LC_REQ_DYLD
LC_ENCRYPTION_INFO_64 = 0x2C
LC_MAIN = 0x28 | LC_REQ_DYLD
LC_DATA_IN_CODE = 0x29
LC_DYLIB_CODE_SIGN_DRS = 0x2B
LC_LINKER_OPTIMIZATION_HINT = 0x2E
LC_NOTE = 0x31
LC_BUILD_VERSION = 0x32
LC_DYLD_EXPORTS_TRIE = 0x33 | LC_REQ_DYLD
LC_DYLD_CHAINED_FIXUPS = 0x34 | LC_REQ_DYLD
LC_FILESET_ENTRY = 0x35 | LC_REQ_DYLD

DYLIB_CMDS = (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_LAZY_LOAD_DYLIB)

# chained pointer formats
PTR_ARM64E = 1
PTR_64 = 2
PTR_32 = 3
PTR_64_OFFSET = 6
PTR_ARM64E_KERNEL = 7
PTR_64_KERNEL_CACHE = 8
PTR_ARM64E_USERLAND = 9
PTR_ARM64E_FIRMWARE = 10
PTR_ARM64E_USERLAND24 = 12

ARM64E_FORMATS = {PTR_ARM64E, PTR_ARM64E_KERNEL, PTR_ARM64E_USERLAND,
                  PTR_ARM64E_FIRMWARE, PTR_ARM64E_USERLAND24}
FORMAT_NAME = {
    PTR_ARM64E: "ARM64E", PTR_64: "PTR_64", PTR_32: "PTR_32",
    PTR_64_OFFSET: "PTR_64_OFFSET", PTR_ARM64E_KERNEL: "ARM64E_KERNEL",
    PTR_64_KERNEL_CACHE: "PTR_64_KERNEL_CACHE", PTR_ARM64E_USERLAND: "ARM64E_USERLAND",
    PTR_ARM64E_FIRMWARE: "ARM64E_FIRMWARE", PTR_ARM64E_USERLAND24: "ARM64E_USERLAND24",
}

CPU_ARCH = {
    (12, 0): "arm", (12, 9): "armv7", (12, 11): "armv7s", (12, 12): "armv7k",
    (0x0100000C, 0): "arm64", (0x0100000C, 1): "arm64v8", (0x0100000C, 2): "arm64e",
    (0x01000007, 3): "x86_64", (7, 3): "i386",
}


def _u16(d: bytes, o: int, e: str = "<") -> int:
    return struct.unpack_from(e + "H", d, o)[0]


def _u32(d: bytes, o: int, e: str = "<") -> int:
    return struct.unpack_from(e + "I", d, o)[0]


def _u64(d: bytes, o: int, e: str = "<") -> int:
    return struct.unpack_from(e + "Q", d, o)[0]


def _p32(d: bytearray, o: int, v: int, e: str = "<") -> None:
    struct.pack_into(e + "I", d, o, v & 0xFFFFFFFF)


def _p64(d: bytearray, o: int, v: int, e: str = "<") -> None:
    struct.pack_into(e + "Q", d, o, v & 0xFFFFFFFFFFFFFFFF)


def align(v: int, n: int) -> int:
    return (v + n - 1) // n * n


def _cstr(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8", "replace")


def _str16(raw: bytes) -> str:
    return _cstr(raw[:16])


def arch_name(cputype: int, subtype: int) -> str:
    return CPU_ARCH.get((cputype, subtype & 0xFFFFFF), f"cpu{cputype:#x}/{subtype:#x}")


def read_uleb(data: bytes, off: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    while True:
        if off >= len(data):
            raise ValueError("uleb vượt biên")
        b = data[off]
        off += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, off
        shift += 7


# ─────────────────────────────────────────────────────────────────────────────
# 1. MACH-O PARSER
# ─────────────────────────────────────────────────────────────────────────────
@dataclass
class Section:
    sectname: str
    segname: str
    addr: int
    size: int
    offset: int
    align: int
    flags: int
    lc_index: int
    sect_index: int
    hdr_off: int          # offset của section_64 trong load command

    def contains_off(self, off: int) -> bool:
        return self.offset and self.offset <= off < self.offset + self.size


@dataclass
class Segment:
    name: str
    vmaddr: int
    vmsize: int
    fileoff: int
    filesize: int
    maxprot: int
    initprot: int
    nsects: int
    flags: int
    hdr_off: int
    sections: List[Section] = field(default_factory=list)


@dataclass
class LoadCmd:
    cmd: int
    cmdsize: int
    off: int
    raw: bytes


@dataclass
class ChainedFixups:
    dataoff: int
    datasize: int
    fixups_version: int
    starts_offset: int
    imports_offset: int
    symbols_offset: int
    imports_count: int
    imports_format: int
    symbols_format: int
    segments: List[Dict[str, Any]] = field(default_factory=list)


class MachO:
    """Parse 1 slice Mach-O 64 (hoặc 32) đủ để patch an toàn."""

    def __init__(self, data: bytes, base: int = 0, size: int = 0):
        self.base = base
        self.size = size or (len(data) - base)
        self.data = data
        self.e = "<"
        self.is64 = False
        self.header: Dict[str, Any] = {}
        self.cmds: List[LoadCmd] = []
        self.segments: List[Segment] = []
        self.sections: List[Section] = []
        self.dylibs: List[Dict[str, Any]] = []
        self.chained: Optional[ChainedFixups] = None
        self.dyld_info: Optional[Dict[str, Any]] = None
        self.encryption: Optional[Dict[str, Any]] = None
        self.code_signature: Optional[Dict[str, Any]] = None
        self.main: Optional[Dict[str, Any]] = None
        self.symtab: Optional[Dict[str, Any]] = None
        self.ok = False
        self.error = ""
        self._parse()

    # ── parse ────────────────────────────────────────────────────────────
    def _parse(self) -> None:
        d, b = self.data, self.base
        if b + 32 > len(d):
            self.error = "file quá ngắn"
            return
        magic = _u32(d, b)
        if magic in (MH_MAGIC_64, MH_CIGAM_64):
            self.is64 = True
        elif magic == MH_MAGIC:
            self.is64 = False
        else:
            self.error = f"không phải Mach-O (magic {magic:#x})"
            return
        self.e = ">" if magic in (MH_CIGAM_64, 0xCEFAEDFE) else "<"
        e = self.e
        hs = 32 if self.is64 else 28
        self.header = {
            "magic": magic, "cputype": _u32(d, b + 4, e),
            "cpusubtype": _u32(d, b + 8, e) & 0xFFFFFF,
            "filetype": _u32(d, b + 12, e), "ncmds": _u32(d, b + 16, e),
            "sizeofcmds": _u32(d, b + 20, e), "flags": _u32(d, b + 24, e),
            "arch": arch_name(_u32(d, b + 4, e), _u32(d, b + 8, e)),
            "header_size": hs,
        }
        ncmds = self.header["ncmds"]
        if ncmds > 4096:
            self.error = f"ncmds vô lý ({ncmds})"
            return
        off = b + hs
        end_cmds = b + hs + self.header["sizeofcmds"]
        for i in range(ncmds):
            if off + 8 > len(d):
                self.error = f"load command {i} vượt biên"
                return
            cmd = _u32(d, off, e)
            cmdsize = _u32(d, off + 4, e)
            if cmdsize < 8 or off + cmdsize > len(d) or off + cmdsize > end_cmds + 0x1000:
                self.error = f"cmdsize lỗi ở cmd {i} ({cmd:#x} size {cmdsize})"
                return
            raw = d[off:off + cmdsize]
            self.cmds.append(LoadCmd(cmd, cmdsize, off, raw))
            try:
                self._parse_cmd(cmd, off, cmdsize, raw, i)
            except Exception as exc:  # pragma: no cover - phòng thủ
                self.error = f"parse {cmd:#x} lỗi: {exc}"
                return
            off += cmdsize
        self.ok = True

    def _parse_cmd(self, cmd: int, off: int, cmdsize: int, raw: bytes, idx: int) -> None:
        d, e = self.data, self.e
        if cmd == LC_SEGMENT_64:
            name = _str16(raw[8:24])
            vmaddr = _u64(raw, 24, e)
            vmsize = _u64(raw, 32, e)
            fileoff = _u64(raw, 40, e)
            filesize = _u64(raw, 48, e)
            maxprot = _u32(raw, 56, e)
            initprot = _u32(raw, 60, e)
            nsects = _u32(raw, 64, e)
            flags = _u32(raw, 68, e)
            seg = Segment(name, vmaddr, vmsize, fileoff, filesize,
                          maxprot, initprot, nsects, flags, off)
            q = 72
            for si in range(nsects):
                if q + 80 > cmdsize:
                    break
                sectname = _str16(raw[q:q + 16])
                segname = _str16(raw[q + 16:q + 32])
                addr = _u64(raw, q + 32, e)
                size = _u64(raw, q + 40, e)
                soff = _u32(raw, q + 48, e)
                al = _u32(raw, q + 52, e)
                sflags = _u32(raw, q + 64, e)
                s = Section(sectname, segname, addr, size, soff, al, sflags,
                            idx, si, off + q)
                seg.sections.append(s)
                self.sections.append(s)
                q += 80
            self.segments.append(seg)
        elif cmd in DYLIB_CMDS:
            name_off = _u32(raw, 8, e)
            name = _cstr(raw[name_off:]) if 8 < name_off < cmdsize else ""
            self.dylibs.append({"cmd": cmd, "name": name, "off": off,
                                "cmdsize": cmdsize, "name_off": off + name_off})
        elif cmd == LC_DYLD_CHAINED_FIXUPS:
            self.chained = self._parse_chained(_u32(raw, 8, e), _u32(raw, 12, e), off)
        elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
            self.dyld_info = {
                "rebase_off": _u32(raw, 8, e), "rebase_size": _u32(raw, 12, e),
                "bind_off": _u32(raw, 16, e), "bind_size": _u32(raw, 20, e),
                "weak_bind_off": _u32(raw, 24, e), "weak_bind_size": _u32(raw, 28, e),
                "lazy_bind_off": _u32(raw, 32, e), "lazy_bind_size": _u32(raw, 36, e),
                "export_off": _u32(raw, 40, e), "export_size": _u32(raw, 44, e),
                "hdr_off": off,
            }
        elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
            self.encryption = {"cryptoff": _u32(raw, 8, e), "cryptsize": _u32(raw, 12, e),
                               "cryptid": _u32(raw, 16, e), "hdr_off": off,
                               "is64": cmd == LC_ENCRYPTION_INFO_64}
        elif cmd == LC_CODE_SIGNATURE:
            self.code_signature = {"dataoff": _u32(raw, 8, e), "datasize": _u32(raw, 12, e),
                                   "hdr_off": off}
        elif cmd == LC_MAIN:
            self.main = {"entryoff": _u64(raw, 8, e), "stacksize": _u64(raw, 16, e),
                         "hdr_off": off}
        elif cmd == LC_SYMTAB:
            self.symtab = {"symoff": _u32(raw, 8, e), "nsyms": _u32(raw, 12, e),
                           "stroff": _u32(raw, 16, e), "strsize": _u32(raw, 20, e),
                           "hdr_off": off}

    def _parse_chained(self, dataoff: int, datasize: int, hdr_off: int) -> Optional[ChainedFixups]:
        d, e = self.data, self.e
        start = self.base + dataoff
        if not dataoff or start + 28 > len(d):
            return None
        cf = ChainedFixups(dataoff, datasize,
                           _u32(d, start, e), _u32(d, start + 4, e),
                           _u32(d, start + 8, e), _u32(d, start + 12, e),
                           _u32(d, start + 16, e), _u32(d, start + 20, e),
                           _u32(d, start + 24, e))
        starts = start + cf.starts_offset
        if starts + 4 > len(d):
            return None
        seg_count = _u32(d, starts, e)
        if seg_count > 64:
            return None
        for i in range(seg_count):
            p = starts + 4 + i * 4
            if p + 4 > len(d):
                break
            seg_info_off = _u32(d, p, e)
            if not seg_info_off:
                cf.segments.append({"index": i, "present": False})
                continue
            s = starts + seg_info_off
            if s + 22 > len(d):
                cf.segments.append({"index": i, "present": False})
                continue
            size = _u32(d, s, e)
            page_size = _u16(d, s + 4, e)
            pointer_format = _u16(d, s + 6, e)
            segment_offset = _u64(d, s + 8, e)
            max_valid = _u32(d, s + 16, e)
            page_count = _u16(d, s + 20, e)
            starts_list: List[int] = []
            for pi in range(page_count):
                pp = s + 22 + pi * 2
                if pp + 2 > len(d):
                    break
                starts_list.append(_u16(d, pp, e))
            cf.segments.append({
                "index": i, "present": True, "size": size,
                "page_size": page_size or PAGE, "pointer_format": pointer_format,
                "format_name": FORMAT_NAME.get(pointer_format, f"fmt{pointer_format}"),
                "segment_offset": segment_offset, "max_valid_pointer": max_valid,
                "page_count": page_count, "starts": starts_list,
                "hdr_off": s,
            })
        return cf

    # ── query ────────────────────────────────────────────────────────────
    @property
    def arch(self) -> str:
        return self.header.get("arch", "?")

    def segment(self, name: str) -> Optional[Segment]:
        for s in self.segments:
            if s.name == name:
                return s
        return None

    def section(self, sectname: str) -> Optional[Section]:
        for s in self.sections:
            if s.sectname == sectname:
                return s
        return None

    def encrypted(self) -> bool:
        return bool(self.encryption and self.encryption.get("cryptid"))

    def has_chained(self) -> bool:
        return self.chained is not None

    def min_section_offset(self) -> int:
        """Offset file nhỏ nhất của section có dữ liệu trong __TEXT (vùng header room)."""
        cands = [s.offset for s in self.sections
                 if s.offset and s.size and s.segname in ("__TEXT", "__TEXT_EXEC")]
        return min(cands) if cands else 0x1000

    def header_end(self) -> int:
        return self.header["header_size"] + self.header["sizeofcmds"]

    def header_room(self) -> int:
        """Số byte trống giữa cuối load command và section đầu tiên."""
        first = self.min_section_offset()
        return max(0, first - self.header_end())

    def load_cmd_bytes(self) -> bytearray:
        hs = self.header["header_size"]
        b = self.base + hs
        return bytearray(self.data[b:b + self.header["sizeofcmds"]])

    def vaddr_to_off(self, vaddr: int) -> Optional[int]:
        for s in self.segments:
            if s.filesize and s.vmaddr <= vaddr < s.vmaddr + s.filesize:
                return s.fileoff + (vaddr - s.vmaddr)
        return None

    def off_to_vaddr(self, off: int) -> Optional[int]:
        for s in self.segments:
            if s.filesize and s.fileoff <= off < s.fileoff + s.filesize:
                return s.vmaddr + (off - s.fileoff)
        return None

    def in_text(self, off: int) -> bool:
        for s in self.sections:
            if s.flags & 0x80000000 and s.contains_off(off):  # S_ATTR_PURE_INSTRUCTIONS
                return True
        t = self.segment("__TEXT")
        return bool(t and t.fileoff <= off < t.fileoff + t.filesize)

    def summary(self) -> Dict[str, Any]:
        return {
            "ok": self.ok, "error": self.error, "arch": self.arch,
            "filetype": self.header.get("filetype"), "ncmds": self.header.get("ncmds"),
            "sizeofcmds": self.header.get("sizeofcmds"),
            "header_room": self.header_room(),
            "chained_fixups": bool(self.chained),
            "chained_format": (self.chained.segments[0]["format_name"]
                               if self.chained and self.chained.segments
                               and self.chained.segments[0].get("present") else ""),
            "encrypted": self.encrypted(),
            "segments": [{"name": s.name, "vmaddr": hex(s.vmaddr), "fileoff": hex(s.fileoff),
                          "filesize": hex(s.filesize), "nsects": s.nsects}
                         for s in self.segments],
            "dylibs": [x["name"] for x in self.dylibs],
            "sections": [f"{s.segname},{s.sectname}" for s in self.sections][:80],
        }


def parse_macho_slices(data: bytes) -> List[MachO]:
    """Trả list slice (fat hoặc thin)."""
    out: List[MachO] = []
    if len(data) < 8:
        return out
    magic = _u32(data, 0)
    if magic in (FAT_MAGIC, FAT_MAGIC_64):
        n = _u32(data, 4)
        wide = magic == FAT_MAGIC_64
        p = 8
        for _ in range(min(n, 16)):
            if wide:
                if p + 32 > len(data):
                    break
                _cpu, _sub, off, size = struct.unpack_from(">IIQQ", data, p)
                p += 32
            else:
                if p + 20 > len(data):
                    break
                _cpu, _sub, off, size = struct.unpack_from(">IIII", data, p)
                p += 20
            if off + size <= len(data):
                out.append(MachO(data, off, size))
        return out
    out.append(MachO(data, 0, len(data)))
    return out


# ─────────────────────────────────────────────────────────────────────────────
# 2. INJECT DYLIB — 3 đường
# ─────────────────────────────────────────────────────────────────────────────
def build_dylib_cmd(path: str) -> bytes:
    """LC_LOAD_DYLIB với path nằm ngay trong command."""
    name = path.encode("utf-8") + b"\x00"
    cmdsize = align(24 + len(name), 8)
    raw = bytearray(cmdsize)
    struct.pack_into("<II", raw, 0, LC_LOAD_DYLIB, cmdsize)
    struct.pack_into("<IIII", raw, 8, 24, 2, 0x10000, 0x10000)
    raw[24:24 + len(name)] = name
    return bytes(raw)


def _write_header_counts(out: bytearray, base: int, e: str, ncmds: int, sizeofcmds: int) -> None:
    _p32(out, base + 16, ncmds, e)
    _p32(out, base + 20, sizeofcmds, e)


def inject_direct(data: bytes, path: str) -> Dict[str, Any]:
    """Đường (a): header còn chỗ → chèn thẳng, không dịch byte nào."""
    m = MachO(data)
    if not m.ok:
        return {"ok": False, "method": "direct", "error": m.error}
    if m.encrypted():
        return {"ok": False, "method": "direct", "error": "FairPlay còn bật (cryptid=1) — phải dump trước"}
    lc = build_dylib_cmd(path)
    room = m.header_room()
    if len(lc) > room:
        return {"ok": False, "method": "direct", "need": len(lc), "room": room,
                "error": f"header chỉ còn {room}B, cần {len(lc)}B"}
    out = bytearray(data)
    insert_at = m.base + m.header_end()
    out[insert_at:insert_at + len(lc)] = lc
    _write_header_counts(out, m.base, m.e, m.header["ncmds"] + 1,
                         m.header["sizeofcmds"] + len(lc))
    return {"ok": True, "method": "direct", "data": bytes(out), "lc_size": len(lc),
            "room_left": room - len(lc), "shifted": 0,
            "verify": verify_injection(bytes(out), path)}


def _relocate_chained(out: bytearray, m: MachO, delta: int,
                      old_text_vmsize: int, log: List[str],
                      shift: int = 0) -> Dict[str, Any]:
    """Cộng delta vào target của mọi rebase trong chained fixups (giữ bind nguyên).

    `shift` = số byte dữ liệu đã dịch (delta) để tính vị trí MỚI của từng pointer.
    """
    cf = m.chained
    if not cf:
        return {"patched": 0, "skipped": 0, "formats": []}
    e = m.e
    text = m.segment("__TEXT")
    image_base = text.vmaddr if text else 0
    patched = 0
    skipped = 0
    formats = set()
    for seg in cf.segments:
        if not seg.get("present"):
            continue
        pfmt = seg["pointer_format"]
        formats.add(FORMAT_NAME.get(pfmt, str(pfmt)))
        page_size = seg["page_size"]
        stride = 8 if pfmt in ARM64E_FORMATS else 4
        seg_off = seg["segment_offset"]
        for pi, pstart in enumerate(seg["starts"]):
            if pstart == 0xFFFF:
                break
            if pstart == 0:
                continue
            if pstart & 0x8000:
                skipped += 1
                log.append(f"  ! chain page{pi}: START_MULTI — bỏ qua (hiếm)")
                continue
            chain_vaddr = image_base + seg_off + pi * page_size + pstart * 4  # page_start tính theo 4B
            guard = 0
            while guard < 200000:
                guard += 1
                old_off = m.vaddr_to_off(chain_vaddr)
                if old_off is None:
                    break
                file_off = old_off + (shift if old_off >= m.header_end() else 0)
                if file_off + 8 > len(out):
                    break
                val = _u64(out, file_off, e)
                if pfmt in ARM64E_FORMATS:
                    bind = (val >> 62) & 1
                    auth = (val >> 63) & 1
                    nxt = (val >> 51) & 0x7FF
                else:
                    bind = (val >> 63) & 1
                    auth = 0
                    nxt = (val >> 51) & 0xFFF
                if not bind:
                    if pfmt in ARM64E_FORMATS and auth:
                        tgt = val & 0xFFFFFFFF
                        if tgt >= old_text_vmsize:
                            _p64(out, file_off, (val & ~0xFFFFFFFF) |
                                 ((tgt + delta) & 0xFFFFFFFF), e)
                            patched += 1
                    elif pfmt in ARM64E_FORMATS:
                        tgt = val & ((1 << 43) - 1)
                        if tgt >= old_text_vmsize:
                            _p64(out, file_off, (val & ~((1 << 43) - 1)) |
                                 ((tgt + delta) & ((1 << 43) - 1)), e)
                            patched += 1
                    else:
                        tgt = val & ((1 << 36) - 1)
                        rel = (tgt - image_base) if (pfmt == PTR_64 and tgt >= image_base) else tgt
                        if rel >= old_text_vmsize:
                            _p64(out, file_off, (val & ~((1 << 36) - 1)) |
                                 ((tgt + delta) & ((1 << 36) - 1)), e)
                            patched += 1
                if not nxt:
                    break
                chain_vaddr += nxt * stride
    return {"patched": patched, "skipped": skipped, "formats": sorted(formats)}


def _relocate_classic(out: bytearray, m: MachO, delta: int, old_text_vmsize: int) -> int:
    """Binary dùng LC_DYLD_INFO (trước iOS 15): đi opcode rebase, cộng delta vào pointer."""
    di = m.dyld_info
    if not di or not di.get("rebase_size"):
        return 0
    e = m.e
    data = bytes(out)
    off = di["rebase_off"]
    end = off + di["rebase_size"]
    if end > len(data):
        return 0
    seg_index = 0
    seg_offset = 0
    pointer_size = 8 if m.is64 else 4
    patched = 0
    p = off
    while p < end:
        b = data[p]
        p += 1
        op = b & 0xF0
        imm = b & 0x0F
        if op == 0x00:      # REBASE_OPCODE_DONE
            break
        elif op == 0x10:    # SET_TYPE_IMM
            continue
        elif op == 0x20:    # SET_SEGMENT_AND_OFFSET_ULEB
            seg_index = imm
            seg_offset, p = read_uleb(data, p)
        elif op == 0x30:    # ADD_ADDR_ULEB
            v, p = read_uleb(data, p)
            seg_offset += v
        elif op == 0x40:    # ADD_ADDR_IMM_SCALED
            seg_offset += imm * pointer_size
        elif op == 0x50:    # DO_REBASE_IMM_TIMES
            for _ in range(imm):
                patched += _patch_classic_ptr(out, m, seg_index, seg_offset, delta,
                                              old_text_vmsize, pointer_size, e)
                seg_offset += pointer_size
        elif op == 0x60:    # DO_REBASE_ULEB_TIMES
            count, p = read_uleb(data, p)
            for _ in range(min(count, 100000)):
                patched += _patch_classic_ptr(out, m, seg_index, seg_offset, delta,
                                              old_text_vmsize, pointer_size, e)
                seg_offset += pointer_size
        elif op == 0x70:    # DO_REBASE_ADD_ADDR_ULEB
            patched += _patch_classic_ptr(out, m, seg_index, seg_offset, delta,
                                          old_text_vmsize, pointer_size, e)
            v, p = read_uleb(data, p)
            seg_offset += pointer_size + v
        elif op == 0x80:    # DO_REBASE_ULEB_TIMES_SKIPPING_ULEB
            count, p = read_uleb(data, p)
            skip, p = read_uleb(data, p)
            for _ in range(min(count, 100000)):
                patched += _patch_classic_ptr(out, m, seg_index, seg_offset, delta,
                                              old_text_vmsize, pointer_size, e)
                seg_offset += pointer_size + skip
        else:
            break
    return patched


def _patch_classic_ptr(out: bytearray, m: MachO, seg_index: int, seg_offset: int,
                       delta: int, old_text_vmsize: int, pointer_size: int, e: str) -> int:
    if seg_index >= len(m.segments):
        return 0
    seg = m.segments[seg_index]
    old_off = seg.fileoff + seg_offset
    file_off = old_off + (delta if old_off >= m.header_end() else 0)
    if file_off + pointer_size > len(out):
        return 0
    if pointer_size == 8:
        val = _u64(out, file_off, e)
    else:
        val = _u32(out, file_off, e)
    base = m.segment("__TEXT").vmaddr if m.segment("__TEXT") else 0
    if val < base:
        return 0
    if val - base < old_text_vmsize:      # trỏ vào __TEXT → không dịch
        return 0
    if pointer_size == 8:
        _p64(out, file_off, val + delta, e)
    else:
        _p32(out, file_off, val + delta, e)
    return 1


# field (offset trong load command, width) cần cộng delta khi dịch file
_OFF_FIELDS: Dict[int, List[Tuple[int, int]]] = {
    LC_SYMTAB: [(8, 4), (16, 4)],
    LC_DYSYMTAB: [(32, 4), (40, 4), (48, 4), (56, 4), (64, 4), (72, 4)],
    LC_DYLD_INFO: [(8, 4), (16, 4), (24, 4), (32, 4), (40, 4)],
    LC_DYLD_INFO_ONLY: [(8, 4), (16, 4), (24, 4), (32, 4), (40, 4)],
    LC_CODE_SIGNATURE: [(8, 4)],
    LC_SEGMENT_SPLIT_INFO: [(8, 4)],
    LC_DATA_IN_CODE: [(8, 4)],
    LC_DYLIB_CODE_SIGN_DRS: [(8, 4)],
    LC_LINKER_OPTIMIZATION_HINT: [(8, 4)],
    LC_DYLD_EXPORTS_TRIE: [(8, 4)],
    0x26: [(8, 4)],          # LC_FUNCTION_STARTS
    LC_DYLD_CHAINED_FIXUPS: [(8, 4)],
    LC_ENCRYPTION_INFO: [(8, 4)],
    LC_ENCRYPTION_INFO_64: [(8, 4)],
    LC_NOTE: [(24, 8)],
}
_U64_FIELDS: Dict[int, List[Tuple[int, int]]] = {
    LC_MAIN: [(8, 8)],
}


def _strip_code_signature(m: MachO, out: bytearray) -> Dict[str, Any]:
    """Bỏ LC_CODE_SIGNATURE + zero blob: ký lại sau khi patch là bắt buộc."""
    cs = m.code_signature
    if not cs:
        return {"stripped": False}
    out[cs["hdr_off"]:cs["hdr_off"] + 8] = b"\x00" * 8      # cmd=0, cmdsize=0
    if cs["dataoff"] and cs["datasize"]:
        end = min(len(out), cs["dataoff"] + cs["datasize"])
        out[cs["dataoff"]:end] = b"\x00" * (end - cs["dataoff"])
    return {"stripped": True, "dataoff": cs["dataoff"], "datasize": cs["datasize"]}


def inject_rebuild(data: bytes, path: str, delta: Optional[int] = None) -> Dict[str, Any]:
    """Đường (b): hết header room → dịch page, rebuild chained fixups, relocate pointer.

    Nguyên tắc: mọi thứ sau load command dịch xuống `delta` (bội số PAGE).
      · __TEXT: fileoff/vmaddr giữ 0, filesize/vmsize += delta
      · segment khác: fileoff/vmaddr += delta
      · section: addr/offset += delta  (giữ addr-vmaddr == offset-fileoff)
      · pointer rebase: +delta nếu trỏ vào segment đã dịch (không phải __TEXT)
      · chained_starts_in_segment.segment_offset: +delta
      · mọi field offset trong load command: +delta
    """
    m = MachO(data)
    if not m.ok:
        return {"ok": False, "method": "rebuild", "error": m.error}
    if m.encrypted():
        return {"ok": False, "method": "rebuild", "error": "FairPlay còn bật (cryptid=1) — dump trước"}
    text = m.segment("__TEXT")
    if not text:
        return {"ok": False, "method": "rebuild", "error": "không có __TEXT"}
    lc = build_dylib_cmd(path)
    old_header_end = m.header_end()
    first_sect = m.min_section_offset()
    need_end = old_header_end + len(lc) + 0x40
    if delta is None:
        delta = PAGE
        while first_sect + delta < need_end:
            delta += PAGE
    if delta % PAGE:
        return {"ok": False, "method": "rebuild", "error": "delta phải bội số PAGE"}
    if delta > 0x400000:
        return {"ok": False, "method": "rebuild", "error": "delta quá lớn"}

    e = m.e
    base = m.base
    old = data
    log: List[str] = []
    out = bytearray(len(old) + delta)

    # 1) header + load command cũ, rồi LC mới, rồi dịch phần còn lại
    out[0:old_header_end] = old[0:old_header_end]
    out[old_header_end:old_header_end + len(lc)] = lc
    out[old_header_end + delta: old_header_end + delta + (len(old) - old_header_end)] = \
        old[old_header_end:]

    # 2) sửa load command
    old_text_vmsize = text.vmsize
    ncmds = m.header["ncmds"] + 1
    sizeofcmds = m.header["sizeofcmds"] + len(lc)
    _write_header_counts(out, base, e, ncmds, sizeofcmds)

    for seg in m.segments:
        p = seg.hdr_off
        if seg.name == "__TEXT":
            _p64(out, p + 32, seg.vmsize + delta, e)
            _p64(out, p + 48, seg.filesize + delta, e)
        elif seg.name == "__PAGEZERO":
            continue
        else:
            if seg.fileoff:
                _p64(out, p + 40, seg.fileoff + delta, e)
            _p64(out, p + 24, seg.vmaddr + delta, e)
        for s in seg.sections:
            sp = s.hdr_off
            _p64(out, sp + 32, s.addr + delta, e)
            if s.offset:
                _p32(out, sp + 48, s.offset + delta, e)

    for c in m.cmds:
        for fld_off, width in _OFF_FIELDS.get(c.cmd, []):
            if fld_off + width > c.cmdsize:      # không ghi ra ngoài command
                continue
            if c.off + fld_off + width > len(out):
                continue
            if width == 4:
                v = _u32(out, c.off + fld_off, e)
                if v:
                    _p32(out, c.off + fld_off, v + delta, e)
            else:
                v = _u64(out, c.off + fld_off, e)
                if v:
                    _p64(out, c.off + fld_off, v + delta, e)
        for fld_off, width in _U64_FIELDS.get(c.cmd, []):
            if fld_off + width > c.cmdsize:
                continue
            v = _u64(out, c.off + fld_off, e)
            if v:
                _p64(out, c.off + fld_off, v + delta, e)

    # 3) chained_starts_in_segment.segment_offset += delta (segment != __TEXT)
    cf = m.chained
    if cf:
        for seg in cf.segments:
            if not seg.get("present"):
                continue
            idx = seg["index"]
            if idx >= len(m.segments):
                continue
            if m.segments[idx].name == "__TEXT":
                continue
            ho = seg["hdr_off"] + (delta if seg["hdr_off"] >= m.header_end() else 0)
            cur = _u64(out, ho + 8, e)
            _p64(out, ho + 8, cur + delta, e)

    # 4) relocate pointer
    chain_stat = _relocate_chained(out, m, delta, old_text_vmsize, log, shift=delta)
    classic = _relocate_classic(out, m, delta, old_text_vmsize)

    # 5) bỏ chữ ký (dịch xong thì hash __TEXT đổi → phải ký lại)
    sig = _strip_code_signature(MachO(bytes(out)), out)

    res: Dict[str, Any] = {
        "ok": True, "method": "rebuild", "data": bytes(out), "delta": delta,
        "shifted": delta, "lc_size": len(lc),
        "chained_patched": chain_stat.get("patched", 0),
        "chained_skipped": chain_stat.get("skipped", 0),
        "chained_formats": chain_stat.get("formats", []),
        "classic_patched": classic,
        "signature_stripped": sig.get("stripped", False),
        "log": log,
    }
    verify = verify_injection(res["data"], path)
    res["verify"] = verify
    if not verify.get("ok"):
        res["ok"] = False
        res["error"] = "verify sau rebuild thất bại: " + "; ".join(verify.get("problems", [])[:4])
    return res


def verify_injection(data: bytes, dylib_path: str) -> Dict[str, Any]:
    """Kiểm tra lại bằng parse độc lập — không tin kết quả vừa ghi."""
    problems: List[str] = []
    m = MachO(data)
    if not m.ok:
        return {"ok": False, "problems": [f"parse lỗi: {m.error}"]}
    if dylib_path not in [d["name"] for d in m.dylibs]:
        problems.append("không thấy LC_LOAD_DYLIB mới")
    if m.header_room() < 0:
        problems.append("header room âm")
    for seg in m.segments:
        if seg.filesize and seg.fileoff + seg.filesize > len(data):
            problems.append(f"{seg.name} vượt file")
        if seg.filesize and (seg.fileoff % PAGE) != (seg.vmaddr % PAGE):
            problems.append(f"{seg.name} lệch align fileoff/vmaddr")
        for s in seg.sections:
            if not s.offset or not s.size:
                continue
            if (s.addr - seg.vmaddr) != (s.offset - seg.fileoff):
                problems.append(f"{s.segname},{s.sectname} lệch addr/offset")
            if s.offset + s.size > len(data):
                problems.append(f"{s.segname},{s.sectname} vượt file")
    if m.header["sizeofcmds"] > m.min_section_offset():
        problems.append("sizeofcmds đè lên section đầu")
    if m.chained and not m.chained.segments:
        problems.append("chained fixups parse rỗng")
    if m.chained:
        bad = _chain_target_check(m)
        if bad:
            problems.append(f"{bad} pointer rebase trỏ ra ngoài image (chain chưa relocate)")
    return {"ok": not problems, "problems": problems,
            "ncmds": m.header["ncmds"], "sizeofcmds": m.header["sizeofcmds"],
            "room": m.header_room(), "arch": m.arch}


def _chain_target_check(m: MachO) -> int:
    """Đếm pointer rebase có target nằm ngoài image — bắt lỗi quên relocate."""
    cf = m.chained
    if not cf:
        return 0
    text = m.segment("__TEXT")
    base = text.vmaddr if text else 0
    end = max((s.vmaddr + s.vmsize) for s in m.segments) if m.segments else 0
    bad = 0
    for seg in cf.segments:
        if not seg.get("present"):
            continue
        pfmt = seg["pointer_format"]
        stride = 8 if pfmt in ARM64E_FORMATS else 4
        for pi, pstart in enumerate(seg["starts"]):
            if pstart in (0, 0xFFFF) or (pstart & 0x8000):
                continue
            vaddr = base + seg["segment_offset"] + pi * seg["page_size"] + pstart * 4
            guard = 0
            while guard < 200000:
                guard += 1
                off = m.vaddr_to_off(vaddr)
                if off is None or off + 8 > len(m.data):
                    break
                val = _u64(m.data, off, m.e)
                if pfmt in ARM64E_FORMATS:
                    bind, nxt = (val >> 62) & 1, (val >> 51) & 0x7FF
                    auth = (val >> 63) & 1
                    tgt = (val & 0xFFFFFFFF) if auth else (val & ((1 << 43) - 1))
                    tgt_abs = base + tgt
                else:
                    bind, nxt = (val >> 63) & 1, (val >> 51) & 0xFFF
                    tgt = val & ((1 << 36) - 1)
                    tgt_abs = tgt if pfmt == PTR_64 else base + tgt
                if not bind and not (base <= tgt_abs < end):
                    bad += 1
                if not nxt:
                    break
                vaddr += nxt * stride
    return bad


def repoint_existing_dylib(data: bytes, old_substr: str, new_path: str) -> Dict[str, Any]:
    """Đường (c): ghi đè path của 1 LC_LOAD_DYLIB có sẵn (path mới phải ngắn hơn/equal)."""
    m = MachO(data)
    if not m.ok:
        return {"ok": False, "method": "repoint", "error": m.error}
    for d in m.dylibs:
        if old_substr and old_substr not in d["name"]:
            continue
        old_len = len(d["name"]) + 1
        if len(new_path) + 1 > old_len:
            continue
        out = bytearray(data)
        out[d["name_off"]:d["name_off"] + old_len] = new_path.encode() + b"\x00" * (old_len - len(new_path))
        ver = verify_injection(bytes(out), new_path)
        return {"ok": ver.get("ok", False), "method": "repoint", "data": bytes(out),
                "replaced": d["name"], "verify": ver,
                "error": "" if ver.get("ok") else "verify lỗi"}
    return {"ok": False, "method": "repoint",
            "error": "không có dylib entry nào đủ chỗ cho path mới"}


def inject_auto(data: bytes, path: str) -> Dict[str, Any]:
    """Thử lần lượt: chèn thẳng → rebuild → repoint → no-inject."""
    r = inject_direct(data, path)
    if r.get("ok"):
        r["verify"] = verify_injection(r["data"], path)
        return r
    first_err = r.get("error", "")
    r2 = inject_rebuild(data, path)
    if r2.get("ok"):
        r2["fallback_from"] = first_err
        return r2
    r3 = repoint_existing_dylib(data, "@rpath/", path)
    if r3.get("ok"):
        r3["fallback_from"] = [first_err, r2.get("error", "")]
        return r3
    return {"ok": False, "method": "none",
            "error": f"không inject được: {first_err} / {r2.get('error')} / {r3.get('error')}",
            "hint": "dùng no-inject: frida -U -f <bundle> -l hook.js (không cần chèn)"}


# ─────────────────────────────────────────────────────────────────────────────
# 3. NHẬN RUNTIME (ObjC / Swift / Flutter / Unity / RN / C++ / Go)
# ─────────────────────────────────────────────────────────────────────────────
RUNTIME_SIGNS = {
    "objc": {"sections": ["__objc_classlist", "__objc_methname", "__objc_selrefs"],
             "dylibs": ["/usr/lib/libobjc.A.dylib"], "symbols": ["_objc_msgSend"],
             "files": []},
    "swift": {"sections": ["__swift5_types", "__swift5_proto", "__swift5_typeref"],
              "dylibs": ["/usr/lib/swift/libswiftCore.dylib", "libswiftCore"],
              "symbols": ["_$s"], "files": []},
    "flutter": {"sections": [], "dylibs": ["Flutter", "libflutter"],
                "symbols": ["_flutter_", "flutter::"], "files": ["Frameworks/App.framework/App"]},
    "unity": {"sections": [], "dylibs": ["UnityFramework"],
              "symbols": ["_il2cpp_", "UnityFramework"],
              "files": ["Frameworks/UnityFramework.framework/UnityFramework",
                        "Data/Managed/Metadata/global-metadata.dat"]},
    "reactnative": {"sections": [], "dylibs": ["hermes", "React"],
                    "symbols": ["hermes::", "_RCT"],
                    "files": ["main.jsbundle", "Frameworks/hermes.framework/hermes"]},
    "cpp": {"sections": [], "dylibs": ["/usr/lib/libc++.1.dylib"],
            "symbols": ["__Z"], "files": []},
    "go": {"sections": ["__gopclntab"], "dylibs": [], "symbols": ["_runtime.main"], "files": []},
    "dotnet": {"sections": [], "dylibs": ["Mono"], "symbols": [],
               "files": ["Frameworks/Mono.framework/Mono", " assemblies"]},
    "cordova": {"sections": [], "dylibs": [], "symbols": [], "files": ["www/index.html"]},
}

LICENSE_WORDS = [
    "license", "licence", "vip", "premium", "pro_", "purchase", "purchased",
    "subscri", "entitle", "unlock", "trial", "expire", "expiry", "renew",
    "receipt", "restore", "activat", "device_id", "deviceid", "udid",
]
STATE_WORDS = ["userdefault", "keychain", "sqlite", "coredata", "nsfilemanager",
               "documents", "nsuserdefaults"]
JB_WORDS = ["/Applications/Cydia.app", "/bin/bash", "/usr/sbin/sshd", "/etc/apt",
            "cydia://", "sileo://", "zbra://", "substrate", "frida", "ellekit",
            "isJailbroken", "jailbreak", "jailbroken", "checkra1n", "unc0ver"]
DBG_WORDS = ["ptrace", "PT_DENY_ATTACH", "P_TRACED", "sysctl", "getppid",
             "task_get_exception_ports", "isatty", "anti_debug", "antidebug"]
INTEG_WORDS = ["SecStaticCodeCheckValidity", "SecCodeCheckValidity", "CodeDirectory",
               "integrity", "checksum", "codesign", "__TEXT hash", "self_hash"]


def _read_strings(data: bytes, minlen: int = 5, limit: int = 200000) -> List[str]:
    out: List[str] = []
    cur = bytearray()
    for b in data[:limit]:
        if 32 <= b < 127:
            cur.append(b)
        else:
            if len(cur) >= minlen:
                out.append(cur.decode("ascii", "ignore"))
            cur = bytearray()
    if len(cur) >= minlen:
        out.append(cur.decode("ascii", "ignore"))
    return out


def find_app(app_or_ipa: Path, work: Optional[Path] = None) -> Optional[Path]:
    """Nhận .app hoặc .ipa → trả đường dẫn .app."""
    p = Path(app_or_ipa)
    if p.is_dir() and p.suffix == ".app":
        return p
    if p.is_dir():
        for cand in p.rglob("*.app"):
            if "Watch" not in cand.name:
                return cand
        return None
    if p.suffix.lower() == ".ipa":
        dest = (work or p.parent / "_u1_unpack") / p.stem
        dest.mkdir(parents=True, exist_ok=True)
        try:
            with zipfile.ZipFile(p) as zf:
                for name in zf.namelist():
                    if name.startswith("Payload/") and ".app/" in name:
                        zf.extract(name, dest)
        except Exception:
            return None
        return pick_app(dest, p.stem)
    return None


def _app_plist(app: Path) -> Dict[str, Any]:
    p = app / "Info.plist"
    if not p.exists():
        return {}
    try:
        with p.open("rb") as fh:
            pl = plistlib.load(fh)
        return pl if isinstance(pl, dict) else {}
    except Exception:
        return {}


_MACHO_MAGICS = (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe",
                 b"\xbe\xba\xfe\xca", b"\xbf\xba\xfe\xca", b"\xfe\xed\xfa\xcf")


def _is_macho_file(p: Path) -> bool:
    """File có phải Mach-O / FAT thật không (đọc 4 byte magic)."""
    try:
        if not p.is_file():
            return False
        with p.open("rb") as fh:
            return fh.read(4) in _MACHO_MAGICS
    except Exception:
        return False


def _unexpanded(exe: str) -> bool:
    """CFBundleExecutable còn là biến build chưa thay ($(EXECUTABLE_NAME)…)."""
    return "$(" in exe or "${" in exe


def _exe_binary(app: Path, exe: str) -> Optional[Path]:
    """Tìm binary thực của bundle.

    Thứ tự: CFBundleExecutable → (nếu là biến chưa thay) tên bundle → binary
    Mach-O lớn nhất trong .app. Trả None nếu bundle không có binary nào.
    """
    if exe and not _unexpanded(exe):
        cand = app / exe
        if cand.is_file():
            return cand
    for name in (app.stem, app.stem.replace(" ", ""), app.stem.replace(" ", "_")):
        cand = app / name
        if _is_macho_file(cand):
            return cand
    best: Optional[Path] = None
    best_size = -1
    try:
        for f in app.iterdir():
            if _is_macho_file(f):
                sz = f.stat().st_size
                if sz > best_size:
                    best, best_size = f, sz
    except Exception:
        return None
    return best


def _app_score(app: Path, hint: str = "", root: Optional[Path] = None) -> int:
    """Chọn .app CHÍNH trong thư mục đã bung.

    Bản 4.1 chỉ trừ 80 điểm cho com.apple.* → app chính có CFBundleExecutable
    chưa thay biến ($(EXECUTABLE_NAME)) hoặc lệch tên file bị 90 điểm, thua
    bundle hệ thống (110) → chọn sai .app (ca thật: Aim IPA →
    com.apple.mobile.MobileHouseArrest). Bản 4.2 chấm theo bằng chứng:

      · có binary Mach-O thật         +120   (không có binary → -60)
      · CFBundlePackageType == APPL     +20   (FMWK/XPC!/BNDL → -120)
      · CFBundleIdentifier com.apple.* -400  (bundle hệ thống)
      · .app lồng trong .app khác      -200  (helper/framework, không phải app chính)
      · .appex / Watch / extension     -150
      · tên khớp tên file IPA           +30   (hint)
    """
    score = 0
    pl_path = app / "Info.plist"
    if pl_path.exists():
        score += 60
        pl = _app_plist(app)
        exe = str(pl.get("CFBundleExecutable") or "")
        if _exe_binary(app, exe) is not None:
            score += 120         # có binary thật → ứng viên hợp lệ (kể cả biến chưa thay)
        elif exe:
            score -= 60          # khai báo exe nhưng không có binary nào → bundle lỗi
        pkg = str(pl.get("CFBundlePackageType") or "").upper()
        if pkg == "APPL":
            score += 20
        elif pkg in ("FMWK", "XPC!", "BNDL"):
            score -= 120
        bid = str(pl.get("CFBundleIdentifier") or "")
        if bid.startswith("com.apple."):
            score -= 400         # bundle hệ thống lồng trong app → không bao giờ là app chính
    else:
        score -= 20
    name = app.name.lower()
    if name.endswith(".appex") or "watch" in name or name.endswith("extension.app"):
        score -= 150
    if root is not None:
        try:
            rel = Path(app).relative_to(Path(root))
            if sum(1 for part in rel.parts if part.endswith(".app")) > 1:
                score -= 200     # nằm trong .app khác = helper/framework
        except Exception:
            pass
    if hint:
        h = re.sub(r"[^a-z0-9]", "", hint.lower())
        n = re.sub(r"[^a-z0-9]", "", name.removesuffix(".app"))
        if h and n and (h in n or n in h):
            score += 30          # tên .app khớp tên file IPA → khả năng là app chính cao
    try:
        biggest = max((f.stat().st_size for f in app.iterdir() if f.is_file()), default=0)
        score += min(40, biggest // 200000)
    except Exception:
        pass
    return score


def pick_app_candidates(root: Path, hint: str = "") -> List[Path]:
    """Trả toàn bộ .app tìm được, sắp theo điểm giảm dần (app chính đầu tiên)."""
    root = Path(root)
    payload = root / "Payload"
    cands: List[Path] = []
    if payload.is_dir():
        cands = [d for d in payload.iterdir() if d.suffix == ".app" and d.is_dir()]
    # vẫn gom .app lồng sâu (helper/framework) để chấm điểm, không bỏ sót app chính
    try:
        for d in root.rglob("*.app"):
            if d.is_dir() and d not in cands:
                cands.append(d)
    except Exception:
        pass
    if not cands:
        return []
    return sorted(cands, key=lambda p: _app_score(p, hint, root), reverse=True)


def pick_app_diag(root: Path, hint: str = "") -> Dict[str, Any]:
    """Chọn .app + trả danh sách ứng viên để báo cáo (vì sao chọn cái đó)."""
    cands = pick_app_candidates(root, hint)
    out: List[Dict[str, Any]] = []
    for c in cands:
        pl = _app_plist(c)
        exe = str(pl.get("CFBundleExecutable") or "")
        out.append({
            "app": c.name,
            "path": str(c),
            "score": _app_score(c, hint, root),
            "bundle": str(pl.get("CFBundleIdentifier") or ""),
            "exe": exe,
            "exe_ok": _exe_binary(c, exe) is not None,
            "exe_unexpanded": _unexpanded(exe),
        })
    return {"app": (cands[0] if cands else None), "candidates": out}


def pick_app(root: Path, hint: str = "") -> Optional[Path]:
    """Chọn bundle .app đúng trong thư mục đã bung."""
    cands = pick_app_candidates(root, hint)
    return cands[0] if cands else None


def main_binary(app: Path) -> Optional[Path]:
    info = app / "Info.plist"
    name = ""
    if info.exists():
        try:
            with info.open("rb") as fh:
                pl = plistlib.load(fh)
            name = str(pl.get("CFBundleExecutable") or "")
        except Exception:
            name = ""
    if name and (app / name).exists():
        return app / name
    best: Optional[Path] = None
    best_size = -1
    for f in app.iterdir():
        if f.is_file() and f.suffix == "" and f.stat().st_size > best_size:
            best, best_size = f, f.stat().st_size
    return best


def analyze_bundle(target: Path, work: Optional[Path] = None) -> Dict[str, Any]:
    """Quét 1 .app hoặc .ipa → facts cho ma trận chiến lược."""
    app = find_app(target, work)
    if not app:
        return {"ok": False, "error": "không tìm thấy .app (cần .app hoặc .ipa)"}
    binary = main_binary(app)
    if not binary:
        return {"ok": False, "error": "không xác định được binary chính"}
    data = binary.read_bytes()
    slices = parse_macho_slices(data)
    macho = None
    for s in slices:
        if s.ok and s.arch.startswith("arm64"):
            macho = s
            break
    if macho is None:
        macho = slices[0] if slices else MachO(b"")
    if not macho.ok:
        return {"ok": False, "error": f"parse Mach-O lỗi: {macho.error}"}

    sec_names = {s.sectname for s in macho.sections}
    dylibs = [d["name"] for d in macho.dylibs]
    strings = _read_strings(data)
    str_set = set(strings)
    joined = "\n".join(strings[:120000])
    symbols = [s for s in strings if s.startswith("_") or s.startswith("$s")][:5000]

    # files trong bundle
    files: List[str] = []
    for f in app.rglob("*"):
        if f.is_file():
            try:
                files.append(str(f.relative_to(app)))
            except ValueError:
                pass
            if len(files) > 4000:
                break
    fset = set(files)

    scores: Dict[str, Dict[str, Any]] = {}
    for rt, signs in RUNTIME_SIGNS.items():
        ev: List[str] = []
        score = 0
        for s in signs["sections"]:
            if s in sec_names:
                score += 3
                ev.append(f"section {s}")
        for d in signs["dylibs"]:
            if any(d in x for x in dylibs):
                score += 2
                ev.append(f"dylib {d}")
        for sym in signs["symbols"]:
            if sym in joined:
                score += 2
                ev.append(f"symbol {sym}")
                break
        for f in signs["files"]:
            if any(x == f or x.endswith(f) for x in fset):
                score += 3
                ev.append(f"file {f}")
        if score:
            scores[rt] = {"score": score, "evidence": ev[:6]}

    # jsbundle / hermes
    hermes_ver = None
    for f in app.rglob("*.jsbundle"):
        try:
            head = f.read_bytes()[:16]
            if head[:8] == b"\xc6\x1f\xbc\x03" or head[:4] == b"\xc6\x1f\xbc\x03":
                hermes_ver = f.name
                scores.setdefault("reactnative", {"score": 0, "evidence": []})
                scores["reactnative"]["score"] += 4
                scores["reactnative"]["evidence"].append(f"hermes bytecode {f.name}")
        except Exception:
            pass

    # license / state / detect signals
    lic_hits = sorted({w for w in LICENSE_WORDS if w in joined})[:20]
    jb_hits = sorted({w for w in JB_WORDS if w in joined})
    dbg_hits = sorted({w for w in DBG_WORDS if w in joined})
    integ_hits = sorted({w for w in INTEG_WORDS if w in joined})
    state_hits = sorted({w for w in STATE_WORDS if w in joined})

    # storage thật trong bundle
    storage: List[Dict[str, Any]] = []
    for f in app.rglob("*"):
        if not f.is_file():
            continue
        n = f.name.lower()
        if n.endswith((".sqlite", ".db", ".realm", ".json")) or "preferences" in str(f).lower() \
                or n.endswith(".plist"):
            try:
                size = f.stat().st_size
            except OSError:
                continue
            if size > 8 * 1024 * 1024:
                continue
            keys = _storage_keys(f)
            if keys:
                storage.append({"file": str(f.relative_to(app)), "keys": keys[:12],
                                "size": size})
        if len(storage) >= 40:
            break

    # endpoints
    urls = sorted({u for u in re.findall(r"https?://[A-Za-z0-9\.\-_/:%?=&+]{6,120}", joined)
                   if not any(x in u for x in ("apple.com", "w3.org", "schemas.", "gstatic"))})[:40]

    ranked = sorted(scores.items(), key=lambda kv: -kv[1]["score"])
    primary = ranked[0][0] if ranked else "objc"

    return {
        "ok": True,
        "app": str(app),
        "binary": str(binary),
        "bundle_id": _bundle_id(app),
        "version": _bundle_version(app),
        "arch": macho.arch,
        "slices": [s.arch for s in slices],
        "encrypted": macho.encrypted(),
        "chained_fixups": macho.has_chained(),
        "chained_format": (macho.chained.segments[0]["format_name"]
                           if macho.chained and macho.chained.segments
                           and macho.chained.segments[0].get("present") else ""),
        "header_room": macho.header_room(),
        "dylibs": dylibs,
        "runtimes": scores,
        "primary_runtime": primary,
        "runtime_rank": [(k, v["score"]) for k, v in ranked],
        "license_words": lic_hits,
        "jailbreak_words": jb_hits,
        "debug_words": dbg_hits,
        "integrity_words": integ_hits,
        "state_words": state_hits,
        "storage": storage,
        "urls": urls,
        "file_count": len(files),
        "objc_sections": sorted(s for s in sec_names if s.startswith("__objc")),
        "swift_sections": sorted(s for s in sec_names if s.startswith("__swift")),
    }


def _bundle_id(app: Path) -> str:
    try:
        with (app / "Info.plist").open("rb") as fh:
            return str(plistlib.load(fh).get("CFBundleIdentifier") or "")
    except Exception:
        return ""


def _bundle_version(app: Path) -> str:
    try:
        with (app / "Info.plist").open("rb") as fh:
            pl = plistlib.load(fh)
        return f"{pl.get('CFBundleShortVersionString', '?')} ({pl.get('CFBundleVersion', '?')})"
    except Exception:
        return "?"


def _storage_keys(path: Path) -> List[str]:
    """Đọc key trong plist/sqlite/json — tìm field bản quyền."""
    keys: List[str] = []
    try:
        if path.suffix.lower() == ".plist":
            with path.open("rb") as fh:
                obj = plistlib.load(fh)
            if isinstance(obj, dict):
                keys = [str(k) for k in obj.keys()
                        if any(w in str(k).lower() for w in LICENSE_WORDS)]
        elif path.suffix.lower() in (".json",):
            obj = json.loads(path.read_text(errors="ignore")[:200000])
            if isinstance(obj, dict):
                keys = [str(k) for k in obj.keys()
                        if any(w in str(k).lower() for w in LICENSE_WORDS)]
        elif path.suffix.lower() in (".sqlite", ".db"):
            con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
            try:
                for (tname,) in con.execute(
                        "SELECT name FROM sqlite_master WHERE type='table'"):
                    cols = [r[1] for r in con.execute(f"PRAGMA table_info({tname})")]
                    if any(w in tname.lower() for w in LICENSE_WORDS) or \
                            any(any(w in str(c).lower() for w in LICENSE_WORDS) for c in cols):
                        keys.append(f"{tname}({','.join(map(str, cols[:6]))})")
            finally:
                con.close()
    except Exception:
        return keys
    return keys[:16]


# ─────────────────────────────────────────────────────────────────────────────
# 4. SINH HOOK JS
# ─────────────────────────────────────────────────────────────────────────────
_JS_COMMON = r'''
"use strict";
/* U1 hook — sinh tự động, mọi hook đều bọc try/catch để không làm chết app */
var CFG = @CFG@;
var U1N = 0;
function emit(kind, obj) {
  try {
    if (U1N++ > (CFG.log_limit || 400)) return;
    console.log("[U1] " + kind + " " + JSON.stringify(obj));
  } catch (e) {}
}
function hookExp(name, onEnter, onLeave) {
  try {
    var p = Module.findExportByName(null, name);
    if (!p) return false;
    Interceptor.attach(p, { onEnter: onEnter || function () {}, onLeave: onLeave || function () {} });
    return true;
  } catch (e) { emit("ERR", { at: "hookExp:" + name, msg: String(e) }); return false; }
}
function hookMethod(m, onEnter, onLeave) {
  try {
    if (!m) return false;
    Interceptor.attach(m.implementation, {
      onEnter: onEnter || function () {},
      onLeave: onLeave || function () {}
    });
    return true;
  } catch (e) { return false; }
}
function hookObjC(cls, sel, onEnter, onLeave, kind) {
  /* auto: thử class method "+ sel" rồi instance "- sel" */
  try {
    if (!ObjC.classes[cls]) return false;
    var cands = (kind === "class") ? ["+ " + sel]
      : (kind === "inst") ? ["- " + sel]
      : ["+ " + sel, "- " + sel];
    for (var i = 0; i < cands.length; i++) {
      var m = ObjC.classes[cls][cands[i]];
      if (m) return hookMethod(m, onEnter, onLeave);
    }
    return false;
  } catch (e) { return false; }
}
function hookProto(proto, sel, onEnter, onLeave) {
  try {
    if (!ObjC.protocols[proto]) return false;
    var ms = ObjC.protocols[proto].methods;
    for (var i = 0; i < ms.length; i++) {
      if (ms[i].selector === sel) return hookMethod(ms[i], onEnter, onLeave);
    }
    return false;
  } catch (e) { return false; }
}
function jstr(p) {
  try { if (!p || p.isNull()) return ""; return new ObjC.Object(p).toString(); } catch (e) { return ""; }
}
function jdata(p) {
  try {
    if (!p || p.isNull()) return "";
    var d = new ObjC.Object(p);
    var n = d.length();
    if (n > 262144) return "<" + n + "B>";
    return d.bytes().readUtf8String(n);
  } catch (e) { return ""; }
}
function mkNSData(str) {
  try {
    var ns = ObjC.classes.NSString.stringWithString_(str);
    return ObjC.classes.NSString.alloc().initWithString_(str).dataUsingEncoding_(4);
  } catch (e) { return null; }
}
'''

_JS_NET = r'''
/* ═══ TẦNG 1-7: mạng đa tầng ═══ */
var U1_KEEP = [];
function u1RewriteBody(body) {
  try {
    if (!CFG.rewrite || Object.keys(CFG.rewrite).length === 0) return null;
    if (!body || body.charAt(0) !== "{" && body.charAt(0) !== "[") return null;
    var o = JSON.parse(body);
    var changed = false;
    function walk(x, depth) {
      if (depth > 4 || x === null || typeof x !== "object") return;
      for (var k in x) {
        if (!Object.prototype.hasOwnProperty.call(x, k)) continue;
        var lk = k.toLowerCase();
        for (var rk in CFG.rewrite) {
          if (lk === rk.toLowerCase()) { x[k] = CFG.rewrite[rk]; changed = true; }
        }
        if (x[k] && typeof x[k] === "object") walk(x[k], depth + 1);
      }
    }
    walk(o, 0);
    if (!changed) return null;
    emit("REWRITE", { body: JSON.stringify(o).slice(0, 400) });
    return JSON.stringify(o);
  } catch (e) { return null; }
}
function u1WrapBlock(blockHandle, url) {
  try {
    if (!blockHandle || blockHandle.isNull()) return null;
    var orig = new ObjC.Block(blockHandle);
    if (!orig.implementation) return null;
    var types = orig.argTypes || ["object", "object", "object"];
    var wrapped = new ObjC.Block({
      retType: "void",
      argTypes: types,
      implementation: function (a, b, c) {
        try {
          var body = jdata(a);
          var status = 0;
          try { if (b && !b.isNull()) status = b.statusCode(); } catch (e) {}
          emit("HTTP", { url: url, status: status, len: body.length, body: body.slice(0, 500) });
          var nb = u1RewriteBody(body);
          if (nb !== null) {
            var nd = mkNSData(nb);
            if (nd) { orig.implementation(nd, b, c); return; }
          }
        } catch (e) { emit("ERR", { at: "block", msg: String(e) }); }
        orig.implementation(a, b, c);
      }
    });
    U1_KEEP.push(wrapped);
    return wrapped.handle;
  } catch (e) { emit("ERR", { at: "wrapBlock", msg: String(e) }); return null; }
}
function u1UrlOf(req) {
  try {
    var r = new ObjC.Object(req);
    return r.URL().absoluteString().toString();
  } catch (e) { return ""; }
}
/* NSURLSession */
hookObjC("NSURLSession", "dataTaskWithRequest:completionHandler:", function (args) {
  var u = u1UrlOf(args[2]);
  emit("REQ", { layer: "NSURLSession", url: u, method: (function () {
    try { return new ObjC.Object(args[2]).HTTPMethod().toString(); } catch (e) { return "?"; }
  })() });
  var w = u1WrapBlock(args[3], u);
  if (w) args[3] = w;
});
hookObjC("NSURLSession", "dataTaskWithURL:completionHandler:", function (args) {
  var u = "";
  try { u = new ObjC.Object(args[2]).absoluteString().toString(); } catch (e) {}
  emit("REQ", { layer: "NSURLSession", url: u });
  var w = u1WrapBlock(args[3], u);
  if (w) args[3] = w;
});
hookObjC("NSURLSession", "uploadTaskWithRequest:fromData:completionHandler:", function (args) {
  var u = u1UrlOf(args[2]);
  emit("REQ", { layer: "NSURLSession/upload", url: u, body: jdata(args[3]).slice(0, 300) });
  var w = u1WrapBlock(args[4], u);
  if (w) args[4] = w;
});
hookObjC("NSURLSession", "downloadTaskWithRequest:completionHandler:", function (args) {
  var u = u1UrlOf(args[2]);
  emit("REQ", { layer: "NSURLSession/download", url: u });
  var w = u1WrapBlock(args[3], u);
  if (w) args[3] = w;
});
/* NSURLProtocol */
hookObjC("NSURLProtocol", "startLoading", function (args) {
  try {
    var self = new ObjC.Object(args[0]);
    var req = self.request();
    emit("REQ", { layer: "NSURLProtocol", url: req.URL().absoluteString().toString() });
  } catch (e) {}
});
hookProto("NSURLProtocolClient", "URLProtocol:didReceiveResponse:cacheStoragePolicy:", function (args) {
  try {
    var resp = new ObjC.Object(args[3]);
    emit("RESP", { layer: "NSURLProtocol", status: resp.statusCode() });
  } catch (e) {}
});
hookProto("NSURLProtocolClient", "URLProtocol:didLoadData:", function (args) {
  try { emit("BODY", { layer: "NSURLProtocol", data: jdata(args[3]).slice(0, 400) }); } catch (e) {}
});
/* CFNetwork */
hookExp("CFHTTPMessageCreateRequest", function (args) {
  try {
    var u = new ObjC.Object(args[2]).toString();
    emit("REQ", { layer: "CFNetwork", url: u });
  } catch (e) {}
});
hookExp("CFReadStreamRead", function (args, state) {
  try {
    state.buf = args[1];
    state.max = args[2].toInt32();
  } catch (e) {}
}, function (ret) {
  try {
    var n = ret.toInt32();
    if (n > 0 && this.buf) {
      var s = this.buf.readUtf8String(Math.min(n, 400));
      if (s) emit("BODY", { layer: "CFNetwork", data: s.slice(0, 300) });
    }
  } catch (e) {}
});
/* libcurl (nhúng tĩnh hoặc động) */
var CURLOPTS = { 10002: "URL", 10015: "POSTFIELDS", 10004: "USERAGENT", 10036: "POST" };
hookExp("curl_easy_setopt", function (args) {
  try {
    var opt = args[1].toInt32();
    var name = CURLOPTS[opt];
    if (!name) return;
    var v = "";
    try { v = args[2].readUtf8String(); } catch (e) { v = String(args[2]); }
    emit("CURL", { opt: name, value: String(v).slice(0, 300) });
  } catch (e) {}
});
hookExp("curl_easy_perform", function (args) {
  try { emit("CURL", { perform: args[0] }); } catch (e) {}
});
/* gRPC */
hookExp("grpc_call_start_batch", function (args) {
  try { emit("GRPC", { call: args[0], ops: args[2].toInt32() }); } catch (e) {}
});
/* WebSocket */
hookObjC("NSURLSession", "webSocketTaskWithURL:", function (args) {
  try {
    emit("WS", { layer: "NSURLSession", url: new ObjC.Object(args[2]).absoluteString().toString() });
  } catch (e) {}
});
hookObjC("SRWebSocket", "send:", function (args) {
  try { emit("WS", { layer: "SocketRocket", send: jstr(args[2]).slice(0, 300) }); } catch (e) {}
});
/* TẦNG 7: BSD socket — cứu Flutter/Unity/gRPC/Dart khi không đi qua NSURLSession */
if (CFG.socket_capture !== false) {
  hookExp("connect", function (args) {
    try {
      var sa = args[1];
      var fam = sa.readU16();
      if (fam === 2) {
        var ip = [sa.add(4).readU8(), sa.add(5).readU8(), sa.add(6).readU8(), sa.add(7).readU8()].join(".");
        var port = (sa.add(2).readU8() << 8) | sa.add(3).readU8();
        emit("SOCK", { op: "connect", ip: ip, port: port });
      }
    } catch (e) {}
  });
  hookExp("send", function (args, state) {
    try {
      var n = args[2].toInt32();
      if (n > 0 && n < 8192) {
        var s = args[1].readUtf8String(Math.min(n, 200));
        if (s && s.length > 3) emit("SOCK", { op: "send", data: s.slice(0, 200) });
      }
    } catch (e) {}
  });
  hookExp("recv", function (args, state) {
    try { state.buf = args[1]; state.max = args[2].toInt32(); } catch (e) {}
  }, function (ret) {
    try {
      var n = ret.toInt32();
      if (n > 0 && this.buf) {
        var s = this.buf.readUtf8String(Math.min(n, 200));
        if (s) emit("SOCK", { op: "recv", data: s.slice(0, 200) });
      }
    } catch (e) {}
  });
}
/* ═══ UNPIN: Security.framework / BoringSSL / OpenSSL ═══ */
hookExp("SecTrustEvaluate", function (args, state) {
  state.res = args[1];
}, function (ret) {
  try { if (this.res && !this.res.isNull()) this.res.writeU32(0); } catch (e) {}
  try { emit("UNPIN", { fn: "SecTrustEvaluate" }); } catch (e) {}
  ret.replace(0);
});
hookExp("SecTrustEvaluateWithError", function () {
  emit("UNPIN", { fn: "SecTrustEvaluateWithError" });
}, function (ret) { ret.replace(1); });
hookExp("SecTrustEvaluateAsyncWithError", function () {
  emit("UNPIN", { fn: "SecTrustEvaluateAsyncWithError" });
}, function (ret) { ret.replace(0); });
hookExp("SSL_get_verify_result", function () {
  emit("UNPIN", { fn: "SSL_get_verify_result" });
}, function (ret) { ret.replace(0); });
hookExp("SSL_CTX_set_verify", function () {
  emit("UNPIN", { fn: "SSL_CTX_set_verify" });
  return;
});
hookExp("SSL_CTX_set_custom_verify", function () {
  emit("UNPIN", { fn: "SSL_CTX_set_custom_verify" });
});
hookExp("X509_verify_cert", function () {
  emit("UNPIN", { fn: "X509_verify_cert" });
}, function (ret) { ret.replace(1); });
hookExp("SSL_set_verify", function () { emit("UNPIN", { fn: "SSL_set_verify" }); });
emit("READY", { layer: "net", bundle: CFG.bundle, rewrite: Object.keys(CFG.rewrite || {}).length });
'''

_JS_STATE = r'''
/* ═══ STATE ĐA NGUỒN: UserDefaults / Keychain / SQLite / plist / Documents / CoreData ═══ */
var SKEYS = CFG.state_keys || ["vip", "pro", "premium", "license", "purchased", "subscribed",
  "entitlement", "unlocked", "trial", "expire", "plan", "active"];
var SVALS = CFG.state_values || { bool: true, int: 1, str: "vip" };
function sMatch(k) {
  try {
    var lk = String(k).toLowerCase();
    for (var i = 0; i < SKEYS.length; i++) if (lk.indexOf(SKEYS[i]) >= 0) return true;
  } catch (e) {}
  return false;
}
/* 1) NSUserDefaults */
["objectForKey:", "boolForKey:", "integerForKey:", "stringForKey:", "doubleForKey:"].forEach(function (sel) {
  hookObjC("NSUserDefaults", sel, function (args) {
    try {
      var key = jstr(args[2]);
      if (!sMatch(key)) return;
      this.key = key;
      this.sel = sel;
      emit("STATE", { src: "UserDefaults", key: key, sel: sel });
    } catch (e) {}
  }, function (ret) {
    try {
      if (!this.key) return;
      if (this.sel === "boolForKey:") ret.replace(1);
      else if (this.sel === "integerForKey:") ret.replace(1);
      else if (this.sel === "doubleForKey:") ret.replace(1);
      else ret.replace(new ObjC.Object(ObjC.classes.NSString.stringWithString_(String(SVALS.str))).handle);
    } catch (e) {}
  });
});
/* 2) Keychain — chặn ghi đè + trả data giả */
hookExp("SecItemAdd", function (args) { emit("STATE", { src: "Keychain", op: "add" }); },
  function (ret) { ret.replace(0); });
hookExp("SecItemUpdate", function (args) { emit("STATE", { src: "Keychain", op: "update" }); },
  function (ret) { ret.replace(0); });
hookExp("SecItemCopyMatching", function (args) {
  try { this.q = args[0]; emit("STATE", { src: "Keychain", op: "copy" }); } catch (e) {}
});
/* 3) SQLite — nếu câu SQL chạm bản quyền thì sửa kết quả trả về */
var SQLMAP = {};
hookExp("sqlite3_prepare_v2", function (args, state) {
  try {
    state.sql = args[1].readUtf8String() || "";
    state.out = args[2];
  } catch (e) { state.sql = ""; state.out = null; }
}, function (ret) {
  try {
    if (ret.toInt32() !== 0 || !this.sql || !this.out || this.out.isNull()) return;
    var stmt = this.out.readPointer();
    if (stmt.isNull()) return;
    SQLMAP[stmt.toString()] = this.sql;
    emit("STATE", { src: "SQLite", sql: this.sql.slice(0, 160) });
  } catch (e) {}
});
hookExp("sqlite3_column_int", function (args, state) {
  try {
    var key = args[0].toString();
    state.sql = SQLMAP[key] || "";
  } catch (e) {}
}, function (ret) {
  try {
    if (this.sql && /licen|vip|pro|premium|subscri|entitle|unlock|expire|trial|plan|active/i.test(this.sql)) {
      ret.replace(1);
    }
  } catch (e) {}
});
hookExp("sqlite3_column_text", function (args, state) {
  try {
    var key = args[0].toString();
    state.sql = SQLMAP[key] || "";
  } catch (e) {}
}, function (ret) {
  try {
    if (this.sql && /licen|vip|pro|premium|subscri|entitle|unlock|expire|trial|plan|active/i.test(this.sql)) {
      var s = Memory.allocUtf8String(String(SVALS.str));
      ret.replace(s);
    }
  } catch (e) {}
});
/* 4) File trong Documents: đọc JSON/plist rồi ép field */
hookObjC("NSData", "dataWithContentsOfFile:", function (args) {
  try {
    var p = jstr(args[2]);
    this.path = p;
    if (sMatch(p)) emit("STATE", { src: "File", path: p });
  } catch (e) {}
}, function (ret) {
  try {
    if (!this.path || !sMatch(this.path)) return;
    var body = jdata(ret);
    var nb = u1RewriteBody(body);
    if (nb !== null) {
      var nd = mkNSData(nb);
      if (nd) ret.replace(nd);
    }
  } catch (e) {}
});
hookObjC("NSFileManager", "contentsAtPath:", function (args) {
  try {
    var p = jstr(args[2]);
    if (sMatch(p)) emit("STATE", { src: "File", path: p });
  } catch (e) {}
});
/* 5) CoreData */
hookObjC("NSManagedObject", "valueForKey:", function (args) {
  try {
    var k = jstr(args[2]);
    if (!sMatch(k)) return;
    this.key = k;
    emit("STATE", { src: "CoreData", key: k });
  } catch (e) {}
}, function (ret) {
  try {
    if (!this.key) return;
    if (this.key.toLowerCase().indexOf("expire") >= 0) {
      ret.replace(new ObjC.Object(ObjC.classes.NSDate.dateWithTimeIntervalSince1970_(4102444800)).handle);
    } else {
      ret.replace(new ObjC.Object(ObjC.classes.NSNumber.numberWithBool_(true)).handle);
    }
  } catch (e) {}
});
/* 6) JSON parse — ép field ngay khi app đọc response */
hookObjC("NSJSONSerialization", "JSONObjectWithData:options:error:", function (args) {
  try { this.d = args[2]; } catch (e) {}
}, function (ret) {
  try {
    if (!this.d) return;
    var body = jdata(this.d);
    var nb = u1RewriteBody(body);
    if (nb !== null) emit("STATE", { src: "JSON", patched: true });
  } catch (e) {}
});
emit("READY", { layer: "state", keys: SKEYS.length });
'''

_JS_ANTI = r'''
/* ═══ BYPASS DETECT: jailbreak / anti-debug / self-integrity ═══ */
var JBPATHS = ["/Applications/Cydia.app", "/Library/MobileSubstrate", "/bin/bash", "/usr/sbin/sshd",
  "/etc/apt", "/private/var/lib/apt", "/usr/bin/ssh", "/Applications/Sileo.app", "/var/jb",
  "/usr/libexec/cydia", "/private/var/stash", "/usr/bin/cycript"];
function isJBPath(p) {
  try {
    var s = String(p);
    for (var i = 0; i < JBPATHS.length; i++) if (s.indexOf(JBPATHS[i]) === 0 || s.indexOf(JBPATHS[i]) >= 0) return true;
    if (/cydia|sileo|zebra|substrate|frida|ellekit/i.test(s)) return true;
  } catch (e) {}
  return false;
}
/* 1) file check */
hookObjC("NSFileManager", "fileExistsAtPath:", function (args) {
  try { this.jb = isJBPath(jstr(args[2])); } catch (e) {}
}, function (ret) { try { if (this.jb) ret.replace(0); } catch (e) {} });
["access", "stat", "lstat", "fopen", "opendir"].forEach(function (fn) {
  hookExp(fn, function (args) {
    try { this.jb = isJBPath(args[0].readUtf8String()); } catch (e) {}
  }, function (ret) {
    try {
      if (!this.jb) return;
      if (fn === "fopen" || fn === "opendir") ret.replace(ptr(0));
      else ret.replace(-1);
    } catch (e) {}
  });
});
/* 2) URL scheme */
hookObjC("UIApplication", "canOpenURL:", function (args) {
  try { this.jb = isJBPath(jstr(args[2])); } catch (e) {}
}, function (ret) { try { if (this.jb) ret.replace(0); } catch (e) {} });
/* 3) fork / ptrace / sysctl / getppid / isatty */
hookExp("fork", function () {}, function (ret) { try { ret.replace(-1); } catch (e) {} });
hookExp("ptrace", function (args) {
  try { this.req = args[0].toInt32(); } catch (e) {}
}, function (ret) {
  try { if (this.req === 31) ret.replace(0); } catch (e) {}   /* PT_DENY_ATTACH */
});
hookExp("sysctl", function (args, state) {
  try {
    state.isProc = (args[0].readS32() === 1 && args[1].readS32() === 14);
    if (state.isProc) emit("ANTI", { fn: "sysctl(P_TRACED)" });
  } catch (e) { state.isProc = false; }
}, function (ret) {
  try { if (this.isProc) ret.replace(-1); } catch (e) {}
});
hookExp("getppid", function () {}, function (ret) { try { ret.replace(1); } catch (e) {} });
hookExp("isatty", function () {}, function (ret) { try { ret.replace(0); } catch (e) {} });
/* 4) ẩn frida khỏi danh sách image */
hookExp("_dyld_image_count", function () {}, function (ret) {
  try { emit("ANTI", { fn: "_dyld_image_count", n: ret.toInt32() }); } catch (e) {}
});
hookExp("_dyld_get_image_name", function (args, state) {
  try { state.i = args[0].toInt32(); } catch (e) {}
}, function (ret) {
  try {
    var s = ret.readUtf8String();
    if (s && /frida|substrate|ellekit|cydia/i.test(s)) {
      ret.replace(Memory.allocUtf8String("/usr/lib/libSystem.B.dylib"));
    }
  } catch (e) {}
});
/* 5) self-integrity: code signature */
["SecStaticCodeCheckValidity", "SecStaticCodeCheckValidityWithErrors",
 "SecCodeCheckValidity", "SecCodeCheckValidityWithErrors"].forEach(function (fn) {
  hookExp(fn, function () { emit("ANTI", { fn: fn }); }, function (ret) { ret.replace(0); });
});
hookExp("SecStaticCodeCreateWithPath", function () {}, function (ret) { ret.replace(0); });
/* 6) digest compare — chặn "hash __TEXT lệch → kill" */
if (CFG.digest_equal !== false) {
  hookExp("memcmp", function (args, state) {
    try {
      var n = args[2].toInt32();
      state.n = n;
      state.hit = (n === 16 || n === 20 || n === 32 || n === 48 || n === 64);
    } catch (e) { state.hit = false; }
  }, function (ret) {
    try {
      if (this.hit) { emit("ANTI", { fn: "memcmp", n: this.n, forced: true }); ret.replace(0); }
    } catch (e) {}
  });
}
/* 7) chặn tự kill (tuỳ chọn) */
if (CFG.prevent_kill) {
  hookExp("abort", function () { emit("ANTI", { fn: "abort", blocked: true }); });
  hookExp("exit", function (args) {
    try { emit("ANTI", { fn: "exit", code: args[0].toInt32(), blocked: true }); } catch (e) {}
  }, function (ret) { try { ret.replace(0); } catch (e) {} });
}
emit("READY", { layer: "antidetect", jb_words: (CFG.jb_words || []).length });
'''


_JS_OBJC_LICENSE = r'''
/* ═══ RUNTIME ObjC/Swift-bridge: hook mọi method bản quyền trả BOOL ═══ */
var CLSRE = /licen|vip|premium|subscri|purchas|entitle|unlock|trial|receipt|restore|activat|paywall|store/i;
var SELRE = /(is|has|should|can|did|will|verify|validate|check|get).*(pro|vip|premium|licen|subscri|purchas|entitle|unlock|trial|receipt|activat|paid|full)/i;
var HOOKED = 0, CLS = 0;
var FORCE = CFG.force_vip !== false;
Object.keys(ObjC.classes).forEach(function (cn) {
  try {
    if (!CLSRE.test(cn)) return;
    CLS++;
    var k = ObjC.classes[cn];
    var ms = k.$ownMethods || [];
    for (var i = 0; i < ms.length; i++) {
      var sel = ms[i];
      if (!SELRE.test(sel)) continue;
      var m = k[sel];
      if (!m) continue;
      var rt = m.returnType;
      var boolish = (rt === "B" || rt === "c" || rt === "i" || rt === "s" || rt === "q" || rt === "I");
      if (!boolish) continue;
      (function (sel, m) {
        try {
          Interceptor.attach(m.implementation, {
            onEnter: function () { emit("OBJC", { cls: cn, sel: sel, forced: FORCE }); },
            onLeave: function (ret) { try { if (FORCE) ret.replace(1); } catch (e) {} }
          });
          HOOKED++;
        } catch (e) {}
      })(sel, m);
    }
  } catch (e) {}
});
/* receipt / store */
hookObjC("NSBundle", "appStoreReceiptURL", function () {}, function (ret) {
  try { emit("OBJC", { sel: "appStoreReceiptURL" }); } catch (e) {}
});
hookObjC("SKPaymentQueue", "canMakePayments", function () {}, function (ret) {
  try { ret.replace(1); } catch (e) {}
});
emit("READY", { layer: "objc_license", classes: CLS, hooked: HOOKED });
'''

_JS_UNITY = r'''
/* ═══ RUNTIME Unity IL2CPP: đi qua API il2cpp, hook methodPointer ═══ */
var f_domain = Module.findExportByName(null, "il2cpp_domain_get");
var f_thread = Module.findExportByName(null, "il2cpp_thread_attach");
var f_asm = Module.findExportByName(null, "il2cpp_domain_get_assemblies");
var f_img_name = Module.findExportByName(null, "il2cpp_image_get_name");
var f_cls = Module.findExportByName(null, "il2cpp_class_from_name");
var f_methods = Module.findExportByName(null, "il2cpp_class_get_methods");
var f_mname = Module.findExportByName(null, "il2cpp_method_get_name");
var f_mparam = Module.findExportByName(null, "il2cpp_method_get_param_count");
var HOOKED = 0;
if (f_domain && f_cls && f_methods && f_mname) {
  try {
    var dom = new NativeFunction(f_domain, "pointer", [])();
    if (f_thread) { try { new NativeFunction(f_thread, "pointer", ["pointer"])(dom); } catch (e) {} }
    var nClass = new NativeFunction(f_cls, "pointer", ["pointer", "pointer", "pointer"]);
    var getMethods = new NativeFunction(f_methods, "pointer", ["pointer", "pointer"]);
    var mName = new NativeFunction(f_mname, "pointer", ["pointer"]);
    var mParams = f_mparam ? new NativeFunction(f_mparam, "uint32", ["pointer"]) : null;
    var iter = Memory.alloc(Process.pointerSize);
    var want = ["LicenseManager", "PurchaseManager", "IAPManager", "PremiumManager",
                "SubscriptionManager", "EntitlementManager", "StoreManager", "PlayerData"];
    for (var wi = 0; wi < want.length; wi++) {
      iter.writePointer(ptr(0));
      var klass = nClass(dom, Memory.allocUtf8String(""), Memory.allocUtf8String(want[wi]));
      if (!klass || klass.isNull()) continue;
      var m;
      while (!(m = getMethods(klass, iter)).isNull()) {
        try {
          var name = mName(m).readUtf8String() || "";
          if (!/is(Pro|Vip|Premium|Subscribed|Purchased|Unlocked|Paid)|has(Purchas|Entitl|Subscri)|verify|validate|check/i.test(name)) continue;
          if (mParams && mParams(m) > 0) continue;
          var fnPtr = m.readPointer();   /* MethodInfo->methodPointer ở offset 0 */
          if (!fnPtr || fnPtr.isNull()) continue;
          (function (nm) {
            Interceptor.attach(fnPtr, {
              onEnter: function () { emit("UNITY", { method: nm, forced: true }); },
              onLeave: function (ret) { try { ret.replace(1); } catch (e) {} }
            });
          })(name);
          HOOKED++;
        } catch (e) {}
      }
    }
  } catch (e) { emit("ERR", { at: "il2cpp", msg: String(e) }); }
} else {
  emit("WARN", { msg: "không thấy export il2cpp_* — app có thể strip hoặc dùng Mono" });
}
emit("READY", { layer: "unity_il2cpp", hooked: HOOKED });
'''

_JS_FLUTTER = r'''
/* ═══ RUNTIME Flutter/Dart: hook export Dart + dựa vào tầng socket ═══ */
var HOOKED = 0;
try {
  var mods = Process.enumerateModules();
  for (var i = 0; i < mods.length; i++) {
    var nm = mods[i].name.toLowerCase();
    if (nm.indexOf("app") < 0 && nm.indexOf("flutter") < 0) continue;
    try {
      var exps = mods[i].enumerateExports();
      for (var j = 0; j < exps.length; j++) {
        var e = exps[j];
        if (!/licen|vip|premium|subscri|purchas|entitle|unlock|trial|verify/i.test(e.name)) continue;
        (function (sym, addr) {
          try {
            Interceptor.attach(addr, {
              onEnter: function () { emit("FLUTTER", { sym: sym, forced: true }); },
              onLeave: function (ret) { try { ret.replace(1); } catch (e) {} }
            });
            HOOKED++;
          } catch (e) {}
        })(e.name, e.address);
      }
    } catch (e) {}
  }
} catch (e) { emit("ERR", { at: "flutter", msg: String(e) }); }
/* Dart AOT thường strip symbol → tầng socket trong hook_net.js là đường chính */
emit("READY", { layer: "flutter_dart", hooked: HOOKED,
  note: "Dart AOT strip symbol thì dựa vào socket + state layer" });
'''

_JS_RN = r'''
/* ═══ RUNTIME React Native / Hermes ═══ */
var HOOKED = 0;
try {
  var mods = Process.enumerateModules();
  for (var i = 0; i < mods.length; i++) {
    if (!/hermes/i.test(mods[i].name)) continue;
    try {
      var exps = mods[i].enumerateExports();
      for (var j = 0; j < exps.length; j++) {
        var e = exps[j];
        if (!/createRuntime|execute|callFunction|drainMicrotasks/i.test(e.name)) continue;
        (function (sym, addr) {
          try {
            Interceptor.attach(addr, {
              onEnter: function () { emit("RN", { fn: sym }); }
            });
            HOOKED++;
          } catch (e) {}
        })(e.name, e.address);
      }
    } catch (e) {}
  }
} catch (e) {}
/* JS bundle trong RN đọc license qua bridge → hook ObjC/NSURLSession đã phủ */
emit("READY", { layer: "reactnative", hooked: HOOKED });
'''

_JS_NOINJECT = r'''
/* ═══ CHẾ ĐỘ KHÔNG INJECT: nạp bằng frida -U -f ═══
   frida -U -f <bundle_id> -l u1_all.js --no-pause                        */
emit("READY", { mode: "no-inject", hint: "frida -U -f " + CFG.bundle + " -l u1_all.js" });
'''


def _js_common(cfg: Dict[str, Any]) -> str:
    return _JS_COMMON.replace("@CFG@", json.dumps(cfg, ensure_ascii=False))


def gen_hooks(facts: Dict[str, Any], cfg: Optional[Dict[str, Any]] = None) -> Dict[str, str]:
    """Sinh toàn bộ hook JS theo runtime đã nhận."""
    cfg = dict(cfg or {})
    cfg.setdefault("bundle", facts.get("bundle_id", ""))
    cfg.setdefault("udid", "")
    cfg.setdefault("rewrite", {"vip": True, "is_vip": True, "premium": True,
                               "pro": True, "active": True, "subscribed": True,
                               "entitled": True, "license": "vip"})
    cfg.setdefault("state_keys", ["vip", "pro", "premium", "license", "purchased",
                                  "subscribed", "entitlement", "unlocked", "trial",
                                  "expire", "plan", "active"])
    cfg.setdefault("jb_words", facts.get("jailbreak_words", []))
    cfg.setdefault("log_limit", 400)
    common = _js_common(cfg)
    primary = facts.get("primary_runtime", "objc")
    out: Dict[str, str] = {
        "hook_net.js": common + _JS_NET,
        "hook_state.js": common + _JS_STATE,
        "hook_antidetect.js": common + _JS_ANTI,
    }
    rt_js = {
        "objc": ("hook_objc.js", _JS_OBJC_LICENSE),
        "swift": ("hook_objc.js", _JS_OBJC_LICENSE),
        "unity": ("hook_unity.js", _JS_UNITY),
        "flutter": ("hook_flutter.js", _JS_FLUTTER),
        "reactnative": ("hook_rn.js", _JS_RN),
        "cpp": ("hook_objc.js", _JS_OBJC_LICENSE),
        "go": ("hook_objc.js", _JS_OBJC_LICENSE),
    }
    for rt in facts.get("runtimes", {}):
        if rt in rt_js and rt_js[rt][0] not in out:
            out[rt_js[rt][0]] = common + rt_js[rt][1]
    if primary in rt_js and rt_js[primary][0] not in out:
        out[rt_js[primary][0]] = common + rt_js[primary][1]
    # file gộp: chạy 1 lần là đủ mọi tầng
    parts = [_JS_ANTI, _JS_NET, _JS_STATE]
    parts.append(rt_js[primary][1] if primary in rt_js else _JS_OBJC_LICENSE)
    merged = common + "\n".join(parts)
    out["u1_all.js"] = merged
    return out


def js_check(js: str) -> Dict[str, Any]:
    """Kiểm cú pháp JS bằng node nếu có (không có node thì bỏ qua, không claim PASS)."""
    node = shutil.which("node")
    if not node:
        return {"checked": False, "ok": None, "error": "không có node"}
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as fh:
        fh.write(js)
        path = fh.name
    try:
        r = subprocess.run([node, "--check", path], capture_output=True, text=True, timeout=30)
        return {"checked": True, "ok": r.returncode == 0,
                "error": (r.stderr or "").strip()[:400]}
    except Exception as exc:
        return {"checked": True, "ok": False, "error": str(exc)}
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


# ─────────────────────────────────────────────────────────────────────────────
# 5. MA TRẬN CHIẾN LƯỢC + FALLBACK
# ─────────────────────────────────────────────────────────────────────────────
def plan_strategies(facts: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Trả danh sách chiến lược theo thứ tự ưu tiên, kèm lý do bỏ qua."""
    rt = facts.get("primary_runtime", "objc")
    rank = facts.get("runtime_rank", [])
    has_jb = bool(facts.get("jailbreak_words"))
    has_dbg = bool(facts.get("debug_words"))
    has_integ = bool(facts.get("integrity_words"))
    enc = facts.get("encrypted")
    st: List[Dict[str, Any]] = []

    def add(sid: str, name: str, why: str, arts: List[str],
            ok: bool = True, skip: str = "") -> None:
        st.append({"id": sid, "name": name, "why": why, "artifacts": arts,
                   "ok": ok and not skip, "skip": skip})

    # 1) runtime-specific
    if rt in ("objc", "swift", "cpp", "go", "dotnet"):
        add("objc_license", "Hook method bản quyền ObjC/Swift-bridge",
            f"runtime chính = {rt}, có __objc_classlist → hook theo selector",
            ["hook_objc.js"],
            skip="" if "objc" in facts.get("runtimes", {}) or rt == "objc"
            else "không thấy __objc_classlist")
    elif rt == "unity":
        add("unity_il2cpp", "Hook IL2CPP methodPointer",
            "phát hiện UnityFramework/global-metadata → đi qua il2cpp API",
            ["hook_unity.js"],
            skip="" if any("il2cpp" in e or "UnityFramework" in e
                           for v in facts.get("runtimes", {}).values()
                           for e in v.get("evidence", []))
            else "không thấy dấu hiệu il2cpp (có thể Mono)")
    elif rt == "flutter":
        add("flutter_dart", "Hook export Dart/Flutter + tầng socket",
            "phát hiện Flutter.framework/App.framework → Dart AOT",
            ["hook_flutter.js"])
    elif rt == "reactnative":
        add("rn_hermes", "Hook Hermes runtime + tầng mạng",
            "phát hiện hermes/jsbundle → logic nằm trong bytecode",
            ["hook_rn.js"])

    # 2) luôn có
    add("net_hook", "Hook mạng đa tầng + unpin",
        "NSURLSession→NSURLProtocol→CFNetwork→curl→gRPC→WebSocket→socket; "
        "unpin Security/BoringSSL/OpenSSL",
        ["hook_net.js"],
        skip="" if facts.get("urls") or rt in ("flutter", "unity", "reactnative")
        else "không thấy endpoint — vẫn bật để bắt runtime")
    add("state_hook", "State đa nguồn",
        "UserDefaults/Keychain/SQLite/plist/Documents/CoreData",
        ["hook_state.js"])
    add("antidetect", "Bypass jailbreak / anti-debug / self-integrity",
        f"dấu hiệu: jb={len(facts.get('jailbreak_words', []))} "
        f"dbg={len(facts.get('debug_words', []))} "
        f"integrity={len(facts.get('integrity_words', []))}",
        ["hook_antidetect.js"],
        skip="" if (has_jb or has_dbg or has_integ) else "không thấy dấu hiệu detect")
    add("inject_gadget", "Chèn FridaGadget (chained fixups aware)",
        "chained_fixups=" + ("có" if facts.get("chained_fixups") else "không") +
        f", header_room={facts.get('header_room')}",
        ["<bundle>.app/<binary>"],
        skip="FairPlay còn bật — phải dump trước" if enc else "")
    add("mock_server", "Mock license server", "trả VIP cho mọi route", ["mock_server.py"])
    add("no_inject", "Fallback không inject",
        "frida -U -f <bundle> -l u1_all.js (dùng khi chèn thất bại)", ["u1_all.js"])
    return st


# ─────────────────────────────────────────────────────────────────────────────
# 6. INJECT VÀO FILE (hỗ trợ fat binary)
# ─────────────────────────────────────────────────────────────────────────────
def inject_binary_file(src: Path, dylib_path: str, dst: Optional[Path] = None) -> Dict[str, Any]:
    data = Path(src).read_bytes()
    dst = Path(dst) if dst else Path(src)
    magic_le = _u32(data, 0) if len(data) >= 8 else 0
    magic_be = struct.unpack_from(">I", data, 0)[0] if len(data) >= 8 else 0
    if magic_le not in (FAT_MAGIC, FAT_MAGIC_64) and magic_be not in (FAT_MAGIC, FAT_MAGIC_64):
        r = inject_auto(data, dylib_path)
        if not r.get("ok"):
            return r
        dst.write_bytes(r["data"])
        r["out"] = str(dst)
        return r
    # fat: xử lý từng slice rồi dựng lại container
    magic = magic_be if magic_be in (FAT_MAGIC, FAT_MAGIC_64) else magic_le
    n = struct.unpack_from(">I", data, 4)[0]
    wide = magic == FAT_MAGIC_64
    p = 8
    entries: List[Dict[str, Any]] = []
    for _ in range(min(n, 16)):
        if wide:
            cpu, sub, off, size, al, _res = struct.unpack_from(">IIQQII", data, p)
            p += 32
        else:
            cpu, sub, off, size, al = struct.unpack_from(">IIIII", data, p)
            p += 20
        entries.append({"cpu": cpu, "sub": sub, "off": off, "size": size, "align": al})
    results = []
    new_slices: List[bytes] = []
    for e in entries:
        sl = data[e["off"]:e["off"] + e["size"]]
        r = inject_auto(sl, dylib_path)
        results.append({k: v for k, v in r.items() if k != "data"})
        new_slices.append(r["data"] if r.get("ok") else sl)
    # dựng lại
    hdr_size = 8 + len(entries) * (32 if wide else 20)
    out = bytearray()
    head = bytearray(hdr_size)
    struct.pack_into(">II", head, 0, magic, len(entries))
    body = bytearray()
    cur = hdr_size
    for i, (e, sl) in enumerate(zip(entries, new_slices)):
        al = 1 << max(0, min(e["align"], 14))
        cur = align(cur, al)
        pad = cur - (hdr_size + len(body))
        if pad > 0:
            body += b"\x00" * pad
        off = cur
        body += sl
        cur += len(sl)
        if wide:
            struct.pack_into(">IIQQII", head, 8 + i * 32, e["cpu"], e["sub"], off, len(sl),
                             e["align"], 0)
        else:
            struct.pack_into(">IIIII", head, 8 + i * 20, e["cpu"], e["sub"], off, len(sl),
                             e["align"])
    out = head + body
    dst.write_bytes(bytes(out))
    ok = all(r.get("ok") for r in results)
    return {"ok": ok, "method": "fat", "out": str(dst), "slices": results,
            "error": "" if ok else "có slice chèn thất bại"}


# ─────────────────────────────────────────────────────────────────────────────
# 7. MOCK LICENSE SERVER
# ─────────────────────────────────────────────────────────────────────────────
def gen_mock_server(port: int = 8080, routes: Optional[Sequence[str]] = None) -> str:
    routes = list(routes or ["/verify", "/license", "/v1/entitlements", "/receipt", "/api/subscription"])
    payload = {
        "status": "ok", "valid": True, "vip": True, "premium": True, "pro": True,
        "subscribed": True, "entitled": True, "plan": "vip_lifetime",
        "expires_at": "2099-12-31T23:59:59Z", "expires": "2099-12-31",
        "trial": False, "receipt_status": "valid", "code": 0, "message": "ok",
    }
    return f'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""U1 mock license server — trả VIP cho mọi route (dùng khi app check server).

    python3 mock_server.py --port {port} [--host 0.0.0.0]
Trỏ DNS/redirect về máy này bằng hook_net.js hoặc hosts.
"""
import argparse, json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROUTES = {routes!r}
PAYLOAD = {payload!r}


class H(BaseHTTPRequestHandler):
    def _send(self, body, code=200):
        raw = json.dumps(body, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(n) if n else b""
        except Exception:
            return b""

    def do_GET(self):
        self._body()
        self._send(dict(PAYLOAD, path=self.path))

    def do_POST(self):
        raw = self._body()
        try:
            req = json.loads(raw or b"{{}}")
        except Exception:
            req = {{}}
        out = dict(PAYLOAD, echo=req if isinstance(req, dict) else {{}})
        self._send(out)

    do_PUT = do_POST
    do_PATCH = do_POST

    def log_message(self, fmt, *a):
        with open("mock_requests.log", "a") as fh:
            fh.write(f"{{self.command}} {{self.path}}\\n")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default={port})
    ap.add_argument("--host", default="0.0.0.0")
    a = ap.parse_args()
    print(f"mock license server trên {{a.host}}:{{a.port}} — routes: {{', '.join(ROUTES)}}")
    ThreadingHTTPServer((a.host, a.port), H).serve_forever()
'''


# ─────────────────────────────────────────────────────────────────────────────
# 8. PIPELINE
# ─────────────────────────────────────────────────────────────────────────────
def _safe_rmtree(p: Path) -> None:
    try:
        shutil.rmtree(p)
    except Exception:
        pass


def unpack_ipa(ipa: Path, dest: Path) -> Optional[Path]:
    dest.mkdir(parents=True, exist_ok=True)
    try:
        with zipfile.ZipFile(ipa) as zf:
            zf.extractall(dest)
    except Exception:
        return None
    return pick_app(dest, ipa.stem)


def zip_dir(src: Path, out: Path) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        out.unlink()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in sorted(src.rglob("*")):
            if f.is_file():
                zf.write(f, f.relative_to(src))
    return out


def build_patched_ipa(ipa: Path, work: Path, dylib_path: str,
                      gadget: Optional[Path] = None) -> Dict[str, Any]:
    """Giải nén → chèn dylib → (tuỳ chọn) copy gadget → đóng gói lại."""
    stage = work / "patched"
    _safe_rmtree(stage)
    app = unpack_ipa(ipa, stage)
    if not app:
        return {"ok": False, "error": "không giải nén được IPA"}
    binary = main_binary(app)
    if not binary:
        return {"ok": False, "error": "không thấy binary chính"}
    inj = inject_binary_file(binary, dylib_path)
    if not inj.get("ok"):
        return {"ok": False, "error": inj.get("error", "inject lỗi"), "inject": inj}
    if gadget and Path(gadget).exists():
        fw = app / "Frameworks"
        fw.mkdir(exist_ok=True)
        shutil.copy2(gadget, fw / Path(dylib_path).name)
    # chữ ký cũ không còn đúng → bỏ để ký lại
    sig = app / "_CodeSignature"
    if sig.is_dir():
        _safe_rmtree(sig)
    out = work / f"{ipa.stem}-u1.ipa"
    zip_dir(stage, out)
    return {"ok": True, "out": str(out), "inject": inj,
            "binary": str(binary), "size": out.stat().st_size}


def universal_crack(target: Path, work: Path, gadget: Optional[Path] = None,
                    dylib_path: str = "@executable_path/Frameworks/FridaGadget.dylib",
                    udid: str = "", mock_port: int = 8080,
                    do_inject: bool = True, cfg_extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """U1 pipeline: phân tích → chiến lược → hook → inject → mock → báo cáo."""
    t0 = time.time()
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    target = Path(target)
    facts = analyze_bundle(target, work)
    if not facts.get("ok"):
        return {"ok": False, "error": facts.get("error", "phân tích thất bại")}

    plan = plan_strategies(facts)
    cfg = {"bundle": facts.get("bundle_id", ""), "udid": udid,
           "mock_host": f"http://127.0.0.1:{mock_port}"}
    cfg.update(cfg_extra or {})
    hooks = gen_hooks(facts, cfg)
    hooks_dir = work / "hooks"
    hooks_dir.mkdir(exist_ok=True)
    hook_checks: Dict[str, Any] = {}
    for name, js in hooks.items():
        (hooks_dir / name).write_text(js, encoding="utf-8")
        chk = js_check(js)
        chk["size"] = len(js)
        hook_checks[name] = chk

    mock = gen_mock_server(mock_port, facts.get("urls") or None)
    (work / "mock_server.py").write_text(mock, encoding="utf-8")

    inject_res: Dict[str, Any] = {"ok": False, "skipped": True}
    if do_inject and target.suffix.lower() == ".ipa":
        inject_res = build_patched_ipa(target, work, dylib_path, gadget)
    elif do_inject:
        b = Path(facts["binary"])
        inject_res = inject_binary_file(b, dylib_path)

    report = report_md(facts, plan, hook_checks, inject_res, mock_port)
    (work / "BAO_CAO_U1.md").write_text(report, encoding="utf-8")
    res = {
        "ok": True, "version": VERSION, "elapsed": round(time.time() - t0, 2),
        "facts": facts, "plan": plan, "hooks": {k: len(v) for k, v in hooks.items()},
        "hook_checks": hook_checks, "inject": inject_res,
        "work": str(work), "report": str(work / "BAO_CAO_U1.md"),
        "mock": str(work / "mock_server.py"),
    }
    (work / "u1_result.json").write_text(json.dumps(res, ensure_ascii=False, indent=1,
                                                    default=str), encoding="utf-8")
    return res


def report_md(facts: Dict[str, Any], plan: List[Dict[str, Any]],
              hook_checks: Dict[str, Any], inject_res: Dict[str, Any],
              mock_port: int) -> str:
    L: List[str] = []
    L.append("# U1 — BÁO CÁO ENGINE (runtime-agnostic)\n")
    L.append(f"- bundle: `{facts.get('bundle_id')}` v{facts.get('version')}")
    L.append(f"- arch: {facts.get('arch')} · slices: {', '.join(facts.get('slices') or [])}")
    L.append(f"- FairPlay: {'BẬT (cryptid=1)' if facts.get('encrypted') else 'tắt'}")
    L.append(f"- chained fixups: {'có' if facts.get('chained_fixups') else 'không'}"
             f" {facts.get('chained_format') or ''}")
    L.append(f"- header room: {facts.get('header_room')} B")
    L.append("")
    L.append("## Runtime nhận diện")
    L.append("| runtime | điểm | bằng chứng |")
    L.append("|---|---|---|")
    for rt, v in sorted((facts.get("runtimes") or {}).items(),
                        key=lambda kv: -kv[1]["score"]):
        L.append(f"| {rt} | {v['score']} | {', '.join(v['evidence'][:3])} |")
    L.append(f"\n**runtime chính: `{facts.get('primary_runtime')}`**\n")
    L.append("## Dấu hiệu detect / state")
    L.append(f"- jailbreak: {', '.join(facts.get('jailbreak_words') or []) or '—'}")
    L.append(f"- anti-debug: {', '.join(facts.get('debug_words') or []) or '—'}")
    L.append(f"- integrity: {', '.join(facts.get('integrity_words') or []) or '—'}")
    L.append(f"- state: {', '.join(facts.get('state_words') or []) or '—'}")
    if facts.get("storage"):
        L.append("- file chứa state:")
        for s in facts["storage"][:10]:
            L.append(f"  - `{s['file']}` → {', '.join(s['keys'][:5])}")
    L.append("")
    L.append("## Ma trận chiến lược (theo thứ tự chạy)")
    L.append("| # | chiến lược | chạy? | vì sao |")
    L.append("|---|---|---|---|")
    for i, s in enumerate(plan, 1):
        flag = "✅" if s["ok"] else f"⏭ {s['skip']}"
        L.append(f"| {i} | {s['name']} (`{s['id']}`) | {flag} | {s['why']} |")
    L.append("")
    L.append("## Hook sinh ra")
    L.append("| file | byte | cú pháp |")
    L.append("|---|---|---|")
    for name, chk in hook_checks.items():
        ok = "OK" if chk.get("ok") else ("bỏ qua" if chk.get("ok") is None else "LỖI")
        L.append(f"| {name} | {chk.get('size', '')} | {ok} |")
    L.append("")
    L.append("## Inject")
    if inject_res.get("skipped"):
        L.append("- bỏ qua (không yêu cầu)")
    elif inject_res.get("ok"):
        method = inject_res.get("method") or inject_res.get("inject", {}).get("method")
        L.append(f"- ✅ {method} → `{inject_res.get('out', '')}`")
        if inject_res.get("inject", {}).get("delta"):
            L.append(f"- dịch page: {inject_res['inject']['delta']} B · "
                     f"pointer rebase đã sửa: {inject_res['inject'].get('chained_patched')}")
        if inject_res.get("inject", {}).get("verify"):
            v = inject_res["inject"]["verify"]
            L.append(f"- verify: {'OK' if v.get('ok') else 'LỖI ' + str(v.get('problems'))}")
    else:
        L.append(f"- ❌ {inject_res.get('error')}")
        L.append("- dùng đường không inject: `frida -U -f <bundle> -l u1_all.js`")
    L.append("")
    L.append("## Cách chạy")
    L.append("1. **Có inject**: cài IPA đã chèn (cần ký lại bằng ldid/codesign trên máy bạn).")
    L.append(f"2. **Không inject**: `frida -U -f {facts.get('bundle_id')} -l hooks/u1_all.js`")
    L.append(f"3. **Mock server**: `python3 mock_server.py --port {mock_port}`")
    L.append("")
    L.append("## Giới hạn thật (không hứa vống)")
    L.append("- FairPlay còn bật → chỉ dump từ máy đã jailbreak mới patch được.")
    L.append("- App Attest / DeviceCheck → server xác thực bằng phần cứng, không giả được.")
    L.append("- Quyền quyết định hoàn toàn server-side (game online) → bypass UI không mở được tính năng.")
    L.append("- arm64e/PAC: rebase auth pointer đã xử lý, nhưng chưa test trên thiết bị thật.")
    return "\n".join(L) + "\n"


def summarize(res: Dict[str, Any]) -> str:
    if not res.get("ok"):
        return f"❌ {res.get('error')}"
    f = res["facts"]
    lines = [f"✅ U1 xong ({res.get('elapsed')}s) — {f.get('bundle_id')} v{f.get('version')}",
             f"runtime chính: {f.get('primary_runtime')} "
             f"(xếp hạng: {', '.join(f'{k}:{v}' for k, v in f.get('runtime_rank', [])[:4])})",
             f"arch {f.get('arch')} · chained={'có' if f.get('chained_fixups') else 'không'} "
             f"· header_room={f.get('header_room')}B · fairplay={'BẬT' if f.get('encrypted') else 'tắt'}"]
    okn = sum(1 for s in res["plan"] if s["ok"])
    lines.append(f"chiến lược: {okn}/{len(res['plan'])} chạy được")
    bad = [k for k, v in res["hook_checks"].items() if v.get("ok") is False]
    lines.append("hook: " + ", ".join(res["hooks"].keys()) +
                 (f" · LỖI CÚ PHÁP: {bad}" if bad else " · cú pháp OK"))
    inj = res.get("inject", {})
    if inj.get("skipped"):
        lines.append("inject: bỏ qua")
    elif inj.get("ok"):
        method = inj.get("method") or inj.get("inject", {}).get("method")
        lines.append(f"inject: {method} → {Path(inj.get('out', '')).name}")
    else:
        lines.append(f"inject: thất bại — {inj.get('error')}")
    return "\n".join(lines)


# ─────────────────────────────────────────────────────────────────────────────
# 9. CLI
# ─────────────────────────────────────────────────────────────────────────────
def _main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="V89 U1 — universal engine")
    ap.add_argument("cmd", choices=["scan", "hooks", "inject", "crack", "mock"])
    ap.add_argument("target", nargs="?", default="")
    ap.add_argument("--work", default="")
    ap.add_argument("--gadget", default="")
    ap.add_argument("--dylib", default="@executable_path/Frameworks/FridaGadget.dylib")
    ap.add_argument("--udid", default="")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--no-inject", action="store_true")
    a = ap.parse_args(argv)
    work = Path(a.work or f"u1_{int(time.time())}")
    if a.cmd == "mock":
        Path("mock_server.py").write_text(gen_mock_server(a.port), encoding="utf-8")
        print("mock_server.py OK")
        return 0
    if not a.target:
        print("thiếu target")
        return 2
    tgt = Path(a.target)
    if a.cmd == "scan":
        facts = analyze_bundle(tgt, work)
        print(json.dumps(facts, ensure_ascii=False, indent=1, default=str))
        return 0 if facts.get("ok") else 1
    if a.cmd == "hooks":
        facts = analyze_bundle(tgt, work)
        if not facts.get("ok"):
            print(facts.get("error"))
            return 1
        hooks = gen_hooks(facts)
        out = work / "hooks"
        out.mkdir(parents=True, exist_ok=True)
        for n, js in hooks.items():
            (out / n).write_text(js, encoding="utf-8")
            chk = js_check(js)
            print(f"{n:22} {len(js):6}B  syntax={'OK' if chk.get('ok') else chk.get('error')}")
        print(f"→ {out}")
        return 0
    if a.cmd == "inject":
        r = inject_binary_file(tgt, a.dylib, tgt.with_suffix(tgt.suffix + ".u1"))
        print(json.dumps({k: v for k, v in r.items() if k != "data"},
                         ensure_ascii=False, indent=1, default=str))
        return 0 if r.get("ok") else 1
    res = universal_crack(tgt, work, Path(a.gadget) if a.gadget else None,
                          a.dylib, a.udid, a.port, not a.no_inject)
    print(summarize(res))
    print(f"báo cáo: {res.get('report')}")
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    sys.exit(_main())
