#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
owngate_engine.py — module rời (drop-in), KHÔNG phải bot.

Chỉ làm đúng một việc: IPA → inject LC_LOAD_DYLIB → nhúng .dylib + ghi
OWNGateConfig.json → ký lại → verify → đóng gói IPA.

Không có Telegram, không có menu, không có state, không đụng gì tới bot của bạn.
Bot của bạn chỉ cần import 1 hàm:

    from owngate_engine import owngate_inject

    r = owngate_inject(
        ipa_path    = "app.ipa",
        out_path    = "app_gate.ipa",
        dylib_path  = "OWNGATE.dylib",
        endpoint    = "https://vippro.dat1888haizz.workers.dev",
        app_id      = "com.brand.app",
        public_key  = "<base64 raw 32 byte (Ed25519) hoặc SPKI (ES256) hoặc @file>",
        key_prefix  = "IPA",
        alg         = "Ed25519",   # hoặc ES256
        mode        = "enforce",   # hoặc audit
    )
    print(r["ok"], r["error"], r["out_path"], r["steps"])

Không cần pip install gì. Python 3.9+.
"""

import base64
import hashlib
import io
import json
import os
import plistlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import unittest
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from dataclasses import dataclass, field

VERSION = "4.6.2"
APP_NAME = "V89 · OWNGATE"

# ─────────────────────────────────────────────────────────────────────────────
# PART 1 · hằng số + lỗi + tiện ích
# ─────────────────────────────────────────────────────────────────────────────

MH_MAGIC = 0xFEEDFACE
MH_EXECUTE = 2
MH_DYLIB = 6
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM = 0xCEFAEDFE
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF

LC_SEGMENT = 0x1
LC_SYMTAB = 0x2
LC_DYSYMTAB = 0xB
LC_LOAD_DYLIB = 0xC
LC_ID_DYLIB = 0xD
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
LC_CODE_SIGNATURE = 0x1D
LC_SEGMENT_SPLIT_INFO = 0x1E
LC_REEXPORT_DYLIB = 0x8000001F
LC_LAZY_LOAD_DYLIB = 0x20
LC_ENCRYPTION_INFO = 0x21
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
LC_LOAD_UPWARD_DYLIB = 0x80000023
LC_VERSION_MIN_MACOSX = 0x24
LC_VERSION_MIN_IPHONEOS = 0x25
LC_FUNCTION_STARTS = 0x26
LC_MAIN = 0x80000028
LC_DATA_IN_CODE = 0x29
LC_DYLIB_CODE_SIGN_DRS = 0x2B
LC_ENCRYPTION_INFO_64 = 0x2C
LC_LINKER_OPTIMIZATION_HINT = 0x2E
LC_BUILD_VERSION = 0x32
LC_DYLD_EXPORTS_TRIE = 0x80000033
LC_DYLD_CHAINED_FIXUPS = 0x80000034

DYLIB_CMDS = {
    LC_ID_DYLIB,
    LC_LOAD_DYLIB,
    LC_LOAD_WEAK_DYLIB,
    LC_REEXPORT_DYLIB,
    LC_LAZY_LOAD_DYLIB,
    LC_LOAD_UPWARD_DYLIB,
}

# CPU types
CPU_ARCH_ABI64 = 0x01000000
CPU_TYPE_X86 = 7
CPU_TYPE_ARM = 12
CPU_SUBTYPE_MASK = 0xFF000000

ARCH_NAMES = {
    7: "i386",
    0x01000007: "x86_64",
    12: "arm",
    0x0100000C: "arm64",
    0x0200000C: "arm64_32",
}

# offset field (tính từ đầu load command) của các trường là file offset cần vá
_OFF_PATCHERS = {
    LC_SYMTAB: (8, 16),                                  # symoff, stroff
    LC_DYLD_INFO: (8, 16, 24, 32, 40),
    LC_DYLD_INFO_ONLY: (8, 16, 24, 32, 40),
    LC_CODE_SIGNATURE: (8,),
    LC_SEGMENT_SPLIT_INFO: (8,),
    LC_FUNCTION_STARTS: (8,),
    LC_DATA_IN_CODE: (8,),
    LC_DYLIB_CODE_SIGN_DRS: (8,),
    LC_LINKER_OPTIMIZATION_HINT: (8,),
    LC_DYLD_EXPORTS_TRIE: (8,),
    LC_DYLD_CHAINED_FIXUPS: (8,),
    LC_MAIN: (8,),                                       # entryoff
    LC_ENCRYPTION_INFO: (8,),                            # cryptoff
    LC_ENCRYPTION_INFO_64: (8,),
}
# DYSYMTAB: các cặp (offset, count) → chỉ offset ở index chẵn 6,8,10,12,14,16
_DYSYMTAB_OFF_IDX = (6, 8, 10, 12, 14, 16)


class MachOError(Exception):
    """Binary không phải Mach-O hoặc bị hỏng."""


class InjectError(Exception):
    """Inject thất bại."""


class SignError(Exception):
    """Ký thất bại."""


class SignToolMissing(SignError):
    """Máy không có ldid/codesign."""


class IPAError(Exception):
    """IPA không hợp lệ."""


def align_up(value, alignment):
    if alignment <= 1:
        return value
    return (value + alignment - 1) // alignment * alignment


def human_size(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024.0
    return f"{n:.1f}GB"


def _u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


# ─────────────────────────────────────────────────────────────────────────────
# PART 2 · Mach-O parser
# ─────────────────────────────────────────────────────────────────────────────


@dataclass
class Section:
    sectname: str
    segname: str
    addr: int
    size: int
    offset: int
    reloff: int
    flags: int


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
    cmd_off: int
    sections: list = field(default_factory=list)


@dataclass
class LoadCmd:
    cmd: int
    size: int
    offset: int


class MachO:
    """Một lát Mach-O (thin)."""

    def __init__(self, data):
        self.data = data
        self.magic = None
        self.is64 = False
        self.cputype = 0
        self.cpusubtype = 0
        self.filetype = 0
        self.ncmds = 0
        self.sizeofcmds = 0
        self.flags = 0
        self.header_size = 0
        self.commands = []
        self.segments = []
        self._parse()

    # -- parse ------------------------------------------------------------
    def _parse(self):
        data = self.data
        if len(data) < 28:
            raise MachOError("file quá nhỏ để là Mach-O")
        magic = _u32(data, 0)
        if magic not in (MH_MAGIC, MH_MAGIC_64):
            raise MachOError(f"magic không hợp lệ: 0x{magic:08X}")
        self.magic = magic
        self.is64 = magic == MH_MAGIC_64
        self.header_size = 32 if self.is64 else 28
        if len(data) < self.header_size:
            raise MachOError("header bị cắt")
        (self.cputype, self.cpusubtype, self.filetype, self.ncmds,
         self.sizeofcmds, self.flags) = struct.unpack_from("<iiIIII", data, 4)

        if self.ncmds > 4096:
            raise MachOError(f"ncmds vô lý: {self.ncmds}")
        end_of_cmds = self.header_size + self.sizeofcmds
        if end_of_cmds > len(data):
            raise MachOError(
                f"sizeofcmds vượt file ({end_of_cmds} > {len(data)})")

        off = self.header_size
        for _ in range(self.ncmds):
            if off + 8 > end_of_cmds:
                raise MachOError("load command vượt quá sizeofcmds")
            cmd, size = struct.unpack_from("<II", data, off)
            if size < 8 or (size % 4) or off + size > end_of_cmds:
                raise MachOError(
                    f"load command hỏng tại 0x{off:X} (cmd=0x{cmd:X}, size={size})")
            self.commands.append(LoadCmd(cmd, size, off))
            if cmd in (LC_SEGMENT, LC_SEGMENT_64):
                self.segments.append(self._parse_segment(off, cmd, size))
            off += size
        self._cmds_end = off

    def _parse_segment(self, off, cmd, size):
        data = self.data
        if cmd == LC_SEGMENT_64:
            name = data[off + 8:off + 24].split(b"\0")[0].decode("utf-8", "replace")
            (vmaddr, vmsize, fileoff, filesize,
             maxprot, initprot, nsects, flags) = struct.unpack_from(
                "<QQQQiiII", data, off + 24)
            sec_off, sec_size = off + 72, 80
        else:
            name = data[off + 8:off + 24].split(b"\0")[0].decode("utf-8", "replace")
            (vmaddr, vmsize, fileoff, filesize,
             maxprot, initprot, nsects, flags) = struct.unpack_from(
                "<IIIIiiII", data, off + 24)
            sec_off, sec_size = off + 56, 68
        seg = Segment(name, vmaddr, vmsize, fileoff, filesize,
                      maxprot, initprot, nsects, flags, off)
        if sec_off + nsects * sec_size > off + size:
            raise MachOError(f"section vượt quá segment {name}")
        for i in range(nsects):
            so = sec_off + i * sec_size
            sname = data[so:so + 16].split(b"\0")[0].decode("utf-8", "replace")
            sgname = data[so + 16:so + 32].split(b"\0")[0].decode("utf-8", "replace")
            if cmd == LC_SEGMENT_64:
                addr, ssize = struct.unpack_from("<QQ", data, so + 32)
                soff, reloff, sflags = struct.unpack_from("<III", data, so + 48)
            else:
                addr, ssize = struct.unpack_from("<II", data, so + 32)
                soff, reloff, sflags = struct.unpack_from("<III", data, so + 40)
            seg.sections.append(Section(sname, sgname, addr, ssize, soff, reloff, sflags))
        return seg

    # -- truy vấn ---------------------------------------------------------
    @property
    def arch(self):
        return ARCH_NAMES.get(self.cputype, f"cpu{self.cputype:#x}")

    def find_cmd(self, *cmds):
        for lc in self.commands:
            if lc.cmd in cmds:
                return lc
        return None

    def find_segment(self, name):
        for seg in self.segments:
            if seg.name == name:
                return seg
        return None

    def dylib_paths(self):
        out = []
        for lc in self.commands:
            if lc.cmd in DYLIB_CMDS:
                name_off = _u32(self.data, lc.offset + 8)
                if 0 < name_off < lc.size:
                    raw = self.data[lc.offset + name_off:lc.offset + lc.size]
                    out.append(raw.split(b"\0")[0].decode("utf-8", "replace"))
        return out

    def first_section_offset(self):
        offs = [s.offset for seg in self.segments for s in seg.sections if s.offset > 0]
        if offs:
            return min(offs)
        seg_offs = [seg.fileoff for seg in self.segments if seg.fileoff > 0]
        if seg_offs:
            return min(seg_offs)
        return len(self.data)

    def header_room(self):
        """Số byte trống giữa cuối load command và section đầu tiên."""
        return self.first_section_offset() - self._cmds_end

    def code_signature(self):
        lc = self.find_cmd(LC_CODE_SIGNATURE)
        if not lc:
            return None
        dataoff, datasize = struct.unpack_from("<II", self.data, lc.offset + 8)
        return dataoff, datasize

    def is_encrypted(self):
        lc = self.find_cmd(LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64)
        if not lc:
            return False
        cryptid = _u32(self.data, lc.offset + 16)
        return cryptid != 0

    def summary(self):
        cs = self.code_signature()
        return {
            "arch": self.arch,
            "bits": 64 if self.is64 else 32,
            "filetype": self.filetype,
            "ncmds": self.ncmds,
            "sizeofcmds": self.sizeofcmds,
            "segments": [s.name for s in self.segments],
            "dylibs": self.dylib_paths(),
            "header_room": self.header_room(),
            "code_signature": {"offset": cs[0], "size": cs[1]} if cs else None,
            "encrypted": self.is_encrypted(),
        }


def is_fat(data):
    if len(data) < 4:
        return False
    # fat magic ghi kiểu big-endian
    return struct.unpack_from(">I", data, 0)[0] in (FAT_MAGIC, FAT_MAGIC_64)


def is_macho(data):
    if len(data) < 4:
        return False
    return _u32(data, 0) in (MH_MAGIC, MH_MAGIC_64) or is_fat(data)


def parse_fat(data):
    """→ list dict(cputype, cpusubtype, offset, size, align, is64)."""
    magic = struct.unpack_from(">I", data, 0)[0]
    if magic == FAT_MAGIC:
        is64 = False
        n = struct.unpack_from(">I", data, 4)[0]
        entry, esize = 8, 20
    elif magic == FAT_MAGIC_64:
        is64 = True
        n = struct.unpack_from(">I", data, 4)[0]
        entry, esize = 8, 32
    else:
        raise MachOError("không phải fat binary")
    if n > 64:
        raise MachOError(f"nfat_arch vô lý: {n}")
    out = []
    for i in range(n):
        off = entry + i * esize
        if off + esize > len(data):
            raise MachOError("fat_arch vượt file")
        if is64:
            cputype, cpusub, slice_off, slice_size, align, _res = struct.unpack_from(
                ">iiQQII", data, off)
        else:
            cputype, cpusub, slice_off, slice_size, align = struct.unpack_from(
                ">iiIII", data, off)
        if slice_off + slice_size > len(data):
            raise MachOError("slice vượt file")
        out.append({
            "cputype": cputype,
            "cpusubtype": cpusub,
            "offset": slice_off,
            "size": slice_size,
            "align": align,
            "is64": is64,
        })
    return out


def parse_macho(data):
    """Trả về MachO nếu thin; list[MachO] nếu fat."""
    if not is_macho(data):
        raise MachOError("không phải Mach-O (magic sai)")
    if is_fat(data):
        archs = []
        for a in parse_fat(data):
            archs.append(MachO(data[a["offset"]: a["offset"] + a["size"]]))
        return archs
    return MachO(data)


# ─────────────────────────────────────────────────────────────────────────────
# PART 3 · inject LC_LOAD_DYLIB
# ─────────────────────────────────────────────────────────────────────────────


def build_load_dylib_cmd(install_path, cmd=LC_LOAD_DYLIB):
    """Tạo load command LC_LOAD_DYLIB trỏ tới @executable_path/..."""
    name = install_path.encode("utf-8") + b"\0"
    raw = struct.pack("<IIIIII", cmd, 0, 24, 0, 0x10000, 0x10000) + name
    size = align_up(len(raw), 8)
    raw = raw[:4] + struct.pack("<I", size) + raw[8:]
    return raw.ljust(size, b"\0")


def _patch_offsets(buf, insert_at, pad, macho):
    """Cộng `pad` vào mọi trường file-offset nằm sau `insert_at`.

    Gọi SAU khi đã chèn padding (buf là bản mới, nhưng đọc giá trị gốc từ
    `macho.data` để tránh cộng dồn nhiều lần).
    """
    src = macho.data

    def helper(field_off, value):
        if value and value >= insert_at:
            struct.pack_into("<Q" if macho.is64 else "<I", buf, field_off,
                             value + pad)

    for seg in macho.segments:
        # fileoff / filesize
        if macho.is64:
            fileoff = struct.unpack_from("<Q", src, seg.cmd_off + 40)[0]
            filesize = struct.unpack_from("<Q", src, seg.cmd_off + 48)[0]
            if fileoff and fileoff >= insert_at:
                struct.pack_into("<Q", buf, seg.cmd_off + 40, fileoff + pad)
            elif fileoff < insert_at < fileoff + filesize:
                struct.pack_into("<Q", buf, seg.cmd_off + 48, filesize + pad)
            else:
                struct.pack_into("<Q", buf, seg.cmd_off + 48, filesize)
        else:
            fileoff = struct.unpack_from("<I", src, seg.cmd_off + 32)[0]
            filesize = struct.unpack_from("<I", src, seg.cmd_off + 36)[0]
            if fileoff and fileoff >= insert_at:
                struct.pack_into("<I", buf, seg.cmd_off + 32, fileoff + pad)
            elif fileoff < insert_at < fileoff + filesize:
                struct.pack_into("<I", buf, seg.cmd_off + 36, filesize + pad)
            else:
                struct.pack_into("<I", buf, seg.cmd_off + 36, filesize)

        # sections: offset / reloff
        nsects = seg.nsects
        base = seg.cmd_off + (72 if macho.is64 else 56)
        step = 80 if macho.is64 else 68
        rel_delta = 48 if macho.is64 else 32
        for i in range(nsects):
            so = base + i * step
            if so + step > len(src):
                continue
            soff = struct.unpack_from("<I", src, so + rel_delta)[0]
            reloff = struct.unpack_from("<I", src, so + rel_delta + 8)[0]
            if soff and soff >= insert_at:
                struct.pack_into("<I", buf, so + rel_delta, soff + pad)
            if reloff and reloff >= insert_at:
                struct.pack_into("<I", buf, so + rel_delta + 8, reloff + pad)

    # các load command còn lại: bảng offset cố định
    for lc in macho.commands:
        if lc.cmd in (LC_SEGMENT, LC_SEGMENT_64):
            continue
        if lc.cmd == LC_DYSYMTAB:
            for idx in _DYSYMTAB_OFF_IDX:
                fo = lc.offset + 8 + idx * 4
                if fo + 4 > len(src):
                    continue
                val = _u32(src, fo)
                if val and val >= insert_at:
                    struct.pack_into("<I", buf, fo, val + pad)
            continue
        for rel in _OFF_PATCHERS.get(lc.cmd, ()):
            fo = lc.offset + rel
            if fo + 4 > len(src):
                continue
            if lc.cmd == LC_MAIN:
                # entryoff là offset trong __TEXT; chỉ cộng nếu nằm sau điểm chèn
                val = struct.unpack_from("<Q", src, fo)[0]
                if val and val >= insert_at:
                    struct.pack_into("<Q", buf, fo, val + pad)
                continue
            val = _u32(src, fo)
            if val and val >= insert_at:
                struct.pack_into("<I", buf, fo, val + pad)


def inject_dylib_thin(data, install_path, cmd=LC_LOAD_DYLIB):
    """Inject vào một lát Mach-O. → (bytes mới, report dict)."""
    macho = MachO(data)
    if not macho.is64 and macho.filetype not in (2, 6, 8):  # MH_EXECUTE/DYLIB/BUNDLE
        pass
    existing = macho.dylib_paths()
    for p in existing:
        if p == install_path or os.path.basename(p) == os.path.basename(install_path):
            return data, {
                "status": "already_injected",
                "dylib": install_path,
                "size_before": len(data),
                "size_after": len(data),
            }

    new_cmd = build_load_dylib_cmd(install_path, cmd)
    room = macho.header_room()
    cmds_end = macho._cmds_end

    if room >= len(new_cmd):
        buf = bytearray(data)
        buf[cmds_end:cmds_end + len(new_cmd)] = new_cmd
        struct.pack_into("<I", buf, 16, macho.ncmds + 1)
        struct.pack_into("<I", buf, 20, macho.sizeofcmds + len(new_cmd))
        mode = "header_room"
    else:
        pad = align_up(len(new_cmd) - max(room, 0), 16)
        insert_at = cmds_end
        buf = bytearray(data[:insert_at]) + bytearray(b"\0" * pad) + bytearray(data[insert_at:])
        _patch_offsets(buf, insert_at, pad, macho)
        buf[cmds_end:cmds_end + len(new_cmd)] = new_cmd
        struct.pack_into("<I", buf, 16, macho.ncmds + 1)
        struct.pack_into("<I", buf, 20, macho.sizeofcmds + len(new_cmd))
        mode = "header_expanded"

    out = bytes(buf)
    check = MachO(out)
    if install_path not in check.dylib_paths():
        raise InjectError("inject xong nhưng parse lại không thấy dylib (bug)")
    return out, {
        "status": "injected",
        "mode": mode,
        "dylib": install_path,
        "padded": len(out) - len(data),
        "size_before": len(data),
        "size_after": len(out),
    }


def _rebuild_fat(original, slices):
    """Ghép lại fat binary sau khi từng lát đã thay đổi.

    slices: list (arch_dict, new_bytes)
    """
    is64 = slices[0][0]["is64"]
    entry, esize = (8, 32) if is64 else (8, 20)
    header_size = entry + len(slices) * esize
    cursor = align_up(header_size, 0x4000)
    layout = []
    for arch, blob in slices:
        align = 1 << arch["align"] if arch["align"] < 32 else 0x4000
        cursor = align_up(cursor, max(align, 16))
        layout.append((arch, blob, cursor))
        cursor += len(blob)
    total = cursor

    out = bytearray(b"\0" * total)
    struct.pack_into(">II", out, 0, FAT_MAGIC_64 if is64 else FAT_MAGIC, len(layout))
    for i, (arch, blob, off) in enumerate(layout):
        eo = entry + i * esize
        if is64:
            struct.pack_into(">iiQQII", out, eo, arch["cputype"], arch["cpusubtype"],
                             off, len(blob), arch["align"], 0)
        else:
            struct.pack_into(">iiIII", out, eo, arch["cputype"], arch["cpusubtype"],
                             off, len(blob), arch["align"])
        out[off:off + len(blob)] = blob
    return bytes(out)


def inject_dylib(data, install_path, cmd=LC_LOAD_DYLIB):
    """Inject cho cả thin và fat. → (bytes, report)."""
    if not is_macho(data):
        raise InjectError("file không phải Mach-O")
    if not is_fat(data):
        return inject_dylib_thin(data, install_path, cmd)

    archs = parse_fat(data)
    results, done = [], []
    changed = False
    for arch in archs:
        blob = data[arch["offset"]: arch["offset"] + arch["size"]]
        try:
            new_blob, rep = inject_dylib_thin(blob, install_path, cmd)
        except MachOError:
            new_blob, rep = blob, {"status": "skipped_unknown_arch"}
        if rep.get("status") == "injected":
            changed = True
        done.append((arch, new_blob))
        results.append({**rep, "arch": arch["cputype"]})
    if not changed:
        return data, {"status": "already_injected", "archs": results,
                      "size_before": len(data), "size_after": len(data)}
    out = _rebuild_fat(data, done)
    return out, {"status": "injected", "mode": "fat", "archs": results,
                 "size_before": len(data), "size_after": len(out)}


def verify_injection(path, install_path):
    """Kiểm độc lập: mở file bằng parser mới và xác nhận dylib có mặt."""
    with open(path, "rb") as fh:
        data = fh.read()
    parsed = parse_macho(data)
    archs = parsed if isinstance(parsed, list) else [parsed]
    ok = all(install_path in m.dylib_paths() for m in archs)
    return ok, [m.summary() for m in archs]


# ─────────────────────────────────────────────────────────────────────────────
# PART 4 · LC_DYLD_CHAINED_FIXUPS
# ─────────────────────────────────────────────────────────────────────────────

DYLD_CHAINED_PTR_ARM64E = 1
DYLD_CHAINED_PTR_64 = 2
DYLD_CHAINED_PTR_32 = 3
DYLD_CHAINED_PTR_32_CACHE = 4
DYLD_CHAINED_PTR_32_FIRMWARE = 5
DYLD_CHAINED_PTR_64_OFFSET = 6
DYLD_CHAINED_PTR_ARM64E_KERNEL = 7
DYLD_CHAINED_PTR_64_KERNEL_CACHE = 8
DYLD_CHAINED_PTR_ARM64E_USERLAND = 9
DYLD_CHAINED_PTR_ARM64E_FIRMWARE = 10
DYLD_CHAINED_PTR_ARM64E_USERLAND24 = 11

DYLD_CHAINED_PTR_START_NONE = 0xFFFF
DYLD_CHAINED_PTR_START_MULTI = 0x8000
DYLD_CHAINED_PTR_START_LAST = 0x8000

_IMPORT_FORMATS = {1: 4, 2: 8, 3: 16}


@dataclass
class ChainedFixup:
    segment_index: int
    segment_name: str
    file_offset: int
    raw: int
    bind: bool
    target: int = 0
    ordinal: int = -1
    addend: int = 0
    symbol: str = ""


def _str_at(blob, off):
    if off < 0 or off >= len(blob):
        return ""
    end = blob.find(b"\0", off)
    if end < 0:
        end = len(blob)
    return blob[off:end].decode("utf-8", "replace")


def decode_chained_pointer(raw, pointer_format):
    """→ dict(bind, next, target/ordinal/addend)."""
    if pointer_format in (DYLD_CHAINED_PTR_64, DYLD_CHAINED_PTR_64_OFFSET):
        bind = (raw >> 63) & 1
        if bind:
            return {"bind": True, "next": (raw >> 51) & 0xFFF,
                    "ordinal": raw & 0xFFFFFF, "addend": (raw >> 24) & 0xFF}
        return {"bind": False, "next": (raw >> 51) & 0xFFF,
                "target": raw & 0xFFFFFFFFF,
                "high8": (raw >> 36) & 0xFF}
    if pointer_format in (DYLD_CHAINED_PTR_ARM64E, DYLD_CHAINED_PTR_ARM64E_USERLAND,
                          DYLD_CHAINED_PTR_ARM64E_USERLAND24,
                          DYLD_CHAINED_PTR_ARM64E_KERNEL,
                          DYLD_CHAINED_PTR_ARM64E_FIRMWARE):
        auth = (raw >> 63) & 1
        if auth:
            return {"bind": False, "auth": True, "next": (raw >> 52) & 0x7FF,
                    "ordinal": raw & 0xFFFF, "diversity": (raw >> 32) & 0xFFFF}
        bind = (raw >> 62) & 1
        if bind:
            return {"bind": True, "next": (raw >> 51) & 0x7FF,
                    "ordinal": raw & 0xFFFF, "addend": (raw >> 32) & 0x7FFFF}
        return {"bind": False, "next": (raw >> 51) & 0x7FF,
                "target": raw & 0x7FFFFFFFFFF, "high8": (raw >> 43) & 0xFF}
    if pointer_format == DYLD_CHAINED_PTR_32:
        return {"bind": (raw >> 31) & 1, "next": (raw >> 26) & 0x1F,
                "ordinal": raw & 0x3FFFFF, "target": raw & 0x3FFFFFF}
    if pointer_format == DYLD_CHAINED_PTR_32_CACHE:
        return {"bind": False, "next": 0, "target": raw & 0x3FFFFFFF}
    if pointer_format == DYLD_CHAINED_PTR_32_FIRMWARE:
        return {"bind": False, "next": 0, "target": raw & 0x3FFFFFF}
    raise MachOError(f"pointer format chưa hỗ trợ: {pointer_format}")


def _next_stride(pointer_format):
    if pointer_format in (DYLD_CHAINED_PTR_ARM64E, DYLD_CHAINED_PTR_ARM64E_USERLAND,
                          DYLD_CHAINED_PTR_ARM64E_USERLAND24,
                          DYLD_CHAINED_PTR_ARM64E_KERNEL,
                          DYLD_CHAINED_PTR_ARM64E_FIRMWARE):
        return 8
    if pointer_format in (DYLD_CHAINED_PTR_32, DYLD_CHAINED_PTR_32_CACHE,
                          DYLD_CHAINED_PTR_32_FIRMWARE):
        return 4
    return 4


def parse_chained_fixups(data, macho=None):
    """Đọc LC_DYLD_CHAINED_FIXUPS → dict(present, imports, fixups...)."""
    if macho is None:
        macho = MachO(data)
    lc = macho.find_cmd(LC_DYLD_CHAINED_FIXUPS)
    if not lc:
        return {"present": False, "imports": [], "fixups": [], "segments": []}
    dataoff, datasize = struct.unpack_from("<II", data, lc.offset + 8)
    if datasize == 0:
        return {"present": True, "imports": [], "fixups": [], "segments": []}
    if dataoff + datasize > len(data):
        raise MachOError("blob chained fixups vượt file")
    blob = data[dataoff:dataoff + datasize]
    if len(blob) < 28:
        raise MachOError("header chained fixups bị cắt")
    (fixups_version, starts_off, imports_off, symbols_off,
     imports_count, imports_format, symbols_format) = struct.unpack_from("<7I", blob, 0)

    # ---- imports ----
    imports = []
    esize = _IMPORT_FORMATS.get(imports_format)
    if esize is None:
        raise MachOError(f"imports_format lạ: {imports_format}")
    for i in range(imports_count):
        off = imports_off + i * esize
        if off + esize > len(blob):
            raise MachOError("import vượt blob")
        if esize == 4:
            v = _u32(blob, off)
            lib_ordinal = v & 0xFF
            weak = (v >> 8) & 1
            name_off = v >> 9
            addend = 0
        elif esize == 8:
            v = _u32(blob, off)
            lib_ordinal = v & 0xFF
            weak = (v >> 8) & 1
            name_off = v >> 9
            addend = struct.unpack_from("<i", blob, off + 4)[0]
        else:
            lib_ordinal, weak, _res, name_off = struct.unpack_from("<HHII", blob, off)
            addend = struct.unpack_from("<q", blob, off + 8)[0]
        name = _str_at(blob, symbols_off + name_off) if symbols_format == 0 else ""
        imports.append({"ordinal": lib_ordinal, "weak": bool(weak),
                        "name": name, "addend": addend})

    # ---- starts in image ----
    seg_infos = []
    fixups = []
    if starts_off and starts_off + 4 <= len(blob):
        seg_count = _u32(blob, starts_off)
        if seg_count > 128:
            raise MachOError(f"seg_count vô lý: {seg_count}")
        for si in range(seg_count):
            eo = starts_off + 4 + si * 4
            if eo + 4 > len(blob):
                break
            rel = _u32(blob, eo)
            if rel == 0:
                seg_infos.append(None)
                continue
            info_off = starts_off + rel
            if info_off + 22 > len(blob):
                raise MachOError("starts_in_segment vượt blob")
            (ssize, page_size, pointer_format, segment_offset,
             max_valid_pointer, page_count) = struct.unpack_from(
                "<IHHQIH", blob, info_off)
            seg_name = ""
            if si < len(macho.segments):
                seg_name = macho.segments[si].name
            info = {"index": si, "name": seg_name, "page_size": page_size,
                    "pointer_format": pointer_format,
                    "segment_offset": segment_offset, "page_count": page_count,
                    "pages": 0}
            seg_infos.append(info)
            if page_size == 0:
                continue
            pstart = info_off + 22
            for pi in range(page_count):
                po = pstart + pi * 2
                if po + 2 > len(blob):
                    break
                start = struct.unpack_from("<H", blob, po)[0]
                if start == DYLD_CHAINED_PTR_START_NONE:
                    continue
                info["pages"] += 1
                chain_off = pi * page_size + start
                guard = 0
                while True:
                    guard += 1
                    if guard > 100000:
                        raise MachOError("chain fixup lặp vô hạn")
                    file_off = segment_offset + chain_off
                    width = 4 if _next_stride(pointer_format) == 4 and pointer_format in (
                        DYLD_CHAINED_PTR_32, DYLD_CHAINED_PTR_32_CACHE,
                        DYLD_CHAINED_PTR_32_FIRMWARE) else 8
                    if file_off + width > len(data):
                        break
                    raw = int.from_bytes(data[file_off:file_off + width], "little")
                    decoded = decode_chained_pointer(raw, pointer_format)
                    fx = ChainedFixup(
                        segment_index=si,
                        segment_name=seg_name,
                        file_offset=file_off,
                        raw=raw,
                        bind=decoded["bind"],
                        target=decoded.get("target", 0),
                        ordinal=decoded.get("ordinal", -1),
                        addend=decoded.get("addend", 0),
                    )
                    if fx.bind and 0 <= fx.ordinal < len(imports):
                        fx.symbol = imports[fx.ordinal]["name"]
                    fixups.append(fx)
                    nxt = decoded.get("next", 0)
                    if nxt == 0:
                        break
                    chain_off += nxt * _next_stride(pointer_format)

    return {
        "present": True,
        "fixups_version": fixups_version,
        "imports_format": imports_format,
        "symbols_format": symbols_format,
        "imports": imports,
        "segments": seg_infos,
        "fixups": fixups,
    }


# ─────────────────────────────────────────────────────────────────────────────
# PART 5 · IPA open / pack / sign
# ─────────────────────────────────────────────────────────────────────────────


class IPA:
    """Mở một .ipa (zip) ra thư mục tạm, đọc Info.plist, đóng gói lại."""

    def __init__(self, path, workdir=None):
        self.path = path
        self.workdir = workdir or tempfile.mkdtemp(prefix="v89_ipa_")
        self.root = os.path.join(self.workdir, "Payload")
        self._extract()

    # -- extract / pack ----------------------------------------------------
    def _extract(self):
        os.makedirs(self.workdir, exist_ok=True)
        try:
            with zipfile.ZipFile(self.path) as zf:
                bad = zf.testzip()
                if bad:
                    raise IPAError(f"file trong IPA bị hỏng: {bad}")
                zf.extractall(self.workdir)
        except zipfile.BadZipFile as exc:
            raise IPAError(f"không phải file zip hợp lệ: {exc}") from exc
        if not os.path.isdir(self.root):
            raise IPAError("IPA thiếu thư mục Payload/")

    @property
    def app_path(self):
        apps = [d for d in os.listdir(self.root) if d.endswith(".app")]
        if not apps:
            raise IPAError("Payload/ không có .app nào")
        apps.sort(key=len)
        return os.path.join(self.root, apps[0])

    @property
    def info_plist(self):
        p = os.path.join(self.app_path, "Info.plist")
        if not os.path.isfile(p):
            raise IPAError("app thiếu Info.plist")
        with open(p, "rb") as fh:
            return plistlib.load(fh)

    @property
    def bundle_id(self):
        return self.info_plist.get("CFBundleIdentifier", "")

    @property
    def exec_name(self):
        return self.info_plist.get("CFBundleExecutable", "")

    @property
    def binary_path(self):
        p = os.path.join(self.app_path, self.exec_name)
        if not os.path.isfile(p):
            raise IPAError(f"không thấy binary chính: {self.exec_name}")
        return p

    def frameworks(self):
        """Mọi binary con (Frameworks / PlugIns / app extensions)."""
        out = []
        for base, _dirs, files in os.walk(self.app_path):
            for f in files:
                if f.endswith((".dylib", ".framework")):
                    continue
                p = os.path.join(base, f)
                if os.path.islink(p):
                    continue
                try:
                    with open(p, "rb") as fh:
                        head = fh.read(4)
                except OSError:
                    continue
                if len(head) == 4 and int.from_bytes(head, "little") in (MH_MAGIC, MH_MAGIC_64):
                    out.append(p)
        return out

    def info(self):
        plist = self.info_plist
        binp = self.binary_path
        with open(binp, "rb") as fh:
            data = fh.read()
        parsed = parse_macho(data)
        archs = [m.arch for m in parsed] if isinstance(parsed, list) else [parsed.arch]
        return {
            "bundle_id": plist.get("CFBundleIdentifier", ""),
            "name": plist.get("CFBundleDisplayName") or plist.get("CFBundleName", ""),
            "version": plist.get("CFBundleShortVersionString", ""),
            "build": plist.get("CFBundleVersion", ""),
            "executable": self.exec_name,
            "min_os": plist.get("MinimumOSVersion", ""),
            "archs": archs,
            "size": os.path.getsize(self.path),
            "size_human": human_size(os.path.getsize(self.path)),
        }

    def pack(self, out_path):
        """Đóng gói lại, giữ đúng cấu trúc + nén deflate."""
        tmp = out_path + ".part"
        with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for base, dirs, files in os.walk(self.workdir):
                dirs.sort()
                for name in sorted(files):
                    full = os.path.join(base, name)
                    rel = os.path.relpath(full, self.workdir)
                    if rel.endswith(".part"):
                        continue
                    zf.write(full, rel)
        os.replace(tmp, out_path)
        return out_path

    def cleanup(self):
        shutil.rmtree(self.workdir, ignore_errors=True)


# ---- ký lại ---------------------------------------------------------------

def find_signer(prefer=None):
    """→ ('ldid'|'codesign', path) hoặc raise SignToolMissing."""
    prefer = (prefer or os.environ.get("SIGN_IDENTITY") or "auto").lower()
    if prefer in ("auto", "ldid"):
        p = shutil.which("ldid")
        if p:
            return "ldid", p
        if prefer == "ldid":
            raise SignToolMissing("không tìm thấy ldid trong PATH")
    if prefer in ("auto", "codesign"):
        p = shutil.which("codesign")
        if p:
            return "codesign", p
        if prefer == "codesign":
            raise SignToolMissing("không tìm thấy codesign trong PATH")
    if prefer in ("auto", "python", "py"):
        return "python", ""
    raise SignToolMissing(
        "máy chưa có ldid/codesign — đặt SIGN_IDENTITY=python để dùng bộ ký built-in")


def strip_signature(path):
    """Vô hiệu hoá chữ ký cũ: zero blob + đặt datasize = 0.

    ldid/codesign sẽ ghi chữ ký mới đè lên; ta zero trước để không còn
    chữ ký sai (installed app sẽ bị kill nếu giữ chữ ký cũ sau khi sửa binary).
    """
    with open(path, "r+b") as fh:
        data = fh.read()
        if not is_macho(data):
            return False
        macho = MachO(data)
        lc = macho.find_cmd(LC_CODE_SIGNATURE)
        if not lc:
            return False
        dataoff, datasize = struct.unpack_from("<II", data, lc.offset + 8)
        if datasize and dataoff + datasize <= len(data):
            fh.seek(dataoff)
            fh.write(b"\0" * datasize)
        # datasize = 0 → chữ ký không còn hiệu lực
        fh.seek(lc.offset + 12)
        fh.write(struct.pack("<I", 0))
        return True


# ---- ký ad-hoc thuần Python (không cần ldid / macOS) -----------------------
#
# ldid -S trên Linux/macOS ghi: LC_CODE_SIGNATURE + SuperBlob gồm
# CodeDirectory (băm SHA-256 từng page 4KB) + Requirements rỗng (+ Entitlements).
# Ở đây làm đúng format đó bằng stdlib để pipeline chạy được trên máy không
# có ldid/codesign. Chữ ký ad-hoc: cài trực tiếp cần sideload tool / máy
# jailbreak — bot nói thật chỗ này, không hứa cài được lên máy thường.

CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_REQUIREMENTS = 0xFADE0C01
CSMAGIC_ENTITLEMENTS = 0xFADE7171

CSSLOT_CODEDIRECTORY = 0
CSSLOT_REQUIREMENTS = 2
CSSLOT_ENTITLEMENTS = 5

CS_ADHOC = 0x2
CS_EXECSEG_MAIN_BINARY = 0x1

CD_VERSION = 0x20400
CD_HASH_SHA256 = 2
CD_PAGE_SIZE = 4096


def _cd_page_hashes(data, code_limit, page_size=CD_PAGE_SIZE):
    return [hashlib.sha256(data[off:off + page_size]).digest()
            for off in range(0, code_limit, page_size)]


def build_code_directory(identifier, code_limit, page_hashes,
                         entitlements_blob=None, team_id="",
                         exec_seg=None, page_size=CD_PAGE_SIZE):
    """CodeDirectory (big-endian) đúng layout v0x20400."""
    ident = identifier.encode("utf-8")[:255]
    hdr_len = 88
    ident_off = hdr_len
    pos = ident_off + len(ident) + 1
    team_off = 0
    if team_id:
        team_off = pos
        pos += len(team_id.encode("utf-8")) + 1

    n_special = 5 if entitlements_blob else 0
    # slot 5 = entitlements, các slot 1..4 để 0; lưu theo thứ tự slot 5 → 1
    special = [b"\0" * 32] * n_special
    if entitlements_blob:
        special[0] = hashlib.sha256(entitlements_blob).digest()

    n_code = len(page_hashes)
    hash_off = pos + n_special * 32
    length = hash_off + n_code * 32

    exec_base, exec_limit, exec_flags = exec_seg or (0, 0, 0)
    out = struct.pack(
        ">IIIIIIIII", CSMAGIC_CODEDIRECTORY, length, CD_VERSION, CS_ADHOC,
        hash_off, ident_off, n_special, n_code, code_limit)
    out += struct.pack(">BBBB", 32, CD_HASH_SHA256, 0,
                       page_size.bit_length() - 1)  # pageSize = log2
    out += struct.pack(">I", 0)                      # spare2
    out += struct.pack(">I", 0)                      # scatterOffset
    out += struct.pack(">I", team_off)               # teamOffset
    out += struct.pack(">I", 0)                      # spare3
    out += struct.pack(">Q", 0)                      # codeLimit64
    out += struct.pack(">QQQ", exec_base, exec_limit, exec_flags)
    assert len(out) == hdr_len, (len(out), hdr_len)
    out += ident + b"\0"
    if team_id:
        out += team_id.encode("utf-8") + b"\0"
    for h in special:
        out += h
    for h in page_hashes:
        out += h
    assert len(out) == length, (len(out), length)
    return out


def build_superblob(entries):
    """entries: [(slot, blob_bytes)] → SuperBlob (big-endian)."""
    offsets = []
    body = b""
    start = 12 + 8 * len(entries)
    for slot, blob in entries:
        if len(body) % 8:
            body += b"\0" * (8 - len(body) % 8)
        offsets.append((slot, start + len(body)))
        body += blob
    total = start + len(body)
    out = struct.pack(">III", CSMAGIC_EMBEDDED_SIGNATURE, total, len(entries))
    for slot, off in offsets:
        out += struct.pack(">II", slot, off)
    return out + body


def empty_requirements_blob():
    return struct.pack(">III", CSMAGIC_REQUIREMENTS, 12, 0)


def entitlements_blob(xml_bytes):
    return struct.pack(">II", CSMAGIC_ENTITLEMENTS, 8 + len(xml_bytes)) + xml_bytes


def _default_identifier(data, path):
    """Lấy identifier: LC_ID_DYLIB của dylib, còn lại dùng tên file."""
    try:
        m = MachO(data)
    except MachOError:
        return os.path.basename(path)
    lc = m.find_cmd(LC_ID_DYLIB)
    if lc:
        try:
            name_off = struct.unpack_from("<I", data, lc.offset + 8)[0]
            name = data[lc.offset + name_off:lc.offset + lc.size].split(b"\0")[0]
            if name:
                return name.decode("utf-8", "replace").rsplit("/", 1)[-1]
        except struct.error:
            pass
    return os.path.basename(path)


def _add_linkedit_segment(data, macho):
    """Mach-O tối giản không có __LINKEDIT → tạo 1 segment rỗng để chứa chữ ký.

    Nhiều binary nhỏ (app test, helper, mod cũ) chỉ có __TEXT + LC_SYMTAB nên
    không có chỗ cho blob chữ ký. Không tự vá thì bước ký luôn chết.
    """
    room = macho.header_room()
    if room < 72:
        raise SignError("binary không có __LINKEDIT và header hết chỗ trống")
    vmaddr = 0
    for seg in macho.segments:
        vmaddr = max(vmaddr, seg.vmaddr + seg.vmsize)
    vmaddr = align_up(vmaddr, 0x4000)
    # fileoff=0 = placeholder, _sign_thin sẽ điền = cuối code
    cmd = struct.pack("<II16sQQQQiiII", LC_SEGMENT_64, 72, b"__LINKEDIT",
                      vmaddr, 0, 0, 0, 1, 1, 0, 0)
    buf = bytearray(data)
    off = macho._cmds_end
    buf[off:off + 72] = cmd
    struct.pack_into("<I", buf, 16, macho.ncmds + 1)
    struct.pack_into("<I", buf, 20, macho.sizeofcmds + 72)
    return bytes(buf)


def _add_code_signature_cmd(data, macho):
    """Binary chưa có LC_CODE_SIGNATURE → chèn vào chỗ trống trong header."""
    room = macho.header_room()
    if room < 16:
        raise SignError("binary không có LC_CODE_SIGNATURE và header hết chỗ trống")
    buf = bytearray(data)
    off = macho._cmds_end
    struct.pack_into("<IIII", buf, off, LC_CODE_SIGNATURE, 16, 0, 0)
    struct.pack_into("<I", buf, 16, macho.ncmds + 1)     # ncmds
    struct.pack_into("<I", buf, 20, macho.sizeofcmds + 16)
    return bytes(buf)


def _sign_thin(data, identifier=None, entitlements=None, team_id="", path=None):
    """Ký 1 lát Mach-O thin → (bytes, info)."""
    data = bytes(data)
    if not is_macho(data):
        raise SignError("không phải Mach-O")
    macho = MachO(data)
    lc = macho.find_cmd(LC_CODE_SIGNATURE)
    if lc is None:
        if macho.find_segment("__LINKEDIT") is None:
            data = _add_linkedit_segment(data, macho)
            macho = MachO(data)
        data = _add_code_signature_cmd(data, macho)
        macho = MachO(data)
        lc = macho.find_cmd(LC_CODE_SIGNATURE)
    if lc is None:
        raise SignError("không chèn được LC_CODE_SIGNATURE")

    dataoff, datasize = struct.unpack_from("<II", data, lc.offset + 8)
    if datasize and dataoff and dataoff + datasize <= len(data):
        body = bytearray(data[:dataoff])        # bỏ chữ ký cũ
    elif dataoff and dataoff <= len(data):
        body = bytearray(data[:dataoff])
    else:
        body = bytearray(data)

    if len(body) % 16:
        body += b"\0" * (16 - len(body) % 16)
    code_limit = len(body)

    ident = identifier or _default_identifier(data, path or "binary")
    ent_blob = entitlements_blob(entitlements) if entitlements else None
    n_code = (code_limit + CD_PAGE_SIZE - 1) // CD_PAGE_SIZE
    dummy = [b"\0" * 32] * n_code
    probe_cd = build_code_directory(ident, code_limit, dummy, ent_blob, team_id)
    probe_entries = [(CSSLOT_CODEDIRECTORY, probe_cd),
                     (CSSLOT_REQUIREMENTS, empty_requirements_blob())]
    if ent_blob:
        probe_entries.append((CSSLOT_ENTITLEMENTS, ent_blob))
    datasize = align_up(len(build_superblob(probe_entries)), 16)

    # 1) LC_CODE_SIGNATURE trỏ tới cuối code
    struct.pack_into("<II", body, lc.offset + 8, code_limit, datasize)

    # 2) __LINKEDIT phải phủ tới hết chữ ký
    seg = next((s for s in macho.segments if s.name == "__LINKEDIT"), None)
    if seg is None:
        raise SignError("không thấy segment __LINKEDIT")
    fileoff = seg.fileoff
    if fileoff == 0 and seg.vmaddr:
        # segment do _add_linkedit_segment tạo → đặt ngay sau code
        fileoff = code_limit
        struct.pack_into("<Q", body, seg.cmd_off + 40, fileoff)
    new_filesize = code_limit + datasize - fileoff
    new_vmsize = align_up(new_filesize, 0x4000)
    if seg.cmd_off and struct.unpack_from("<I", body, seg.cmd_off)[0] == LC_SEGMENT_64:
        # segment_command_64: vmaddr +24, vmsize +32, fileoff +40, filesize +48
        struct.pack_into("<Q", body, seg.cmd_off + 32, new_vmsize)
        struct.pack_into("<Q", body, seg.cmd_off + 48, new_filesize)

    # 3) băm lại sau khi mọi byte đã chốt
    m2 = MachO(bytes(body))
    filetype = m2.filetype
    exec_seg = None
    if filetype == MH_EXECUTE:
        exec_seg = (0, code_limit, CS_EXECSEG_MAIN_BINARY)
    hashes = _cd_page_hashes(bytes(body), code_limit)
    cd = build_code_directory(ident, code_limit, hashes, ent_blob, team_id, exec_seg)
    entries = [(CSSLOT_CODEDIRECTORY, cd),
               (CSSLOT_REQUIREMENTS, empty_requirements_blob())]
    if ent_blob:
        entries.append((CSSLOT_ENTITLEMENTS, ent_blob))
    blob = build_superblob(entries)
    blob += b"\0" * (datasize - len(blob))
    out = bytes(body) + blob
    return out, {"identifier": ident, "slots": len(hashes),
                 "code_limit": code_limit, "datasize": datasize}


def adhoc_sign(path, identifier=None, entitlements=None, team_id=""):
    """Ký ad-hoc (giống ldid -S) cho thin/fat. → dict."""
    with open(path, "rb") as fh:
        data = fh.read()
    if not is_macho(data):
        raise SignError("file không phải Mach-O")
    if is_fat(data):
        slices = []
        info = []
        for arch in parse_fat(data):
            sl = data[arch["offset"]:arch["offset"] + arch["size"]]
            signed, meta = _sign_thin(sl, identifier, entitlements, team_id,
                                      path=path)
            slices.append((arch, signed))
            info.append(meta)
        out = _rebuild_fat(data, slices)
        meta = info[0]
    else:
        out, meta = _sign_thin(data, identifier, entitlements, team_id, path=path)
    with open(path, "wb") as fh:
        fh.write(out)
    return {"kind": "python", "identifier": meta["identifier"],
            "slots": meta["slots"], "size": len(out)}


def _verify_thin(data):
    macho = MachO(data)
    lc = macho.find_cmd(LC_CODE_SIGNATURE)
    if lc is None:
        return {"ok": False, "error": "không có LC_CODE_SIGNATURE"}
    dataoff, datasize = struct.unpack_from("<II", data, lc.offset + 8)
    if not datasize or dataoff + datasize > len(data):
        return {"ok": False, "error": "vùng chữ ký ngoài file"}
    blob = data[dataoff:dataoff + datasize]
    magic, length, count = struct.unpack_from(">III", blob, 0)
    if magic != CSMAGIC_EMBEDDED_SIGNATURE:
        return {"ok": False, "error": f"SuperBlob magic sai 0x{magic:08X}"}
    cd = None
    for i in range(count):
        slot, off = struct.unpack_from(">II", blob, 12 + 8 * i)
        if slot == CSSLOT_CODEDIRECTORY:
            cd = blob[off:]
    if cd is None:
        return {"ok": False, "error": "không có CodeDirectory"}
    (cmagic, cd_len, version, flags, hash_off, ident_off, n_special,
     n_code, code_limit) = struct.unpack_from(">IIIIIIIII", cd, 0)
    hash_size, hash_type, _plat, page_log = struct.unpack_from(">BBBB", cd, 36)
    if cmagic != CSMAGIC_CODEDIRECTORY:
        return {"ok": False, "error": "CodeDirectory magic sai"}
    ident = cd[ident_off:cd.index(b"\0", ident_off)].decode("utf-8", "replace")
    # ldid 2.1.5 (Linux) ký SHA-1 (hashType=1, 20B) — ldid2/Apple ký SHA-256.
    _alg = {1: ("sha1", 20), 2: ("sha256", 32), 3: ("sha256", 20), 4: ("sha384", 48)}.get(hash_type)
    if _alg is None or hash_size != _alg[1]:
        return {"ok": False, "error": f"hashType lạ ({hash_type}, {hash_size})"}
    hash_name = _alg[0]
    page_size = 1 << page_log
    bad = 0
    first_bad = None
    for i in range(n_code):
        off = i * page_size
        chunk = data[off:min(off + page_size, code_limit)]
        want = cd[hash_off + i * hash_size:hash_off + (i + 1) * hash_size]
        if hashlib.new(hash_name, chunk).digest() != want:
            bad += 1
            if first_bad is None:
                first_bad = i
    return {"ok": bad == 0, "identifier": ident, "n_code": n_code,
            "n_special": n_special, "code_limit": code_limit,
            "adhoc": bool(flags & CS_ADHOC), "bad_slots": bad,
            "first_bad": first_bad,
            "error": "" if bad == 0 else f"{bad}/{n_code} page hash sai"}


def adhoc_verify(path):
    """Verify độc lập: băm lại từng page rồi so với CodeDirectory."""
    with open(path, "rb") as fh:
        data = fh.read()
    if not is_macho(data):
        return {"ok": False, "error": "không phải Mach-O"}
    if is_fat(data):
        results = [_verify_thin(data[a["offset"]:a["offset"] + a["size"]])
                   for a in parse_fat(data)]
    else:
        results = [_verify_thin(data)]
    ok = all(r.get("ok") for r in results)
    if not ok:
        err = next((r.get("error") for r in results if not r.get("ok")), "")
        return {"ok": False, "output": err, "slices": results}
    return {"ok": True, "output": f"{len(results)} slice ok",
            "slices": results}


def sign_binary(path, signer=None, entitlements=None, identifier=None):
    """Ký một binary. → dict(kind, cmd, ok)."""
    kind, exe = find_signer(signer) if isinstance(signer, str) or signer is None else signer
    if kind == "python":
        ent = None
        if entitlements:
            with open(entitlements, "rb") as fh:
                ent = fh.read()
        info = adhoc_sign(path, identifier=identifier, entitlements=ent)
        return {"kind": "python-adhoc", "cmd": "built-in", "ok": True,
                "identifier": info["identifier"], "slots": info["slots"]}
    if kind == "ldid":
        cmd = [exe, "-S"]
        if entitlements:
            cmd = [exe, "-S" + entitlements]
        cmd.append(path)
    else:
        cmd = [exe, "--force", "--sign", "-", "--timestamp=none", path]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    if proc.returncode != 0:
        raise SignError(f"{kind} lỗi ({proc.returncode}): "
                        f"{(proc.stderr or proc.stdout).strip()[:400]}")
    return {"kind": kind, "cmd": cmd[0], "ok": True}


def sign_app(app_path, signer=None, entitlements=None, progress=None):
    """Ký binary chính + mọi framework/plugin bên trong, rồi verify."""
    results = []
    # binary con trước (framework), binary chính sau cùng
    targets = []
    for base, _dirs, files in os.walk(app_path):
        for f in files:
            p = os.path.join(base, f)
            if p == os.path.join(app_path, os.path.basename(app_path)[:-4]):
                continue
            if os.path.islink(p):
                continue
            try:
                with open(p, "rb") as fh:
                    head = fh.read(4)
            except OSError:
                continue
            if len(head) == 4 and int.from_bytes(head, "little") in (MH_MAGIC, MH_MAGIC_64):
                targets.append(p)
    main_bin = None
    bundle_id = ""
    plist_path = os.path.join(app_path, "Info.plist")
    if os.path.isfile(plist_path):
        with open(plist_path, "rb") as fh:
            plist = plistlib.load(fh)
        exe = plist.get("CFBundleExecutable", "")
        bundle_id = plist.get("CFBundleIdentifier", "") or ""
        if exe:
            main_bin = os.path.join(app_path, exe)
    if main_bin and os.path.isfile(main_bin):
        targets = [t for t in targets if t != main_bin]
        targets.append(main_bin)
    for i, t in enumerate(targets):
        if progress:
            progress(i + 1, len(targets), t)
        ident = bundle_id if (t == main_bin and bundle_id) else None
        try:
            results.append({"file": t, **sign_binary(t, signer, entitlements,
                                                    identifier=ident)})
        except (SignError, MachOError, OSError) as exc:
            # Binary con hỏng (Mach-O cụt/rác trong IPA của bên thứ ba) không được
            # làm chết cả pipeline: binary chính ký được là app vẫn cài được.
            if t == main_bin:
                raise
            results.append({"file": t, "kind": "skipped", "cmd": "", "ok": False,
                            "error": f"{type(exc).__name__}: {exc}"})
    if not results or all(r.get("kind") == "skipped" for r in results):
        raise SignError("không tìm thấy binary nào ký được")
    return results


def verify_signature(path, signer=None):
    """Kiểm chữ ký: dùng ldid -v / codesign -v nếu có."""
    try:
        kind, exe = find_signer(signer)
    except SignToolMissing:
        return None
    if kind == "python":
        return adhoc_verify(path)
    if kind == "ldid":
        # ldid 2.1.5-procursus8 (Linux) KHÔNG có cờ verify: "-v" chỉ in Usage.
        # Verify thật: băm lại từng page rồi so với CodeDirectory trong SuperBlob.
        res = adhoc_verify(path)
        if res.get("ok"):
            return res
        proc = subprocess.run([exe, "-h", path], capture_output=True,
                              text=True, timeout=300)
        out = (proc.stderr or proc.stdout).strip()[:400]
        return {"ok": False, "output": res.get("output") or out, "slices": res.get("slices")}
    cmd = [exe, "--verify", "--verbose=2", path]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    return {"ok": proc.returncode == 0,
            "output": (proc.stderr or proc.stdout).strip()[:400]}


# ─────────────────────────────────────────────────────────────────────────────
# PART 6 · OWNGATE pipeline
# ─────────────────────────────────────────────────────────────────────────────

DEFAULT_DYLIB_PATH = "@executable_path/OWNGATE.dylib"

GATE_CONFIG_NAME = "OWNGateConfig.json"
GATE_ALGS = ("ES256", "Ed25519")
GATE_MODES = ("enforce", "audit")


GATE_DEFAULT_ALG = "Ed25519"


def build_gate_config(endpoint, app_id="", key_prefix="IPA", alg=GATE_DEFAULT_ALG,
                      public_key="", release_id="", mode="enforce",
                      on_missing_config="allow", skip_signature=False,
                      revalidate_on_launch=True, validate_path="/api/v1/validate",
                      dev_key=""):
    """Dựng OWNGateConfig cho bundle. Domain/key/hạn mức do server bạn quyết,
    client chỉ đọc config nên đổi gì cũng không phải vá binary."""
    endpoint = (endpoint or "").strip().rstrip("/")
    if not endpoint:
        raise InjectError("thiếu endpoint (https://domain-cua-ban)")
    if not endpoint.startswith(("http://", "https://")):
        raise InjectError("endpoint phải bắt đầu bằng http(s)://")
    if alg not in GATE_ALGS:
        raise InjectError(f"alg phải là {'/'.join(GATE_ALGS)}")
    if mode not in GATE_MODES:
        raise InjectError(f"mode phải là {'/'.join(GATE_MODES)}")
    pk = (public_key or "").strip()
    if not skip_signature and not pk:
        raise InjectError("thiếu public_key (base64 SPKI từ server của bạn)")
    if not app_id:
        raise InjectError("thiếu app_id")
    cfg = {
        "schema": 1,
        "app_id": app_id,
        "endpoint": endpoint,
        "validate_path": validate_path or "/api/v1/validate",
        "alg": alg,
        "public_key": pk,
        "mode": mode,
        "on_missing_config": on_missing_config,
        "key_prefix": key_prefix or "IPA",
        "release_id": release_id,
        "revalidate_on_launch": bool(revalidate_on_launch),
        "skip_signature": bool(skip_signature),
    }
    # dev_key: key license nhúng sẵn trong config → app tự kích hoạt, khỏi nhập tay.
    dk = (dev_key or "").strip()
    if dk:
        cfg["dev_key"] = dk
    return cfg


def write_gate_config(app_path, cfg, name=GATE_CONFIG_NAME):
    """Ghi config vào gốc .app (cạnh binary) — dylib đọc bằng NSBundle.

    OWNGateConfig.json (OWNGATE profile) phải có `endpoint`; các profile khác
    (vd. ZyrexLicense.json) chỉ cần là dict không rỗng.
    """
    if not isinstance(cfg, dict) or not cfg:
        raise InjectError("gate config rỗng")
    if name == GATE_CONFIG_NAME and not cfg.get("endpoint"):
        raise InjectError("gate config rỗng hoặc thiếu endpoint")
    path = os.path.join(app_path, name)
    parent = os.path.dirname(path)
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    os.chmod(path, 0o644)
    return path


def _install_relpath(install_path):
    """@executable_path/Frameworks/ZyrexGate.dylib → Frameworks/ZyrexGate.dylib."""
    rel = str(install_path or "").lstrip()
    for pref in ("@executable_path/", "@loader_path/", "@rpath/"):
        if rel.startswith(pref):
            rel = rel[len(pref):]
            break
    return rel.lstrip("/") or "OWNGATE.dylib"


def install_dylib(app_path, dylib_file, install_path=DEFAULT_DYLIB_PATH):
    """Copy file .dylib thật vào bundle để dyld load được (thiếu = crash khi mở).

    `install_path` có thể có thư mục con: @executable_path/Frameworks/ZyrexGate.dylib
    → copy vào .app/Frameworks/ZyrexGate.dylib.
    """
    if not dylib_file or not os.path.isfile(dylib_file):
        raise InjectError(f"không thấy file dylib: {dylib_file}")
    rel = _install_relpath(install_path)
    name = os.path.basename(rel) or "OWNGATE.dylib"
    dest = os.path.join(app_path, *rel.split("/"))
    with open(dylib_file, "rb") as fh:
        data = fh.read()
    if len(data) < 4 or int.from_bytes(data[:4], "little") not in (MH_MAGIC, MH_MAGIC_64):
        raise InjectError(f"{name} không phải Mach-O hợp lệ (dylib iOS arm64)")
    parent = os.path.dirname(dest)
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    with open(dest, "wb") as fh:
        fh.write(data)
    os.chmod(dest, 0o755)
    return dest, len(data)



@dataclass
class InjectReport:
    ok: bool
    bundle_id: str = ""
    archs: list = field(default_factory=list)
    size_before: int = 0
    size_after: int = 0
    mode: str = ""
    signed: bool = False
    signer: str = ""
    verify: dict = None
    out_path: str = ""
    error: str = ""
    steps: list = field(default_factory=list)
    dylib_name: str = ""
    dylib_size: int = 0
    gate_app_id: str = ""
    gate_endpoint: str = ""
    gate_mode: str = ""
    warnings: list = field(default_factory=list)

    def _sign_text(self):
        if not self.signed:
            return "⚠️ chưa ký (IPA sẽ KHÔNG cài được)"
        if "adhoc" in (self.signer or ""):
            return (f"✅ {self.signer} (ad-hoc, không cần ldid) — cài qua "
                    f"sideload tool hoặc máy jailbreak")
        return f"✅ {self.signer}"

    def as_text(self):
        if not self.ok:
            return f"❌ Inject thất bại: {self.error}"
        lines = [
            "✅ OWNGATE done",
            f"• Bundle: {self.bundle_id}",
            f"• Arch: {', '.join(self.archs)}",
            f"• Dylib: {DEFAULT_DYLIB_PATH}",
            f"• Cách chèn: {self.mode}",
            f"• Size: {human_size(self.size_before)} → {human_size(self.size_after)}"
            f" ({self.size_after - self.size_before:+d} byte)",
            f"• Ký lại: {self._sign_text()}",
        ]
        if self.dylib_size:
            lines.append(f"• Dylib nhúng: {self.dylib_name} ({human_size(self.dylib_size)})")
        else:
            lines.append("• Dylib nhúng: ⚠️ chưa có file (cài lên sẽ crash)")
        if self.gate_app_id:
            lines.append(f"• Gate: {self.gate_app_id} · {self.gate_mode} · {self.gate_endpoint}")
        for w in self.warnings:
            lines.append(f"⚠️ {w}")
        if self.verify:
            lines.append(f"• Verify: {'✅ ok' if self.verify.get('ok') else '❌ ' + str(self.verify.get('output'))[:120]}")
        return "\n".join(lines)


def inject_ipa(ipa_path, out_path, dylib_install_path=DEFAULT_DYLIB_PATH,
               do_sign=True, signer=None, entitlements=None, progress=None,
               dylib_file=None, gate_config=None,
               gate_config_name=GATE_CONFIG_NAME, gate_post=None):
    """Pipeline đầy đủ: IPA → inject → strip sig → ký → verify → pack.

    gate_config_name : tên file config ghi vào gốc .app (mặc định OWNGateConfig.json)
    gate_post        : dict {tên_file: nội_dung} hoặc callable(app_path) trả về dict —
                       ghi SAU khi ký (để băm được binary/config bản cuối).
    """
    report = InjectReport(ok=False)
    ipa = None
    try:
        def step(msg):
            report.steps.append(msg)
            if progress:
                progress(msg)

        step(f"📦 Mở IPA {human_size(os.path.getsize(ipa_path))}")
        ipa = IPA(ipa_path)
        info = ipa.info()
        report.bundle_id = info["bundle_id"]
        report.archs = info["archs"]
        report.size_before = info["size"]
        step(f"🔎 {info['bundle_id']} · {', '.join(info['archs'])} · {info['size_human']}")

        binp = ipa.binary_path
        with open(binp, "rb") as fh:
            original = fh.read()
        step("💉 Inject LC_LOAD_DYLIB")
        injected, inj = inject_dylib(original, dylib_install_path)
        if inj.get("status") == "already_injected":
            report.mode = "đã có sẵn (bỏ qua)"
        else:
            report.mode = inj.get("mode", "")
        if injected != original:
            with open(binp, "wb") as fh:
                fh.write(injected)

        ok, summaries = verify_injection(binp, dylib_install_path)
        if not ok:
            raise InjectError("verify thất bại: parse lại không thấy LC_LOAD_DYLIB")
        step(f"✅ Verify load command OK ({len(summaries)} arch)")

        if dylib_file:
            dest, dsize = install_dylib(ipa.app_path, dylib_file, dylib_install_path)
            report.dylib_name = os.path.basename(dest)
            report.dylib_size = dsize
            step(f"📎 Nhúng {report.dylib_name} ({human_size(dsize)}) vào .app")
        else:
            report.warnings.append(
                "chưa nhúng file .dylib vào bundle → mở app sẽ crash "
                "(dyld: library not loaded). Gửi kèm OWNGATE.dylib.")

        if gate_config:
            cfg_path = write_gate_config(ipa.app_path, gate_config, gate_config_name)
            report.gate_app_id = gate_config.get("app_id", "")
            report.gate_endpoint = (gate_config.get("validate_url")
                                    or gate_config.get("endpoint", ""))
            report.gate_mode = gate_config.get("mode", "")
            step(f"⚙️ Ghi {os.path.basename(cfg_path)} cho {report.gate_app_id}")

        if do_sign:
            step("🔏 Ký lại")
            strip_signature(binp)
            # copy dylib vào app nếu người dùng đưa file thật
            signed = sign_app(ipa.app_path, signer, entitlements,
                              progress=lambda i, n, f: step(f"   ký {i}/{n} {os.path.basename(f)}"))
            report.signed = True
            report.signer = next((r["kind"] for r in signed
                                  if r.get("kind") and r.get("kind") != "skipped"), "")
            skipped = [r for r in signed if r.get("kind") == "skipped"]
            for r in skipped:
                msg = (f"⚠️ bỏ qua binary con hỏng: {os.path.basename(r.get('file', '?'))} "
                       f"({str(r.get('error'))[:90]})")
                report.warnings.append(msg)
                step(msg)
            if skipped:
                step(f"⚠️ {len(skipped)}/{len(signed)} binary con không ký được "
                     f"(file cụt/rác) — binary chính vẫn ký OK")
            report.verify = verify_signature(binp, signer)
            step("✅ Ký xong" + ("" if not report.verify or report.verify.get("ok")
                                 else " (verify báo lỗi!)"))
        else:
            step("⚠️ Bỏ qua ký (--no-sign)")

        if gate_post:
            extra = gate_post(ipa.app_path) if callable(gate_post) else gate_post
            for fname, content in (extra or {}).items():
                safe = str(fname).replace("\\", "/")
                if safe.startswith("/") or ".." in safe.split("/"):
                    raise InjectError(f"đường dẫn file gate không hợp lệ: {fname}")
                fp = os.path.join(ipa.app_path, *safe.split("/"))
                fparent = os.path.dirname(fp)
                if fparent and not os.path.isdir(fparent):
                    os.makedirs(fparent, exist_ok=True)
                if isinstance(content, (dict, list)):
                    content = json.dumps(content, ensure_ascii=False, indent=2) + "\n"
                if isinstance(content, str):
                    content = content.encode("utf-8")
                with open(fp, "wb") as fh:
                    fh.write(content)
                os.chmod(fp, 0o644)
                step(f"📝 Ghi {safe} ({len(content)} byte)")

        step("🗜 Đóng gói IPA")
        ipa.pack(out_path)
        report.size_after = os.path.getsize(out_path)
        report.out_path = out_path
        report.ok = True
        step(f"🎉 Xong: {human_size(report.size_after)}")
    except (IPAError, MachOError, InjectError, SignError, OSError) as exc:
        report.error = str(exc)
        report.ok = False
    finally:
        if ipa is not None:
            ipa.cleanup()
    return report


# ─────────────────────────────────────────────────────────────────────────────
# PUBLIC API — chỉ cần hàm này
# ─────────────────────────────────────────────────────────────────────────────


def _load_pubkey(public_key):
    """Nhận base64 trực tiếp, hoặc '@duong/dan/file.pem'."""
    if isinstance(public_key, str) and public_key.startswith("@"):
        with open(public_key[1:], "r", encoding="utf-8") as fh:
            return fh.read().strip()
    return (public_key or "").strip()


def owngate_inject(ipa_path, out_path, dylib_path, endpoint="", app_id="",
                   public_key="", key_prefix="IPA", alg=GATE_DEFAULT_ALG,
                   mode="enforce", on_missing_config="allow",
                   do_sign=True, signer=None, entitlements=None,
                   install_path=DEFAULT_DYLIB_PATH, extra_config=None,
                   progress=None, profile="auto", private_key="",
                   integrity_file="", new_pubkey="", dev_key="",
                   new_validate_url=""):
    """
    Chạy trọn pipeline gate trong 1 lần gọi. Trả về dict:

      {
        "ok": bool, "error": str, "out_path": str,
        "size_before": int, "size_after": int,
        "signer": str, "verify": dict, "profile": "owngate"|"zyrex",
        "steps": [str, ...]      # log thật, để bot in ra cho user
      }

    profile="auto" (mặc định): dylib là ZyrexGate.dylib → tự chuyển sang hợp
    đồng ZyrexGate (ZyrexLicense.json + ZyrexIntegrity.json + RSA PKCS#1 v1.5).
    Dylib khác → hợp đồng OWNGATE cũ (OWNGateConfig.json + ES256/Ed25519).

    Tham số riêng của ZyrexGate:
      private_key    : PEM RSA (chuỗi hoặc '@duongdan/key.pem') — ký payload
                       ZyrexIntegrity.json; thuật toán PKCS#1 v1.5 / SHA-256.
      integrity_file : ZyrexIntegrity.json đã ký sẵn (thay cho private_key).
      new_pubkey     : thay RSA public key nhúng trong dylib (cùng độ dài base64)
                       để dùng server + private key của bạn.
      new_validate_url : đổi validate_url/challenge_url nhúng trong dylib
                       (vd https://<worker>/api/v1/validate) — CFString patch.

    Không bao giờ ném exception ra ngoài — bot của bạn không bị chết vì 1 IPA hỏng.
    """
    steps = []

    def step(msg):
        steps.append(msg)
        if progress:
            try:
                progress(msg)
            except Exception:
                pass

    out = {"ok": False, "error": "", "out_path": "", "steps": steps,
           "size_before": 0, "size_after": 0, "signer": "", "verify": {},
           "profile": ""}

    tmp_dylib = ""
    try:
        if not os.path.isfile(ipa_path):
            raise InjectError(f"không thấy IPA: {ipa_path}")
        if not os.path.isfile(dylib_path):
            raise InjectError(f"không thấy file dylib: {dylib_path}")

        with open(dylib_path, "rb") as fh:
            dylib_bytes = fh.read()

        prof = profile if profile in ("owngate", "zyrex") else (
            "zyrex" if is_zyrex_dylib(dylib_bytes) else "owngate")
        step(f"🧬 Profile: {prof}")

        if prof == "zyrex":
            dylib_use = dylib_path
            if new_pubkey:
                dylib_bytes = zyrex_patch_pubkey(dylib_bytes, new_pubkey)
                tmp_dylib = f"{out_path}.zyrex.dylib"
                with open(tmp_dylib, "wb") as fh:
                    fh.write(dylib_bytes)
                dylib_use = tmp_dylib
                step("🔑 Đã thay public key nhúng trong dylib")
            if new_validate_url:
                cur_url = zyrex_contract(dylib_bytes)["validate_url"]
                if (new_validate_url.rstrip("/") != (cur_url or "").rstrip("/")):
                    dylib_bytes = zyrex_patch_url(dylib_bytes, new_validate_url)
                    tmp_dylib = f"{out_path}.zyrex.dylib"
                    with open(tmp_dylib, "wb") as fh:
                        fh.write(dylib_bytes)
                    dylib_use = tmp_dylib
                    step(f"🔗 Đã đổi validate_url trong dylib → {new_validate_url}")

            contract = zyrex_contract(dylib_bytes)
            if not contract["validate_url"] or not contract["public_key_der"]:
                raise InjectError(
                    "không đọc được validate_url/public_key_der trong ZyrexGate.dylib")
            app_id = (app_id or "").strip()
            if not app_id:
                raise InjectError("thiếu app_id (bundle id) cho ZyrexLicense.json")

            if not private_key and not integrity_file:
                private_key = _zyrex_find_key(dylib_path)
                if private_key:
                    step("🔐 Dùng private key tìm thấy (env / cạnh dylib)")

            cfg = zyrex_license_config(
                app_id=app_id,
                validate_url=contract["validate_url"],
                public_key_der=contract["public_key_der"],
                telegram_url=contract.get("telegram_url") or ZYREX_CONTACT_URL,
            )
            if extra_config:
                cfg.update(extra_config)

            def _post(app_path):
                if integrity_file:
                    with open(integrity_file, "rb") as fh:
                        return {ZYREX_INTEGRITY_NAME: fh.read()}
                if private_key:
                    return {ZYREX_INTEGRITY_NAME: zyrex_integrity(app_path, app_id, private_key)}
                return {}

            report = inject_ipa(
                ipa_path, out_path,
                dylib_install_path=ZYREX_INSTALL_PATH,
                do_sign=do_sign,
                signer=signer,
                entitlements=entitlements,
                progress=step,
                dylib_file=dylib_use,
                gate_config=cfg,
                gate_config_name=ZYREX_LICENSE_NAME,
                gate_post=_post,
            )
            if report.ok and not integrity_file and not private_key:
                report.warnings.append(
                    "thiếu ZyrexIntegrity.json → ZyrexGate sẽ tự thoát: truyền "
                    "private_key (PEM khớp public key trong dylib) hoặc integrity_file")
        else:
            if not endpoint:
                raise InjectError("thiếu endpoint của server gate")
            cfg = build_gate_config(
                endpoint=endpoint,
                app_id=app_id or "",
                key_prefix=key_prefix or "IPA",
                alg=alg or GATE_DEFAULT_ALG,
                mode=mode or "enforce",
                public_key=_load_pubkey(public_key),
                on_missing_config=on_missing_config or "allow",
                dev_key=dev_key or "",
            )
            if extra_config:
                cfg.update(extra_config)

            report = inject_ipa(
                ipa_path, out_path,
                dylib_install_path=install_path,
                do_sign=do_sign,
                signer=signer,
                entitlements=entitlements,
                progress=step,
                dylib_file=dylib_path,
                gate_config=cfg,
            )

        out.update({
            "ok": bool(report.ok),
            "error": report.error or "",
            "out_path": report.out_path or "",
            "size_before": report.size_before,
            "size_after": report.size_after,
            "signer": getattr(report, "signer", "") or "",
            "verify": getattr(report, "verify", None) or {},
            "profile": prof,
            "warnings": list(getattr(report, "warnings", []) or []),
        })
    except Exception as exc:  # bot không được chết vì 1 IPA hỏng
        out["ok"] = False
        out["error"] = f"{type(exc).__name__}: {exc}"
        step(f"❌ {out['error']}")
    finally:
        if tmp_dylib:
            try:
                os.remove(tmp_dylib)
            except OSError:
                pass
    return out


# ─────────────────────────────────────────────────────────────────────────────
# PART 7 · ZyrexGate.dylib profile
# ─────────────────────────────────────────────────────────────────────────────
#
# ZyrexGate.dylib (arm64, ~126 KB) KHÔNG đọc OWNGateConfig.json. Hợp đồng của
# nó (dịch ngược từ chính dylib — boo/0x4314, verify:nonce:availability: @0x6304,
# integrityOK @0x5210, decodeSigned: @0x4dfc):
#
#   ZyrexLicense.json   (mainBundle, cạnh binary)
#       app_id          : phải trùng appId của dylib (3..64 ký tự)
#       validate_url    : PHẢI bằng đúng chuỗi nhúng trong dylib
#       public_key_der  : PHẢI bằng đúng chuỗi base64 nhúng trong dylib
#                         (RSA-2048, PKCS#1 RSAPublicKey DER)
#       telegram_url    : "https://t.me/zyrexcrack" (dylib so isEqualToString)
#
#   ZyrexIntegrity.json {"payload": "<json string>", "signature": "<base64>"}
#       payload JSON cần: type="bundle-integrity", version=2, app_id,
#         bundle_id, main_sha256, sdk_sha256, config_sha256, contact_url
#         • main_sha256   = codeDigest(binary chính): sha256 trên
#                           (sectname16 + segname16 + size u64 + data) của mọi
#                           section thuộc __TEXT / __DATA_CONST / __DATA
#                           (bỏ __LINKEDIT → ký lại ad-hoc không đổi hash)
#         • sdk_sha256    = sha256(Frameworks/ZyrexGate.dylib)
#         • config_sha256 = sha256(ZyrexLicense.json)
#       • release_id = sha256_hex(payload string) — dylib tự tính từ payload
#         rồi nhét vào search; server phải echo lại trong response.
#       • signature = RSA PKCS#1 v1.5 / SHA-256 trên bytes "payload" (base64),
#         verify bằng SecKeyVerifySignature + public key nhúng.
#
#   Server (POST, Content-Type: application/json):
#       /api/v1/validate  → {"app_id","release_id","protocol":2,"key","device_id","nonce"}
#       /api/v2/challenge → {"app_id","release_id","nonce"}
#       trả về {"payload": "<json string>", "signature": "<base64>"}
#         validate payload   : expires_at, issued_at, app_id, release_id, nonce,
#                              protocol=2, valid(bool), device_id
#         challenge payload  : expires_at, issued_at, app_id, release_id, nonce,
#                              protocol=2, type="availability"
#       dylib bắt: issued_at >= 1, 1 <= expires_at - issued_at <= 15 (giây),
#                  app_id / release_id / nonce phải trùng request
#       lỗi: {"code":"KEY_NOT_FOUND|LICENSE_EXPIRED|LICENSE_REVOKED|DEVICE_LIMIT",
#             "message":"..."}
# ─────────────────────────────────────────────────────────────────────────────

ZYREX_DYLIB_NAME = "ZyrexGate.dylib"
ZYREX_INSTALL_PATH = "@executable_path/Frameworks/ZyrexGate.dylib"
ZYREX_LICENSE_NAME = "ZyrexLicense.json"
ZYREX_INTEGRITY_NAME = "ZyrexIntegrity.json"
ZYREX_PROTOCOL = 2
ZYREX_TOKEN_TTL = 10
ZYREX_MAX_TTL = 15
ZYREX_CONTACT_URL = "https://t.me/zyrexcrack"
ZYREX_TELEGRAM_URL = "https://t.me/zyrexcrack"
ZYREX_ERROR_CODES = ("KEY_NOT_FOUND", "LICENSE_EXPIRED", "LICENSE_REVOKED", "DEVICE_LIMIT")

_ZYREX_PUBKEY_RE = re.compile(rb"MII[A-Za-z0-9+/]{150,}={0,2}")
_ZYREX_VALIDATE_RE = re.compile(rb"https://[A-Za-z0-9._\-]+/api/v1/validate")
_ZYREX_TG_RE = re.compile(rb"https://t\.me/[A-Za-z0-9_]+")


def is_zyrex_dylib(data):
    """File này có phải ZyrexGate.dylib không (nhận bytes hoặc đường dẫn)."""
    if isinstance(data, (str, os.PathLike)):
        try:
            with open(data, "rb") as fh:
                data = fh.read()
        except OSError:
            return False
    data = bytes(data or b"")
    return b"ZyrexLicense" in data and b"ZyrexGate" in data


def _zyrex_sections(data):
    """Bảng section Mach-O 64 (seg, sect, addr, size, off, seg_addr, seg_off, seg_size)."""
    out = []
    if len(data) < 32 or _u32(data, 0) != MH_MAGIC_64:
        return out
    ncmds = _u32(data, 16)
    off = 32
    for _ in range(min(ncmds, 0x400)):
        if off + 8 > len(data):
            break
        cmd, sz = struct.unpack_from("<II", data, off)
        if sz < 8 or off + sz > len(data):
            break
        if cmd == LC_SEGMENT_64 and sz >= 0x48:
            seg = data[off + 8:off + 24].split(b"\0")[0].decode("latin1")
            vmaddr = struct.unpack_from("<Q", data, off + 24)[0]
            vmsize = struct.unpack_from("<Q", data, off + 32)[0]
            foff = struct.unpack_from("<Q", data, off + 40)[0]
            fs = struct.unpack_from("<Q", data, off + 48)[0]
            nsects = _u32(data, off + 64)
            p = off + 72
            for _i in range(nsects):
                if p + 80 > off + sz:
                    break
                sn = data[p:p + 16].split(b"\0")[0].decode("latin1")
                addr = struct.unpack_from("<Q", data, p + 32)[0]
                size = struct.unpack_from("<Q", data, p + 40)[0]
                fo = _u32(data, p + 48)
                out.append({"seg": seg, "sect": sn, "addr": addr, "size": size,
                            "off": fo, "seg_addr": vmaddr, "seg_off": foff,
                            "seg_size": fs})
                p += 80
        off += sz
    return out


def _zyrex_cfstrings(data):
    """Các chuỗi CFString constant thực sự được code tham chiếu (record 32B)."""
    secs = _zyrex_sections(data)
    cf = next((s for s in secs if s["sect"] == "__cfstring"), None)
    if not cf:
        return []
    out = []
    end = cf["off"] + cf["size"]
    for p in range(cf["off"], min(end, len(data)) - 24, 8):
        isa, ptr, ln = struct.unpack_from("<QQQ", data, p)
        if isa >= 0x10000 or not (0 < ln < 4096):
            continue
        if not (0 < ptr < len(data)) or ptr + ln > len(data):
            continue
        try:
            ss = data[ptr:ptr + ln].decode("ascii")
        except UnicodeDecodeError:
            continue
        if ss:
            out.append((ptr, ss))
    return out


def zyrex_contract(data):
    """Đọc chuỗi nhúng trong ZyrexGate.dylib: validate_url, public key, telegram.

    Sau khi vá public key/URL thì gọi lại hàm này để lấy chuỗi mới (config
    phải ghi đúng chuỗi đang có trong dylib). Ưu tiên CFString mà code thật
    sự trỏ tới — vì khi vá URL, chuỗi cũ vẫn còn nằm lại trong __cstring.
    """
    if isinstance(data, (str, os.PathLike)):
        with open(data, "rb") as fh:
            data = fh.read()
    data = bytes(data or b"")
    cf = _zyrex_cfstrings(data)
    vu_s = tg_s = pk_s = ""
    for _ptr, ss in cf:
        if not vu_s and ss.startswith("https://") and ss.endswith("/api/v1/validate"):
            vu_s = ss
        if not tg_s and ss.startswith("https://t.me/"):
            tg_s = ss
        if not pk_s and ss.startswith("MII") and len(ss) >= 150:
            pk_s = ss
    pk = _ZYREX_PUBKEY_RE.search(data)
    vu = _ZYREX_VALIDATE_RE.search(data)
    tg = _ZYREX_TG_RE.search(data)
    out = {
        "public_key_der": pk_s or (pk.group(0).decode("ascii") if pk else ""),
        "validate_url": vu_s or (vu.group(0).decode("ascii") if vu else ""),
        "telegram_url": tg_s or (tg.group(0).decode("ascii") if tg else ZYREX_TELEGRAM_URL),
    }
    out["challenge_url"] = (out["validate_url"].replace("/api/v1/validate",
                                                         "/api/v2/challenge")
                            if out["validate_url"] else "")
    return out


def zyrex_patch_url(dylib, validate_url):
    """Đổi validate_url/challenge_url nhúng trong ZyrexGate.dylib.

    URL cũ nằm trong __cstring và được code trỏ qua CFString constant trong
    __DATA_CONST.__cfstring (record 32B: isa, data_ptr, length, pad). Chuỗi
    mới dài hơn chỗ cũ → ghi vào vùng đệm 0 cuối segment __TEXT rồi sửa
    con trỏ + length của CFString.
    """
    data = dylib
    if isinstance(dylib, (str, os.PathLike)):
        with open(dylib, "rb") as fh:
            data = fh.read()
    data = bytes(data or b"")
    val = (validate_url or "").strip()
    if "/api/v1/validate" not in val:
        raise InjectError("validate_url phải có dạng https://host/api/v1/validate")
    ch = val.replace("/api/v1/validate", "/api/v2/challenge")
    secs = _zyrex_sections(data)
    text_secs = [s for s in secs if s["seg"] == "__TEXT"]
    if not text_secs:
        raise InjectError("dylib không có segment __TEXT")
    seg = text_secs[0]
    cursor = [max(s["off"] + s["size"] for s in text_secs),
              min(len(data), seg["seg_off"] + seg["seg_size"]),
              seg["seg_addr"] - seg["seg_off"]]
    buf = bytearray(data)
    cur = zyrex_contract(data)
    for old, nw in ((cur["validate_url"], val), (cur["challenge_url"], ch)):
        if not old:
            raise InjectError("không đọc được URL cũ trong dylib")
        fo = data.find(old.encode() + b"\0")
        if fo < 0:
            raise InjectError("không thấy chuỗi URL cũ trong file")
        sec = next((s for s in secs if s["off"] <= fo < s["off"] + s["size"]), None)
        if sec:
            old_va = sec["addr"] + (fo - sec["off"])
        else:
            # chuỗi đã dồn vào vùng đệm segment (lần vá trước) → map theo segment
            seg0 = next((s for s in secs
                         if s["seg_off"] <= fo < s["seg_off"] + s["seg_size"]), None)
            if not seg0:
                raise InjectError("không xác định được địa chỉ URL cũ")
            old_va = seg0["seg_addr"] + (fo - seg0["seg_off"])
        nb = nw.encode()
        need = len(nb) + 1
        i = cursor[0]
        while i + need <= cursor[1] and any(buf[i:i + need]):
            i += 1
        if i + need > cursor[1]:
            raise InjectError("hết chỗ trống trong __TEXT để chèn URL mới")
        new_va = i + cursor[2]
        buf[i:i + need] = nb + b"\0"
        cursor[0] = i + need
        pat = struct.pack("<Q", old_va)
        patched = 0
        p = 0
        while True:
            p = data.find(pat, p)
            if p < 0:
                break
            if struct.unpack_from("<Q", buf, p + 8)[0] == len(old.encode()):
                struct.pack_into("<Q", buf, p, new_va)
                struct.pack_into("<Q", buf, p + 8, len(nb))
                patched += 1
            p += 1
        if not patched:
            raise InjectError("không thấy CFString trỏ tới URL cũ")
    return bytes(buf)


def zyrex_code_digest(path):
    """_codeDigest của ZyrexGate — main_sha256.

    sha256 trên (sectname16 + segname16 + size u64 LE + data) của mọi section
    thuộc __TEXT / __DATA_CONST / __DATA. Chỉ nhận Mach-O 64 arm64 thin, file
    < 64 MB (dylib từ chối fat / quá lớn → trả "").
    """
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return ""
    if len(data) < 32 or len(data) >= 0x4000001:
        return ""
    if _u32(data, 0) != MH_MAGIC_64 or _u32(data, 4) != 0x0100000C:
        return ""
    ncmds = _u32(data, 16)
    sizeofcmds = _u32(data, 20)
    end = 32 + sizeofcmds
    if ncmds > 0x400 or end > len(data):
        return ""
    want = {b"__TEXT", b"__DATA_CONST", b"__DATA"}
    buf = bytearray()
    off = 32
    for _ in range(ncmds):
        if off + 8 > end:
            return ""
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmdsize < 8 or off + cmdsize > end:
            return ""
        if cmd == LC_SEGMENT_64 and cmdsize >= 0x48:
            nsects = _u32(data, off + 0x40)
            if 0x48 + nsects * 0x50 > cmdsize:
                return ""
            for i in range(nsects):
                p = off + 0x48 + i * 0x50
                seg_raw = data[p + 16:p + 32]
                if seg_raw.split(b"\0", 1)[0] not in want:
                    continue
                size = struct.unpack_from("<Q", data, p + 0x28)[0]
                foff = _u32(data, p + 0x30)
                if not size or not foff or foff + size > len(data):
                    continue
                buf += data[p:p + 16] + seg_raw + struct.pack("<Q", size)
                buf += data[foff:foff + size]
        off += cmdsize
    if not buf:
        return ""
    return hashlib.sha256(bytes(buf)).hexdigest()


def zyrex_file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def zyrex_license_config(app_id, validate_url, public_key_der,
                         telegram_url=ZYREX_TELEGRAM_URL):
    """Nội dung ZyrexLicense.json (đúng khoá dylib đọc)."""
    if not app_id:
        raise InjectError("thiếu app_id cho ZyrexLicense.json")
    if not validate_url:
        raise InjectError("thiếu validate_url cho ZyrexLicense.json")
    if not public_key_der:
        raise InjectError("thiếu public_key_der cho ZyrexLicense.json")
    return {
        "app_id": app_id,
        "validate_url": validate_url,
        "public_key_der": public_key_der,
        "telegram_url": telegram_url or ZYREX_TELEGRAM_URL,
    }


def _zyrex_load_private_key(private_key):
    """PEM trực tiếp, hoặc '@/duong/dan/key.pem'."""
    pem = private_key
    if isinstance(pem, bytes):
        pem = pem.decode("utf-8", "replace")
    pem = (pem or "").strip()
    if pem.startswith("@"):
        with open(pem[1:], "r", encoding="utf-8") as fh:
            pem = fh.read()
    if "\\n" in pem and "-----BEGIN" in pem:
        pem = pem.replace("\\n", "\n")
    return pem.strip()


def zyrex_sign(blob, private_key):
    """RSA PKCS#1 v1.5 / SHA-256 → base64 (đúng thứ SecKeyVerifySignature đòi)."""
    if isinstance(blob, (dict, list)):
        blob = json.dumps(blob, ensure_ascii=False, separators=(",", ":"))
    data = blob.encode("utf-8") if isinstance(blob, str) else bytes(blob)
    pem = _zyrex_load_private_key(private_key)
    if not pem:
        raise InjectError("thiếu private key (PEM) để ký payload ZyrexGate")
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
    except ImportError as exc:  # pragma: no cover
        raise InjectError("cần thư viện `cryptography` để ký RSA PKCS#1 v1.5") from exc
    key = serialization.load_pem_private_key(pem.encode("utf-8"), password=None)
    sig = key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    return base64.b64encode(sig).decode("ascii")


def zyrex_integrity_payload(app_path, app_id, bundle_id=None, contact_url=None):
    """Payload JSON cho ZyrexIntegrity.json (dict, chưa ký)."""
    info = {}
    info_p = os.path.join(app_path, "Info.plist")
    if os.path.isfile(info_p):
        try:
            with open(info_p, "rb") as fh:
                info = plistlib.loads(fh.read()) or {}
        except Exception:
            info = {}
    bid = bundle_id or info.get("CFBundleIdentifier") or ""
    exe = info.get("CFBundleExecutable") or ""
    binp = os.path.join(app_path, exe) if exe else ""
    if not binp or not os.path.isfile(binp):
        for cand in sorted(os.listdir(app_path)):
            full = os.path.join(app_path, cand)
            if os.path.isfile(full) and is_macho(open(full, "rb").read(8)):
                binp = full
                break
    if not binp or not os.path.isfile(binp):
        raise InjectError("không thấy binary chính của .app để tính main_sha256")

    sdk_p = os.path.join(app_path, "Frameworks", ZYREX_DYLIB_NAME)
    cfg_p = os.path.join(app_path, ZYREX_LICENSE_NAME)
    if not os.path.isfile(sdk_p):
        raise InjectError(f"không thấy {ZYREX_DYLIB_NAME} trong Frameworks/ — cần nhúng dylib trước khi ký")
    if not os.path.isfile(cfg_p):
        raise InjectError(f"không thấy {ZYREX_LICENSE_NAME} trong .app")

    return {
        "type": "bundle-integrity",
        "version": 2,
        "app_id": app_id,
        "bundle_id": bid,
        "main_sha256": zyrex_code_digest(binp),
        "sdk_sha256": zyrex_file_sha256(sdk_p),
        "config_sha256": zyrex_file_sha256(cfg_p),
        "contact_url": contact_url or ZYREX_CONTACT_URL,
    }


def zyrex_integrity(app_path, app_id, private_key, bundle_id=None, contact_url=None):
    """Dựng ZyrexIntegrity.json = {"payload": <json string>, "signature": b64}.

    Phải gọi SAU khi đã inject + ghi ZyrexLicense.json + ký lại app (vì
    main_sha256 là hash của binary bản cuối).
    """
    payload = zyrex_integrity_payload(app_path, app_id, bundle_id=bundle_id,
                                      contact_url=contact_url)
    payload_s = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return {"payload": payload_s, "signature": zyrex_sign(payload_s, private_key)}


def zyrex_release_id(integrity):
    """release_id = sha256 hex của đúng chuỗi `payload` trong ZyrexIntegrity.json."""
    if isinstance(integrity, dict):
        integrity = integrity.get("payload", "")
    if not isinstance(integrity, str):
        raise InjectError("release_id cần chuỗi payload của ZyrexIntegrity.json")
    return hashlib.sha256(integrity.encode("utf-8")).hexdigest()


def zyrex_token_payload(app_id, release_id, nonce, kind="validate",
                        ttl=ZYREX_TOKEN_TTL, issued_at=None,
                        valid=True, device_id="", extra=None):
    """Payload JSON server phải ký cho dylib (verify:nonce:availability:).

    kind="validate"     → thêm valid + device_id  (trả lời /api/v1/validate)
    kind="availability" → thêm type="availability" (trả lời /api/v2/challenge)
    ttl bắt buộc 1..15 giây (dylib chặn expires_at-issued_at > 15).
    """
    now = int(time.time()) if issued_at is None else int(issued_at)
    ttl = int(ttl)
    if not 1 <= ttl <= ZYREX_MAX_TTL:
        raise InjectError(f"ttl phải 1..{ZYREX_MAX_TTL} giây (dylib chặn quá hạn)")
    out = {
        "issued_at": now,
        "expires_at": now + ttl,
        "app_id": app_id,
        "release_id": release_id,
        "nonce": nonce,
        "protocol": ZYREX_PROTOCOL,
    }
    if kind == "availability":
        out["type"] = "availability"
    else:
        out["valid"] = bool(valid)
        out["device_id"] = device_id or ""
    if extra:
        out.update(extra)
    return out


def zyrex_signed_reply(payload, private_key):
    """payload (dict hoặc str) → {"payload": str, "signature": b64} gửi cho dylib."""
    s = payload if isinstance(payload, str) else json.dumps(
        payload, ensure_ascii=False, separators=(",", ":"))
    return {"payload": s, "signature": zyrex_sign(s, private_key)}


def zyrex_error_reply(code, message=""):
    """Response lỗi cho dylib (hiện chữ `message` lên màn hình gate)."""
    return {"code": code, "message": message or ""}


def zyrex_patch_pubkey(dylib, new_public_key_der):
    """Thay RSA public key nhúng trong ZyrexGate.dylib bằng key của bạn.

    ZyrexGate so chuỗi này KHẢM (isEqualToString) với `public_key_der` trong
    ZyrexLicense.json → sau khi vá, dùng zyrex_contract() đọc lại chuỗi mới để
    ghi config. Key mới phải CÙNG ĐỘ DÀI base64 (RSA-2048 PKCS#1 DER = 392 ký
    tự). Trả về bytes dylib đã vá.
    """
    data = dylib
    if isinstance(dylib, (str, os.PathLike)):
        with open(dylib, "rb") as fh:
            data = fh.read()
    data = bytes(data or b"")
    m = _ZYREX_PUBKEY_RE.search(data)
    if not m:
        raise InjectError("không thấy public key RSA nhúng trong dylib")
    new = (new_public_key_der or "").strip().encode("ascii", "ignore")
    if len(new) != len(m.group(0)):
        raise InjectError(
            f"public key mới phải dài đúng {len(m.group(0))} ký tự base64 "
            f"(đang {len(new)})")
    return data[:m.start()] + new + data[m.end():]


def _zyrex_find_key(dylib_path):
    """Tìm private key PEM cho ZyrexGate: env ZYREX_PRIVATE_KEY / OWNGATE_PRIVATE_KEY
    hoặc file cạnh dylib (ZyrexGate.key / private.pem / private_key.pem)."""
    env = (os.getenv("ZYREX_PRIVATE_KEY") or os.getenv("OWNGATE_PRIVATE_KEY") or "").strip()
    if env:
        return env if "-----BEGIN" in env or env.startswith("@") else "@" + env
    try:
        d = os.path.dirname(os.path.abspath(dylib_path))
    except Exception:
        return ""
    for name in ("ZyrexGate.key", "private.pem", "private_key.pem", "zyrex_key.pem"):
        p = os.path.join(d, name)
        if os.path.isfile(p):
            return "@" + p
    return ""
