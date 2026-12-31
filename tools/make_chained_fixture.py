#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Sinh Mach-O arm64 / arm64e có LC_DYLD_CHAINED_FIXUPS thật để test U1.

Layout (giống binary iOS 15+ thật):
  __TEXT    vm 0x100000000 file 0x0000 size 0x8000+pad  (__text)
  __DATA    vm ...         file 0x8000+pad size 0x4000
  __LINKEDIT               file 0xC000+pad size 0x1000 (chained fixups blob)
Chain trong __DATA: ptr A → __TEXT (KHÔNG được dịch), ptr B → __DATA (phải +delta).

Tham số:
  room_pad > 0 : đẩy section đầu xuống → còn header room (test đường chèn thẳng)
  room_pad < 0 : section sát load command → hết room (test đường rebuild)
  encrypted    : thêm LC_ENCRYPTION_INFO_64 cryptid=1 (FairPlay) → phải bị từ chối
  dylib        : thêm LC_LOAD_DYLIB có sẵn (test repoint)
  arm64e       : pointer_format=ARM64E_USERLAND + 1 auth rebase
"""
from __future__ import annotations
import struct
import sys
from pathlib import Path

MH_MAGIC_64 = 0xFEEDFACF
CPU_ARM64 = 0x0100000C
CPU_ARM64E = 0x0100000C
MH_EXECUTE = 2
LC_SEGMENT_64 = 0x19
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_MAIN = 0x80000028
LC_SYMTAB = 0x2
LC_BUILD_VERSION = 0x32
LC_ENCRYPTION_INFO_64 = 0x2C
LC_LOAD_DYLIB = 0xC
PTR_64_OFFSET = 6
PTR_ARM64E_USERLAND = 9
IMAGE_BASE = 0x100000000
TEXT_S, DATA_S, LINK_S = 0x8000, 0x4000, 0x1000


def seg(name, vmaddr, vmsize, fileoff, filesize, sects, initprot=5):
    size = 72 + 80 * len(sects)
    b = bytearray(size)
    struct.pack_into("<II", b, 0, LC_SEGMENT_64, size)
    b[8:24] = name.encode().ljust(16, b"\0")
    struct.pack_into("<QQQQ", b, 24, vmaddr, vmsize, fileoff, filesize)
    struct.pack_into("<IIII", b, 56, 7, initprot, len(sects), 0)
    q = 72
    for sn, addr, sz, off, al, fl in sects:
        b[q:q + 16] = sn.encode().ljust(16, b"\0")
        b[q + 16:q + 32] = name.encode().ljust(16, b"\0")
        struct.pack_into("<QQ", b, q + 32, addr, sz)
        struct.pack_into("<II", b, q + 48, off, al)
        struct.pack_into("<I", b, q + 64, fl)
        q += 80
    return bytes(b)


def dylib_cmd(path: str) -> bytes:
    nm = path.encode() + b"\0"
    size = (24 + len(nm) + 7) // 8 * 8
    b = bytearray(size)
    struct.pack_into("<II", b, 0, LC_LOAD_DYLIB, size)
    struct.pack_into("<IIII", b, 8, 24, 2, 0x10000, 0x10000)
    b[24:24 + len(nm)] = nm
    return bytes(b)


def build(room_pad: int = 0, encrypted: bool = False, dylib: str = "",
          arm64e: bool = False, objc: bool = False, full_lc: bool = False) -> bytes:
    tight = room_pad < 0
    pad = 0 if tight else room_pad
    text_off = 0x4000 + pad
    text_addr = IMAGE_BASE + text_off

    segs = b""
    segs += seg("__TEXT", IMAGE_BASE, TEXT_S + pad, 0, TEXT_S + pad,
                [("__text", text_addr, 0x40, text_off, 2, 0x80000400)])
    data_sects = [("__data", IMAGE_BASE + TEXT_S + pad, 0x100, TEXT_S + pad, 3, 0)]
    if objc:
        data_sects.append(("__objc_classlist", IMAGE_BASE + TEXT_S + pad + 0x200,
                           0x8, TEXT_S + pad + 0x200, 3, 0x10000000))
    segs += seg("__DATA", IMAGE_BASE + TEXT_S + pad, DATA_S, TEXT_S + pad, DATA_S, data_sects)
    segs += seg("__LINKEDIT", IMAGE_BASE + TEXT_S + pad + DATA_S, LINK_S,
                0xC000 + pad, LINK_S, [], initprot=1)

    starts = bytearray()
    starts += struct.pack("<I", 3)
    starts += struct.pack("<I", 0)
    starts += struct.pack("<I", 16)
    starts += struct.pack("<I", 0)
    fmt = PTR_ARM64E_USERLAND if arm64e else PTR_64_OFFSET
    sis = bytearray()
    sis += struct.pack("<IHHQIH", 30, 0x4000, fmt, TEXT_S + pad, 0, 1)
    sis += struct.pack("<H", 0x10)
    starts += sis
    blob = struct.pack("<IIIIIII", 0, 28, 0, 0, 0, 0, 0) + starts
    blob = blob.ljust(0x100, b"\0")

    extra = b""
    if encrypted:
        extra += struct.pack("<IIIIII", LC_ENCRYPTION_INFO_64, 24, text_off, 0x40, 1, 0)
    if dylib:
        extra += dylib_cmd(dylib)
    if objc:
        extra += dylib_cmd("/usr/lib/libobjc.A.dylib")
    if full_lc:
        extra += struct.pack("<IIIIIIIIIIIIIIIIIIII",
                             0xB, 80, 0, 0, 0, 0, 0, 0, 0xC100, 0, 0, 0,
                             0, 0, 0, 0, 0xC200, 0, 0, 7)
        extra += struct.pack("<IIII", 0x26, 16, 0xC300, 0x40)
    cmds = segs + struct.pack("<IIII", LC_DYLD_CHAINED_FIXUPS, 16,
                              0xC000 + pad, len(blob)) + extra
    cmds += struct.pack("<IIQQ", LC_MAIN, 24, text_off, 0)
    cmds += struct.pack("<IIIIII", LC_BUILD_VERSION, 24, 2, 0x000F0000, 0x000F0000, 0)
    cmds += struct.pack("<IIIIII", LC_SYMTAB, 24, 0, 0, 0, 0)

    ncmds = (7 + (1 if encrypted else 0) + (1 if dylib else 0)
             + (1 if objc else 0) + (2 if full_lc else 0))
    if tight:
        text_off = max(0x210, (32 + len(cmds) + 0x10 + 15) // 16 * 16)
        text_addr = IMAGE_BASE + text_off
        # dựng lại với offset mới
        segs = seg("__TEXT", IMAGE_BASE, TEXT_S, 0, TEXT_S,
                   [("__text", text_addr, 0x40, text_off, 2, 0x80000400)])
        data_sects = [("__data", IMAGE_BASE + TEXT_S, 0x100, TEXT_S, 3, 0)]
        if objc:
            data_sects.append(("__objc_classlist", IMAGE_BASE + TEXT_S + 0x200,
                               0x8, TEXT_S + 0x200, 3, 0x10000000))
        segs += seg("__DATA", IMAGE_BASE + TEXT_S, DATA_S, TEXT_S, DATA_S, data_sects)
        segs += seg("__LINKEDIT", IMAGE_BASE + TEXT_S + DATA_S, LINK_S, 0xC000, LINK_S,
                    [], initprot=1)
        extra = b""
        if encrypted:
            extra += struct.pack("<IIIIII", LC_ENCRYPTION_INFO_64, 24, text_off, 0x40, 1, 0)
        if dylib:
            extra += dylib_cmd(dylib)
        if objc:
            extra += dylib_cmd("/usr/lib/libobjc.A.dylib")
        if full_lc:
            extra += struct.pack("<IIIIIIIIIIIIIIIIIIII",
                                 0xB, 80, 0, 0, 0, 0, 0, 0, 0xC100, 0, 0, 0,
                                 0, 0, 0, 0, 0xC200, 0, 0, 7)
            extra += struct.pack("<IIII", 0x26, 16, 0xC300, 0x40)
        cmds = segs + struct.pack("<IIII", LC_DYLD_CHAINED_FIXUPS, 16, 0xC000, len(blob)) + extra
        cmds += struct.pack("<IIQQ", LC_MAIN, 24, text_off, 0)
        cmds += struct.pack("<IIIIII", LC_BUILD_VERSION, 24, 2, 0x000F0000, 0x000F0000, 0)
        cmds += struct.pack("<IIIIII", LC_SYMTAB, 24, 0, 0, 0, 0)

    hdr = struct.pack("<IIIIIIII", MH_MAGIC_64, CPU_ARM64E if arm64e else CPU_ARM64,
                      2 if arm64e else 0, MH_EXECUTE, ncmds, len(cmds), 0x00200085, 0)
    head = hdr + cmds
    if len(head) > text_off:
        raise SystemExit(f"fixture: cmds {len(head)} > text_off {text_off}")
    out = bytearray(TEXT_S + pad + DATA_S + LINK_S)
    out[0:len(head)] = head
    out[text_off:text_off + 8] = b"\x00\x00\x80\x52\xc0\x03\x5f\xd6"
    dbase = TEXT_S + pad
    if arm64e:
        a = (0x4000 + pad) | (1 << 51)
        bptr = (TEXT_S + pad) | (1 << 63)
    else:
        a = (0x4000 + pad) | (2 << 51)
        bptr = (TEXT_S + pad)
    struct.pack_into("<QQ", out, dbase + 0x40, a, bptr)
    out[0xC000 + pad:0xC000 + pad + len(blob)] = blob
    return bytes(out)


def build_fat(slices) -> bytes:
    """Ghép nhiều slice thành fat binary (magic 0xCAFEBABE)."""
    hdr = 8 + 20 * len(slices)
    body = bytearray()
    entries = []
    cur = hdr
    for cpu, sub, sl in slices:
        cur = (cur + 0x3FFF) // 0x4000 * 0x4000
        padn = cur - (hdr + len(body))
        if padn > 0:
            body += b"\0" * padn
        entries.append((cpu, sub, cur, len(sl), 14))
        body += sl
        cur += len(sl)
    head = struct.pack(">II", 0xCAFEBABE, len(slices))
    for cpu, sub, off, size, al in entries:
        head += struct.pack(">IIIII", cpu, sub, off, size, al)
    return head + bytes(body)


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("pad", nargs="?", default="0", help="0=thường, -1=tight (hết room), N=room")
    ap.add_argument("out", nargs="?", default="chained.bin")
    ap.add_argument("--encrypted", action="store_true")
    ap.add_argument("--dylib", action="store_true")
    ap.add_argument("--arm64e", action="store_true")
    a = ap.parse_args()
    data = build(int(a.pad, 0), a.encrypted,
                 "@rpath/OldLib.dylib" if a.dylib else "", a.arm64e)
    Path(a.out).write_bytes(data)
    print(f"OK {a.out} {len(data)}B pad={a.pad} enc={a.encrypted} dylib={a.dylib} arm64e={a.arm64e}")
