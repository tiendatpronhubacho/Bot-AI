#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Sinh Mach-O arm64 hợp lệ để test licensecrack S11 (xref chuỗi license).

Cấu trúc: __TEXT (header + __text + __cstring) / __DATA / __LINKEDIT.
Mỗi hàm trong __text là code arm64 thật (stp / adrp / add / cmp / cbz / ret)
để bộ dò prologue + xref + nhánh quyết định có cái mà đọc, không phải byte rác.
"""
from __future__ import annotations

import struct
import zipfile
from pathlib import Path
from typing import List, Tuple

BASE = 0x100000000
TEXT_FOFF = 0x4000
TEXT_SIZE = 0x2000
CSTR_FOFF = TEXT_FOFF + TEXT_SIZE
CSTR_SIZE = 0x1000
DATA_FOFF = CSTR_FOFF + CSTR_SIZE
DATA_SIZE = 0x1000
LINK_FOFF = DATA_FOFF + DATA_SIZE
LINK_SIZE = 0x1000

STP_X29_X30 = 0xA9BF7BFD
MOV_W0_0 = 0x52800000
MOV_W0_1 = 0x52800020
RET = 0xD65F03C0
NOP = 0xD503201F
CMP_W0_0 = 0x7100001F
B_EQ_8 = 0x54000040


def _seg(name: str, vmaddr: int, vmsize: int, fileoff: int, filesize: int,
         sects: List[Tuple], maxprot: int = 7, initprot: int = 5) -> bytes:
    cmdsize = 72 + 80 * len(sects)
    out = struct.pack("<II16sQQQQIIII", 0x19, cmdsize, name.encode(),
                      vmaddr, vmsize, fileoff, filesize, maxprot, initprot,
                      len(sects), 0)
    for sn, addr, size, off, flags in sects:
        out += struct.pack("<16s16sQQIIIIIIII", sn.encode(), name.encode(),
                           addr, size, off, 4, 0, 0, flags, 0, 0, 0)
    return out


def _adrp_add(reg: int, str_va: int, pc_va: int) -> Tuple[int, int]:
    page_pc = pc_va & ~0xFFF
    page_t = str_va & ~0xFFF
    pages = (page_t - page_pc) >> 12
    immlo = pages & 0x3
    immhi = (pages >> 2) & 0x7FFFF
    adrp = 0x90000000 | (immlo << 29) | (immhi << 5) | reg
    off = str_va & 0xFFF
    add = 0x91000000 | (off << 10) | (reg << 5) | reg
    return adrp, add


def build(text_funcs: List[dict], strings: List[str],
          encrypted: bool = False) -> bytes:
    """text_funcs: [{name, str_index, branch: bool}] — mỗi cái 1 hàm thật."""
    blob = bytearray(TEXT_SIZE)

    # bảng chuỗi trong __cstring + toạ độ VA
    cstr = bytearray()
    str_va = {}
    for i, s in enumerate(strings):
        raw = s.encode() + b"\0"
        str_va[i] = BASE + CSTR_FOFF + len(cstr)
        cstr += raw
    if len(cstr) > CSTR_SIZE:
        raise SystemExit("quá nhiều chuỗi cho fixture")

    pc = 0
    for fn in text_funcs:
        words: List[int] = [STP_X29_X30]
        if fn.get("str_index") is not None:
            va = str_va[fn["str_index"]]
            a, b = _adrp_add(0, va, BASE + TEXT_FOFF + pc + 4)
            words += [a, b]
        if fn.get("branch"):
            words += [CMP_W0_0, B_EQ_8, MOV_W0_0, RET, MOV_W0_1, RET]
        else:
            words += [MOV_W0_0, MOV_W0_1, RET]
        words += [NOP]
        for w in words:
            struct.pack_into("<I", blob, pc, w)
            pc += 4
    # đệm bằng ret cho tới hết vùng, phần còn lại là 0

    text_va = BASE + TEXT_FOFF
    cstr_va = BASE + CSTR_FOFF
    data_va = BASE + DATA_FOFF
    link_va = BASE + LINK_FOFF

    segs = _seg("__TEXT", BASE, TEXT_FOFF + TEXT_SIZE, 0, TEXT_FOFF + TEXT_SIZE,
                [("__text", text_va, TEXT_SIZE, TEXT_FOFF, 0x80000400),
                 ("__cstring", cstr_va, CSTR_SIZE, CSTR_FOFF, 0x2)])
    segs += _seg("__DATA", data_va, DATA_SIZE, DATA_FOFF, DATA_SIZE,
                 [("__data", data_va, DATA_SIZE, DATA_FOFF, 0)], maxprot=7, initprot=3)
    segs += _seg("__LINKEDIT", link_va, LINK_SIZE, LINK_FOFF, LINK_SIZE, [],
                 maxprot=7, initprot=1)

    ncmds = 3
    extra = b""
    if encrypted:
        # LC_ENCRYPTION_INFO_64: cryptid=1 → coi như còn mã hoá FairPlay
        extra = struct.pack("<IIIIII", 0x2C, 24, 0x4000, 0x1000, 1, 0)
        ncmds += 1
    hdr = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, ncmds,
                      len(segs) + len(extra), 0, 0)
    body = bytearray(hdr) + segs + extra
    body += b"\0" * (TEXT_FOFF - len(body))
    body += blob
    body += bytes(cstr).ljust(CSTR_SIZE, b"\0")
    body += b"\0" * DATA_SIZE
    body += b"\0" * LINK_SIZE
    return bytes(body)


def make_ipa(out: Path, bundle: str, exe: bytes, encrypted: bool = False) -> Path:
    app = "Payload/TestApp.app/"
    info = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0"><dict>'
        f"<key>CFBundleIdentifier</key><string>{bundle}</string>"
        "<key>CFBundleExecutable</key><string>TestApp</string>"
        "<key>CFBundleName</key><string>TestApp</string>"
        "<key>CFBundleShortVersionString</key><string>1.0</string>"
        "</dict></plist>"
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(app + "Info.plist", info)
        z.writestr(app + "TestApp", exe)
    return out


if __name__ == "__main__":
    import sys
    dst = Path(sys.argv[1] if len(sys.argv) > 1 else "lc_fixture.ipa")
    exe = build([{"name": "check", "str_index": 0, "branch": True}],
                ["License is invalid"])
    make_ipa(dst, "com.test.lc", exe)
    print(dst, dst.stat().st_size)
