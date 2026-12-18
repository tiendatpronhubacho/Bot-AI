#!/usr/bin/env python3
"""Tạo IPA giả để test (không cần macOS/Xcode).

Sinh Mach-O arm64 tối thiểu nhưng ĐÚNG cấu trúc:
  · header 64 + LC_SEGMENT_64 (__TEXT,__text) + LC_SEGMENT_64 (__DATA,__objc_classlist)
  · LC_UUID, LC_BUILD_VERSION (platform=ios), LC_ENCRYPTION_INFO_64 (cryptid 0/1)
  · __TEXT,__objc_classlist trỏ tới class_ro_t giả có tên class + method list
  · symbol table (LC_SYMTAB) với vài symbol ObjC/Swift để test swift_summary
  · __cstring chứa endpoint license + UDID để test serverkey

Dùng cho selftest (bug #11: test phải phản ánh đúng thực tế, không PASS rỗng).
"""
from __future__ import annotations

import argparse
import plistlib
import struct
import zipfile
from pathlib import Path

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
CPU_SUBTYPE_ARM64_ALL = 0
MH_EXECUTE = 2
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x2
LC_UUID = 0x1B
LC_BUILD_VERSION = 0x32
LC_ENCRYPTION_INFO_64 = 0x2C
PLATFORM_IOS = 2


def _pad16(b: bytes) -> bytes:
    return b + b"\x00" * (-len(b) % 16)


def _seg(name: str, vmaddr: int, vmsize: int, fileoff: int, filesize: int,
         sections: list, prot: int = 5) -> bytes:
    """Build LC_SEGMENT_64 with sections = [(sectname, segname, addr, size, offset, align)]."""
    cmdsize = 72 + 80 * len(sections)
    out = bytearray(cmdsize)
    struct.pack_into("<II", out, 0, LC_SEGMENT_64, cmdsize)
    out[8:24] = name.encode().ljust(16, b"\x00")
    struct.pack_into("<QQQQ", out, 24, vmaddr, vmsize, fileoff, filesize)
    struct.pack_into("<IIII", out, 56, 7, prot, len(sections), 0)
    q = 72
    for sect, sseg, addr, size, off, align in sections:
        out[q:q + 16] = sect.encode().ljust(16, b"\x00")
        out[q + 16:q + 32] = sseg.encode().ljust(16, b"\x00")
        struct.pack_into("<QQ", out, q + 32, addr, size)
        struct.pack_into("<II", out, q + 48, off, align)
        q += 80
    return bytes(out)


def build_binary(encrypted: bool = False, with_objc: bool = True) -> bytes:
    TEXT_FOFF = 0x1000
    TEXT_SIZE = 0x2000
    CSTROFF = 0x800
    DATA_FOFF = 0x3000
    DATA_SIZE = 0x2000
    VMBASE = 0x100000000

    # ── __TEXT,__text: mov w0,#0 ; ret  ×2 ──
    text = b"\x00\x00\x80\x52\xc0\x03\x5f\xd6" * 2
    text = _pad16(text)

    # ── __DATA: class_ro_t + method list + __objc_classlist ──
    # LƯU Ý: phải cấp sẵn kích thước. bytearray rỗng mà gán data[0x300:...] = ...
    # sẽ APPEND vào cuối (Python clamp start về len) → layout lệch hết, parser đọc ra 0.
    data = bytearray(DATA_SIZE)
    # layout (offset trong __DATA): 0x000 class_ro_t, 0x080 method_list, 0x100 classlist
    class_ro = bytearray(72)
    # class_ro_t: flags, instanceStart, instanceSize, reserved | ivarLayout | name | baseMethods | baseProtocols
    struct.pack_into("<IIII", class_ro, 0, 1, 8, 8, 0)
    struct.pack_into("<Q", class_ro, 16, 0)
    struct.pack_into("<Q", class_ro, 24, 0x100000000 + DATA_FOFF + 0x180)   # name
    struct.pack_into("<Q", class_ro, 32, 0x100000000 + DATA_FOFF + 0x80)    # baseMethods
    struct.pack_into("<Q", class_ro, 40, 0)                                  # baseProtocols
    data[0:72] = class_ro

    # method_list_t (relative hoặc absolute đơn giản: entsize|count rồi con trỏ SEL/IMP)
    mlist = bytearray(8 + 2 * 24)
    struct.pack_into("<II", mlist, 0, 24, 2)  # entsize, count
    # name (SEL pointer) / types / imp  — absolute 64-bit để dễ parse
    for i, sel in enumerate((0x100000000 + DATA_FOFF + 0x200, 0x100000000 + DATA_FOFF + 0x220)):
        struct.pack_into("<QQQ", mlist, 8 + i * 24, sel, 0x100000000 + TEXT_FOFF, 0x100000000 + TEXT_FOFF)
    data[0x80:0x80 + len(mlist)] = mlist
    data[0x160:0x160 + 30] = b"v24@0:8@16".ljust(30, b"\x00")
    data[0x180:0x180 + 16] = b"VIPTrialManager\x00"

    # __cstring
    data[0x200:0x200 + 14] = b"isLicensed\0\0\0\0"
    data[0x220:0x220 + 16] = b"licenseState\0\0\0\0"

    # class_t: isa, superclass, cache, vtable, data(bits) -> class_ro
    class_t = bytearray(40)
    struct.pack_into("<QQQQQ", class_t, 0, 0, 0, 0, 0,
                     0x100000000 + DATA_FOFF + 0x000)
    data[0x300:0x300 + 40] = class_t
    # __objc_classlist: 1 con trỏ tới class_t
    classlist_off = 0x400
    struct.pack_into("<Q", data, classlist_off, 0x100000000 + DATA_FOFF + 0x300)

    cstrings = (b"https://api.viptool.example.com/v1/license/verify\0"
                b"https://api.viptool.example.com/v1/device/register\0"
                b"identifierForVendor\0UDID\0license_key\0"
                b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJsaWMiLCJleHAiOjE5OTk5OTk5OTl9."
                b"c2lnbmF0dXJlX2hlcmVfZm9yX3Rlc3Q\0"
                b"SECRET_AES_KEY_0123456789abcdef\0"
                b"_$s10VIPTrialMgrC5startyyF\0_$s10VIPTrialMgrC7isValidSbvg\0")
    cstrings = _pad16(cstrings)

    syms = (b"_$s10VIPTrialMgrC5startyyF\0"
            b"_$s10VIPTrialMgrC7isValidSbvg\0"
            b"-[VIPTrialManager isLicensed]\0"
            b"OBJC_CLASS_$_VIPTrialManager\0")

    # ── commands ──
    cmds = []
    text_seg_cmdsize = 72 + 80
    data_segs = [("__objc_classlist", "__DATA", 0x100000000 + DATA_FOFF + classlist_off, 8,
                  DATA_FOFF + classlist_off, 3)] if with_objc else []
    data_seg = _seg("__DATA", 0x100000000 + DATA_FOFF, DATA_SIZE, DATA_FOFF, DATA_SIZE, data_segs, prot=3)
    ncmds = 5
    symoff = DATA_FOFF + DATA_SIZE
    stroff = symoff + 16 * 4
    sizeofcmds = (text_seg_cmdsize + len(data_seg) + 24 + 8 + 24 + 24)
    txt = _seg("__TEXT", VMBASE, TEXT_SIZE, TEXT_FOFF, TEXT_SIZE,
               [("__text", "__TEXT", VMBASE + TEXT_FOFF, len(text), TEXT_FOFF, 4),
                ("__cstring", "__TEXT", VMBASE + TEXT_FOFF + CSTROFF, len(cstrings),
                 TEXT_FOFF + CSTROFF, 0)])
    cmds.append(txt)
    cmds.append(data_seg)
    uuid = struct.pack("<II", LC_UUID, 24) + bytes.fromhex("11223344556677889900aabbccddeeff")
    cmds.append(uuid)
    build = struct.pack("<IIIIII", LC_BUILD_VERSION, 24, PLATFORM_IOS, 0x000D0200, 0x00110200, 0)
    cmds.append(build)
    enc = struct.pack("<IIIIII", LC_ENCRYPTION_INFO_64, 24, TEXT_FOFF,
                      0x400 if encrypted else 0, 1 if encrypted else 0, 0)
    cmds.append(enc)
    symtab = struct.pack("<IIIIII", LC_SYMTAB, 24, symoff, 4, stroff, len(syms))
    cmds.append(symtab)
    ncmds = len(cmds)
    sizeofcmds = sum(len(c) for c in cmds)

    header = bytearray(32)
    struct.pack_into("<IiiIIIII", header, 0, MH_MAGIC_64, CPU_TYPE_ARM64,
                     CPU_SUBTYPE_ARM64_ALL, MH_EXECUTE, ncmds, sizeofcmds, 0, 0)
    out = bytearray(header)
    for c in cmds:
        out += c
    out += b"\x00" * (TEXT_FOFF - len(out))
    out += text
    out += b"\x00" * (TEXT_FOFF + TEXT_SIZE - len(out))
    out[TEXT_FOFF + CSTROFF:TEXT_FOFF + CSTROFF + len(cstrings)] = cstrings
    out += bytes(data)
    out += b"\x00" * (DATA_FOFF + DATA_SIZE - len(out))

    # symbol table + string table
    sym_entries = [("_$s10VIPTrialMgrC5startyyF", 1), ("_$s10VIPTrialMgrC7isValidSbvg", 1),
                   ("-[VIPTrialManager isLicensed]", 0x0f), ("OBJC_CLASS_$_VIPTrialManager", 0x0f)]
    strtab = b""
    offs = []
    for name, ntype in sym_entries:
        offs.append(len(strtab))
        strtab += name.encode() + b"\x00"
    for i, (name, ntype) in enumerate(sym_entries):
        out += struct.pack("<IBBHQ", offs[i], ntype, 1, 0, VMBASE + TEXT_FOFF)
    out += b"\x00" * (stroff - len(out))
    out += strtab
    return bytes(out)


def make_ipa(dest: Path, encrypted: bool = False, bundle_id: str = "com.x.viptrial") -> Path:
    binary = build_binary(encrypted=encrypted)
    info = plistlib.dumps({
        "CFBundleIdentifier": bundle_id,
        "CFBundleExecutable": "VIPTrial",
        "CFBundleShortVersionString": "2.2",
        "CFBundleVersion": "22",
        "MinimumOSVersion": "14.0",
        "UIDeviceFamily": [1, 2],
    })
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Payload/VIPTrial.app/VIPTrial", binary)
        zf.writestr("Payload/VIPTrial.app/Info.plist", info)
        zf.writestr("Payload/VIPTrial.app/Frameworks/VIPTrialKit.framework/VIPTrialKit",
                    build_binary())
        zf.writestr("Payload/VIPTrial.app/_CodeSignature/CodeResources", b"<plist/>")
    return dest


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("-o", "--out", default="test-fixtures/VIPTrial.ipa")
    ap.add_argument("--encrypted", action="store_true")
    a = ap.parse_args()
    p = make_ipa(Path(a.out), encrypted=a.encrypted)
    print(p, p.stat().st_size, "bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
