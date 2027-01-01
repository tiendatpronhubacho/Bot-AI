#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tools/make_u2_fixtures.py — sinh fixture THẬT cho U2 (ELF/Mach-O/metadata/Hermes).

Không phải file rỗng: ELF có section + symtab + symbol _kDart* trỏ đúng chỗ,
Mach-O có LC_SEGMENT_64 + __swift5_types + LC_SYMTAB, metadata đúng magic,
trong __text có lệnh adrp/add trỏ đúng string để test xref.
"""
from __future__ import annotations

import json
import struct
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "u2-fixtures"

DART_MAGIC = 0xF5F5DCDC


def align(v: int, n: int = 8) -> int:
    return (v + n - 1) // n * n


# ─────────────────────────────────────────────────────────────────────────
# ELF64
# ─────────────────────────────────────────────────────────────────────────
def build_elf64(user_secs, syms, machine: int = 0xB7) -> bytes:
    """user_secs: [(name, data, vaddr)] · syms: [(name, value, shndx)]"""
    # strtab + symtab
    strtab = b"\x00"
    sym_entries = b"\x00" * 24
    for nm, val, shndx in syms:
        noff = len(strtab)
        strtab += nm.encode("utf-8") + b"\x00"
        sym_entries += struct.pack("<IBBHQQ", noff, 0x12, 0, shndx, val, 0)
    n_user = len(user_secs)
    secs = []
    for nm, data, va in user_secs:
        secs.append({"name": nm, "data": data, "addr": va, "type": 1, "flags": 6,
                     "link": 0, "entsize": 0})
    secs.append({"name": ".symtab", "data": sym_entries, "addr": 0, "type": 2,
                 "flags": 0, "link": n_user + 2, "entsize": 24})
    secs.append({"name": ".strtab", "data": strtab, "addr": 0, "type": 3,
                 "flags": 0, "link": 0, "entsize": 0})
    # shstrtab
    shstr = b"\x00"
    name_off = {}
    for s in secs + [{"name": ".shstrtab"}]:
        name_off[s["name"]] = len(shstr)
        shstr += s["name"].encode() + b"\x00"
    secs.append({"name": ".shstrtab", "data": shstr, "addr": 0, "type": 3,
                 "flags": 0, "link": 0, "entsize": 0})

    cursor = 64
    for s in secs:
        cursor = align(cursor)
        s["off"] = cursor
        cursor += len(s["data"])
    cursor = align(cursor)
    shoff = cursor
    shnum = len(secs) + 1
    total = shoff + shnum * 64

    out = bytearray(total)
    # ehdr
    out[0:16] = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    struct.pack_into("<HHIQQQIHHHHHH", out, 16,
                     3, machine, 1, 0, 0, shoff, 0, 64, 0, 0, 64, shnum, shnum - 1)
    for s in secs:
        out[s["off"]:s["off"] + len(s["data"])] = s["data"]
    # section 0 null đã là 0
    for i, s in enumerate(secs, start=1):
        o = shoff + i * 64
        struct.pack_into("<IIQQQQIIQQ", out, o,
                         name_off[s["name"]], s["type"], s["flags"], s["addr"],
                         s["off"], len(s["data"]), s["link"], 0, 1, s["entsize"])
    return bytes(out)


def arm64_adrp_add(text_vaddr: int, insn_off: int, target: int) -> bytes:
    """Sinh 2 lệnh adrp x0, page / add x0, x0, #off trỏ đúng target."""
    pc = text_vaddr + insn_off
    pages = ((target & ~0xFFF) - (pc & ~0xFFF)) >> 12
    immlo = pages & 0x3
    immhi = (pages >> 2) & 0x7FFFF
    adrp = 0x90000000 | (immlo << 29) | (immhi << 5) | 0
    imm12 = target & 0xFFF
    add = 0x91000000 | (imm12 << 10) | (0 << 5) | 0
    return struct.pack("<II", adrp, add)


# ─────────────────────────────────────────────────────────────────────────
# MACH-O 64
# ─────────────────────────────────────────────────────────────────────────
def build_macho64(sections, syms, cpu=0x0100000C, filetype=6) -> bytes:
    """sections: [(sectname, segname, data, vaddr)] · syms: [(name, value, n_sect)]"""
    n = len(sections)
    seg_cmdsize = 72 + n * 80
    ncmds = 2
    sizeofcmds = seg_cmdsize + 24
    data_start = align(32 + sizeofcmds, 16)

    # bố trí data
    cursor = data_start
    placed = []
    for (sect, seg, data, va) in sections:
        cursor = align(cursor, 16)
        placed.append({"sect": sect, "seg": seg, "data": data, "addr": va, "off": cursor})
        cursor += len(data)
    # symtab
    strtab = b"\x00"
    entries = b""
    for nm, val, nsect in syms:
        noff = len(strtab)
        strtab += nm.encode() + b"\x00"
        entries += struct.pack("<IBBHQ", noff, 0x0F, nsect, 0, val)
    cursor = align(cursor, 8)
    symoff = cursor
    cursor += len(entries)
    stroff = cursor
    cursor += len(strtab)
    total = cursor
    filesize = total

    out = bytearray(total)
    struct.pack_into("<IiiIIII", out, 0, 0xFEEDFACF, cpu, 0, filetype,
                     ncmds, sizeofcmds, 0)
    struct.pack_into("<I", out, 28, 0)
    off = 32
    # LC_SEGMENT_64 __TEXT
    struct.pack_into("<II16sQQQQiiII", out, off, 0x19, seg_cmdsize, b"__TEXT".ljust(16, b"\x00"),
                     0x100000000, filesize, 0, filesize, 5, 5, n, 0)
    so = off + 72
    for p in placed:
        struct.pack_into("<16s16sQQIIIIIIII", out, so,
                         p["sect"].encode().ljust(16, b"\x00"),
                         p["seg"].encode().ljust(16, b"\x00"),
                         p["addr"], len(p["data"]), p["off"], 4, 0, 0, 0x80000400, 0, 0, 0)
        so += 80
    off += seg_cmdsize
    struct.pack_into("<IIIIII", out, off, 0x2, 24, symoff, len(syms), stroff, len(strtab))
    for p in placed:
        out[p["off"]:p["off"] + len(p["data"])] = p["data"]
    out[symoff:symoff + len(entries)] = entries
    out[stroff:stroff + len(strtab)] = strtab
    return bytes(out)


# ─────────────────────────────────────────────────────────────────────────
# APP BUNDLES
# ─────────────────────────────────────────────────────────────────────────
def plist(exe: str, bundle: str) -> bytes:
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>{exe}</string>
<key>CFBundleIdentifier</key><string>{bundle}</string>
<key>CFBundleShortVersionString</key><string>1.2.3</string>
<key>CFBundleVersion</key><string>45</string>
</dict></plist>""".encode()


def make_flutter():
    app = FIX / "FlutterApp.app"
    (app / "App.framework").mkdir(parents=True, exist_ok=True)
    (app / "Info.plist").write_bytes(plist("FlutterApp", "com.u2test.flutter"))
    # Dart snapshot blob trong .rodata
    snap_vaddr = 0x100004000
    snap = struct.pack("<I", DART_MAGIC) + b"\x02\x0a\x00\x00" + b"DartVM-Snapshot\x00"
    snap_iso = struct.pack("<I", 0xF5F5DCD8) + b"\x02\x0a\x00\x00" + b"DartIsolate-Snapshot\x00"
    iso_vaddr = snap_vaddr + 0x100
    rodata = snap + b"\x00" * (0x100 - len(snap)) + snap_iso + b"\x00" * 16 + (
        b"license_expired\x00premium_trial\x00Your trial has expired\x00"
        b"https://api.example.com/v1/license/verify\x00isVip\x00")
    rodata += b"\x00" * 12288      # app thật luôn >8KB
    text = b"\x1f\x20\x03\xd5" * 8            # nop
    elf = build_elf64(
        [(".text", text, 0x100000000 + 0x1000), (".rodata", rodata, snap_vaddr)],
        [("_kDartVmSnapshotData", snap_vaddr, 2),
         ("_kDartIsolateSnapshotData", iso_vaddr, 2),
         ("_kDartSnapshotBuildId", snap_vaddr + 8, 2),
         ("_flutter_main", 0x100001000, 1)],
        machine=0xB7)
    (app / "App.framework" / "App").write_bytes(elf)
    ipa = FIX / "FlutterApp.ipa"
    with zipfile.ZipFile(ipa, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in app.rglob("*"):
            zf.write(f, "Payload/" + str(f.relative_to(app.parent)))
    return app


def make_unity():
    app = FIX / "UnityApp.app"
    (app / "Data" / "Managed" / "Metadata").mkdir(parents=True, exist_ok=True)
    (app / "Frameworks" / "UnityFramework.framework").mkdir(parents=True, exist_ok=True)
    (app / "Info.plist").write_bytes(plist("UnityApp", "com.u2test.unity"))
    # global-metadata.dat: magic + version + string pool
    strings = [
        "LicenseManager", "PurchaseController", "PlayerAccount", "StoreKitBridge",
        "IsVip", "IsPremium", "HasPurchased", "CheckLicense", "RestorePurchases",
        "get_entitlement", "set_premium", "vip_expired", "Your trial has expired",
        "license key invalid", "com.u2test.unity.vip.monthly",
    ]
    meta = struct.pack("<II", 0xFAB11BAF, 29) + b"".join(
        s.encode() + b"\x00" for s in strings)
    (app / "Data" / "Managed" / "Metadata" / "global-metadata.dat").write_bytes(meta)
    # UnityFramework: ELF .so có export il2cpp_*
    text = b"\x1f\x20\x03\xd5" * 4
    elf = build_elf64([(".text", text, 0x1000)],
                      [("il2cpp_class_from_name", 0x1000, 1),
                       ("il2cpp_class_get_method_from_name", 0x1004, 1),
                       ("il2cpp_domain_get", 0x1008, 1)], machine=0xB7)
    (app / "Frameworks" / "UnityFramework.framework" / "UnityFramework").write_bytes(elf)
    # binary chính (Mach-O nhỏ)
    (app / "UnityApp").write_bytes(build_macho64(
        [("__text", "__TEXT", text, 0x100001000)], []))
    return app


def make_swift():
    app = FIX / "SwiftApp.app"
    app.mkdir(parents=True, exist_ok=True)
    (app / "Info.plist").write_bytes(plist("SwiftApp", "com.u2test.swift"))
    text_vaddr = 0x100001000
    base = 0x100002000
    # layout trong __swift5_types (mọi offset đều nằm trong 1 section):
    #   +0x00 entry1 (rel tới desc1) · +0x04 entry2 (rel tới desc2)
    #   +0x08 desc1 · +0x20 desc2 · +0x60 "LicenseVC" · +0x70 "PaywallView"
    desc1_off, desc2_off = 0x08, 0x20
    name1_off, name2_off = 0x60, 0x70
    blob = bytearray(0x80)
    struct.pack_into("<i", blob, 0x00, desc1_off - 0x00)
    struct.pack_into("<i", blob, 0x04, desc2_off - 0x04)
    struct.pack_into("<IIIII", blob, desc1_off, 16, 0, name1_off - (desc1_off + 8), 0, 0)
    struct.pack_into("<IIIII", blob, desc2_off, 17, 0, name2_off - (desc2_off + 8), 0, 0)
    blob[name1_off:name1_off + 10] = b"LicenseVC\x00"
    blob[name2_off:name2_off + 12] = b"PaywallView\x00"
    text = b"\x1f\x20\x03\xd5" * 16
    macho = build_macho64(
        [("__text", "__TEXT", text, text_vaddr),
         ("__swift5_types", "__TEXT", bytes(blob), base)],
        [("_$s5MyApp9LicenseVMC", 0x100003000, 0),
         ("_$s5MyApp5isVipSbF", 0x100001010, 0),
         ("_$s5MyApp10checkTrialyyF", 0x100001020, 0),
         ("__TtC5MyApp9LicenseVC", 0x100003000, 0)])
    (app / "SwiftApp").write_bytes(macho)
    return app


def make_rn():
    app = FIX / "RNApp.app"
    app.mkdir(parents=True, exist_ok=True)
    (app / "Info.plist").write_bytes(plist("RNApp", "com.u2test.rn"))
    body = (b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f" + struct.pack("<I", 96) +
            b"\x00" * 12 +
            b"license_check\x00premium_user\x00Your subscription expired\x00"
            b"https://api.example.com/iap/verify\x00" + b"\x00" * 4096)
    (app / "main.jsbundle").write_bytes(body)
    (app / "RNApp").write_bytes(build_macho64(
        [("__text", "__TEXT", b"\x1f\x20\x03\xd5" * 4, 0x100001000)], []))
    return app


def make_native():
    app = FIX / "NativeApp.app"
    app.mkdir(parents=True, exist_ok=True)
    (app / "Info.plist").write_bytes(plist("NativeApp", "com.u2test.native"))
    text_vaddr = 0x100001000
    cstr_vaddr = 0x100004000
    # 2 cặp adrp/add trỏ tới "license_expired" và "premium"
    insns = arm64_adrp_add(text_vaddr, 0, cstr_vaddr)
    insns += b"\x1f\x20\x03\xd5" * 4
    insns += arm64_adrp_add(text_vaddr, len(insns) + 4, cstr_vaddr + 0x20)
    insns += b"\x1f\x20\x03\xd5" * 4
    cstr = b"license_expired\x00" + b"\x00" * (0x20 - 16) + b"premium_unlock\x00"
    macho = build_macho64(
        [("__text", "__TEXT", insns, text_vaddr),
         ("__cstring", "__TEXT", cstr, cstr_vaddr)],
        [("_check_license", 0x100001000, 0),
         ("_verify_purchase", 0x100001008, 0)])
    (app / "NativeApp").write_bytes(macho)
    return app


def main() -> int:
    FIX.mkdir(parents=True, exist_ok=True)
    paths = [make_flutter(), make_unity(), make_swift(), make_rn(), make_native()]
    meta = {"fixtures": {}}
    for p in paths:
        files = [f for f in p.rglob("*") if f.is_file()]
        meta["fixtures"][p.name] = {
            "files": len(files),
            "bytes": sum(f.stat().st_size for f in files),
            "main": next((f.name for f in files if f.parent == p), ""),
        }
    (FIX / "manifest.json").write_text(json.dumps(meta, ensure_ascii=False, indent=1), "utf-8")
    print(json.dumps(meta, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
