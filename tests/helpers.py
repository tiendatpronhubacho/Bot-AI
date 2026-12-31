# -*- coding: utf-8 -*-
"""Fixture builder: tạo Mach-O / IPA / chained-fixups thật để test.

Mọi thứ ở đây đều là byte thật, parse được bằng parser thật trong bot.py
(không mock).
"""
import os
import plistlib
import struct
import sys
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import owngate_engine as bot  # noqa: E402  (engine thật, không phải bot)

LC_SEGMENT_64 = 0x19
LC_SEGMENT = 0x1
LC_CODE_SIGNATURE = 0x1D
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_SYMTAB = 0x2
LC_ENCRYPTION_INFO_64 = 0x2C


def align_up(v, a):
    return (v + a - 1) // a * a


def _name(s, size=16):
    return s.encode().ljust(size, b"\0")


def _section64(sectname, segname, addr, size, offset, align=2, flags=0x80000400,
               reloff=0, nreloc=0):
    return struct.pack("<16s16sQQIIIIIIII", _name(sectname), _name(segname),
                       addr, size, offset, align, reloff, nreloc, flags, 0, 0, 0)


def _segment64(name, vmaddr, vmsize, fileoff, filesize, nsects=0,
               maxprot=5, initprot=5, flags=0):
    return struct.pack("<II16sQQQQiiII", LC_SEGMENT_64, 72 + nsects * 80,
                       _name(name), vmaddr, vmsize, fileoff, filesize,
                       maxprot, initprot, nsects, flags)


def build_macho64(first_section_offset=0x4000, code_size=0x40,
                  dylibs=(), fixups_blob=None, sig_size=0,
                  symtab=None, cputype=0x0100000C, filetype=2,
                  encrypted=False, sections_extra=None):
    """Tạo Mach-O 64-bit hợp lệ.

    symtab: None hoặc (symoff, nsyms, stroff, strsize) — dùng để test vá offset.
    sections_extra: list (sectname, offset, size) thêm section trong __TEXT.
    """
    if first_section_offset is None:
        # dựng thử với offset lớn để đo sizeofcmds, rồi dựng lại vừa khít
        probe = build_macho64(0x4000, code_size, dylibs, fixups_blob, sig_size,
                              symtab, cputype, filetype, encrypted, sections_extra)
        first_section_offset = 32 + bot.MachO(probe).sizeofcmds + 8

    cmds = []
    text_end = align_up(first_section_offset + code_size, 0x10)
    link_off = text_end

    # __TEXT
    secs = [(("__text", first_section_offset, code_size, 2))]
    for nm, off, sz in (sections_extra or []):
        secs.append((nm, off, sz, 3))
    seg_text = _segment64("__TEXT", 0x100000000, text_end, 0, text_end, len(secs))
    for nm, off, sz, alg in secs:
        seg_text += _section64(nm, "__TEXT", 0x100000000 + off, sz, off, align=alg)
    cmds.append(seg_text)

    # nội dung __LINKEDIT: [fixups][sig][symtab strings]
    fixups = fixups_blob or b""
    link_parts = []
    cursor = 0
    fix_off = link_off + cursor
    if fixups:
        link_parts.append(fixups)
        cursor += len(fixups)
    sig_off = link_off + cursor
    if sig_size:
        link_parts.append(b"\x5A" * sig_size)
        cursor += sig_size
    sym_off = link_off + cursor
    strtab = b"\0_foo\0_main\0"
    if symtab:
        link_parts.append(b"\x11" * symtab[1] * 16)
        cursor += symtab[1] * 16
    str_off = link_off + cursor
    link_parts.append(strtab)
    cursor += len(strtab)
    link_size = cursor

    cmds.append(_segment64("__LINKEDIT", 0x100000000 + link_off, link_size,
                           link_off, link_size, 0, 1, 1))

    for d in dylibs:
        cmds.append(bot.build_load_dylib_cmd(d))

    if fixups:
        cmds.append(struct.pack("<IIII", LC_DYLD_CHAINED_FIXUPS, 16, fix_off, len(fixups)))
    if sig_size:
        cmds.append(struct.pack("<IIII", LC_CODE_SIGNATURE, 16, sig_off, sig_size))
    if symtab:
        cmds.append(struct.pack("<IIIIII", LC_SYMTAB, 24, sym_off, symtab[1],
                                str_off, len(strtab)))
    if encrypted:
        cmds.append(struct.pack("<IIIIII", LC_ENCRYPTION_INFO_64, 24,
                                0x1000, 0x400, 1, 0))

    body = b"".join(cmds)
    header = struct.pack("<IiiIIIII", 0xFEEDFACF, cputype, 0, filetype,
                         len(cmds), len(body), 0, 0)
    head_region = header + body
    assert len(head_region) <= first_section_offset, (
        f"header {len(head_region)} > first_section_offset {first_section_offset}")
    head_region = head_region.ljust(first_section_offset, b"\0")

    code = bytes((i * 7 + 3) & 0xFF for i in range(code_size))
    out = head_region + code
    out = out.ljust(text_end, b"\0")
    out += b"".join(link_parts)
    return out


def build_macho32(first_section_offset=0x1000, code_size=0x20):
    """Mach-O 32-bit tối giản."""
    text_end = align_up(first_section_offset + code_size, 0x10)
    seg = struct.pack("<II16sIIIIiiII", LC_SEGMENT, 56 + 68, _name("__TEXT"),
                      0x1000, text_end, 0, text_end, 5, 5, 1, 0)
    seg += struct.pack("<16s16sIIIIIIIII", _name("__text"), _name("__TEXT"),
                       0x1000 + first_section_offset, code_size,
                       first_section_offset, 2, 0, 0, 0x80000400, 0, 0)
    header = struct.pack("<IiiIIII", 0xFEEDFACE, 12, 0, 2, 1, len(seg), 0)
    out = (header + seg).ljust(first_section_offset, b"\0")
    out += b"\xCC" * code_size
    return out.ljust(text_end, b"\0")


def build_fat(slices, is64=False):
    """Ghép nhiều thin slice thành fat binary thật."""
    entry, esize = (8, 32) if is64 else (8, 20)
    header_size = entry + len(slices) * esize
    cursor = align_up(header_size, 0x4000)
    layout = []
    for cputype, blob in slices:
        cursor = align_up(cursor, 0x4000)
        layout.append((cputype, blob, cursor))
        cursor += len(blob)
    out = bytearray(cursor)
    struct.pack_into(">II", out, 0, 0xCAFEBABF if is64 else 0xCAFEBABE, len(layout))
    for i, (cputype, blob, off) in enumerate(layout):
        eo = entry + i * esize
        if is64:
            struct.pack_into(">iiQQII", out, eo, cputype, 0, off, len(blob), 14, 0)
        else:
            struct.pack_into(">iiIII", out, eo, cputype, 0, off, len(blob), 14)
        out[off:off + len(blob)] = blob
    return bytes(out)


# ── chained fixups ──────────────────────────────────────────────────────────

def build_fixups_blob(imports, pages, segment_offset=0, page_size=0x1000,
                      pointer_format=6, imports_format=1, symbols_format=0):
    """imports: list tên symbol. pages: {page_index: start_offset_trong_page}.

    Trả blob thật; caller tự ghi raw pointer vào binary tại
    segment_offset + page_index*page_size + start.
    """
    starts_off = 28
    max_page = (max(pages) + 1) if pages else 1
    info_size = 22 + 2 * max_page
    starts_block = struct.pack("<II", 1, 8)          # seg_count=1, offset tới info
    starts_block += struct.pack("<IHHQIH", info_size, page_size, pointer_format,
                                segment_offset, 0, max_page)
    for i in range(max_page):
        starts_block += struct.pack("<H", pages.get(i, 0xFFFF))

    imports_off = starts_off + len(starts_block)
    esize = 4 if imports_format == 1 else 8
    symbols_off = imports_off + len(imports) * esize

    sym_area, name_offsets = b"", {}
    for name in imports:
        name_offsets[name] = len(sym_area)
        sym_area += name.encode() + b"\0"
    import_entries = b""
    for name in imports:
        v = (name_offsets[name] << 9) | (1 << 8)
        import_entries += struct.pack("<I", v) if imports_format == 1 else \
            struct.pack("<Ii", v, 0)

    header = struct.pack("<7I", 0, starts_off, imports_off, symbols_off,
                         len(imports), imports_format, symbols_format)
    return header + starts_block + import_entries + sym_area


def raw_ptr64_offset(target, nxt):
    return ((nxt & 0xFFF) << 51) | (target & 0xFFFFFFFFF)


def raw_ptr64_bind(ordinal, addend, nxt):
    return (1 << 63) | ((nxt & 0xFFF) << 51) | ((addend & 0xFF) << 24) | (ordinal & 0xFFFFFF)


def build_ipa(tmpdir, name="App", bundle_id="com.v89.test", binary=None,
              fmt=plistlib.FMT_BINARY):
    """→ đường dẫn .ipa thật."""
    app = os.path.join(tmpdir, "Payload", f"{name}.app")
    os.makedirs(app, exist_ok=True)
    info = {
        "CFBundleIdentifier": bundle_id,
        "CFBundleExecutable": name,
        "CFBundleName": name,
        "CFBundleDisplayName": "V89 Test",
        "CFBundleShortVersionString": "4.5.1",
        "CFBundleVersion": "451",
        "MinimumOSVersion": "14.0",
    }
    with open(os.path.join(app, "Info.plist"), "wb") as fh:
        plistlib.dump(info, fh, fmt=fmt)
    with open(os.path.join(app, name), "wb") as fh:
        fh.write(binary if binary is not None else build_macho64())
    ipa_path = os.path.join(tmpdir, f"{name}.ipa")
    with zipfile.ZipFile(ipa_path, "w", zipfile.ZIP_DEFLATED) as zf:
        for base, _dirs, files in os.walk(os.path.join(tmpdir, "Payload")):
            for f in files:
                full = os.path.join(base, f)
                zf.write(full, os.path.relpath(full, tmpdir))
    return ipa_path
