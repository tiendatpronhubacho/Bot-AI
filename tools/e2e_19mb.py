#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""E2E thật: dựng IPA ~19MB (Mach-O lớn, 200 dylib, symtab, chained fixups,
chữ ký 8KB) rồi chạy ĐÚNG pipeline OWNGATE và verify độc lập.

Chạy:  python3 tools/e2e_19mb.py [--sign]
"""
import hashlib
import json
import os
import shutil
import struct
import sys
import tempfile
import time
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tests"))

import owngate_engine as bot  # noqa: E402  (engine thật)
import helpers  # noqa: E402

DYLIB = "@executable_path/OWNGATE.dylib"
TARGET_BYTES = 19 * 1024 * 1024


def build_big_macho(code_size, nsyms=2000, ndylibs=200, sig_size=8192):
    """Mach-O arm64 thật: __TEXT(code) + __LINKEDIT(symtab + sig + fixups)."""
    # NOTE: fixup phải nằm trong vùng code (sau header load-command),
    # KHÔNG được rơi vào page 0 (0x10 = ncmds/sizeofcmds → tự phá header).
    fixups_pages = {i: 0x10 for i in range(8, 16)}
    fixups = helpers.build_fixups_blob(
        tuple(f"_sym_{i}" for i in range(8)), fixups_pages,
        segment_offset=0, page_size=0x1000, pointer_format=6)
    strtab = b"\0" + b"".join(f"_sym_{i}\0".encode() for i in range(nsyms))
    symtab_blob = b"\x11" * (nsyms * 16)
    pattern = bytes((i * 7 + 3) & 0xFF for i in range(4096))
    const_blob = (pattern * 2)[:4096]

    def build(sec_off):
        const_off = sec_off + code_size
        text_end = helpers.align_up(const_off + len(const_blob), 0x4000)
        cmds = []
        seg = helpers._segment64("__TEXT", 0x100000000, text_end, 0, text_end, 2)
        seg += helpers._section64("__text", "__TEXT", 0x100000000 + sec_off,
                                  code_size, sec_off, 2)
        const_off = sec_off + code_size
        seg += helpers._section64("__const", "__TEXT",
                                  0x100000000 + const_off,
                                  len(const_blob), const_off, 3)
        cmds.append(seg)

        link_off = text_end
        cursor = 0
        fix_off = link_off + cursor
        cursor += len(fixups)
        sym_off = link_off + cursor
        cursor += len(symtab_blob)
        str_off = link_off + cursor
        cursor += len(strtab)
        sig_off = link_off + cursor
        cursor += sig_size
        link_size = cursor

        cmds.append(helpers._segment64("__LINKEDIT", 0x100000000 + link_off, link_size,
                                       link_off, link_size, 0, 1, 1))
        for i in range(ndylibs):
            cmds.append(bot.build_load_dylib_cmd(f"/usr/lib/libfake{i}.dylib"))
        cmds.append(struct.pack("<IIII", bot.LC_DYLD_CHAINED_FIXUPS, 16,
                                fix_off, len(fixups)))
        cmds.append(struct.pack("<IIIIII", bot.LC_SYMTAB, 24, sym_off, nsyms,
                                str_off, len(strtab)))
        cmds.append(struct.pack("<IIII", bot.LC_CODE_SIGNATURE, 16, sig_off, sig_size))

        body = b"".join(cmds)
        header = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2,
                             len(cmds), len(body), 0, 0)
        head = (header + body).ljust(sec_off, b"\0")
        code = (pattern * (code_size // 4096 + 1))[:code_size]
        # __TEXT: header + __text + __const  (pad tới link_off)
        out = (head + code + const_blob).ljust(link_off, b"\0")
        # __LINKEDIT: fixups → symtab → strtab → signature (đúng thứ tự load command)
        out += fixups
        out += symtab_blob
        out += strtab
        out += b"\x5A" * sig_size
        assert len(out) == link_off + link_size, (len(out), link_off + link_size)
        return out, sec_off

    # pass 1: đo kích thước load command → chọn sec_off căn 0x4000
    probe, _ = build(0x4000)
    sec_off = helpers.align_up(32 + bot.MachO(probe).sizeofcmds, 0x4000)
    out, sec_off = build(sec_off)

    data = bytearray(out)
    for page in fixups_pages:
        off = page * 0x1000 + 0x10
        data[off:off + 8] = helpers.raw_ptr64_offset(0x1000 + page, 0).to_bytes(8, "little")
    return bytes(data), sec_off


def main():
    do_sign = "--sign" in sys.argv
    tmp = tempfile.mkdtemp(prefix="e2e19_")
    try:
        # sinh dữ liệu giả để đạt ~19MB
        est_overhead = 200 * 64 + 2000 * 16 + 2000 * 16 + 8192 + 65536
        code_size = TARGET_BYTES - est_overhead
        t0 = time.time()
        binary, sec_off = build_big_macho(code_size)
        print(f"[build] Mach-O {len(binary):,} byte · {time.time()-t0:.2f}s")

        m = bot.MachO(binary)
        print(f"[parse] arch={m.arch} ncmds={m.ncmds} dylibs={len(m.dylib_paths())} "
              f"room={m.header_room()} sig={m.code_signature()}")

        ipa_path = helpers.build_ipa(tmp, name="BigApp", binary=binary,
                                     bundle_id="com.apple.mobile.MobileHouseArrest")
        print(f"[ipa] {os.path.getsize(ipa_path):,} byte")

        # ── dylib + gate config thật để nhúng ──
        dylib_path = os.path.join(tmp, "OWNGATE.dylib")
        with open(dylib_path, "wb") as fh:
            fh.write(helpers.build_macho64())
        gate_cfg = bot.build_gate_config(
            "https://ipa-device-server.example.workers.dev",
            "com.apple.mobile.MobileHouseArrest",
            key_prefix="IPA", public_key="MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEe2e==",
            mode="enforce")

        # ── pipeline ──
        out_path = os.path.join(tmp, "BigApp_OWNGATE.ipa")
        t1 = time.time()
        rep = bot.inject_ipa(ipa_path, out_path, do_sign=do_sign,
                             dylib_file=dylib_path, gate_config=gate_cfg)
        dt = time.time() - t1
        print(f"[pipeline] ok={rep.ok} {dt:.2f}s err={rep.error}")
        print(rep.as_text())
        assert rep.ok, rep.error
        assert rep.mode in ("header_expanded", "header_room", "đã có sẵn (bỏ qua)"), rep.mode

        # ── verify ĐỘC LẬP: mở zip, parse lại, so code ──
        with zipfile.ZipFile(out_path) as zf:
            assert zf.testzip() is None, "zip hỏng"
            names = zf.namelist()
            got = zf.read("Payload/BigApp.app/BigApp")
        assert "Payload/BigApp.app/Info.plist" in names
        assert "Payload/BigApp.app/OWNGATE.dylib" in names, "thiếu dylib trong bundle"
        assert f"Payload/BigApp.app/{bot.GATE_CONFIG_NAME}" in names, "thiếu config"
        src_dylib = open(dylib_path, "rb").read()
        with zipfile.ZipFile(out_path) as zf:
            got_dylib = zf.read("Payload/BigApp.app/OWNGATE.dylib")
        # ký thì header + blob chữ ký đổi là ĐÚNG; phần code (__text) phải y nguyên
        md_src, md_get = bot.MachO(src_dylib), bot.MachO(got_dylib)
        sd_src = md_src.find_segment("__TEXT").sections[0]
        sd_get = md_get.find_segment("__TEXT").sections[0]
        assert sd_get.size == sd_src.size, "kích thước __text đổi"
        assert got_dylib[sd_get.offset:sd_get.offset + sd_get.size] == \
            src_dylib[sd_src.offset:sd_src.offset + sd_src.size], "code __text bị sửa"
        if do_sign:
            assert md_get.code_signature(), "dylib nhúng chưa được ký"
            vd_path = os.path.join(tmp, "extracted_OWNGATE.dylib")
            with open(vd_path, "wb") as fh:
                fh.write(got_dylib)
            vd = bot.adhoc_verify(vd_path)
            assert vd["ok"], f"dylib nhúng ký hỏng: {vd.get('output')}"
            print(f"[verify] dylib nhúng: __text y nguyên + chữ ký ad-hoc hợp lệ "
                  f"({len(src_dylib):,} → {len(got_dylib):,} byte) ✓")
        else:
            assert not md_get.code_signature(), "chưa ký mà lại có LC_CODE_SIGNATURE"
            print(f"[verify] dylib nhúng: __text y nguyên, chưa ký "
                  f"({len(src_dylib):,} byte) ✓")
        with zipfile.ZipFile(out_path) as zf:
            cfg_in = json.loads(zf.read(f"Payload/BigApp.app/{bot.GATE_CONFIG_NAME}"))
        assert cfg_in["app_id"] == "com.apple.mobile.MobileHouseArrest", cfg_in
        assert cfg_in["endpoint"].startswith("https://"), cfg_in
        print(f"[verify] dylib nhúng {os.path.getsize(dylib_path)}B · "
              f"config app_id={cfg_in['app_id']} mode={cfg_in['mode']} ✓")
        m2 = bot.MachO(got)
        assert DYLIB in m2.dylib_paths(), "thiếu LC_LOAD_DYLIB"
        assert len(m2.dylib_paths()) == len(m.dylib_paths()) + 1
        print(f"[verify] dylibs={len(m2.dylib_paths())} (thêm 1) · size "
              f"{len(binary):,} → {len(got):,} ({len(got)-len(binary):+d})")

        # code y nguyên
        old_sec = m.find_segment("__TEXT").sections[0]
        new_sec = m2.find_segment("__TEXT").sections[0]
        assert got[new_sec.offset:new_sec.offset + new_sec.size] == \
            binary[old_sec.offset:old_sec.offset + old_sec.size], "code bị sửa!"
        print("[verify] code section y nguyên ✓")

        # mọi offset trong load command phải nằm trong file
        for seg in m2.segments:
            assert seg.fileoff + seg.filesize <= len(got), f"{seg.name} vượt file"
            for s in seg.sections:
                assert s.offset + s.size <= len(got), f"{s.sectname} vượt file"
        print("[verify] toàn bộ offset hợp lệ ✓")

        # chained fixups vẫn đọc được + đúng số trang
        fx = bot.parse_chained_fixups(got, m2)
        assert fx["present"] and len(fx["imports"]) == 8, fx["imports"]
        print(f"[verify] chained fixups: {len(fx['fixups'])} fixup · "
              f"{len(fx['imports'])} import ✓")

        # chữ ký: verify độc lập + __LINKEDIT phủ hết chữ ký
        if do_sign:
            sig = m2.code_signature()
            assert sig and sig[1] > 0, "không có chữ ký"
            sig_off, sig_size = sig
            assert sig_off + sig_size == len(got), "chữ ký không ở cuối file"
            fh_path = os.path.join(tmp, "signed_main")
            with open(fh_path, "wb") as fh:
                fh.write(got)
            v = bot.adhoc_verify(fh_path)
            assert v["ok"], v.get("output")
            sl = v["slices"][0]
            print(f"[verify] chữ ký: {sl['n_code']} page hash ok · "
                  f"id={sl['identifier']} · datasize={sig_size} · adhoc={sl['adhoc']} ✓")
            link = m2.find_segment("__LINKEDIT")
            assert link.fileoff + link.filesize == len(got), "__LINKEDIT không phủ chữ ký"
            print("[verify] __LINKEDIT phủ tới hết chữ ký ✓")
            # sửa 1 byte code sau khi ký → verify PHẢI bắt được
            bad = bytearray(got)
            bad[new_sec.offset] ^= 0xFF
            with open(fh_path, "wb") as fh:
                fh.write(bad)
            assert not bot.adhoc_verify(fh_path)["ok"], "verify không bắt được tamper!"
            print("[verify] tamper bị phát hiện ✓")
        else:
            # không ký: chữ ký cũ (nếu có) phải KHÔNG còn hợp lệ vì code đã đổi
            sig = m2.code_signature()
            if sig and sig[1]:
                fh_path = os.path.join(tmp, "unsigned_main")
                with open(fh_path, "wb") as fh:
                    fh.write(got)
                assert not bot.adhoc_verify(fh_path)["ok"], \
                    "chưa ký nhưng chữ ký cũ vẫn 'hợp lệ' — sai"
                print("[verify] chưa ký: chữ ký cũ đã mất hiệu lực (đúng) ✓")
            else:
                print("[verify] chưa ký: không có chữ ký ✓")

        # sha256 hai bên so sánh (in ra để đối chiếu log)
        print(f"[sha] gốc    {hashlib.sha256(binary).hexdigest()[:32]}")
        print(f"[sha] inject {hashlib.sha256(got).hexdigest()[:32]}")
        print(f"[out] {out_path} · {os.path.getsize(out_path):,} byte")
        print("E2E_OK")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
