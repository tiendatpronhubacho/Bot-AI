# -*- coding: utf-8 -*-
"""Test bộ ký ad-hoc built-in: CodeDirectory + SuperBlob + verify độc lập."""
import hashlib
import os
import shutil
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import helpers  # noqa: E402

import owngate_engine as bot  # noqa: E402  (engine thật, không phải bot)


class SignBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="v89_sign_")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def write(self, name, data):
        p = os.path.join(self.tmp, name)
        with open(p, "wb") as fh:
            fh.write(data)
        return p

    def read(self, p):
        with open(p, "rb") as fh:
            return fh.read()


class TestThinSign(SignBase):
    def test_sign_replaces_old_signature(self):
        p = self.write("App", helpers.build_macho64(sig_size=8192))
        before = bot.MachO(self.read(p))
        self.assertEqual(before.code_signature()[1], 8192)
        bot.adhoc_sign(p, identifier="com.v89.sign")
        data = self.read(p)
        m = bot.MachO(data)
        dataoff, datasize = m.code_signature()
        self.assertGreater(datasize, 0)
        self.assertLess(datasize, 8192)          # chữ ký mới gọn hơn 8KB cũ
        self.assertEqual(dataoff + datasize, len(data))
        # __LINKEDIT phải phủ tới hết chữ ký
        link = next(s for s in m.segments if s.name == "__LINKEDIT")
        self.assertEqual(link.fileoff + link.filesize, len(data))

    def test_verify_ok_and_identifier(self):
        p = self.write("App", helpers.build_macho64(sig_size=1024))
        bot.adhoc_sign(p, identifier="com.apple.mobile.MobileHouseArrest")
        res = bot.adhoc_verify(p)
        self.assertTrue(res["ok"], res.get("output"))
        sl = res["slices"][0]
        self.assertEqual(sl["identifier"], "com.apple.mobile.MobileHouseArrest")
        self.assertTrue(sl["adhoc"])
        self.assertEqual(sl["n_code"], (sl["code_limit"] + 4095) // 4096)

    def test_page_hashes_independently_recomputed(self):
        p = self.write("App", helpers.build_macho64(sig_size=2048, code_size=0x2000))
        bot.adhoc_sign(p)
        data = self.read(p)
        m = bot.MachO(data)
        dataoff, datasize = m.code_signature()
        blob = data[dataoff:dataoff + datasize]
        _magic, _len, count = struct.unpack_from(">III", blob, 0)
        cd = None
        for i in range(count):
            slot, off = struct.unpack_from(">II", blob, 12 + 8 * i)
            if slot == 0:
                cd = blob[off:]
        (magic, _l, _ver, flags, hash_off, ident_off, n_special, n_code,
         code_limit) = struct.unpack_from(">IIIIIIIII", cd, 0)
        self.assertEqual(magic, bot.CSMAGIC_CODEDIRECTORY)
        self.assertEqual(n_code, (code_limit + 4095) // 4096)
        for i in range(n_code):
            chunk = data[i * 4096:min((i + 1) * 4096, code_limit)]
            want = cd[hash_off + i * 32:hash_off + (i + 1) * 32]
            self.assertEqual(hashlib.sha256(chunk).digest(), want, f"page {i}")

    def test_tamper_is_detected(self):
        p = self.write("App", helpers.build_macho64(sig_size=2048))
        bot.adhoc_sign(p)
        data = bytearray(self.read(p))
        m = bot.MachO(bytes(data))
        code_off = m.segments[0].sections[0].offset
        data[code_off] ^= 0xFF                  # sửa 1 byte trong __text
        bad = self.write("App_bad", bytes(data))
        res = bot.adhoc_verify(bad)
        self.assertFalse(res["ok"])
        self.assertEqual(res["slices"][0]["bad_slots"], 1)

    def test_code_section_untouched(self):
        orig = helpers.build_macho64(sig_size=512, code_size=0x1000)
        p = self.write("App", orig)
        bot.adhoc_sign(p)
        signed = self.read(p)
        m = bot.MachO(orig)
        sec = m.segments[0].sections[0]
        self.assertEqual(orig[sec.offset:sec.offset + sec.size],
                         signed[sec.offset:sec.offset + sec.size])

    def test_resign_is_stable(self):
        p = self.write("App", helpers.build_macho64(sig_size=4096))
        bot.adhoc_sign(p, identifier="com.v89.a")
        first = len(self.read(p))
        bot.adhoc_sign(p, identifier="com.v89.a")
        self.assertEqual(len(self.read(p)), first)
        self.assertTrue(bot.adhoc_verify(p)["ok"])

    def test_grows_when_old_signature_too_small(self):
        p = self.write("App", helpers.build_macho64(sig_size=64))
        before = len(self.read(p))
        bot.adhoc_sign(p)
        after = len(self.read(p))
        self.assertGreater(after, before)        # phải nới file ra
        m = bot.MachO(self.read(p))
        link = next(s for s in m.segments if s.name == "__LINKEDIT")
        self.assertEqual(link.fileoff + link.filesize, after)
        self.assertTrue(bot.adhoc_verify(p)["ok"])

    def test_adds_command_when_missing(self):
        p = self.write("NoSig", helpers.build_macho64())
        self.assertIsNone(bot.MachO(self.read(p)).code_signature())
        bot.adhoc_sign(p, identifier="com.v89.nosig")
        self.assertIsNotNone(bot.MachO(self.read(p)).code_signature())
        self.assertTrue(bot.adhoc_verify(p)["ok"])

    def test_no_room_raises(self):
        p = self.write("Tight", helpers.build_macho64(first_section_offset=None))
        m = bot.MachO(self.read(p))
        self.assertLess(m.header_room(), 16)
        with self.assertRaises(bot.SignError):
            bot.adhoc_sign(p)

    def test_entitlements_slot(self):
        p = self.write("Ent", helpers.build_macho64(sig_size=1024,
                                                   first_section_offset=0x8000))
        ent = (b'<?xml version="1.0"?><plist><dict><key>get-task-allow</key>'
               b'<true/></dict></plist>')
        bot.adhoc_sign(p, identifier="com.v89.ent", entitlements=ent)
        res = bot.adhoc_verify(p)
        self.assertTrue(res["ok"])
        self.assertEqual(res["slices"][0]["n_special"], 5)
        data = self.read(p)
        m = bot.MachO(data)
        dataoff, datasize = m.code_signature()
        blob = data[dataoff:dataoff + datasize]
        _mg, _l, count = struct.unpack_from(">III", blob, 0)
        slots = {struct.unpack_from(">II", blob, 12 + 8 * i)[0] for i in range(count)}
        self.assertIn(bot.CSSLOT_ENTITLEMENTS, slots)

    def test_default_identifier_from_dylib_name(self):
        cmd = bot.build_load_dylib_cmd("@executable_path/OWNGATE.dylib", bot.LC_ID_DYLIB)
        m = helpers.build_macho64(filetype=bot.MH_DYLIB)
        # chèn LC_ID_DYLIB thủ công vào chỗ trống rồi ký
        m2 = bot.MachO(m)
        self.assertGreaterEqual(m2.header_room(), len(cmd))
        buf = bytearray(m)
        off = m2._cmds_end
        buf[off:off + len(cmd)] = cmd
        struct.pack_into("<I", buf, 16, m2.ncmds + 1)
        struct.pack_into("<I", buf, 20, m2.sizeofcmds + len(cmd))
        p = self.write("OWNGATE.dylib", bytes(buf))
        bot.adhoc_sign(p)
        self.assertEqual(bot.adhoc_verify(p)["slices"][0]["identifier"], "OWNGATE.dylib")


class TestFatSign(SignBase):
    def _fat(self):
        return helpers.build_fat([
            (0x0100000C, helpers.build_macho64(filetype=bot.MH_DYLIB, sig_size=4096)),
            (0x0100000C, helpers.build_macho64(filetype=bot.MH_EXECUTE, sig_size=2048,
                                               code_size=0x800)),
        ])

    def test_all_slices_signed(self):
        p = self.write("Fat", self._fat())
        bot.adhoc_sign(p, identifier="com.v89.fat")
        data = self.read(p)
        archs = bot.parse_fat(data)
        self.assertEqual(len(archs), 2)
        for a in archs:
            self.assertEqual(a["offset"] + a["size"] <= len(data), True)
            sl = data[a["offset"]:a["offset"] + a["size"]]
            self.assertTrue(bot.adhoc_verify(self.write("slice", sl))["ok"])
        self.assertTrue(bot.adhoc_verify(p)["ok"])

    def test_tamper_second_slice(self):
        p = self.write("Fat", self._fat())
        bot.adhoc_sign(p)
        data = bytearray(self.read(p))
        archs = bot.parse_fat(bytes(data))
        last = archs[-1]
        data[last["offset"] + 0x40] ^= 0xFF
        res = bot.adhoc_verify(self.write("FatBad", bytes(data)))
        self.assertFalse(res["ok"])


class TestSignerSelect(unittest.TestCase):
    def test_auto_falls_back_to_builtin(self):
        from unittest import mock
        with mock.patch.dict(os.environ, {"PATH": "/nonexistent",
                                          "SIGN_IDENTITY": "auto"}):
            kind, _exe = bot.find_signer()
        self.assertEqual(kind, "python")

    def test_explicit_ldid_still_raises(self):
        from unittest import mock
        with mock.patch.dict(os.environ, {"PATH": "/nonexistent",
                                          "SIGN_IDENTITY": "ldid"}):
            with self.assertRaises(bot.SignToolMissing):
                bot.find_signer()


class TestPipelineSign(SignBase):
    def make_ipa(self, **kw):
        tmp = tempfile.mkdtemp(dir=self.tmp)
        return helpers.build_ipa(tmp, **kw)

    def test_inject_and_sign_python(self):
        ipa = self.make_ipa(sig_size=0) if False else self.make_ipa()
        out = os.path.join(self.tmp, "out.ipa")
        rep = bot.inject_ipa(ipa, out, do_sign=True, signer="python")
        self.assertTrue(rep.ok, rep.error)
        self.assertTrue(rep.signed)
        self.assertEqual(rep.signer, "python-adhoc")
        self.assertTrue(rep.verify and rep.verify["ok"], rep.verify)
        self.assertIn("ad-hoc", rep.as_text())

    def test_signed_binary_has_dylib_and_valid_pages(self):
        ipa = self.make_ipa(bundle_id="com.apple.mobile.MobileHouseArrest")
        out = os.path.join(self.tmp, "out2.ipa")
        rep = bot.inject_ipa(ipa, out, do_sign=True, signer="python")
        self.assertTrue(rep.ok, rep.error)
        ipa2 = bot.IPA(out)
        self.addCleanup(ipa2.cleanup)
        ok, _ = bot.verify_injection(ipa2.binary_path, bot.DEFAULT_DYLIB_PATH)
        self.assertTrue(ok)
        res = bot.adhoc_verify(ipa2.binary_path)
        self.assertTrue(res["ok"], res.get("output"))
        self.assertEqual(res["slices"][0]["identifier"],
                         "com.apple.mobile.MobileHouseArrest")

    def test_sign_app_uses_bundle_id_for_main(self):
        ipa_path = self.make_ipa(bundle_id="com.v89.main")
        ipa = bot.IPA(ipa_path)
        self.addCleanup(ipa.cleanup)
        fw = os.path.join(ipa.app_path, "Frameworks", "Lib.framework")
        os.makedirs(fw, exist_ok=True)
        with open(os.path.join(fw, "Lib"), "wb") as fh:
            fh.write(helpers.build_macho64(filetype=bot.MH_DYLIB, sig_size=512))
        sign_app = bot.sign_app(ipa.app_path, signer="python")
        self.assertEqual(len(sign_app), 2)
        main = [r for r in sign_app if r["file"].endswith("/App")][0]
        self.assertEqual(main["identifier"], "com.v89.main")
        lib = [r for r in sign_app if r["file"].endswith("/Lib")][0]
        self.assertEqual(lib["identifier"], "Lib")
        self.assertTrue(bot.adhoc_verify(os.path.join(fw, "Lib"))["ok"])


if __name__ == "__main__":
    unittest.main()
