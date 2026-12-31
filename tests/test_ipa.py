# -*- coding: utf-8 -*-
"""Test IPA: mở/gói, Info.plist, strip chữ ký, ký (ldid giả), pipeline OWNGATE."""
import os
import plistlib
import shutil
import stat
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import helpers  # noqa: E402

import owngate_engine as bot  # noqa: E402  (engine thật, không phải bot)

DYLIB = "@executable_path/OWNGATE.dylib"


class IPATestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="v89_test_")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def make_ipa(self, **kw):
        tmp = tempfile.mkdtemp(dir=self.tmp)
        return helpers.build_ipa(tmp, **kw)


class TestOpen(IPATestBase):
    def test_info(self):
        path = self.make_ipa(bundle_id="com.apple.mobile.MobileHouseArrest")
        ipa = bot.IPA(path)
        self.addCleanup(ipa.cleanup)
        info = ipa.info()
        self.assertEqual(info["bundle_id"], "com.apple.mobile.MobileHouseArrest")
        self.assertEqual(info["executable"], "App")
        self.assertEqual(info["version"], "4.5.1")
        self.assertEqual(info["archs"], ["arm64"])
        self.assertGreater(info["size"], 500)

    def test_binary_plist(self):
        path = self.make_ipa(fmt=plistlib.FMT_BINARY)
        ipa = bot.IPA(path)
        self.addCleanup(ipa.cleanup)
        with open(os.path.join(ipa.app_path, "Info.plist"), "rb") as fh:
            self.assertTrue(fh.read(8).startswith(b"bplist"))
        self.assertEqual(ipa.bundle_id, "com.v89.test")

    def test_xml_plist_also_works(self):
        path = self.make_ipa(fmt=plistlib.FMT_XML)
        ipa = bot.IPA(path)
        self.addCleanup(ipa.cleanup)
        self.assertEqual(ipa.bundle_id, "com.v89.test")

    def test_bad_zip(self):
        p = os.path.join(self.tmp, "bad.ipa")
        with open(p, "wb") as fh:
            fh.write(b"not a zip at all")
        with self.assertRaises(bot.IPAError):
            bot.IPA(p)

    def test_missing_payload(self):
        p = os.path.join(self.tmp, "empty.ipa")
        with zipfile.ZipFile(p, "w") as zf:
            zf.writestr("readme.txt", "hi")
        with self.assertRaises(bot.IPAError):
            bot.IPA(p)

    def test_frameworks_detected(self):
        path = self.make_ipa()
        ipa = bot.IPA(path)
        self.addCleanup(ipa.cleanup)
        fw = os.path.join(ipa.app_path, "Frameworks", "Lib.framework")
        os.makedirs(fw, exist_ok=True)
        with open(os.path.join(fw, "Lib"), "wb") as fh:
            fh.write(helpers.build_macho64())
        found = [p for p in ipa.frameworks() if "Lib" in p]
        self.assertEqual(len(found), 1)


class TestPack(IPATestBase):
    def test_roundtrip(self):
        path = self.make_ipa()
        ipa = bot.IPA(path)
        exe = ipa.binary_path
        with open(exe, "wb") as fh:
            fh.write(b"CHANGED")
        out = os.path.join(self.tmp, "out.ipa")
        ipa.pack(out)
        ipa.cleanup()
        with zipfile.ZipFile(out) as zf:
            names = zf.namelist()
            self.assertIn("Payload/App.app/Info.plist", names)
            self.assertEqual(zf.read("Payload/App.app/App"), b"CHANGED")

    def test_zip_is_valid(self):
        path = self.make_ipa()
        ipa = bot.IPA(path)
        out = os.path.join(self.tmp, "o.ipa")
        ipa.pack(out)
        ipa.cleanup()
        with zipfile.ZipFile(out) as zf:
            self.assertIsNone(zf.testzip())


class TestSign(IPATestBase):
    def _fake_ldid(self):
        d = os.path.join(self.tmp, "bin")
        os.makedirs(d, exist_ok=True)
        p = os.path.join(d, "ldid")
        self.log = os.path.join(self.tmp, "ldid.log")
        with open(p, "w") as fh:
            fh.write(f'#!/bin/sh\necho "$@" >> "{self.log}"\nexit 0\n')
        os.chmod(p, os.stat(p).st_mode | stat.S_IEXEC)
        return d

    def test_missing_tool_falls_back_to_builtin(self):
        # không có ldid/codesign → dùng bộ ký ad-hoc built-in, KHÔNG báo lỗi
        with mock.patch.dict(os.environ, {"PATH": self.tmp, "SIGN_IDENTITY": "auto"}):
            kind, _exe = bot.find_signer()
        self.assertEqual(kind, "python")

    def test_missing_tool_explicit_ldid_raises(self):
        with mock.patch.dict(os.environ, {"PATH": self.tmp, "SIGN_IDENTITY": "ldid"}):
            with self.assertRaises(bot.SignToolMissing):
                bot.find_signer()

    def test_find_ldid(self):
        d = self._fake_ldid()
        with mock.patch.dict(os.environ, {"PATH": d + os.pathsep + os.environ["PATH"]}):
            kind, exe = bot.find_signer()
            self.assertEqual(kind, "ldid")
            self.assertTrue(exe.endswith("ldid"))

    def test_sign_binary(self):
        d = self._fake_ldid()
        target = os.path.join(self.tmp, "binfile")
        with open(target, "wb") as fh:
            fh.write(helpers.build_macho64())
        with mock.patch.dict(os.environ, {"PATH": d + os.pathsep + os.environ["PATH"]}):
            res = bot.sign_binary(target)
        self.assertTrue(res["ok"])
        with open(self.log) as fh:
            self.assertIn("-S", fh.read())

    def test_sign_app_signs_all(self):
        d = self._fake_ldid()
        path = self.make_ipa()
        ipa = bot.IPA(path)
        self.addCleanup(ipa.cleanup)
        fw = os.path.join(ipa.app_path, "Frameworks", "Lib.framework")
        os.makedirs(fw, exist_ok=True)
        with open(os.path.join(fw, "Lib"), "wb") as fh:
            fh.write(helpers.build_macho64())
        with mock.patch.dict(os.environ, {"PATH": d + os.pathsep + os.environ["PATH"]}):
            signed = bot.sign_app(ipa.app_path)
        self.assertEqual(len(signed), 2)   # Lib + binary chính
        with open(self.log) as fh:
            self.assertIn("Lib", fh.read())

    def test_strip_signature(self):
        path = os.path.join(self.tmp, "signed.bin")
        data = helpers.build_macho64(sig_size=64)
        with open(path, "wb") as fh:
            fh.write(data)
        m = bot.MachO(data)
        off, size = m.code_signature()
        self.assertEqual(size, 64)
        self.assertTrue(bot.strip_signature(path))
        with open(path, "rb") as fh:
            after = fh.read()
        self.assertEqual(after[off:off + 64], b"\0" * 64)
        self.assertEqual(bot.MachO(after).code_signature()[1], 0)

    def test_strip_signature_no_sig(self):
        path = os.path.join(self.tmp, "nosig.bin")
        with open(path, "wb") as fh:
            fh.write(helpers.build_macho64())
        self.assertFalse(bot.strip_signature(path))


class TestPipeline(IPATestBase):
    def test_no_sign(self):
        path = self.make_ipa()
        out = os.path.join(self.tmp, "out.ipa")
        rep = bot.inject_ipa(path, out, do_sign=False)
        self.assertTrue(rep.ok, rep.error)
        self.assertTrue(os.path.exists(out))
        self.assertGreater(rep.size_after, 0)
        self.assertIn("arm64", rep.archs)
        self.assertFalse(rep.signed)

        with zipfile.ZipFile(out) as zf:
            blob = zf.read("Payload/App.app/App")
        self.assertIn(DYLIB, bot.MachO(blob).dylib_paths())

    def test_with_fake_ldid(self):
        d = os.path.join(self.tmp, "bin2")
        os.makedirs(d, exist_ok=True)
        p = os.path.join(d, "ldid")
        with open(p, "w") as fh:
            fh.write("#!/bin/sh\nexit 0\n")
        os.chmod(p, 0o755)
        path = self.make_ipa()
        out = os.path.join(self.tmp, "signed.ipa")
        with mock.patch.dict(os.environ, {"PATH": d + os.pathsep + os.environ["PATH"]}):
            rep = bot.inject_ipa(path, out, do_sign=True)
        self.assertTrue(rep.ok, rep.error)
        self.assertTrue(rep.signed)
        self.assertEqual(rep.signer, "ldid")

    def test_report_text(self):
        path = self.make_ipa()
        out = os.path.join(self.tmp, "o2.ipa")
        rep = bot.inject_ipa(path, out, do_sign=False)
        text = rep.as_text()
        self.assertIn("OWNGATE done", text)
        self.assertIn("com.v89.test", text)

    def test_bad_ipa_reports_error(self):
        p = os.path.join(self.tmp, "broken.ipa")
        with open(p, "wb") as fh:
            fh.write(b"garbage")
        rep = bot.inject_ipa(p, os.path.join(self.tmp, "x.ipa"), do_sign=False)
        self.assertFalse(rep.ok)
        self.assertTrue(rep.error)
        self.assertIn("thất bại", rep.as_text())

    def test_inject_twice_skips(self):
        path = self.make_ipa()
        out = os.path.join(self.tmp, "first.ipa")
        self.assertTrue(bot.inject_ipa(path, out, do_sign=False).ok)
        out2 = os.path.join(self.tmp, "second.ipa")
        rep = bot.inject_ipa(out, out2, do_sign=False)
        self.assertTrue(rep.ok, rep.error)
        self.assertIn("đã có sẵn", rep.mode)

    def test_steps_recorded(self):
        path = self.make_ipa()
        rep = bot.inject_ipa(path, os.path.join(self.tmp, "s.ipa"), do_sign=False)
        self.assertGreaterEqual(len(rep.steps), 4)
        self.assertTrue(any("Verify" in s for s in rep.steps))


if __name__ == "__main__":
    unittest.main()
