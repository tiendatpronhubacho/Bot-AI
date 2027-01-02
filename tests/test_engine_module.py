# -*- coding: utf-8 -*-
"""Test cho module rời owngate_engine (không liên quan bot)."""

import os
import sys
import tempfile
import unittest
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import helpers  # noqa: E402
import owngate_engine as E  # noqa: E402

PUB = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE" + ("A" * 64)
EP = "https://ipa-device-server.dat1888haizz.workers.dev"


class EngineModuleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def ipa(self, **kw):
        return helpers.build_ipa(self.tmp, binary=helpers.build_macho64(**kw))

    def dylib(self, name="OWNGATE.dylib", size=0x80):
        p = os.path.join(self.tmp, name)
        with open(p, "wb") as fh:
            fh.write(helpers.build_macho64(code_size=size))
        return p

    # ── API cơ bản ──────────────────────────────────────────────────────────
    def test_inject_khong_ky(self):
        out = os.path.join(self.tmp, "o.ipa")
        r = E.owngate_inject(self.ipa(), out, self.dylib(), endpoint=EP,
                             app_id="com.v89.test", public_key=PUB, do_sign=False)
        self.assertTrue(r["ok"], r["error"])
        self.assertTrue(os.path.isfile(r["out_path"]))
        self.assertGreater(r["size_after"], 0)

    def test_inject_co_ky(self):
        out = os.path.join(self.tmp, "o.ipa")
        r = E.owngate_inject(self.ipa(), out, self.dylib(), endpoint=EP,
                             app_id="com.v89.test", public_key=PUB)
        self.assertTrue(r["ok"], r["error"])
        self.assertIn(r["signer"], ("ldid", "python-adhoc", "ipasign"))
        self.assertTrue(r["verify"].get("ok"))

    def test_zip_co_du_file(self):
        out = os.path.join(self.tmp, "o.ipa")
        r = E.owngate_inject(self.ipa(), out, self.dylib(), endpoint=EP,
                             app_id="com.v89.test", public_key=PUB, do_sign=False)
        self.assertTrue(r["ok"], r["error"])
        with zipfile.ZipFile(r["out_path"]) as zf:
            names = zf.namelist()
            self.assertIn("Payload/App.app/OWNGATE.dylib", names)
            self.assertIn("Payload/App.app/OWNGateConfig.json", names)

    def test_config_dung_noi_dung(self):
        out = os.path.join(self.tmp, "o.ipa")
        r = E.owngate_inject(self.ipa(), out, self.dylib(), endpoint=EP,
                             app_id="com.brand.x", public_key=PUB,
                             key_prefix="ABC", alg="Ed25519", mode="audit",
                             do_sign=False)
        self.assertTrue(r["ok"], r["error"])
        with zipfile.ZipFile(r["out_path"]) as zf:
            import json
            cfg = json.loads(zf.read("Payload/App.app/OWNGateConfig.json"))
        self.assertEqual(cfg["endpoint"], EP)
        self.assertEqual(cfg["app_id"], "com.brand.x")
        self.assertEqual(cfg["key_prefix"], "ABC")
        self.assertEqual(cfg["alg"], "Ed25519")
        self.assertEqual(cfg["mode"], "audit")

    def test_pubkey_tu_file(self):
        pem = os.path.join(self.tmp, "pub.txt")
        with open(pem, "w") as fh:
            fh.write(PUB)
        out = os.path.join(self.tmp, "o.ipa")
        r = E.owngate_inject(self.ipa(), out, self.dylib(), endpoint=EP,
                             app_id="com.v89.test", public_key="@" + pem,
                             do_sign=False)
        self.assertTrue(r["ok"], r["error"])
        with zipfile.ZipFile(r["out_path"]) as zf:
            import json
            cfg = json.loads(zf.read("Payload/App.app/OWNGateConfig.json"))
        self.assertEqual(cfg["public_key"], PUB)

    def test_extra_config_gop_vao(self):
        out = os.path.join(self.tmp, "o.ipa")
        r = E.owngate_inject(self.ipa(), out, self.dylib(), endpoint=EP,
                             app_id="com.v89.test", public_key=PUB,
                             do_sign=False, extra_config={"release_id": "r7"})
        self.assertTrue(r["ok"], r["error"])
        with zipfile.ZipFile(r["out_path"]) as zf:
            import json
            cfg = json.loads(zf.read("Payload/App.app/OWNGateConfig.json"))
        self.assertEqual(cfg["release_id"], "r7")

    # ── không bao giờ ném exception ─────────────────────────────────────────
    def test_ipa_khong_ton_tai(self):
        r = E.owngate_inject(os.path.join(self.tmp, "no.ipa"),
                             os.path.join(self.tmp, "o.ipa"),
                             self.dylib(), endpoint=EP, app_id="x", public_key=PUB)
        self.assertFalse(r["ok"])
        self.assertIn("không thấy IPA", r["error"])

    def test_thieu_endpoint(self):
        r = E.owngate_inject(self.ipa(), os.path.join(self.tmp, "o.ipa"),
                             self.dylib(), endpoint="", app_id="x", public_key=PUB)
        self.assertFalse(r["ok"])
        self.assertIn("endpoint", r["error"])

    def test_thieu_dylib(self):
        r = E.owngate_inject(self.ipa(), os.path.join(self.tmp, "o.ipa"),
                             os.path.join(self.tmp, "no.dylib"),
                             endpoint=EP, app_id="x", public_key=PUB)
        self.assertFalse(r["ok"])
        self.assertIn("dylib", r["error"])

    def test_ipa_hong(self):
        bad = os.path.join(self.tmp, "bad.ipa")
        with open(bad, "wb") as fh:
            fh.write(b"not a zip")
        r = E.owngate_inject(bad, os.path.join(self.tmp, "o.ipa"),
                             self.dylib(), endpoint=EP, app_id="x", public_key=PUB)
        self.assertFalse(r["ok"])
        self.assertTrue(r["error"])

    def test_progress_duoc_goi(self):
        seen = []
        r = E.owngate_inject(self.ipa(), os.path.join(self.tmp, "o.ipa"),
                             self.dylib(), endpoint=EP, app_id="com.v89.test",
                             public_key=PUB, do_sign=False,
                             progress=seen.append)
        self.assertTrue(r["ok"], r["error"])
        self.assertGreaterEqual(len(seen), 3)
        self.assertEqual(seen, r["steps"])

    # ── fat binary ──────────────────────────────────────────────────────────
    def test_fat_binary(self):
        fat = helpers.build_fat([(0x0100000C, helpers.build_macho64()),
                                 (0x01000007, helpers.build_macho64(cputype=0x01000007))])
        out = os.path.join(self.tmp, "o.ipa")
        r = E.owngate_inject(helpers.build_ipa(self.tmp, binary=fat), out,
                             self.dylib(), endpoint=EP, app_id="com.v89.test",
                             public_key=PUB, do_sign=False)
        self.assertTrue(r["ok"], r["error"])

    def test_chained_fixups_con_nguyen(self):
        blob = helpers.build_fixups_blob(["OBJC_CLASS_$_UIView", "_printf"],
                                         {0: 0x10})
        ipa = helpers.build_ipa(self.tmp,
                                binary=helpers.build_macho64(fixups_blob=blob))
        out = os.path.join(self.tmp, "o.ipa")
        r = E.owngate_inject(ipa, out, self.dylib(), endpoint=EP,
                             app_id="com.v89.test", public_key=PUB, do_sign=False)
        self.assertTrue(r["ok"], r["error"])
        with zipfile.ZipFile(r["out_path"]) as zf:
            data = zf.read("Payload/App.app/App")
        macho = E.MachO(data)
        fx = E.parse_chained_fixups(data, macho)
        imports = fx["imports"] if isinstance(fx, dict) else fx.imports
        self.assertEqual(len(imports), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
