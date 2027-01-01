# -*- coding: utf-8 -*-
"""Test phần OWNGATE gate: config builder, ghi config vào bundle, nhúng dylib,
và cả pipeline inject có config (kiểm lại trong zip thật)."""
import json
import os
import shutil
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import helpers  # noqa: E402

import owngate_engine as bot  # noqa: E402  (engine thật, không phải bot)

DYLIB = "@executable_path/OWNGATE.dylib"
ENDPOINT = "https://vippro.dat1888haizz.workers.dev"


class GateBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="v89_gate_")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def make_ipa(self, **kw):
        return helpers.build_ipa(tempfile.mkdtemp(dir=self.tmp), **kw)

    def make_dylib(self, path=None):
        """Mach-O 64-bit thật — đúng thứ install_dylib cần."""
        path = path or os.path.join(self.tmp, "OWNGATE.dylib")
        with open(path, "wb") as fh:
            fh.write(helpers.build_macho64())
        return path

    def cfg(self, **kw):
        base = dict(endpoint=ENDPOINT, app_id="com.brand.myapp",
                    public_key="MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEfakesig==",
                    key_prefix="IPA", mode="enforce")
        base.update(kw)
        return bot.build_gate_config(**base)


class TestBuildConfig(GateBase):
    def test_defaults(self):
        cfg = self.cfg()
        self.assertEqual(cfg["endpoint"], ENDPOINT)
        self.assertEqual(cfg["alg"], "Ed25519")
        self.assertEqual(cfg["validate_path"], "/api/v1/validate")
        self.assertEqual(cfg["schema"], 1)
        self.assertTrue(cfg["revalidate_on_launch"])
        self.assertFalse(cfg["skip_signature"])

    def test_endpoint_trailing_slash_trimmed(self):
        self.assertEqual(self.cfg(endpoint=ENDPOINT + "/")["endpoint"], ENDPOINT)

    def test_requires_http_scheme(self):
        with self.assertRaises(bot.InjectError):
            self.cfg(endpoint="ipa-device-server.example.com")

    def test_requires_endpoint(self):
        with self.assertRaises(bot.InjectError):
            self.cfg(endpoint="")

    def test_requires_app_id(self):
        with self.assertRaises(bot.InjectError):
            self.cfg(app_id="")

    def test_requires_public_key(self):
        with self.assertRaises(bot.InjectError):
            self.cfg(public_key="  ")

    def test_skip_signature_allows_empty_key(self):
        cfg = self.cfg(public_key="", skip_signature=True)
        self.assertTrue(cfg["skip_signature"])

    def test_bad_alg_and_mode(self):
        with self.assertRaises(bot.InjectError):
            self.cfg(alg="RS256")
        with self.assertRaises(bot.InjectError):
            self.cfg(mode="chill")

    def test_ed25519_accepted(self):
        self.assertEqual(self.cfg(alg="Ed25519")["alg"], "Ed25519")

    def test_key_prefix_kept(self):
        self.assertEqual(self.cfg(key_prefix="ZAKA")["key_prefix"], "ZAKA")


class TestWriteConfig(GateBase):
    def test_written_at_app_root_as_json(self):
        app = os.path.join(self.tmp, "Payload", "App.app")
        os.makedirs(app)
        path = bot.write_gate_config(app, self.cfg())
        self.assertEqual(os.path.basename(path), bot.GATE_CONFIG_NAME)
        self.assertEqual(os.path.dirname(path), app)
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertEqual(data["app_id"], "com.brand.myapp")
        self.assertEqual(data["endpoint"], ENDPOINT)

    def test_empty_cfg_rejected(self):
        app = os.path.join(self.tmp, "Payload", "App.app")
        os.makedirs(app)
        with self.assertRaises(bot.InjectError):
            bot.write_gate_config(app, {})
        with self.assertRaises(bot.InjectError):
            bot.write_gate_config(app, {"app_id": "x"})


class TestInstallDylib(GateBase):
    def test_copies_real_macho(self):
        app = os.path.join(self.tmp, "Payload", "App.app")
        os.makedirs(app)
        src = self.make_dylib()
        dest, size = bot.install_dylib(app, src, DYLIB)
        self.assertEqual(os.path.basename(dest), "OWNGATE.dylib")
        self.assertEqual(size, os.path.getsize(src))
        self.assertTrue(os.access(dest, os.X_OK))
        with open(dest, "rb") as fh:
            self.assertEqual(len(fh.read()), size)

    def test_rejects_garbage(self):
        app = os.path.join(self.tmp, "Payload", "App.app")
        os.makedirs(app)
        bad = os.path.join(self.tmp, "bad.dylib")
        with open(bad, "wb") as fh:
            fh.write(b"just text, not mach-o")
        with self.assertRaises(bot.InjectError):
            bot.install_dylib(app, bad, DYLIB)

    def test_rejects_missing_file(self):
        app = os.path.join(self.tmp, "Payload", "App.app")
        os.makedirs(app)
        with self.assertRaises(bot.InjectError):
            bot.install_dylib(app, os.path.join(self.tmp, "nope.dylib"), DYLIB)


class TestPipelineWithGate(GateBase):
    def test_inject_embeds_dylib_and_config(self):
        ipa = self.make_ipa()
        dylib = self.make_dylib()
        out = os.path.join(self.tmp, "out.ipa")
        rep = bot.inject_ipa(ipa, out, dylib_file=dylib, gate_config=self.cfg(),
                             do_sign=False)
        self.assertTrue(rep.ok, rep.error)
        self.assertEqual(rep.dylib_size, os.path.getsize(dylib))
        self.assertEqual(rep.gate_app_id, "com.brand.myapp")
        self.assertEqual(rep.gate_mode, "enforce")
        self.assertIn("Dylib nhúng", rep.as_text())
        self.assertIn("com.brand.myapp", rep.as_text())
        with zipfile.ZipFile(out) as zf:
            names = zf.namelist()
            self.assertIn("Payload/App.app/OWNGATE.dylib", names)
            self.assertIn(f"Payload/App.app/{bot.GATE_CONFIG_NAME}", names)
            self.assertEqual(len(zf.read("Payload/App.app/OWNGATE.dylib")),
                             os.path.getsize(dylib))
            cfg = json.loads(zf.read(f"Payload/App.app/{bot.GATE_CONFIG_NAME}"))
            self.assertEqual(cfg["endpoint"], ENDPOINT)

    def test_load_command_present_after_gate_inject(self):
        ipa = self.make_ipa()
        out = os.path.join(self.tmp, "out.ipa")
        rep = bot.inject_ipa(ipa, out, dylib_file=self.make_dylib(),
                             gate_config=self.cfg(), do_sign=False)
        self.assertTrue(rep.ok, rep.error)
        with zipfile.ZipFile(out) as zf:
            data = zf.read("Payload/App.app/App")
        macho = bot.MachO(data)
        self.assertIn(DYLIB, macho.dylib_paths())

    def test_warns_when_no_dylib_file(self):
        ipa = self.make_ipa()
        out = os.path.join(self.tmp, "out.ipa")
        rep = bot.inject_ipa(ipa, out, do_sign=False)
        self.assertTrue(rep.ok, rep.error)
        self.assertEqual(rep.dylib_size, 0)
        self.assertTrue(rep.warnings)
        self.assertIn("crash", rep.as_text())

    def test_config_only_without_dylib(self):
        ipa = self.make_ipa()
        out = os.path.join(self.tmp, "out.ipa")
        rep = bot.inject_ipa(ipa, out, gate_config=self.cfg(), do_sign=False)
        self.assertTrue(rep.ok, rep.error)
        with zipfile.ZipFile(out) as zf:
            self.assertIn(f"Payload/App.app/{bot.GATE_CONFIG_NAME}", zf.namelist())


class TestDylibSource(unittest.TestCase):
    """Chặn hồi quy: source ObjC + workflow phải còn đủ mảnh bắt buộc."""

    def setUp(self):
        self.root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.src = os.path.join(self.root, "owngate", "OWNGate.m")

    def test_source_exists(self):
        self.assertTrue(os.path.isfile(self.src))
        with open(self.src, encoding="utf-8") as fh:
            text = fh.read()
        self.assertGreater(len(text), 8000)

    def test_contract_markers_present(self):
        with open(self.src, encoding="utf-8") as fh:
            text = fh.read()
        for marker in ("OWNGATEv1", "SecKeyVerifySignature", "OWNGateConfig",
                       "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly",
                       "identifierForVendor", "/api/v1/validate"):
            self.assertIn(marker, text, marker)

    def test_no_hardcoded_domain_or_key(self):
        with open(self.src, encoding="utf-8") as fh:
            text = fh.read()
        self.assertNotIn("workers.dev", text)
        self.assertNotIn("dat1888haizz", text)

    def test_workflow_exists(self):
        wf = os.path.join(self.root, ".github", "workflows", "build-owngate.yml")
        self.assertTrue(os.path.isfile(wf))
        with open(wf, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("-dynamiclib", text)
        self.assertIn("iphoneos", text)
        self.assertIn("upload-artifact", text)

    def test_example_config_valid_json(self):
        p = os.path.join(self.root, "owngate", "OWNGateConfig.example.json")
        with open(p, encoding="utf-8") as fh:
            cfg = json.load(fh)
        self.assertEqual(cfg["schema"], 1)
        self.assertIn(cfg["alg"], bot.GATE_ALGS)
        self.assertIn(cfg["mode"], bot.GATE_MODES)
        self.assertTrue(cfg["endpoint"].startswith("https://"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
