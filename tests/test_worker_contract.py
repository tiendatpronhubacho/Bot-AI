# -*- coding: utf-8 -*-
"""Test hợp đồng worker v1.0 (Ed25519) end-to-end:

  IPA → owngate_inject (config Ed25519 + dev_key) → mở IPA ra đọc config →
  gọi /api/v1/validate như dylib → verify chữ ký Ed25519 đúng chuỗi canonical.

Server trong test là bản cài độc lập đúng logic worker.txt (chỉ để test offline);
không chạy file worker của user.
"""
import base64
import hashlib
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import helpers  # noqa: E402

import owngate_engine as bot  # noqa: E402

CANON = "OWNGATEv1\n{app_id}\n{device_id}\n{issued_at}\n{expires_at}\n{nonce}"


class WorkerMock:
    """Bản cài lại đúng logic handleValidate của worker v1.0 (Ed25519)."""

    def __init__(self):
        self.priv = Ed25519PrivateKey.generate()
        self.pub_raw = self.priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.pub_b64 = base64.b64encode(self.pub_raw).decode()
        self.licenses = {}
        self.devices = {}
        self.server = None
        self.thread = None

    # -- admin (giống worker) --
    def add_license(self, key, days=30, max_devices=1, status="active"):
        h = hashlib.sha256(key.encode()).hexdigest()
        now = int(time.time())
        self.licenses[h] = {
            "key_hash": h, "key_full": key, "status": status,
            "expires_at": None if days == 0 else now + days * 86400,
            "max_devices": max_devices,
        }
        return h

    def block(self, key):
        self.licenses[hashlib.sha256(key.encode()).hexdigest()]["status"] = "blocked"

    def expire(self, key):
        self.licenses[hashlib.sha256(key.encode()).hexdigest()]["expires_at"] = int(time.time()) - 10

    def validate(self, body):
        if not all(body.get(k) for k in ("app_id", "key", "device_id", "nonce")):
            return 400, {"approved": False, "code": "BAD_REQUEST"}
        h = hashlib.sha256(str(body["key"]).encode()).hexdigest()
        lic = self.licenses.get(h)
        if not lic:
            return 200, {"approved": False, "code": "KEY_NOT_FOUND"}
        if lic["status"] != "active":
            return 200, {"approved": False, "code": "LICENSE_REVOKED"}
        now = int(time.time())
        if lic["expires_at"] and lic["expires_at"] < now:
            return 200, {"approved": False, "code": "LICENSE_EXPIRED"}
        did = str(body["device_id"])
        dev = self.devices.get(did)
        if dev:
            if dev["license_hash"] != h:
                return 200, {"approved": False, "code": "DEVICE_LIMIT"}
            if dev["status"] != "active":
                return 200, {"approved": False, "code": "DEVICE_BLOCKED"}
        else:
            cnt = sum(1 for d in self.devices.values()
                      if d["license_hash"] == h and d["status"] == "active")
            if cnt >= lic["max_devices"]:
                return 200, {"approved": False, "code": "DEVICE_LIMIT"}
            self.devices[did] = {"license_hash": h, "status": "active"}
        issued = now
        expires = lic["expires_at"] or issued + 365 * 86400
        canon = CANON.format(app_id=body["app_id"], device_id=did,
                             issued_at=issued, expires_at=expires,
                             nonce=body["nonce"])
        sig = self.priv.sign(canon.encode())
        return 200, {
            "approved": True, "issued_at": issued, "expires_at": expires,
            "nonce": body["nonce"], "signature": base64.b64encode(sig).decode(),
        }

    def start(self):
        mock = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path == "/api/v1/pubkey":
                    self._send({"ok": True, "alg": "Ed25519",
                                "public_key_b64": mock.pub_b64})
                else:
                    self._send({"ok": True, "service": "owngate-worker"})

            def do_POST(self):
                n = int(self.headers.get("content-length") or 0)
                body = json.loads(self.rfile.read(n) or b"{}")
                if self.path == "/api/v1/validate":
                    code, data = mock.validate(body)
                else:
                    code, data = 404, {"ok": False, "error": "not_found"}
                self._send(data, code)

            def _send(self, data, code=200):
                raw = json.dumps(data).encode()
                self.send_response(code)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def stop(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()


class TestWorkerContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mock = WorkerMock()
        cls.endpoint = cls.mock.start()
        cls.key = "IPA-AAAAAAAAAAAAAAAAAAAA"
        cls.mock.add_license(cls.key, days=30, max_devices=1)

    @classmethod
    def tearDownClass(cls):
        cls.mock.stop()

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="v89_worker_")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.dylib = os.path.join(self.tmp, "OWNGATE.dylib")
        with open(self.dylib, "wb") as fh:
            fh.write(helpers.build_macho64())

    def make_ipa(self):
        return helpers.build_ipa(tempfile.mkdtemp(dir=self.tmp),
                                 bundle_id="com.v89.worker")

    def run_inject(self, ipa, **kw):
        out = os.path.join(self.tmp, "out.ipa")
        args = dict(
            endpoint=self.endpoint, app_id="com.v89.worker",
            public_key=self.mock.pub_b64, alg="Ed25519",
            mode="enforce", dev_key=self.key,
        )
        args.update(kw)
        return bot.owngate_inject(ipa, out, self.dylib, **args), out

    def read_cfg(self, ipa_path):
        with zipfile.ZipFile(ipa_path) as zf:
            name = [n for n in zf.namelist() if n.endswith("/OWNGateConfig.json")][0]
            return json.loads(zf.read(name)), zf.namelist()

    def post_validate(self, body):
        req = urllib.request.Request(
            self.endpoint + "/api/v1/validate",
            data=json.dumps(body).encode(),
            headers={"content-type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read().decode())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode())

    # -- tests --
    def test_config_has_ed25519_and_dev_key(self):
        cfg = bot.build_gate_config(self.endpoint, "com.x", alg="Ed25519",
                                    public_key=self.mock.pub_b64, dev_key="IPA-1")
        self.assertEqual(cfg["alg"], "Ed25519")
        self.assertEqual(cfg["dev_key"], "IPA-1")
        self.assertNotIn("dev_key", bot.build_gate_config(
            self.endpoint, "com.x", public_key="abc"))

    def test_inject_writes_config_and_dylib(self):
        res, out = self.run_inject(self.make_ipa())
        self.assertTrue(res["ok"], res.get("error"))
        cfg, names = self.read_cfg(out)
        self.assertEqual(cfg["endpoint"], self.endpoint)
        self.assertEqual(cfg["alg"], "Ed25519")
        self.assertEqual(cfg["app_id"], "com.v89.worker")
        self.assertEqual(cfg["dev_key"], self.key)
        self.assertEqual(cfg["public_key"], self.mock.pub_b64)
        self.assertTrue(any(n.endswith("/OWNGATE.dylib") for n in names))

    def test_client_verify_signature_ok(self):
        res, out = self.run_inject(self.make_ipa())
        self.assertTrue(res["ok"], res.get("error"))
        cfg, _ = self.read_cfg(out)
        nonce = "0123456789abcdef0123456789abcdef"
        body = {"app_id": cfg["app_id"], "key": cfg["dev_key"],
                "device_id": "dev-A", "nonce": nonce,
                "bundle_id": cfg["app_id"], "alg": cfg["alg"]}
        st, r = self.post_validate(body)
        self.assertEqual(st, 200)
        self.assertTrue(r["approved"], r)
        canon = CANON.format(app_id=cfg["app_id"], device_id="dev-A",
                             issued_at=r["issued_at"], expires_at=r["expires_at"],
                             nonce=r["nonce"])
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(cfg["public_key"]))
        sig = base64.b64decode(r["signature"])
        self.assertEqual(len(sig), 64)
        pub.verify(sig, canon.encode())          # không ném = hợp lệ
        # đổi 1 byte canonical là fail
        with self.assertRaises(Exception):
            pub.verify(sig, (canon + "x").encode())

    def test_error_codes(self):
        _, r = self.post_validate({"app_id": "a", "key": "IPA-NOPE",
                                   "device_id": "d", "nonce": "n"})
        self.assertEqual(r, {"approved": False, "code": "KEY_NOT_FOUND"})
        k = "IPA-DEVICELIMIT00000003"
        self.mock.add_license(k, days=30, max_devices=1)
        _, r1 = self.post_validate({"app_id": "a", "key": k, "device_id": "dl-1", "nonce": "n1"})
        self.assertTrue(r1.get("approved"), r1)
        _, r2 = self.post_validate({"app_id": "a", "key": k, "device_id": "dl-2", "nonce": "n2"})
        self.assertEqual(r2, {"approved": False, "code": "DEVICE_LIMIT"})
        # cùng device_id cũ → vẫn qua
        _, r3 = self.post_validate({"app_id": "a", "key": k, "device_id": "dl-1", "nonce": "n3"})
        self.assertTrue(r3.get("approved"), r3)

    def test_revoked_expired(self):
        k1 = "IPA-REVOKED000000000001"
        k2 = "IPA-EXPIRED000000000002"
        self.mock.add_license(k1, days=30)
        self.mock.block(k1)
        self.mock.add_license(k2, days=30)
        self.mock.expire(k2)
        _, r = self.post_validate({"app_id": "a", "key": k1, "device_id": "d1", "nonce": "n"})
        self.assertEqual(r["code"], "LICENSE_REVOKED")
        _, r = self.post_validate({"app_id": "a", "key": k2, "device_id": "d2", "nonce": "n"})
        self.assertEqual(r["code"], "LICENSE_EXPIRED")

    def test_bad_request(self):
        st, r = self.post_validate({"app_id": "a", "key": self.key})
        self.assertEqual(st, 400)
        self.assertEqual(r["code"], "BAD_REQUEST")


if __name__ == "__main__":
    unittest.main()
