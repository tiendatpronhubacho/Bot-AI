import base64
import hashlib
import json
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import owngate_engine as E  # noqa: E402

DYLIB = ROOT / "zyrex" / "ZyrexGate.dylib"
KEY = ROOT / "zyrex" / "zyrex_rsa_private.pem"


@unittest.skipUnless(DYLIB.is_file(), "thiếu zyrex/ZyrexGate.dylib")
class ZyrexContractTest(unittest.TestCase):
    def test_contract_reads_cfstring_url(self):
        c = E.zyrex_contract(DYLIB.read_bytes())
        self.assertTrue(c["validate_url"].startswith("https://"))
        self.assertTrue(c["validate_url"].endswith("/api/v1/validate"))
        self.assertEqual(c["challenge_url"],
                         c["validate_url"].replace("/api/v1/validate",
                                                   "/api/v2/challenge"))
        self.assertEqual(len(c["public_key_der"]), 360)

    def test_patch_url_roundtrip(self):
        d = DYLIB.read_bytes()
        d2 = E.zyrex_patch_url(d, "https://example.com/api/v1/validate")
        self.assertEqual(len(d), len(d2))
        c2 = E.zyrex_contract(d2)
        self.assertEqual(c2["validate_url"], "https://example.com/api/v1/validate")
        self.assertEqual(c2["challenge_url"], "https://example.com/api/v2/challenge")
        # pubkey không đổi
        self.assertEqual(E.zyrex_contract(d)["public_key_der"], c2["public_key_der"])

    def test_patch_url_rejects_bad_url(self):
        with self.assertRaises(E.InjectError):
            E.zyrex_patch_url(DYLIB.read_bytes(), "https://example.com/wrong")

    def test_integrity_sign_verify(self):
        pem = KEY.read_text()
        pub = base64.b64decode(E.zyrex_contract(DYLIB.read_bytes())["public_key_der"])
        payload = json.dumps({"type": "bundle-integrity", "version": 2},
                             separators=(",", ":"))
        sig = base64.b64decode(E.zyrex_sign(payload, pem))
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding
        serialization.load_der_public_key(pub).verify(
            sig, payload.encode(), padding.PKCS1v15(), hashes.SHA256())
        self.assertEqual(len(hashlib.sha256(payload.encode()).hexdigest()), 64)


if __name__ == "__main__":
    unittest.main()
