#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""owngate_check.py — kiểm tra server license y hệt cách dylib OWNGATE làm.

Gửi POST /api/v1/validate {app_id,key,device_id,nonce} rồi verify chữ ký
Ed25519 / ES256 trên đúng chuỗi canonical:

    OWNGATEv1\\n{app_id}\\n{device_id}\\n{issued_at}\\n{expires_at}\\n{nonce}

Dùng:
    python3 tools/owngate_check.py --endpoint https://vippro.dat1888haizz.workers.dev \\
        --app-id com.example.app --key IPA-XXXX --pubkey <base64>
    # hoặc đọc từ OWNGateConfig.json đã nhúng trong IPA:
    python3 tools/owngate_check.py --config OWNGateConfig.json --key IPA-XXXX
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import sys
import urllib.error
import urllib.request

UA = "OWNGateCheck/1.0 (iOS; CFNetwork)"
CANON = "OWNGATEv1\n{app_id}\n{device_id}\n{issued_at}\n{expires_at}\n{nonce}"


def _get_json(url, timeout=15):
    req = urllib.request.Request(url, headers={"accept": "application/json",
                                              "user-agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.status, json.loads(r.read().decode("utf-8", "replace"))


def _post_json(url, body, timeout=20):
    data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"content-type": "application/json",
                                          "user-agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        try:
            return exc.code, json.loads(raw)
        except Exception:
            return exc.code, {"raw": raw[:300]}


def verify_sig(alg, pub_b64, msg, sig_b64):
    """Trả (ok, lỗi). Hỗ trợ Ed25519 (raw 32 byte) và ES256 (raw r||s hoặc DER)."""
    try:
        sig = base64.b64decode(sig_b64, validate=False)
        pub_raw = base64.b64decode(pub_b64, validate=False)
    except Exception as exc:
        return False, f"base64 lỗi: {exc}"

    if alg.upper() == "ED25519":
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            from cryptography.hazmat.primitives import serialization
        except ImportError:
            return False, "thiếu cryptography"
        if len(pub_raw) != 32:
            # thử bóc SPKI (nếu ai đó dán nhầm dạng SPKI 44 byte)
            try:
                k = serialization.load_der_public_key(pub_raw)
                pub_raw = k.public_bytes(serialization.Encoding.Raw,
                                         serialization.PublicFormat.Raw)
            except Exception:
                return False, f"Ed25519 public key phải 32 byte raw, nhận {len(pub_raw)}"
        try:
            Ed25519PublicKey.from_public_bytes(pub_raw).verify(sig, msg)
            return True, ""
        except Exception as exc:
            return False, f"chữ ký Ed25519 sai: {exc}"

    # ES256
    try:
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    except ImportError:
        return False, "thiếu cryptography"
    try:
        if len(pub_raw) == 65 and pub_raw[0] == 4:
            key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pub_raw)
        else:
            key = serialization.load_der_public_key(pub_raw)
    except Exception as exc:
        return False, f"public key ES256 lỗi: {exc}"
    der = sig
    if len(sig) == 64:  # raw r||s (WebCrypto)
        r = int.from_bytes(sig[:32], "big")
        s = int.from_bytes(sig[32:], "big")
        der = encode_dss_signature(r, s)
    try:
        key.verify(der, msg, ec.ECDSA(hashes.SHA256()))
        return True, ""
    except Exception as exc:
        return False, f"chữ ký ES256 sai: {exc}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--endpoint", default="")
    ap.add_argument("--config", default="", help="OWNGateConfig.json (đọc endpoint/app_id/pubkey/alg)")
    ap.add_argument("--app-id", default="")
    ap.add_argument("--key", required=True)
    ap.add_argument("--pubkey", default="")
    ap.add_argument("--alg", default="")
    ap.add_argument("--device-id", default="")
    ap.add_argument("--nonce", default="")
    args = ap.parse_args()

    cfg = {}
    if args.config:
        with open(args.config, encoding="utf-8") as fh:
            cfg = json.load(fh)

    endpoint = (args.endpoint or cfg.get("endpoint") or "").rstrip("/")
    app_id = args.app_id or cfg.get("app_id") or ""
    pubkey = args.pubkey or cfg.get("public_key") or ""
    alg = args.alg or cfg.get("alg") or "Ed25519"
    validate_path = cfg.get("validate_path") or "/api/v1/validate"
    device_id = args.device_id or "owngate-check-" + secrets.token_hex(6)
    nonce = args.nonce or secrets.token_hex(16)

    if not endpoint or not app_id:
        print("thiếu endpoint/app_id")
        return 2

    if not pubkey:
        with contextlib_suppress():
            st, pk = _get_json(endpoint + "/api/v1/pubkey")
            if st == 200 and pk.get("public_key_b64"):
                pubkey = pk["public_key_b64"]
                alg = pk.get("alg") or alg

    body = {"app_id": app_id, "key": args.key, "device_id": device_id,
            "nonce": nonce, "bundle_id": app_id, "alg": alg, "platform": "ios"}
    st, resp = _post_json(endpoint + validate_path, body)
    out = {"status": st, "response": resp, "device_id": device_id}
    if resp.get("approved"):
        canon = CANON.format(app_id=app_id, device_id=device_id,
                             issued_at=resp.get("issued_at"),
                             expires_at=resp.get("expires_at"),
                             nonce=resp.get("nonce"))
        out["canonical"] = canon
        out["nonce_match"] = resp.get("nonce") == nonce
        if not pubkey:
            out["signature_ok"] = None
            out["note"] = "không có public key để verify"
        else:
            ok, err = verify_sig(alg, pubkey, canon.encode(), resp.get("signature") or "")
            out["signature_ok"] = ok
            out["verify_error"] = err
            out["alg"] = alg
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if (not resp.get("approved") or out.get("signature_ok")) else 1


class contextlib_suppress:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return True


if __name__ == "__main__":
    sys.exit(main())
