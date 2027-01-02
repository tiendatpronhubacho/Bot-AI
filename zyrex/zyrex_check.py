#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""zyrex_check.py — kiểm tra server license đúng hợp đồng ZyrexGate.dylib.

Mô phỏng đúng những gì dylib làm:
  1. POST {validate_url} {app_id, release_id, protocol:2, key, device_id, nonce}
  2. Nhận {"payload": "<json string>", "signature": "<base64>"}
  3. Verify RSA PKCS#1 v1.5 / SHA-256 bằng public key nhúng (PKCS#1 DER base64)
  4. Kiểm tra payload: issued_at>=1, 1<=expires_at-issued_at<=15,
     app_id/release_id/nonce khớp request, protocol=2, valid=true
  5. POST {challenge_url} {app_id, release_id, nonce} → payload type=availability

Dùng:
    python3 zyrex_check.py --config ZyrexLicense.json --key IPA-XXXX \
        --release-id <sha256 payload ZyrexIntegrity.json> --device-id TEST-DEVICE
    # hoặc lấy config từ IPA đã inject:
    python3 zyrex_check.py --ipa app_gate.ipa --key IPA-XXXX
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import secrets
import sys
import urllib.error
import urllib.request
import zipfile

UA = "ZyrexGate/2.0 (iOS; CFNetwork)"


def post_json(url, body, timeout=20):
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


def load_pubkey(pub_b64):
    from cryptography.hazmat.primitives import serialization
    der = base64.b64decode(pub_b64)
    try:
        return serialization.load_der_public_key(der)
    except Exception:
        # có thể là SPKI thay vì PKCS#1 → thử bọc lại
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives import serialization as ser
        # PKCS#1 → SPKI
        return ser.load_der_public_key(der)


def verify_reply(pub, reply, want: dict, kind="validate"):
    """Trả (ok, err, payload_dict)."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    if not isinstance(reply, dict):
        return False, f"response không phải JSON: {reply!r}", None
    if reply.get("code") and not reply.get("payload"):
        return False, f"server trả lỗi {reply.get('code')}: {reply.get('message','')}", None
    payload_s = reply.get("payload")
    sig_b64 = reply.get("signature")
    if not payload_s or not sig_b64:
        return False, "thiếu payload/signature trong response", None
    try:
        sig = base64.b64decode(sig_b64)
    except Exception as exc:
        return False, f"signature base64 lỗi: {exc}", None
    try:
        pub.verify(sig, payload_s.encode("utf-8"), padding.PKCS1v15(), hashes.SHA256())
    except Exception as exc:
        return False, f"chữ ký RSA KHÔNG hợp lệ: {exc}", None
    try:
        p = json.loads(payload_s)
    except Exception as exc:
        return False, f"payload không phải JSON: {exc}", None
    ia, ea = p.get("issued_at"), p.get("expires_at")
    if not isinstance(ia, int) or ia < 1:
        return False, f"issued_at không hợp lệ: {ia}", p
    if not isinstance(ea, int) or not (1 <= ea - ia <= 15):
        return False, f"TTL sai (expires_at-issued_at={None if not isinstance(ea,int) else ea-ia}, cần 1..15)", p
    if p.get("protocol") != 2:
        return False, f"protocol phải = 2 (đang {p.get('protocol')})", p
    for k in ("app_id", "release_id", "nonce"):
        if p.get(k) != want.get(k):
            return False, f"{k} không khớp request ({p.get(k)!r} != {want.get(k)!r})", p
    if kind == "validate" and p.get("valid") is not True:
        return False, f"valid phải true (đang {p.get('valid')!r})", p
    if kind == "challenge" and p.get("type") != "availability":
        return False, f"type phải availability (đang {p.get('type')!r})", p
    return True, "", p


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--ipa", default="", help="IPA đã inject (đọc ZyrexLicense.json + integrity)")
    ap.add_argument("--config", default="", help="đường dẫn ZyrexLicense.json")
    ap.add_argument("--endpoint", default="", help="ghi đè validate_url")
    ap.add_argument("--key", required=True)
    ap.add_argument("--app-id", default="")
    ap.add_argument("--release-id", default="")
    ap.add_argument("--device-id", default="")
    ap.add_argument("--nonce", default="")
    args = ap.parse_args()

    cfg = {}
    if args.ipa:
        with zipfile.ZipFile(args.ipa) as z:
            names = z.namelist()
            lic = next(n for n in names if n.endswith("/ZyrexLicense.json"))
            cfg = json.loads(z.read(lic))
            integ = next((n for n in names if n.endswith("/ZyrexIntegrity.json")), "")
            if integ and not args.release_id:
                payload = json.loads(z.read(integ))["payload"]
                args.release_id = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    elif args.config:
        cfg = json.load(open(args.config, encoding="utf-8"))
    if not cfg:
        print("❌ cần --ipa hoặc --config")
        return 2

    validate_url = (args.endpoint or cfg.get("validate_url") or "").rstrip("/")
    if not validate_url:
        print("❌ thiếu validate_url")
        return 2
    challenge_url = validate_url.replace("/api/v1/validate", "/api/v2/challenge")
    app_id = args.app_id or cfg.get("app_id") or ""
    pub_b64 = cfg.get("public_key_der") or ""
    if not pub_b64:
        print("❌ thiếu public_key_der trong config")
        return 2
    pub = load_pubkey(pub_b64)
    nonce = args.nonce or secrets.token_hex(8)
    device_id = args.device_id or "ZK-CHECK-DEVICE"
    release_id = args.release_id or ("0" * 64)

    print(f"• endpoint : {validate_url}")
    print(f"• app_id   : {app_id}")
    print(f"• release  : {release_id[:16]}…")
    print(f"• key      : {args.key[:8]}…  device: {device_id}")

    body = {"app_id": app_id, "release_id": release_id, "protocol": 2,
            "key": args.key, "device_id": device_id, "nonce": nonce}
    st, rep = post_json(validate_url, body)
    print(f"\n[1] POST validate → HTTP {st}")
    ok, err, p = verify_reply(pub, rep, body, "validate")
    if ok:
        print("    ✅ chữ ký RSA OK · payload:", json.dumps(p, ensure_ascii=False))
    else:
        print("    ❌", err)
        print("    raw:", json.dumps(rep, ensure_ascii=False)[:400])
        return 1

    n2 = secrets.token_hex(8)
    cbody = {"app_id": app_id, "release_id": release_id, "nonce": n2}
    st2, rep2 = post_json(challenge_url, cbody)
    print(f"\n[2] POST challenge → HTTP {st2}")
    ok2, err2, p2 = verify_reply(pub, rep2, cbody, "challenge")
    if ok2:
        print("    ✅ chữ ký RSA OK · payload:", json.dumps(p2, ensure_ascii=False))
    else:
        print("    ❌", err2)
        print("    raw:", json.dumps(rep2, ensure_ascii=False)[:400])
        return 1

    print("\n✅ SERVER KHỚP HỢP ĐỒNG ZyrexGate")
    return 0


if __name__ == "__main__":
    sys.exit(main())
