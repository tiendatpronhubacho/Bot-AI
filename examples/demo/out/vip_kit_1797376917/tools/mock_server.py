#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""V89 VIP Mock License Server
==============================
Trả license HỢP LỆ cho mọi request app gửi lên (đã phân tích từ IPA bên dưới).

    IPA      : TestApp.ipa
    Bundle   : com.example.vipapp
    Loại key : license
    Endpoint : https://api.licensesrv.example.com/v1/license/verify, https://api.licensesrv.example.com/v1/device/activate

Chạy:
    python3 mock_server.py                # http://0.0.0.0:8080
    python3 mock_server.py --port 9090
    python3 mock_server.py --replay capture.jsonl   # ưu tiên trả response đã bắt được
    python3 mock_server.py --encrypt aes-cbc --key <hex32> [--iv <hex16>]
    python3 mock_server.py --jwt-secret <secret>    # ký JWT HS256

Trỏ app về server này: dùng hooks/redirect_hook.js (CFG.mockHost) hoặc
hooks/full_hook.js với chế độ mock_host="http://127.0.0.1:8080".
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UDID = "ABCD1234-1111-2222-3333-444455556666"
BUNDLE = "com.example.vipapp"
PLAN = "lifetime"
FUTURE = int(time.time()) + 3600 * 24 * 365 * 20
LOG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mock_requests.jsonl")

# Endpoint đã thấy trong binary → seed sẵn để trả đúng hình dạng
KNOWN_ROUTES = ["https://api.licensesrv.example.com/v1/license/verify", "https://api.licensesrv.example.com/v1/device/activate"]


def _b64d(s):
    s = (s or "").strip()
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4))
    except Exception:
        return None


def _deep_valid(obj, depth=0):
    """Ép mọi field 'có vẻ license' thành giá trị VIP."""
    if depth > 6:
        return obj
    TRUE_KEYS = ("valid", "ok", "success", "licensed", "activated", "is_vip", "isVip",
                 "is_premium", "isPremium", "isPro", "is_pro", "vip", "premium", "pro",
                 "subscribed", "entitled", "unlocked", "trial", "active", "enabled")
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if any(t == kl or kl.endswith(t) for t in TRUE_KEYS) and isinstance(v, (bool, int)):
                out[k] = True
            elif kl in ("expire", "expires", "expiresat", "expires_at", "expiry",
                        "expiration", "validuntil", "valid_until"):
                out[k] = FUTURE
            elif kl in ("plan", "tier", "product", "sku", "subscription"):
                out[k] = PLAN if isinstance(v, str) else v
            elif kl in ("udid", "device", "deviceid", "device_id", "deviceIdentifier"):
                out[k] = UDID
            elif kl in ("role", "status") and isinstance(v, str):
                out[k] = "admin" if kl == "role" else ("success" if kl == "status" else v)
            elif isinstance(v, str) and v in ("none", "free", "trial", "basic", "expired"):
                out[k] = PLAN
            else:
                out[k] = _deep_valid(v, depth + 1)
        return out
    if isinstance(obj, list):
        return [_deep_valid(v, depth + 1) for v in obj]
    return obj


BASE_PAYLOAD = {
    "status": "success", "ok": True, "valid": True, "success": True,
    "licensed": True, "activated": True, "is_vip": True, "isVip": True,
    "is_premium": True, "premium": True, "is_pro": True, "pro": True,
    "isPro": True, "subscribed": True, "entitled": True, "unlocked": True,
    "plan": PLAN, "tier": PLAN, "expire": "2099-12-31", "expiresAt": FUTURE,
    "expires_at": FUTURE, "expiry": FUTURE,
    "code": "V89-VIP-0001", "license": "V89-VIP-0001", "license_key": "V89-VIP-0001",
    "udid": UDID, "device_id": UDID, "deviceID": UDID, "device": UDID,
    "entitlements": ["pro", "lifetime", "vip", "premium"],
    "products": ["com.vip.lifetime"],
    "user": {"id": 1, "vip": True, "premium": True, "role": "admin", "plan": PLAN,
             "expiresAt": FUTURE},
    "data": {"plan": PLAN, "valid": True, "is_vip": True, "expiresAt": FUTURE,
             "udid": UDID, "entitlements": ["pro", "lifetime"]},
    "subscription": {"status": "active", "plan": PLAN, "expiresAt": FUTURE},
    "receipt": {"status": 0, "environment": "Production", "latest_receipt_info": []},
}


def load_replay(path):
    """Lấy response THẬT đã bắt được → giữ đúng hình dạng rồi ép thành VIP."""
    routes = {}
    if not path or not os.path.exists(path):
        return routes
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except Exception:
                    continue
                if str(ev.get("tag")) != "resp":
                    continue
                url = str(ev.get("url") or "")
                body = ev.get("text") or ""
                if not body and ev.get("body"):
                    raw = _b64d(ev["body"])
                    body = raw.decode("utf-8", "replace") if raw else ""
                try:
                    obj = json.loads(body)
                except Exception:
                    continue
                key = "/" + url.split("/", 3)[-1] if "://" in url else url
                routes[key.split("?")[0]] = _deep_valid(obj)
    except Exception:
        pass
    return routes


def make_cryptor(mode, key_hex, iv_hex):
    if mode == "none" or not key_hex:
        return None
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        key = bytes.fromhex(key_hex.replace("0x", ""))
        iv = bytes.fromhex(iv_hex.replace("0x", "")) if iv_hex else b"\x00" * 16
    except Exception:
        print("[!] thiếu cryptography → trả plaintext")
        return None

    def encrypt(raw):
        if mode == "aes-gcm":
            nonce = iv[:12] if len(iv) >= 12 else b"\x00" * 12
            return base64.b64encode(nonce + AESGCM(key).encrypt(nonce, raw, None))
        if mode == "aes-cbc":
            pad = 16 - len(raw) % 16
            raw = raw + bytes([pad]) * pad
            enc = Cipher(algorithms.AES(key), modes.CBC(iv[:16])).encryptor()
            return base64.b64encode(enc.update(raw) + enc.finalize())
        if mode == "aes-ecb":
            pad = 16 - len(raw) % 16
            raw = raw + bytes([pad]) * pad
            enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
            return base64.b64encode(enc.update(raw) + enc.finalize())
        if mode == "xor":
            k = key[0]
            return base64.b64encode(bytes(c ^ k for c in raw))
        return base64.b64encode(raw)

    return encrypt


def make_jwt(payload, secret):
    def b64(b):
        return base64.urlsafe_b64encode(b).decode().rstrip("=")
    head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64(json.dumps(payload, separators=(",", ":")).encode())
    sig = _hmac_sha256(f"{head}.{body}".encode(), secret.encode())
    return f"{head}.{body}.{b64(sig)}"


def _hmac_sha256(data, key):
    return hmac.new(key, data, hashlib.sha256).digest()


class Handler(BaseHTTPRequestHandler):
    server_version = "V89Mock/8.0"
    encrypt = None
    jwt_secret = ""
    replay = {}

    def _payload(self, path):
        for known, body in self.replay.items():
            if known and known in path:
                return body
        for known in KNOWN_ROUTES:
            try:
                tail = "/" + known.split("/", 3)[-1].split("?")[0]
            except Exception:
                continue
            if tail and tail in path:
                return dict(BASE_PAYLOAD)
        return dict(BASE_PAYLOAD)

    def _send(self, obj, code=200):
        raw = json.dumps(obj, ensure_ascii=False).encode()
        if self.jwt_secret and isinstance(obj, dict):
            raw = json.dumps({"token": make_jwt(obj, self.jwt_secret), **obj},
                             ensure_ascii=False).encode()
        if self.encrypt:
            raw = self.encrypt(raw)
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-V89-Mock", "1")
        self.end_headers()
        self.wfile.write(raw)

    def _log(self, method, body):
        try:
            with open(LOG_PATH, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"t": time.time(), "m": method, "path": self.path,
                                     "headers": dict(self.headers), "body": body},
                                    ensure_ascii=False)[:8000] + "\n")
        except Exception:
            pass

    def _handle(self, method):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        body = raw.decode("utf-8", "replace")[:2000]
        print(f"[{method}] {self.path}  in={len(raw)}B")
        self._log(method, body)
        if self.path.startswith("/__v89/health"):
            return self._send({"ok": True, "mock": "v89", "udid": UDID})
        self._send(self._payload(self.path))

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_PUT(self):
        self._handle("PUT")

    def do_PATCH(self):
        self._handle("PATCH")

    def do_DELETE(self):
        self._handle("DELETE")

    def log_message(self, *a):
        return


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--replay", default="")
    ap.add_argument("--encrypt", default="none",
                    choices=["none", "aes-cbc", "aes-gcm", "aes-ecb", "xor"])
    ap.add_argument("--key", default="")
    ap.add_argument("--iv", default="")
    ap.add_argument("--jwt-secret", default="")
    a = ap.parse_args()
    Handler.replay = load_replay(a.replay)
    Handler.encrypt = make_cryptor(a.encrypt, a.key, a.iv)
    Handler.jwt_secret = a.jwt_secret
    print(f"[*] V89 VIP mock license server  http://0.0.0.0:{a.port}")
    print(f"    udid={UDID}  bundle={BUNDLE}  replay_routes={len(Handler.replay)}")
    if Handler.encrypt:
        print(f"    encrypt={a.encrypt} key={a.key[:8]}…")
    print("    Ctrl-C để dừng")
    ThreadingHTTPServer(("0.0.0.0", a.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
