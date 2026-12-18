#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""U1 mock license server — trả VIP cho mọi route (dùng khi app check server).

    python3 mock_server.py --port 8081 [--host 0.0.0.0]
Trỏ DNS/redirect về máy này bằng hook_net.js hoặc hosts.
"""
import argparse, json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROUTES = ['/verify', '/license', '/v1/entitlements', '/receipt', '/api/subscription']
PAYLOAD = {'status': 'ok', 'valid': True, 'vip': True, 'premium': True, 'pro': True, 'subscribed': True, 'entitled': True, 'plan': 'vip_lifetime', 'expires_at': '2099-12-31T23:59:59Z', 'expires': '2099-12-31', 'trial': False, 'receipt_status': 'valid', 'code': 0, 'message': 'ok'}


class H(BaseHTTPRequestHandler):
    def _send(self, body, code=200):
        raw = json.dumps(body, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(n) if n else b""
        except Exception:
            return b""

    def do_GET(self):
        self._body()
        self._send(dict(PAYLOAD, path=self.path))

    def do_POST(self):
        raw = self._body()
        try:
            req = json.loads(raw or b"{}")
        except Exception:
            req = {}
        out = dict(PAYLOAD, echo=req if isinstance(req, dict) else {})
        self._send(out)

    do_PUT = do_POST
    do_PATCH = do_POST

    def log_message(self, fmt, *a):
        with open("mock_requests.log", "a") as fh:
            fh.write(f"{self.command} {self.path}\n")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8081)
    ap.add_argument("--host", default="0.0.0.0")
    a = ap.parse_args()
    print(f"mock license server trên {a.host}:{a.port} — routes: {', '.join(ROUTES)}")
    ThreadingHTTPServer((a.host, a.port), H).serve_forever()
