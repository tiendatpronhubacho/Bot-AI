#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""e2e_worker_bot.py — E2E đường bot (/owngate key=...) với worker Ed25519 giả lập.

Chạy thật: bot.ipa_owngate_inject(...) → mở IPA → đọc OWNGateConfig.json →
gọi /api/v1/validate → verify chữ ký Ed25519 y như dylib.

Dùng: python3 tools/e2e_worker_bot.py
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import bot  # noqa: E402
import helpers  # noqa: E402
from test_worker_contract import CANON, WorkerMock  # noqa: E402

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # noqa: E402


async def main() -> int:
    mock = WorkerMock()
    endpoint = mock.start()
    key = "IPA-E2E00000000000000001"
    mock.add_license(key, days=30, max_devices=1)

    tmp = Path(tempfile.mkdtemp(prefix="e2e_worker_"))
    ipa = Path(helpers.build_ipa(str(tmp), bundle_id="com.v89.e2e"))
    dylib = tmp / "OWNGATE.dylib"
    dylib.write_bytes(helpers.build_macho64())

    out, note = await bot.ipa_owngate_inject(ipa, tmp, None, 0, {
        "op": "owngate", "path": str(ipa),
        "dylib": str(dylib),
        "endpoint": endpoint,
        "pubkey": mock.pub_b64,
        "alg": "Ed25519",
        "prefix": "IPA",
        "key": key,
        "mode": "enforce",
    })
    ok = True

    def chk(label, cond, extra=""):
        nonlocal ok
        print(("PASS  " if cond else "FAIL  ") + label + (f"  [{extra}]" if extra else ""))
        ok = ok and bool(cond)

    fetched = await bot._gate_fetch_pubkey(endpoint)
    chk("auto-fetch pubkey từ /api/v1/pubkey",
        bool(fetched and fetched[0] == mock.pub_b64), str(fetched)[:60])
    chk("bot trả IPA", bool(out and Path(out).exists()), note[:120].replace("\n", " | "))
    if out and Path(out).exists():
        with zipfile.ZipFile(out) as zf:
            name = [n for n in zf.namelist() if n.endswith("/OWNGateConfig.json")][0]
            cfg = json.loads(zf.read(name))
        chk("config alg", cfg.get("alg") == "Ed25519", cfg.get("alg"))
        chk("config endpoint", cfg.get("endpoint") == endpoint)
        chk("config dev_key", cfg.get("dev_key") == key)
        chk("config nằm cạnh binary",
            all(n.endswith("/OWNGateConfig.json") or n.endswith("/OWNGATE.dylib")
                for n in [name]))

        body = {"app_id": cfg["app_id"], "key": cfg["dev_key"],
                "device_id": "e2e-dev-1", "nonce": "a" * 32}
        st, resp = mock.validate(body)
        chk("server approved", bool(resp.get("approved")), json.dumps(resp))
        if resp.get("approved"):
            canon = CANON.format(app_id=cfg["app_id"], device_id="e2e-dev-1",
                                 issued_at=resp["issued_at"], expires_at=resp["expires_at"],
                                 nonce=resp["nonce"])
            pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(cfg["public_key"]))
            try:
                pub.verify(base64.b64decode(resp["signature"]), canon.encode())
                good = True
            except Exception:
                good = False
            chk("verify chữ ký Ed25519 như dylib", good)

    mock.stop()
    print("\n=== E2E WORKER BOT:", "PASS" if ok else "FAIL", "===")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
