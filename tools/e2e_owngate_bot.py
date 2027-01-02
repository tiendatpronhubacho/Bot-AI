#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""e2e_owngate_bot.py — chạy THẬT đường bot dùng cho /owngate.

Không mock: import bot.py thật → gọi ipa_owngate_inject() → mở zip ra kiểm
từng thứ (dylib, config, LC_LOAD_DYLIB, chữ ký ad-hoc, __text không đổi).

Dùng:
    python3 tools/e2e_owngate_bot.py [ipa] [dylib]
"""
from __future__ import annotations

import asyncio
import os
import shutil
import struct
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import bot  # noqa: E402
import owngate_engine as E  # noqa: E402

GATE_SIG = b"\xfa\xde\x0c\xc0"


def find(rel: str) -> Path:
    p = ROOT / rel
    assert p.exists(), f"thiếu {rel}"
    return p


def load_binary(zf: zipfile.ZipFile) -> bytes:
    for n in zf.namelist():
        if n.startswith("Payload/") and n.count("/") == 2 and not n.endswith("/"):
            return zf.read(n)
    raise AssertionError("không thấy binary chính trong IPA")


def text_bytes(data: bytes) -> bytes:
    m = E.MachO(data)
    for seg in m.segments:
        for sec in seg.sections:
            if sec.sectname == "__text":
                return data[sec.offset:sec.offset + sec.size]
    return b""


def has_dylib_cmd(data: bytes, needle: str) -> bool:
    mb = E.MachO(data)
    for c in mb.commands:
        blob = data[c.offset:c.offset + c.size]
        if needle.encode() in blob:
            return True
    return False


async def main() -> int:
    ipa = Path(sys.argv[1]) if len(sys.argv) > 1 else find("fixtures/AimIPA.ipa")
    dylib = Path(sys.argv[2]) if len(sys.argv) > 2 else None
    if dylib is None:
        cand = sorted(Path("/tmp").glob("**/OWNGATE.dylib"))
        if not cand:
            print("SKIP: không có dylib Mach-O thật để test")
            return 0
        dylib = cand[0]

    tmp = Path(tempfile.mkdtemp(prefix="e2e_gate_"))
    out = tmp / "gate_out.ipa"
    before = ipa.read_bytes()
    res = await bot.ipa_owngate_inject(ipa, tmp, None, 999, {
        "op": "owngate", "path": str(ipa),
        "dylib": str(dylib),
        "endpoint": "https://vippro.dat1888haizz.workers.dev",
        "pubkey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "prefix": "IPA", "alg": "Ed25519", "mode": "enforce",
        "key": "IPA-TEST-0000-0000-0000",
    })
    out_path, note = res
    ok = True

    def chk(label: str, cond: bool, extra: str = "") -> None:
        nonlocal ok
        print(("PASS  " if cond else "FAIL  ") + label + (f"  [{extra}]" if extra else ""))
        ok = ok and bool(cond)

    chk("pipeline trả IPA thật", bool(out_path and Path(out_path).exists()),
        str(Path(out_path).stat().st_size) if out_path and Path(out_path).exists() else note[:80])

    if out_path and Path(out_path).exists():
        with zipfile.ZipFile(out_path) as zf:
            names = zf.namelist()
            chk("có Payload/*.app/OWNGATE.dylib",
                any(n.endswith("/OWNGATE.dylib") for n in names))
            cfg_name = [n for n in names if n.endswith("/OWNGateConfig.json")]
            chk("có OWNGateConfig.json", bool(cfg_name), cfg_name[0] if cfg_name else "")
            if cfg_name:
                import json
                cfg = json.loads(zf.read(cfg_name[0]))
                chk("config đúng endpoint",
                    cfg.get("endpoint") == "https://vippro.dat1888haizz.workers.dev")
                chk("config mode=enforce", cfg.get("mode") == "enforce")
                chk("config có app_id", bool(cfg.get("app_id")), str(cfg.get("app_id")))
                chk("config alg=Ed25519", cfg.get("alg") == "Ed25519", str(cfg.get("alg")))
                chk("config nhúng dev_key", cfg.get("dev_key") == "IPA-TEST-0000-0000-0000",
                    str(cfg.get("dev_key")))
            bin_data = load_binary(zf)
            chk("binary có LC_LOAD_DYLIB @executable_path/OWNGATE.dylib",
                has_dylib_cmd(bin_data, "@executable_path/OWNGATE.dylib"))
            chk("binary có blob chữ ký", GATE_SIG in bin_data[-0x8000:])
            chk("kích thước IPA hợp lý", len(out_path.read_bytes()) > 0)

        # verify chữ ký độc lập bằng engine
        with zipfile.ZipFile(out_path) as zf:
            tmpbin = tmp / "bin_main"
            tmpbin.write_bytes(load_binary(zf))
        ver = E.adhoc_verify(str(tmpbin))
        chk("chữ ký ad-hoc verify OK", bool(ver.get("ok")), str(ver.get("error") or ""))

        # __text (code) không bị đổi — chỉ header/load command được phép đổi
        with zipfile.ZipFile(ipa) as z1, zipfile.ZipFile(out_path) as z2:
            b1, b2 = load_binary(z1), load_binary(z2)
        t1, t2 = text_bytes(b1), text_bytes(b2)
        chk("__text không lệch byte nào", t1 == t2, f"{len(t1)} byte")

    shutil.rmtree(tmp, ignore_errors=True)
    print("\n=== E2E OWNGATE:", "PASS" if ok else "FAIL", "===")
    if note:
        print("--- note bot trả cho user ---")
        print(note[:1200])
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
