#!/usr/bin/env python3
"""decrypt_capture.py — giải mã capture của hook.
Dùng:
    python3 decrypt_capture.py capture.jsonl
    python3 decrypt_capture.py capture.jsonl --key <hex> [--iv <hex>]
    python3 decrypt_capture.py --blob <base64|hex> --key <hex>
"""
import argparse, json, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rekit_vip as rv  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("capture", nargs="?")
    ap.add_argument("--blob", default="")
    ap.add_argument("--key", action="append", default=[])
    ap.add_argument("--iv", action="append", default=[])
    a = ap.parse_args()

    keys = [bytes.fromhex(k.replace("0x", "")) for k in a.key if k]
    ivs = [bytes.fromhex(i.replace("0x", "")) for i in a.iv if i]

    if a.blob:
        raw = None
        for dec in (rv._b64d, rv._hexd):
            raw = dec(a.blob)
            if raw:
                break
        res = rv.decrypt_blob(raw or a.blob.encode(), keys, ivs)
        print(json.dumps({k: v for k, v in res.items() if k != "plain"}, ensure_ascii=False, indent=2)[:4000])
        if res.get("ok"):
            print("\n--- PLAINTEXT ---\n" + res.get("text", "")[:4000])
        return

    if not a.capture:
        ap.error("cần file capture hoặc --blob")
    res = rv.analyse_capture(Path(a.capture), keys, ivs)
    print(json.dumps(res, ensure_ascii=False, indent=2)[:12000])


if __name__ == "__main__":
    main()
