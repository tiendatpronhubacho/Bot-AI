#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""[VIP-INTEGRATION] skills/_runner.py — CLI dùng chung cho các skill có run.py.

    python3 skills/_runner.py <subcommand> [args...]

Subcommand: iparev | ipa_info | macho | plist | strings | hex | base64 | regex | keyhunt

Chạy được từ cwd = WORKSPACE_DIR; tự thêm repo root vào sys.path.
"""

from __future__ import annotations

import base64 as _b64
import json
import plistlib
import re
import sys
from pathlib import Path
from typing import List

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _print_res(rep) -> None:
    print(json.dumps(rep, ensure_ascii=False, indent=1, default=str))


def cmd_iparev(args: List[str]) -> int:
    import iparev
    if not args:
        print("dùng: iparev <file.ipa|binary>")
        return 2
    p = Path(args[0])
    if not p.exists():
        print(f"❌ không thấy file: {p}")
        return 1
    rep = iparev.analyze_to_file(p)
    print(iparev.render_report(rep))
    if "--json" in args:
        _print_res(rep)
    return 0 if rep.get("ok") else 1


def cmd_ipa_info(args: List[str]) -> int:
    import iparev
    if not args:
        print("dùng: ipa_info <file.ipa>")
        return 2
    rep = iparev.analyze_ipa(Path(args[0]))
    if not rep.get("ok"):
        print("❌", rep.get("error"))
        return 1
    print(iparev.render_report(rep, max_lines=25))
    return 0


def cmd_macho(args: List[str]) -> int:
    import iparev
    if not args:
        print("dùng: macho <binary>")
        return 2
    rep = iparev.analyze_binary(Path(args[0]))
    print(f"file: {rep['file']}  size: {rep['size']}")
    print(f"fat: {rep['fat']}  archs: {rep['archs']}")
    print(f"encrypted: {rep['encrypted']}  ncmds: {[s['ncmds'] for s in rep['slices']]}")
    if rep.get("dylibs"):
        print("dylibs:")
        for d in rep["dylibs"][:20]:
            print("  -", d)
    print("sections:")
    for s in (rep["slices"][0]["sections"] if rep["slices"] else [])[:20]:
        print(f"  {s['seg']},{s['sect']} addr=0x{s['addr']:x} size=0x{s['size']:x} off=0x{s['offset']:x}")
    return 0


def cmd_plist(args: List[str]) -> int:
    if not args:
        print("dùng: plist <file.plist> [key]")
        return 2
    p = Path(args[0])
    if not p.exists():
        print(f"❌ không thấy {p}")
        return 1
    data = p.read_bytes()
    try:
        obj = plistlib.loads(data)
    except Exception as exc:  # noqa: BLE001
        print(f"❌ không phải plist hợp lệ: {type(exc).__name__}: {exc}")
        return 1
    if len(args) > 1:
        cur = obj
        for part in args[1].split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                print(f"❌ không có key '{args[1]}'")
                return 1
        print(cur)
        return 0
    if isinstance(obj, dict):
        for k, v in obj.items():
            sv = str(v)
            print(f"{k} = {sv[:200]}")
    else:
        print(obj)
    return 0


def cmd_strings(args: List[str]) -> int:
    if not args:
        print("dùng: strings <file> [minlen] [filter]")
        return 2
    p = Path(args[0])
    if not p.exists():
        print(f"❌ không thấy {p}")
        return 1
    minlen = int(args[1]) if len(args) > 1 and args[1].isdigit() else 4
    flt = args[2].lower() if len(args) > 2 else ""
    data = p.read_bytes()
    rx = re.compile(rb"[\x20-\x7e]{%d,}" % max(4, minlen))
    n = 0
    for m in rx.finditer(data):
        s = m.group(0).decode("ascii", "replace")
        if flt and flt not in s.lower():
            continue
        print(s[:300])
        n += 1
        if n >= 500:
            print("…(cắt bớt 500 dòng)")
            break
    if n == 0:
        print("(không có chuỗi khớp)")
    return 0


def cmd_hex(args: List[str]) -> int:
    if not args:
        print("dùng: hex <file> [offset] [length]")
        return 2
    p = Path(args[0])
    if not p.exists():
        print(f"❌ không thấy {p}")
        return 1
    data = p.read_bytes()
    off = int(args[1], 0) if len(args) > 1 else 0
    length = int(args[2], 0) if len(args) > 2 else 512
    off = max(0, min(off, len(data)))
    chunk = data[off:off + length]
    for i in range(0, len(chunk), 16):
        row = chunk[i:i + 16]
        hexs = " ".join(f"{b:02x}" for b in row)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in row)
        print(f"{off + i:08x}  {hexs:<47}  {asc}")
    return 0


def cmd_base64(args: List[str]) -> int:
    if len(args) < 2:
        print("dùng: base64 encode|decode <text|@file>")
        return 2
    mode, payload = args[0].lower(), args[1]
    raw = Path(payload[1:]).read_bytes() if payload.startswith("@") and Path(payload[1:]).exists() else payload.encode("utf-8")
    if mode == "encode":
        print(_b64.b64encode(raw).decode())
        return 0
    if mode == "decode":
        try:
            txt = raw.decode("utf-8", "replace").strip()
            pad = "=" * (-len(txt) % 4)
            out = _b64.b64decode(txt + pad, validate=False)
        except Exception as exc:  # noqa: BLE001
            print(f"❌ decode lỗi: {type(exc).__name__}: {exc}")
            return 1
        try:
            print(out.decode("utf-8"))
        except UnicodeDecodeError:
            print(out[:512].hex(" "))
        return 0
    print("mode phải là encode|decode")
    return 2


def cmd_regex(args: List[str]) -> int:
    if len(args) < 2:
        print("dùng: regex <pattern> <text|@file> [max]")
        return 2
    pattern, payload = args[0], args[1]
    hint = int(args[2]) if len(args) > 2 and args[2].isdigit() else 200
    if payload.startswith("@") and Path(payload[1:]).exists():
        text = Path(payload[1:]).read_text("utf-8", "replace")
    else:
        text = payload
    try:
        rx = re.compile(pattern, re.M)
    except re.error as exc:
        print(f"❌ regex lỗi: {exc}")
        return 1
    hits = rx.findall(text)
    if not hits:
        print("(0 match)")
        return 0
    print(f"{len(hits)} match")
    for h in hits[:hint]:
        print(h if isinstance(h, str) else " ".join(str(x) for x in h) if isinstance(h, tuple) else h)
    return 0


def cmd_keyhunt(args: List[str]) -> int:
    import iparev
    if not args:
        print("dùng: keyhunt <file.ipa|binary>")
        return 2
    p = Path(args[0])
    rep = iparev.analyze_to_file(p)
    if not rep.get("ok"):
        print("❌", rep.get("error"))
        return 1
    print("kiểu kiểm key:", rep.get("server_key_type"))
    print("endpoints:", len(rep.get("endpoints") or []))
    for e in (rep.get("endpoints") or [])[:15]:
        print("  -", e)
    print("objc candidates:", len((rep.get("objc") or {}).get("candidates") or []))
    for c in ((rep.get("objc") or {}).get("candidates") or [])[:15]:
        print("  -", c)
    print("symbol candidates:", len(rep.get("symbol_candidates") or []))
    for s in (rep.get("symbol_candidates") or [])[:15]:
        print("  -", s)
    print("key candidates:", len(rep.get("key_candidates") or []))
    for k in (rep.get("key_candidates") or [])[:15]:
        print(f"  - [{k['kind']}] {k['value'][:80]}")
    return 0


COMMANDS = {
    "iparev": cmd_iparev,
    "ipa_info": cmd_ipa_info,
    "macho": cmd_macho,
    "plist": cmd_plist,
    "strings": cmd_strings,
    "hex": cmd_hex,
    "base64": cmd_base64,
    "regex": cmd_regex,
    "keyhunt": cmd_keyhunt,
}


def main(argv: List[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help", "help"):
        print("subcommands:", ", ".join(sorted(COMMANDS)))
        return 0
    sub, rest = argv[0], argv[1:]
    fn = COMMANDS.get(sub)
    if fn is None:
        print(f"❌ không có subcommand '{sub}'. Có: {', '.join(sorted(COMMANDS))}")
        return 2
    try:
        return int(fn(rest) or 0)
    except Exception as exc:  # noqa: BLE001
        print(f"❌ lỗi: {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
