# -*- coding: utf-8 -*-
"""[AGENT-MODE] tools_re/plist_read.py — đọc plist (binary/xml) bằng plistlib."""

from __future__ import annotations

import json
import plistlib
from pathlib import Path
from typing import Any


def read(path: str) -> Any:
    p = Path(path)
    if not p.exists():
        return {"error": "file không tồn tại"}
    try:
        return plistlib.loads(p.read_bytes())
    except Exception as exc:  # noqa: BLE001
        return {"error": f"không đọc được plist: {exc}"}


def main(args: Any) -> str:
    path = str(args.get("path") if isinstance(args, dict) else (args[0] if args else ""))
    key = args.get("key") if isinstance(args, dict) else None
    data = read(path)
    if key and isinstance(data, dict):
        data = {key: data.get(key)}
    return json.dumps(data, ensure_ascii=False, default=str)[:8000]
