# -*- coding: utf-8 -*-
"""[AGENT-MODE] tools_re/strings_scan.py — trích string printable + regex URL/JWT/hex."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List

RX_URL = re.compile(r"https?://[^\s\"'<>\\)]{4,300}")
RX_JWT = re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}")
RX_HEX64 = re.compile(r"\b[0-9a-fA-F]{40,}\b")
RX_B64 = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")


def scan(path: str, min_len: int = 6, max_items: int = 800) -> List[str]:
    p = Path(path)
    if not p.exists() or p.is_dir():
        return []
    data = p.read_bytes()
    out: List[str] = []
    seen = set()
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % int(min_len), data):
        s = m.group(0).decode("latin1")
        if s in seen:
            continue
        seen.add(s)
        out.append(s)
        if len(out) >= int(max_items):
            break
    return out


def categorized(path: str) -> Dict[str, List[str]]:
    strs = scan(path, min_len=6, max_items=20000)
    cats = {"urls": [], "jwt": [], "hex": [], "base64": [], "keywords": []}
    for s in strs:
        for m in RX_URL.findall(s):
            if m not in cats["urls"]:
                cats["urls"].append(m)
        if RX_JWT.search(s) and s not in cats["jwt"]:
            cats["jwt"].append(s[:300])
        if RX_HEX64.search(s) and s not in cats["hex"]:
            cats["hex"].append(s[:300])
        if RX_B64.fullmatch(s) and s not in cats["base64"]:
            cats["base64"].append(s[:200])
        low = s.lower()
        if any(k in low for k in ("license", "licence", "auth", "token", "secret",
                                  "apikey", "api_key", "password", "activation", "udid")):
            if len(cats["keywords"]) < 200:
                cats["keywords"].append(s[:300])
    for k in cats:
        cats[k] = cats[k][:200]
    return cats


def main(args: Any) -> str:
    path = str(args.get("path") if isinstance(args, dict) else (args[0] if args else ""))
    return json.dumps(categorized(path), ensure_ascii=False)[:8000]
