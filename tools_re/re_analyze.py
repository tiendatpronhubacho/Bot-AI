# -*- coding: utf-8 -*-
"""[AGENT-MODE] tools_re/re_analyze.py — phân tích IPA/Mach-O (iparev + lief/capstone)."""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
from typing import Any, Dict

try:
    import iparev  # type: ignore
except Exception:  # pragma: no cover
    iparev = None  # type: ignore

from . import full_scan


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


async def re_analyze(args: Dict[str, Any], cwd: Path) -> str:
    """args: {path, depth: quick|full} → JSON report (và ghi iparev_<stem>.json + report.md)."""
    cwd = Path(cwd)
    raw_path = str((args or {}).get("path") or "").strip()
    if not raw_path:
        return json.dumps({"ok": False, "error": "thiếu path"}, ensure_ascii=False)
    path = Path(raw_path)
    if not path.is_absolute():
        path = cwd / path
    if not path.exists():
        return json.dumps({"ok": False, "error": "file không tồn tại"}, ensure_ascii=False)

    depth = str((args or {}).get("depth") or "full").lower()

    if iparev is None:
        rep: Dict[str, Any] = {"ok": True, "file": str(path)}
    elif path.suffix.lower() == ".ipa":
        rep = await asyncio.to_thread(iparev.analyze_ipa, str(path), work_dir=str(cwd))
    else:
        rep = await asyncio.to_thread(iparev.analyze_binary, str(path))

    if not isinstance(rep, dict):
        rep = {"ok": False, "error": "iparev trả dữ liệu không hợp lệ"}

    rep["sha256"] = await asyncio.to_thread(_sha256, path) if path.stat().st_size < 200 * 1024 * 1024 else ""

    if depth == "full" and rep.get("ok"):
        rep["objc_extended"] = await full_scan.objc_classes_full(path, cwd)
        rep["strings_extended"] = await full_scan.strings_scan_full(path, cwd)
        rep["endpoints"] = await full_scan.extract_endpoints_full(rep, cwd)
        rep["crypto_words"] = await full_scan.detect_crypto_full(rep, cwd)
        rep["protections"] = await full_scan.detect_protections_full(rep, cwd)
        rep["key_type"] = await full_scan.classify_key_type_full(rep, cwd)
        rep["candidates"] = await full_scan.rank_candidates_full(rep, cwd)
        rep["disasm_samples"] = await full_scan.disasm_candidates(rep, path, cwd)
        if isinstance(rep.get("key_type"), dict) and rep["key_type"].get("key_type"):
            rep["server_key_type"] = rep["key_type"]["key_type"]

    rp = cwd / f"iparev_{path.stem}.json"
    with open(rp, "w", encoding="utf-8") as fh:
        json.dump(rep, fh, ensure_ascii=False, indent=1, default=str)

    md_text = ""
    try:
        if iparev is not None:
            md_text = iparev.render_report(rep)
    except Exception:  # noqa: BLE001
        md_text = ""
    if not md_text:
        md_text = "# Report\n\n```json\n" + json.dumps(rep, ensure_ascii=False, indent=1)[:12000] + "\n```\n"
    (cwd / "report.md").write_text(md_text, "utf-8")

    return json.dumps({
        "ok": rep.get("ok"),
        "report_path": rp.name,
        "markdown": "report.md",
        "sha256": rep.get("sha256"),
        "server_key_type": rep.get("server_key_type"),
        "summary": {
            "bundle": rep.get("bundle"),
            "key_type": rep.get("key_type"),
            "protections": rep.get("protections"),
            "endpoints": rep.get("endpoints"),
            "candidates": (rep.get("candidates") or {}).get("methods", [])[:10]
            if isinstance(rep.get("candidates"), dict) else [],
        },
    }, ensure_ascii=False, default=str)[:8000]
