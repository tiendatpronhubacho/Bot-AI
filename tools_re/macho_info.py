# -*- coding: utf-8 -*-
"""[AGENT-MODE] tools_re/macho_info.py — thông tin Mach-O (lief)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict


def info(path: str) -> Dict[str, Any]:
    p = Path(path)
    if not p.exists():
        return {"ok": False, "error": "file không tồn tại"}
    try:
        import lief  # type: ignore
    except Exception:  # noqa: BLE001
        return {"ok": False, "error": "thiếu lief"}
    try:
        fat = lief.MachO.parse(str(p))
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"không parse được Mach-O: {exc}"}
    out: Dict[str, Any] = {"ok": True, "file": p.name, "fat": bool(fat and len(fat) > 1),
                           "slices": []}
    for i, b in enumerate(fat or []):
        try:
            out["slices"].append({
                "index": i,
                "cpu": str(b.header.cpu_type),
                "subtype": int(b.header.cpu_subtype),
                "filetype": str(b.header.file_type),
                "ncmds": len(b.commands),
                "cryptid": None,
                "segments": [s.name for s in b.segments],
                "sections": [s.name for s in b.sections][:80],
            })
        except Exception as exc:  # noqa: BLE001
            out["slices"].append({"index": i, "error": str(exc)})
    return out


def main(args: Any) -> str:
    path = args.get("path") if isinstance(args, dict) else (args[0] if args else "")
    return json.dumps(info(str(path)), ensure_ascii=False)[:8000]
