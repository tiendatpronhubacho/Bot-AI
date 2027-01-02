# -*- coding: utf-8 -*-
"""[AGENT-MODE] tools_re/ipa_unzip.py — stream zip xuống disk (không load hết RAM)."""

from __future__ import annotations

import json
import shutil
import zipfile
from pathlib import Path
from typing import Any, Dict


def unzip_ipa(ipa_path: str, out_dir: str) -> Dict[str, Any]:
    src = Path(ipa_path)
    dst = Path(out_dir)
    if not src.exists():
        return {"ok": False, "error": "file không tồn tại"}
    if dst.exists():
        shutil.rmtree(dst, ignore_errors=True)
    dst.mkdir(parents=True, exist_ok=True)
    n = 0
    total = 0
    try:
        with zipfile.ZipFile(src) as z:
            for info in z.infolist():
                target = (dst / info.filename).resolve()
                if dst.resolve() not in target.parents and target != dst:
                    continue
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                with z.open(info) as fsrc, open(target, "wb") as fdst:
                    shutil.copyfileobj(fsrc, fdst, length=1024 * 1024)
                n += 1
                total += info.file_size
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"unzip lỗi: {exc}", "files": n}
    apps = [p.name for p in (dst / "Payload").glob("*.app")] if (dst / "Payload").exists() else []
    return {"ok": True, "out": str(dst), "files": n, "bytes": total, "apps": apps}


def main(args: Any) -> str:
    if isinstance(args, dict):
        src = str(args.get("path") or "")
        out = str(args.get("out") or "")
    else:
        src = str(args[0]) if args else ""
        out = str(args[1]) if len(args) > 1 else ""
    if not out:
        out = str(Path(src).parent / "_extracted_ipa")
    return json.dumps(unzip_ipa(src, out), ensure_ascii=False)[:8000]
