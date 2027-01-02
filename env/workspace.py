# -*- coding: utf-8 -*-
"""[AGENT-MODE] env/workspace.py — file tools trong cwd (chặn path escape)."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict

MAX_OUT = 8000


def _safe(cwd: Path, p: str) -> Path:
    """Chuẩn hoá + chặn .. / absolute / escape khỏi workspace."""
    raw = str(p or "").strip()
    if not raw or raw.startswith("/") or raw.startswith("~"):
        raise ValueError("err: path ngoài workspace")
    if ".." in Path(raw).parts:
        raise ValueError("err: path ngoài workspace")
    target = (Path(cwd) / raw).resolve()
    base = Path(cwd).resolve()
    if target != base and base not in target.parents:
        raise ValueError("err: path ngoài workspace")
    return target


def _clip(text: str) -> str:
    out = str(text or "")
    return out[:MAX_OUT] + ("\n…(cắt bớt)" if len(out) > MAX_OUT else "")


def file_list(args: Dict[str, Any], cwd: Path) -> str:
    target = _safe(cwd, args.get("path") or ".")
    if not target.exists():
        return "err: không tồn tại"
    rows = []
    if target.is_file():
        rows.append(f"{target.name}\t{target.stat().st_size}")
    else:
        for p in sorted(target.iterdir(), key=lambda x: x.name):
            size = p.stat().st_size if p.is_file() else 0
            rows.append(f"{p.name}{'/' if p.is_dir() else ''}\t{size}")
    return _clip("\n".join(rows) or "(trống)")


def tree(args: Dict[str, Any], cwd: Path) -> str:
    target = _safe(cwd, args.get("path") or ".")
    depth = int(args.get("depth") or 2)

    def walk(p: Path, prefix: str, d: int) -> list:
        if d < 0:
            return []
        out = []
        try:
            children = sorted(p.iterdir(), key=lambda x: x.name)
        except Exception:  # noqa: BLE001
            return []
        for c in children[:200]:
            out.append(prefix + c.name + ("/" if c.is_dir() else ""))
            if c.is_dir() and d > 0:
                out.extend(walk(c, prefix + "  ", d - 1))
        return out

    return _clip("\n".join([str(target.name)] + walk(target, "  ", depth)))


def file_read(args: Dict[str, Any], cwd: Path) -> str:
    target = _safe(cwd, args.get("path") or "")
    if not target.exists():
        return "err: file không tồn tại"
    if target.is_dir():
        return "err: là thư mục"
    limit = int(args.get("max_bytes") or 200000)
    data = target.read_bytes()[:limit]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        text = data.decode("utf-8", "replace")
    return _clip(text)


def file_write(args: Dict[str, Any], cwd: Path) -> str:
    target = _safe(cwd, args.get("path") or "")
    content = str(args.get("content") or "")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, "utf-8")
    return f"ok: đã ghi {target.name} ({len(content)} ký tự)"


def file_delete(args: Dict[str, Any], cwd: Path) -> str:
    target = _safe(cwd, args.get("path") or "")
    if not target.exists():
        return "err: không tồn tại"
    if target.is_dir():
        return "err: là thư mục (không xoá)"
    target.unlink()
    return f"ok: đã xoá {target.name}"


def search(args: Dict[str, Any], cwd: Path) -> str:
    pat = str(args.get("pattern") or "")
    if not pat:
        return "err: thiếu pattern"
    target = _safe(cwd, args.get("path") or ".")
    rx = re.compile(pat)
    hits = []
    files = [target] if target.is_file() else [p for p in target.rglob("*") if p.is_file()]
    for f in files[:2000]:
        try:
            if f.stat().st_size > 2_000_000:
                continue
            for i, line in enumerate(f.read_text("utf-8", "replace").splitlines(), 1):
                if rx.search(line):
                    hits.append(f"{f.relative_to(cwd)}:{i}: {line.strip()[:300]}")
                    if len(hits) >= 200:
                        return _clip("\n".join(hits))
        except Exception:  # noqa: BLE001
            continue
    return _clip("\n".join(hits) or "(không khớp)")


ENV_FUNCS = {
    "file_list": file_list,
    "tree": tree,
    "file_read": file_read,
    "file_write": file_write,
    "file_delete": file_delete,
    "search": search,
}

ENV_SCHEMAS = {
    "file_list": {"path": {"type": "string"}},
    "tree": {"path": {"type": "string"}, "depth": {"type": "integer"}},
    "file_read": {"path": {"type": "string"}, "max_bytes": {"type": "integer"}},
    "file_write": {"path": {"type": "string"}, "content": {"type": "string"}},
    "file_delete": {"path": {"type": "string"}},
    "search": {"pattern": {"type": "string"}, "path": {"type": "string"}},
}


async def dispatch(name: str, args: Dict[str, Any], cwd: Path) -> str:
    fn = ENV_FUNCS.get(str(name))
    if fn is None:
        return f"err: env tool {name} không tồn tại"
    try:
        return fn(args or {}, Path(cwd))
    except Exception as exc:  # noqa: BLE001
        return f"err: {exc}"
