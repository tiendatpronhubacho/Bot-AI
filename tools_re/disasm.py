# -*- coding: utf-8 -*-
"""[AGENT-MODE] tools_re/disasm.py — capstone disasm theo offset/symbol."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, List


def disasm_file(path: str, offset: int = 0, count: int = 64,
                vm_addr: int = 0) -> List[str]:
    p = Path(path)
    if not p.exists():
        return ["file không tồn tại"]
    try:
        import capstone  # type: ignore
    except Exception:  # noqa: BLE001
        return ["thiếu capstone"]
    data = p.read_bytes()
    start = int(offset) or 0
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    out = []
    try:
        for i in md.disasm(data[start:start + max(4, int(count)) * 4],
                           int(vm_addr) or start):
            out.append(f"{i.address:x}: {i.mnemonic}\t{i.op_str}")
    except Exception as exc:  # noqa: BLE001
        out.append(f"lỗi disasm: {exc}")
    return out


def main(args: Any) -> str:
    if isinstance(args, dict):
        path = str(args.get("path") or "")
        off = int(args.get("offset") or 0)
        cnt = int(args.get("count") or 64)
        vm = int(args.get("vm_addr") or 0)
    else:
        path = str(args[0]) if args else ""
        off = int(args[1]) if len(args) > 1 else 0
        cnt = int(args[2]) if len(args) > 2 else 64
        vm = int(args[3]) if len(args) > 3 else 0
    return json.dumps(disasm_file(path, off, cnt, vm), ensure_ascii=False)[:8000]
