# -*- coding: utf-8 -*-
"""[AGENT-MODE] env/bash.py — shell allowlist + python_exec (subprocess, không secret)."""

from __future__ import annotations

import asyncio
import os
import shlex
from pathlib import Path
from typing import Any, Dict, List, Tuple

ALLOWED_BIN = {
    "ls", "cat", "head", "tail", "wc", "grep", "find", "file", "strings", "xxd",
    "base64", "zip", "unzip", "tar", "python3", "nm", "objdump", "readelf", "otool",
    "sed", "awk", "cp", "mv", "mkdir", "touch", "echo", "diff", "patch",
    "sha256sum", "md5sum", "objdump", "sqlite3", "jq", "sort", "uniq", "cut", "tr",
}

DENY_PATTERNS = (
    "curl", "wget", " nc ", "ssh", "rm -rf", "sudo", "su ", "env ", "printenv",
    "; sh", "| sh", "$(", "`", "> /", "chmod +s", ":(){",
)

MAX_OUT = 8000


def _clean_env(cwd: Path) -> Dict[str, str]:
    return {
        "PATH": os.getenv("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": str(cwd),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "PYTHONIOENCODING": "utf-8",
    }


def _check_cmd(cmd: str) -> Tuple[bool, str]:
    low = " " + (cmd or "").lower() + " "
    for bad in DENY_PATTERNS:
        if bad in low:
            return False, f"err: lệnh bị chặn ({bad.strip()})"
    try:
        parts = shlex.split(cmd)
    except Exception as exc:  # noqa: BLE001
        return False, f"err: không parse được lệnh ({exc})"
    if not parts:
        return False, "err: lệnh rỗng"
    head = os.path.basename(parts[0])
    if head not in ALLOWED_BIN:
        return False, f"err: {head} không nằm trong allowlist"
    return True, ""


async def _run(argv: List[str], cwd: Path, timeout: int) -> str:
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv, cwd=str(cwd), env=_clean_env(cwd),
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            limit=4 * 1024 * 1024,
        )
        try:
            out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.communicate()
            return f"err: quá {timeout}s → đã dừng"
    except Exception as exc:  # noqa: BLE001
        return f"err: {type(exc).__name__}: {exc}"
    text = (out or b"").decode("utf-8", "replace")
    etext = (err or b"").decode("utf-8", "replace")
    if etext:
        text = (text + "\n[stderr]\n" + etext).strip()
    text = text.strip() or "(không có output)"
    return text[:MAX_OUT] + ("\n…(cắt bớt)" if len(text) > MAX_OUT else "")


async def bash_tool(cmd: str, cwd: Path, timeout: int = 60) -> str:
    ok, why = _check_cmd(str(cmd or ""))
    if not ok:
        return why
    parts = shlex.split(str(cmd))
    argv = ["bash", "-lc", "ulimit -v 400000; exec " + " ".join(shlex.quote(p) for p in parts)]
    return await _run(argv, Path(cwd), int(timeout or 60))


async def python_exec_tool(code: str, cwd: Path, timeout: int = 60) -> str:
    src = str(code or "")
    if not src.strip():
        return "err: code rỗng"
    # chạy file tạm để tránh quote phức tạp
    tmp = Path(cwd) / "_agent_exec.py"
    try:
        tmp.write_text(src, "utf-8")
        return await _run(["python3", str(tmp)], Path(cwd), int(timeout or 60))
    finally:
        try:
            tmp.unlink()
        except Exception:  # noqa: BLE001
            pass


async def dispatch(name: str, args: Dict[str, Any], cwd: Path) -> str:
    if name == "bash":
        return await bash_tool(str((args or {}).get("cmd") or ""), Path(cwd),
                               int((args or {}).get("timeout") or 60))
    if name == "python_exec":
        return await python_exec_tool(str((args or {}).get("code") or ""), Path(cwd),
                                      int((args or {}).get("timeout") or 60))
    return f"err: bash tool {name} không tồn tại"
