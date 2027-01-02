#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""[VIP-INTEGRATION] memory.py — SQLite (aiosqlite) cho history / facts / prefs /
personas / tasks.

Nguyên tắc:
- Repo đã có DB riêng của bot (v89.sqlite3) → module này dùng file DB riêng
  (WORKSPACE_DIR / "vip_memory.sqlite3") và chỉ CREATE TABLE IF NOT EXISTS, KHÔNG
  xoá/không sửa bảng cũ của bot.
- Trước khi lưu: mask các giá trị trùng secret trong env thành "***".
- aiosqlite là đường chính; nếu môi trường chưa cài aiosqlite thì tự fallback
  sang sqlite3 stdlib chạy trong thread (cùng API async).
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

try:  # đường chính
    import aiosqlite  # type: ignore

    HAS_AIOSQLITE = True
except Exception:  # noqa: BLE001
    aiosqlite = None  # type: ignore
    HAS_AIOSQLITE = False


SECRET_ENVS = (
    "LLM_API_KEY", "OPENAI_API_KEY", "TELEGRAM_TOKEN", "BOT_TOKEN", "GITHUB_TOKEN",
    "CF_API_TOKEN", "DEEPSEEK_KEY", "OPENROUTER_KEY", "OPENROUTER_KEY",
    "GEMINI_API_KEY", "GROQ_API_KEY", "NVIDIA_KEY", "NVIDIA_API_KEY",
    "DEEPINFRA_KEY", "AGNES_KEY", "ADMIN_TOKEN",
)

_MASK = "***"
_MIN_SECRET_LEN = 12


def _secret_values() -> List[str]:
    vals: List[str] = []
    for name in SECRET_ENVS:
        raw = (os.getenv(name) or "").strip().strip('"').strip("'")
        for part in re.split(r"[\s,]+", raw):
            if len(part) >= _MIN_SECRET_LEN:
                vals.append(part)
    # dài trước, tránh mask chuỗi con trước chuỗi cha
    return sorted(set(vals), key=len, reverse=True)


def mask_secrets(text: str) -> str:
    """Thay mọi giá trị secret (đọc từ env) bằng '***'."""
    if not text:
        return text or ""
    out = str(text)
    for v in _secret_values():
        if v and v in out:
            out = out.replace(v, _MASK)
    return out


# ───────────────────────────────────────────────────────────────────────────────
# Connection shim (khi không có aiosqlite)
# ───────────────────────────────────────────────────────────────────────────────
class _MiniCursor:
    def __init__(self, cur: sqlite3.Cursor) -> None:
        self._cur = cur

    @property
    def lastrowid(self) -> Optional[int]:
        return self._cur.lastrowid

    @property
    def rowcount(self) -> int:
        return self._cur.rowcount

    async def fetchone(self) -> Optional[sqlite3.Row]:
        return self._cur.fetchone()

    async def fetchall(self) -> List[sqlite3.Row]:
        return self._cur.fetchall()

    async def close(self) -> None:
        self._cur.close()


class _MiniConn:
    """Bọc sqlite3.Connection với API async tối thiểu giống aiosqlite."""

    def __init__(self, path: str) -> None:
        self._conn = sqlite3.connect(path, timeout=20, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()

    def _run(self, fn, *a):
        def call():
            with self._lock:
                return fn(*a)
        return asyncio.to_thread(call)

    async def execute(self, sql: str, params: Sequence[Any] = ()) -> _MiniCursor:
        return _MiniCursor(await self._run(self._conn.execute, sql, tuple(params)))

    async def executescript(self, script: str) -> None:
        await self._run(self._conn.executescript, script)

    async def commit(self) -> None:
        await self._run(self._conn.commit)

    async def rollback(self) -> None:
        await self._run(self._conn.rollback)

    async def close(self) -> None:
        await self._run(self._conn.close)

    async def __aenter__(self) -> "_MiniConn":
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        if exc_type is None:
            await self.commit()
        else:
            await self.rollback()
        await self.close()


async def _connect(db_path: Path) -> Any:
    """Mở kết nối: aiosqlite nếu có, không thì shim sqlite3."""
    if HAS_AIOSQLITE:
        conn = await aiosqlite.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        return conn
    return _MiniConn(str(db_path))


DEFAULT_DB_NAME = "vip_memory.sqlite3"


def default_db_path() -> Path:
    """WORKSPACE_DIR (env) hoặc ./workspace — cùng chỗ với dữ liệu bot."""
    raw = (os.getenv("WORKSPACE_DIR") or os.getenv("WORKSPACE") or "").strip()
    base = Path(raw).expanduser() if raw else Path.cwd() / "workspace"
    base.mkdir(parents=True, exist_ok=True)
    return base / DEFAULT_DB_NAME


SCHEMA = """
CREATE TABLE IF NOT EXISTS history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chat_id TEXT NOT NULL,
    role TEXT NOT NULL,
    content TEXT NOT NULL,
    ts INTEGER NOT NULL,
    pinned INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_history_chat ON history(chat_id, id);

CREATE TABLE IF NOT EXISTS facts (
    chat_id TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    ts INTEGER NOT NULL,
    PRIMARY KEY(chat_id, key)
);

CREATE TABLE IF NOT EXISTS prefs (
    chat_id TEXT PRIMARY KEY,
    effort TEXT,
    model TEXT,
    quiet INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS personas (
    chat_id TEXT NOT NULL,
    name TEXT NOT NULL,
    prompt_extra TEXT,
    PRIMARY KEY(chat_id, name)
);

CREATE TABLE IF NOT EXISTS tasks (
    chat_id TEXT NOT NULL,
    turn_id TEXT NOT NULL,
    step INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'running',
    last_output TEXT,
    deadline INTEGER,
    PRIMARY KEY(chat_id, turn_id)
);

-- [AGENT-MODE] pending: chờ user chọn đường crack (crack_choice) …
CREATE TABLE IF NOT EXISTS pending (
    chat_id TEXT PRIMARY KEY,
    action TEXT NOT NULL,
    args TEXT NOT NULL,
    expire_at INTEGER NOT NULL
);
"""


class Store:
    """Async store. Tất cả method đều là coroutine (trừ __init__)."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self.db_path = Path(db_path) if db_path else default_db_path()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_lock = asyncio.Lock()
        self._inited = False

    async def init(self) -> None:
        async with self._init_lock:
            if self._inited:
                return
            conn = await _connect(self.db_path)
            try:
                await conn.executescript(SCHEMA)
                await conn.commit()
            finally:
                await conn.close()
            self._inited = True

    async def _ensure(self) -> None:
        if not self._inited:
            await self.init()

    # ── history ──────────────────────────────────────────────────────────────
    async def append(self, chat_id: Any, role: str, content: str, pinned: bool = False) -> None:
        await self._ensure()
        conn = await _connect(self.db_path)
        try:
            await conn.execute(
                "INSERT INTO history(chat_id, role, content, ts, pinned) VALUES (?,?,?,?,?)",
                (str(chat_id), str(role), mask_secrets(content or "")[:40000],
                 int(time.time()), 1 if pinned else 0),
            )
            await conn.commit()
        finally:
            await conn.close()

    async def get(self, chat_id: Any, limit: int = 20) -> List[Dict[str, str]]:
        """Lấy limit tin gần nhất, trả theo thứ tự cũ → mới (role/content)."""
        await self._ensure()
        conn = await _connect(self.db_path)
        try:
            cur = await conn.execute(
                "SELECT role, content FROM history WHERE chat_id=? "
                "ORDER BY id DESC LIMIT ?", (str(chat_id), int(limit)),
            )
            rows = await cur.fetchall()
        finally:
            await conn.close()
        out = [{"role": r["role"], "content": r["content"]} for r in reversed(rows or [])]
        return out

    async def get_pinned(self, chat_id: Any, limit: int = 6) -> List[Dict[str, str]]:
        await self._ensure()
        conn = await _connect(self.db_path)
        try:
            cur = await conn.execute(
                "SELECT role, content FROM history WHERE chat_id=? AND pinned=1 "
                "ORDER BY id DESC LIMIT ?", (str(chat_id), int(limit)),
            )
            rows = await cur.fetchall()
        finally:
            await conn.close()
        return [{"role": r["role"], "content": r["content"]} for r in reversed(rows or [])]

    async def pin(self, chat_id: Any, idx: int) -> bool:
        """Pin tin thứ idx (1-based, tính từ tin cũ nhất trong 200 tin gần nhất)."""
        await self._ensure()
        conn = await _connect(self.db_path)
        try:
            cur = await conn.execute(
                "SELECT id FROM history WHERE chat_id=? ORDER BY id ASC LIMIT 200", (str(chat_id),)
            )
            rows = await cur.fetchall()
            if not rows or idx < 1 or idx > len(rows):
                return False
            hid = rows[idx - 1]["id"]
            await conn.execute("UPDATE history SET pinned=1 WHERE id=?", (hid,))
            await conn.commit()
            return True
        finally:
            await conn.close()

    async def clear(self, chat_id: Any) -> int:
        """Xoá history, GIỮ facts/prefs/personas."""
        await self._ensure()
        conn = await _connect(self.db_path)
        try:
            cur = await conn.execute("DELETE FROM history WHERE chat_id=?", (str(chat_id),))
            n = cur.rowcount if cur.rowcount is not None else 0
            await conn.commit()
            return int(n or 0)
        finally:
            await conn.close()

    async def replace_history(self, chat_id: Any, messages: Sequence[Dict[str, str]]) -> int:
        """Ghi đè toàn bộ history của chat (dùng sau khi nén /compact)."""
        await self._ensure()
        conn = await _connect(self.db_path)
        try:
            await conn.execute("DELETE FROM history WHERE chat_id=?", (str(chat_id),))
            now = int(time.time())
            for m in messages or []:
                role = str(m.get("role") or "user")
                content = str(m.get("content") or "")
                pinned = 1 if m.get("pinned") else 0
                await conn.execute(
                    "INSERT INTO history(chat_id, role, content, ts, pinned) VALUES (?,?,?,?,?)",
                    (str(chat_id), role, mask_secrets(content)[:40000], now, pinned))
            await conn.commit()
        finally:
            await conn.close()
        return len(list(messages or []))

    async def count(self, chat_id: Any) -> int:
        await self._ensure()
        conn = await _connect(self.db_path)
        try:
            cur = await conn.execute("SELECT COUNT(*) AS n FROM history WHERE chat_id=?", (str(chat_id),))
            row = await cur.fetchone()
            return int(row["n"]) if row else 0
        finally:
            await conn.close()

    # ── facts ────────────────────────────────────────────────────────────────
    async def set_fact(self, chat_id: Any, key: str, value: str) -> None:
        await self._ensure()
        conn = await _connect(self.db_path)
        try:
            await conn.execute(
                "INSERT INTO facts(chat_id, key, value, ts) VALUES (?,?,?,?) "
                "ON CONFLICT(chat_id, key) DO UPDATE SET value=excluded.value, ts=excluded.ts",
                (str(chat_id), str(key)[:120], mask_secrets(value or "")[:4000], int(time.time())),
            )
            await conn.commit()
        finally:
            await conn.close()

    async def get_fact(self, chat_id: Any, key: str) -> Optional[str]:
        await self._ensure()
        conn = await _connect(self.db_path)
        try:
            cur = await conn.execute(
                "SELECT value FROM facts WHERE chat_id=? AND key=?", (str(chat_id), str(key))
            )
            row = await cur.fetchone()
            return row["value"] if row else None
        finally:
            await conn.close()

    async def facts(self, chat_id: Any) -> Dict[str, str]:
        await self._ensure()
        conn = await _connect(self.db_path)
        try:
            cur = await conn.execute(
                "SELECT key, value FROM facts WHERE chat_id=? ORDER BY ts ASC", (str(chat_id),)
            )
            rows = await cur.fetchall()
            return {r["key"]: r["value"] for r in rows or []}
        finally:
            await conn.close()

    async def forget_fact(self, chat_id: Any, key: str) -> bool:
        await self._ensure()
        conn = await _connect(self.db_path)
        try:
            cur = await conn.execute(
                "DELETE FROM facts WHERE chat_id=? AND key=?", (str(chat_id), str(key))
            )
            await conn.commit()
            return bool(cur.rowcount)
        finally:
            await conn.close()

    # ── prefs ────────────────────────────────────────────────────────────────
    async def get_prefs(self, chat_id: Any) -> Dict[str, Any]:
        await self._ensure()
        conn = await _connect(self.db_path)
        try:
            cur = await conn.execute(
                "SELECT effort, model, quiet FROM prefs WHERE chat_id=?", (str(chat_id),)
            )
            row = await cur.fetchone()
        finally:
            await conn.close()
        if not row:
            return {"effort": None, "model": None, "quiet": False}
        return {"effort": row["effort"], "model": row["model"], "quiet": bool(row["quiet"])}

    async def set_prefs(self, chat_id: Any, effort: Any = "__keep__", model: Any = "__keep__",
                        quiet: Any = "__keep__") -> Dict[str, Any]:
        await self._ensure()
        cur_prefs = await self.get_prefs(chat_id)
        new_effort = cur_prefs["effort"] if effort == "__keep__" else effort
        new_model = cur_prefs["model"] if model == "__keep__" else model
        new_quiet = cur_prefs["quiet"] if quiet == "__keep__" else bool(quiet)
        conn = await _connect(self.db_path)
        try:
            await conn.execute(
                "INSERT INTO prefs(chat_id, effort, model, quiet) VALUES (?,?,?,?) "
                "ON CONFLICT(chat_id) DO UPDATE SET effort=excluded.effort, "
                "model=excluded.model, quiet=excluded.quiet",
                (str(chat_id), new_effort, new_model, 1 if new_quiet else 0),
            )
            await conn.commit()
        finally:
            await conn.close()
        return {"effort": new_effort, "model": new_model, "quiet": new_quiet}

    # ── personas ─────────────────────────────────────────────────────────────
    async def set_persona(self, chat_id: Any, name: str, prompt_extra: str = "") -> None:
        await self._ensure()
        conn = await _connect(self.db_path)
        try:
            await conn.execute(
                "INSERT INTO personas(chat_id, name, prompt_extra) VALUES (?,?,?) "
                "ON CONFLICT(chat_id, name) DO UPDATE SET prompt_extra=excluded.prompt_extra",
                (str(chat_id), str(name)[:64], mask_secrets(prompt_extra or "")[:8000]),
            )
            await conn.commit()
        finally:
            await conn.close()

    async def get_persona(self, chat_id: Any, name: str) -> Optional[str]:
        await self._ensure()
        conn = await _connect(self.db_path)
        try:
            cur = await conn.execute(
                "SELECT prompt_extra FROM personas WHERE chat_id=? AND name=?",
                (str(chat_id), str(name)),
            )
            row = await cur.fetchone()
            return row["prompt_extra"] if row else None
        finally:
            await conn.close()

    async def list_personas(self, chat_id: Any) -> List[str]:
        await self._ensure()
        conn = await _connect(self.db_path)
        try:
            cur = await conn.execute(
                "SELECT name FROM personas WHERE chat_id=? ORDER BY name", (str(chat_id),)
            )
            rows = await cur.fetchall()
            return [r["name"] for r in rows or []]
        finally:
            await conn.close()

    # ── tasks ────────────────────────────────────────────────────────────────
    async def save_task(self, chat_id: Any, turn_id: str, step: int, status: str = "running",
                        last_output: str = "", deadline: Optional[int] = None) -> None:
        await self._ensure()
        conn = await _connect(self.db_path)
        try:
            await conn.execute(
                "INSERT INTO tasks(chat_id, turn_id, step, status, last_output, deadline) "
                "VALUES (?,?,?,?,?,?) ON CONFLICT(chat_id, turn_id) DO UPDATE SET "
                "step=excluded.step, status=excluded.status, "
                "last_output=excluded.last_output, deadline=excluded.deadline",
                (str(chat_id), str(turn_id), int(step), str(status),
                 mask_secrets(last_output or "")[:4000],
                 int(deadline) if deadline is not None else None),
            )
            await conn.commit()
        finally:
            await conn.close()

    async def load_task(self, chat_id: Any, turn_id: str) -> Optional[Dict[str, Any]]:
        await self._ensure()
        conn = await _connect(self.db_path)
        try:
            cur = await conn.execute(
                "SELECT chat_id, turn_id, step, status, last_output, deadline FROM tasks "
                "WHERE chat_id=? AND turn_id=?", (str(chat_id), str(turn_id)),
            )
            row = await cur.fetchone()
        finally:
            await conn.close()
        if not row:
            return None
        return {
            "chat_id": row["chat_id"],
            "turn_id": row["turn_id"],
            "step": row["step"],
            "status": row["status"],
            "last_output": row["last_output"],
            "deadline": row["deadline"],
        }

    async def active_tasks(self, chat_id: Any) -> List[Dict[str, Any]]:
        await self._ensure()
        conn = await _connect(self.db_path)
        try:
            cur = await conn.execute(
                "SELECT turn_id, step, status, last_output, deadline FROM tasks "
                "WHERE chat_id=? AND status='running' ORDER BY turn_id", (str(chat_id),),
            )
            rows = await cur.fetchall()
        finally:
            await conn.close()
        return [dict(r) for r in rows or []]

    async def clear_task(self, chat_id: Any, turn_id: str, mark_done: bool = True) -> None:
        await self._ensure()
        conn = await _connect(self.db_path)
        try:
            if mark_done:
                await conn.execute(
                    "UPDATE tasks SET status='done' WHERE chat_id=? AND turn_id=?",
                    (str(chat_id), str(turn_id)),
                )
            else:
                await conn.execute(
                    "DELETE FROM tasks WHERE chat_id=? AND turn_id=?",
                    (str(chat_id), str(turn_id)),
                )
            await conn.commit()
        finally:
            await conn.close()


    # ── pending (AGENT-MODE: crack_choice …) ─────────────────────────────────
    async def set_pending(self, chat_id: Any, action: str, args: Any = None,
                          ttl: int = 600) -> None:
        await self._ensure()
        conn = await _connect(self.db_path)
        try:
            await conn.execute(
                "INSERT INTO pending(chat_id, action, args, expire_at) VALUES (?,?,?,?) "
                "ON CONFLICT(chat_id) DO UPDATE SET action=excluded.action, "
                "args=excluded.args, expire_at=excluded.expire_at",
                (str(chat_id), str(action), json.dumps(args or {}, ensure_ascii=False),
                 int(time.time()) + int(ttl)),
            )
            await conn.commit()
        finally:
            await conn.close()

    async def get_pending(self, chat_id: Any) -> Optional[Dict[str, Any]]:
        await self._ensure()
        conn = await _connect(self.db_path)
        try:
            cur = await conn.execute(
                "SELECT action, args, expire_at FROM pending WHERE chat_id=?",
                (str(chat_id),))
            row = await cur.fetchone()
        finally:
            await conn.close()
        if not row:
            return None
        if int(row["expire_at"] or 0) < int(time.time()):
            await self.clear_pending(chat_id)
            return None
        try:
            args = json.loads(row["args"] or "{}")
        except Exception:  # noqa: BLE001
            args = {}
        return {"action": row["action"], "args": args, "expire_at": row["expire_at"]}

    async def clear_pending(self, chat_id: Any) -> None:
        await self._ensure()
        conn = await _connect(self.db_path)
        try:
            await conn.execute("DELETE FROM pending WHERE chat_id=?", (str(chat_id),))
            await conn.commit()
        finally:
            await conn.close()


# ── Default singleton dùng trong bot ─────────────────────────────────────────
_DEFAULT: Optional[Store] = None


def store(db_path: Optional[Path] = None) -> Store:
    """Trả singleton Store (tạo mới nếu chưa có hoặc nếu đổi đường dẫn)."""
    global _DEFAULT
    if db_path is not None:
        return Store(db_path)
    if _DEFAULT is None:
        _DEFAULT = Store()
    return _DEFAULT


# ── [AGENT-MODE] module-level pending helpers (spec: memory.get_pending(chat_id)) ──
async def set_pending(chat_id: Any, action: str, args: Any = None, ttl: int = 600) -> None:
    await store().set_pending(chat_id, action, args, ttl)


async def get_pending(chat_id: Any) -> Optional[Dict[str, Any]]:
    return await store().get_pending(chat_id)


async def clear_pending(chat_id: Any) -> None:
    await store().clear_pending(chat_id)


__all__ = [
    "HAS_AIOSQLITE", "Store", "default_db_path", "mask_secrets", "store",
    "get_pending", "set_pending", "clear_pending",
]
