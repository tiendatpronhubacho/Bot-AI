# -*- coding: utf-8 -*-
"""[AGENT-MODE] task registry — đăng ký / huỷ task agent theo chat_id."""

from __future__ import annotations

import asyncio
from typing import Any, Dict, Optional

_TASKS: Dict[str, "asyncio.Task[Any]"] = {}


def register(chat_id: Any, task: "asyncio.Task[Any]") -> None:
    _TASKS[str(chat_id)] = task


def unregister(chat_id: Any) -> None:
    _TASKS.pop(str(chat_id), None)


def get(chat_id: Any) -> Optional["asyncio.Task[Any]"]:
    return _TASKS.get(str(chat_id))


def is_running(chat_id: Any) -> bool:
    t = _TASKS.get(str(chat_id))
    return bool(t is not None and not t.done())


def cancel(chat_id: Any) -> bool:
    t = _TASKS.get(str(chat_id))
    if t is None or t.done():
        _TASKS.pop(str(chat_id), None)
        return False
    t.cancel()
    return True


def running_ids() -> list:
    return [k for k, t in _TASKS.items() if not t.done()]
