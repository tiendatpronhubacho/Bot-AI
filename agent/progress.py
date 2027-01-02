# -*- coding: utf-8 -*-
"""[AGENT-MODE] agent/progress.py — khung tiến trình + nút 🚫 Dừng agent."""

from __future__ import annotations

import asyncio
import contextlib
import html
import logging
import time
from typing import Any, Optional

try:
    from aiogram.enums import ParseMode
    from aiogram.types import InlineKeyboardButton, InlineKeyboardMarkup
except Exception:  # pragma: no cover
    ParseMode = None  # type: ignore
    InlineKeyboardButton = None  # type: ignore
    InlineKeyboardMarkup = None  # type: ignore

try:
    import format as _fmt  # type: ignore
except Exception:  # pragma: no cover
    _fmt = None  # type: ignore

log = logging.getLogger("vip.agent.progress")

EDIT_GAP = 1.5


def _stop_kb() -> Any:
    if InlineKeyboardMarkup is None:
        return None
    return InlineKeyboardMarkup(inline_keyboard=[[
        InlineKeyboardButton(text="🚫 Dừng agent", callback_data="agent_stop")
    ]])


class ProgressUI:
    """Edit 1 tin duy nhất (cách ≥1.5s) + nút dừng; comment 💡 gửi tin mới."""

    def __init__(self, chat_id: Any, bot: Any) -> None:
        self.chat_id = chat_id
        self.bot = bot
        self.msg: Any = None
        self.steps_done = 0
        self.status = "Đang khởi động…"
        self._last_edit = 0.0
        self._closed = False

    # ── render ───────────────────────────────────────────────────────────────
    def _render(self) -> str:
        return (f"⚙️ <b>Tiến trình xử lý ({self.steps_done} bước đã xong)</b>\n"
                f"<blockquote>[MAIN AGENT] {html.escape(self.status)[:600]}</blockquote>")

    async def _ensure_msg(self) -> None:
        if self.msg is not None:
            return
        try:
            self.msg = await self.bot.send_message(
                self.chat_id, self._render(),
                parse_mode=ParseMode.HTML if ParseMode else None,
                reply_markup=_stop_kb(),
            )
            self._last_edit = time.time()
        except Exception as exc:  # noqa: BLE001
            log.debug("progress send lỗi: %s", exc)

    async def _flush(self, force: bool = False) -> None:
        await self._ensure_msg()
        if self.msg is None:
            return
        now = time.time()
        if not force and (now - self._last_edit) < EDIT_GAP:
            return
        self._last_edit = now
        try:
            await self.bot.edit_message_text(
                chat_id=self.chat_id, message_id=self.msg.message_id,
                text=self._render(), parse_mode=ParseMode.HTML if ParseMode else None,
                reply_markup=_stop_kb(),
            )
        except Exception as exc:  # noqa: BLE001
            s = str(exc).lower()
            if "retry after" in s:
                with contextlib.suppress(Exception):
                    await asyncio.sleep(3)
            elif "message is not modified" in s:
                pass
            else:
                log.debug("progress edit lỗi: %s", exc)

    # ── API ──────────────────────────────────────────────────────────────────
    async def step_start(self, n: int, tool_name: str) -> None:
        self.status = f"Đang thực thi lệnh xử lý: {tool_name}"
        await self._flush(force=True)

    async def step_done(self, n: int, tool_name: str, ok: bool = True) -> None:
        self.steps_done = int(n)
        self.status = f"{'✅' if ok else '❌'} {tool_name} xong"
        await self._flush()

    async def comment(self, text: str) -> None:
        """Tin 💡 mới (không edit)."""
        t = (text or "").strip()
        if not t:
            return
        with contextlib.suppress(Exception):
            await self.bot.send_message(
                self.chat_id, f"💡 {html.escape(t)[:1200]}",
                parse_mode=ParseMode.HTML if ParseMode else None,
            )

    async def finish(self, final_text: str, html_text: Optional[str] = None) -> None:
        self._closed = True
        self.status = "Hoàn tất"
        await self._ensure_msg()
        if self.msg is not None:
            with contextlib.suppress(Exception):
                await self.bot.edit_message_text(
                    chat_id=self.chat_id, message_id=self.msg.message_id,
                    text=self._render(), parse_mode=ParseMode.HTML if ParseMode else None,
                )
            with contextlib.suppress(Exception):
                await self.bot.edit_message_reply_markup(
                    chat_id=self.chat_id, message_id=self.msg.message_id, reply_markup=None)
        await self.send_final(final_text, html_text)

    async def send_final(self, final_text: str, html_text: Optional[str] = None) -> None:
        text = (final_text or "").strip() or "(trống)"
        if html_text:
            chunks = _split(text, 3900)
            for i, chunk in enumerate(chunks):
                body = chunk if i == 0 and html_text else html.escape(chunk)
                with contextlib.suppress(Exception):
                    await self.bot.send_message(
                        self.chat_id, body,
                        parse_mode=ParseMode.HTML if (ParseMode and i == 0 and html_text) else None,
                        disable_web_page_preview=True)
            return
        chunks = _split(text, 3900)
        for chunk in chunks:
            html_chunk = None
            if _fmt is not None:
                with contextlib.suppress(Exception):
                    html_chunk = _fmt.md_to_html(chunk)
            if html_chunk:
                try:
                    await self.bot.send_message(
                        self.chat_id, html_chunk,
                        parse_mode=ParseMode.HTML if ParseMode else None,
                        disable_web_page_preview=True)
                    continue
                except Exception:  # noqa: BLE001
                    pass
            with contextlib.suppress(Exception):
                await self.bot.send_message(self.chat_id, chunk,
                                            disable_web_page_preview=True)


def _split(text: str, limit: int) -> list:
    if _fmt is not None:
        with contextlib.suppress(Exception):
            out = _fmt.split_message(text, limit)
            if out:
                return out
    out, cur = [], ""
    for line in text.splitlines(True):
        if len(cur) + len(line) > limit:
            out.append(cur)
            cur = ""
        cur += line
    if cur:
        out.append(cur)
    return out or [text[:limit]]
