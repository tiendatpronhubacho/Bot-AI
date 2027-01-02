# -*- coding: utf-8 -*-
"""[AGENT-MODE] uploads.py — nhận file: dedup tên+size → hỏi 'muốn làm gì?'."""

from __future__ import annotations

import contextlib
import html
import logging
import os
import re
import uuid
from pathlib import Path
from typing import Any, Optional

log = logging.getLogger("vip.uploads")


def workspace_dir() -> Path:
    raw = (os.getenv("WORKSPACE_DIR") or os.getenv("WORKSPACE") or "").strip()
    base = Path(raw).expanduser() if raw else Path.cwd() / "workspace"
    base.mkdir(parents=True, exist_ok=True)
    return base


def safe_filename(name: str) -> str:
    raw = (name or "").strip() or f"upload_{uuid.uuid4().hex[:6]}"
    raw = os.path.basename(raw)
    return re.sub(r"[^\w.\-]+", "_", raw)[:80] or f"upload_{uuid.uuid4().hex[:6]}"


def _mb(size: int) -> str:
    return f"{size / (1024 * 1024):.1f}"


async def on_document(message: Any, bot: Any) -> bool:
    doc = getattr(message, "document", None)
    if doc is None:
        return False
    chat_id = message.chat.id
    raw_name = getattr(doc, "file_name", None) or f"upload_{uuid.uuid4().hex[:6]}"
    name = safe_filename(raw_name)
    size = int(getattr(doc, "file_size", 0) or 0)
    dest_dir = workspace_dir() / str(chat_id)
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / name

    # ── dedup: tên + size khớp → bỏ qua tải trùng ────────────────────────────
    if dest.exists() and int(dest.stat().st_size) == int(size):
        text = ("✅ <b>TỆP ĐÃ CÓ SẴN TRONG WORKSPACE</b>\n"
                "━━━━━━━━━━━━━━━━━━━\n"
                f"📎 Tên: <code>{html.escape(name)}</code>\n"
                f"📦 Dung lượng: {_mb(size)} MB (bỏ qua tải trùng)\n\n"
                "🧷 Bạn muốn mình làm gì với tệp này?")
        with contextlib.suppress(Exception):
            await bot.send_message(chat_id, text, parse_mode="HTML")
        await _remember(message, name)
        return True

    # ── tải mới: ghi .part rồi đổi tên ───────────────────────────────────────
    part = dest.with_suffix(dest.suffix + ".part")
    ok = False
    err = ""
    try:
        try:
            import downloader as _dl  # type: ignore
        except Exception:  # noqa: BLE001
            _dl = None  # type: ignore

        if _dl is not None:
            max_mb = int(str(os.getenv("TELEGRAM_MAX_FILE_MB", "300")).strip() or 300)
            res = await _dl.download_telegram(bot, doc, dest_dir, max_mb=max_mb)
            if res.get("ok"):
                p = Path(res.get("path") or dest)
                if p.exists():
                    if p != dest:
                        p.replace(dest)
                    ok = True
            else:
                err = str(res.get("error") or "không tải được")
        else:
            await bot.download(doc, destination=str(part))
            if part.exists() and part.stat().st_size > 0:
                part.replace(dest)
                ok = True
            else:
                err = "không tải được"
    except Exception as exc:  # noqa: BLE001
        err = f"{type(exc).__name__}"
        log.debug("uploads download lỗi: %s", exc)
    with contextlib.suppress(Exception):
        if part.exists():
            part.unlink()

    if not ok:
        with contextlib.suppress(Exception):
            await bot.send_message(chat_id,
                                   f"⚠️ Không tải được <code>{html.escape(name)}</code>"
                                   f" — {html.escape(err or 'lỗi')}", parse_mode="HTML")
        return True

    real_size = int(dest.stat().st_size)
    text = (f"✅ Đã nhận: <code>{html.escape(name)}</code> ({_mb(real_size)} MB)\n"
            "🧷 Bạn muốn mình làm gì với tệp này?")
    with contextlib.suppress(Exception):
        await bot.send_message(chat_id, text, parse_mode="HTML")
    await _remember(message, name)
    return True


async def _remember(message: Any, name: str) -> None:
    with contextlib.suppress(Exception):
        import memory as _memory  # type: ignore
        st = _memory.store()
        await st.init()
        await st.set_fact(message.chat.id, "_last_upload", name)
