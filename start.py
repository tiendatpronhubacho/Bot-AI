#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
start.py — V89 CodeFactory 2.2 launcher (thin bootstrap)

2.2 · P3-1 — chuẩn hoá entrypoint.

Bản 4.1 đọc bot.py thành chuỗi rồi regex-thay AGENT_SYSTEM / system chat /
UPLOADS / LAST_RESULT trước khi exec. Hệ quả thật đã gặp:
  • regex thay system chat bằng `prod_extras.CHAT_SYSTEM`, mà bot.py không
    import prod_extras → MỌI tin nhắn chat thường chết NameError;
  • pattern `Dict[...]` không khớp `Dict[int, Dict[str, Any]]` → UPLOADS /
    LAST_RESULT không persist, restart là mất;
  • `python bot.py` và `python start.py` cho ra 2 con bot khác nhau (prompt
    khác, tool khác, upload dir khác) tuỳ cách khởi động.

Từ 2.2 mọi thứ nằm ngay trong module:
  • prompt  → prompts.py (bot.py import trực tiếp)
  • persist → prod_extras.PersistentDict (bot.py gọi trực tiếp)
Vì vậy start.py chỉ còn 5 bước, KHÔNG đọc/không sửa source bot.py:

  1. prod_extras.bootstrap()   → .env, crash.log, SIGTERM, http retry
  2. import bot                 → module thường (không exec chuỗi)
  3. zaka_tools / xai_tools register
  4. bypass.install()           → chỉ khi BYPASS_ENABLED (mặc định theo bypass.py)
  5. asyncio.run(bot.main())

→ `python start.py` và `python bot.py` chạy CÙNG một bot, cùng prompt,
  cùng tool, cùng workspace.

Sửa prompt: prompts.py · Sửa logic: bot.py · Đổi hook production: prod_extras.py
"""
from __future__ import annotations

import asyncio
import os
import sys
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)


def step_bootstrap() -> None:
    """Hook production trước khi nạp bot (đọc .env, crash.log, SIGTERM...)."""
    try:
        import prod_extras

        prod_extras.bootstrap()
        print("[start] prod_extras bootstrapped", flush=True)
    except Exception:
        traceback.print_exc()
        print("[start] WARN: prod_extras.bootstrap() lỗi — vẫn chạy tiếp", flush=True)


def step_import_bot():
    """Import bot.py như module bình thường — không exec source, không regex."""
    try:
        import bot  # noqa: F401  (module-level đã dựng dp/handlers/DB)
    except Exception:
        traceback.print_exc()
        print("[start] FATAL: import bot.py lỗi", flush=True)
        raise SystemExit(1)
    version = getattr(bot, "VERSION", "?")
    print(f"[start] bot.py imported (v{version}, name={bot.__name__})", flush=True)
    return bot


def step_register_tools(bot) -> None:
    """Gắn zaka_tools / xai_tools vào ToolBox41 + TOOL_SPECS."""
    ns = bot.__dict__
    for mod_name in ("zaka_tools", "xai_tools"):
        try:
            mod = __import__(mod_name)
            reg = getattr(mod, "register", None)
            if callable(reg):
                reg(ns)
                print(f"[start] {mod_name} registered", flush=True)
            else:
                print(f"[start] WARN: {mod_name}.register không tồn tại", flush=True)
        except Exception as exc:  # noqa: BLE001
            print(f"[start] WARN {mod_name} register lỗi: {exc}", flush=True)
            traceback.print_exc()


def step_bypass(bot) -> None:
    """Wrap llm_chat (sandbox prefix + rotate provider). Tắt bằng BYPASS_ENABLED=0."""
    if str(os.getenv("BYPASS_ENABLED", "1")).strip().lower() in ("0", "false", "no", "off"):
        print("[start] bypass: OFF (BYPASS_ENABLED=0)", flush=True)
        return
    try:
        import bypass

        res = bypass.install(bot.__dict__)
        fn = getattr(bot, "llm_chat", None)
        print(
            f"[start] bypass installed: {res} "
            f"llm_chat={type(fn).__name__} "
            f"patched={getattr(fn, '__llm_bypass__', False)}",
            flush=True,
        )
    except Exception as exc:  # noqa: BLE001
        print(f"[start] WARN bypass install lỗi: {exc}", flush=True)
        traceback.print_exc()


def step_run(bot) -> None:
    """Chạy main() duy nhất một lần."""
    main_fn = getattr(bot, "main", None) or getattr(bot, "amain", None)
    if not callable(main_fn):
        print("[start] FATAL: bot.py không có main()/amain()", flush=True)
        raise SystemExit(1)
    print("[start] calling main()...", flush=True)
    try:
        result = main_fn()
        if asyncio.iscoroutine(result) or hasattr(result, "__await__"):
            asyncio.run(result)
    except KeyboardInterrupt:
        print("[start] KeyboardInterrupt, bye", flush=True)
    except SystemExit:
        raise
    except Exception:
        traceback.print_exc()
        raise SystemExit(1)


def main() -> None:
    step_bootstrap()
    bot = step_import_bot()
    step_register_tools(bot)
    step_bypass(bot)
    step_run(bot)


if __name__ == "__main__":
    main()
