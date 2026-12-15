#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
start.py — V89 CodeFactory 4.1 launcher (full A→Z)

Thứ tự thực thi:
  1. prod_extras.bootstrap()  → crash.log, retry 429/503, semaphore subprocess, SIGTERM
  2. Đọc bot.py vào chuỗi, áp các regex transform:
       - AGENT_SYSTEM  → prompt RE-AGENT + CodeFactory + ZAKA + XAI
       - system chat    → prod_extras.CHAT_SYSTEM
       - UPLOADS        → PersistentDict (SQLite)
       - LAST_RESULT    → PersistentDict (SQLite)
  3. exec bot.py với __name__="bot_module" để KHÔNG tự gọi main()
  4. Register zaka_tools / xai_tools vào ToolBox41 + TOOL_SPECS
  5. bypass.install(ns)  → wrap llm_chat (sandbox prefix + refusal retry + provider rotate)
  6. asyncio.run(ns["main"]())  → khởi động polling lần cuối
"""
from __future__ import annotations

import asyncio
import os
import pathlib
import re
import sys
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

# ------------------------------------------------------------------------------
# 1) Bootstrap production
# ------------------------------------------------------------------------------
try:
    import prod_extras
    prod_extras.bootstrap()
    print("[start] prod_extras bootstrapped", flush=True)
except Exception:
    traceback.print_exc()
    print("[start] WARN: prod_extras.bootstrap() failed, continue anyway", flush=True)

# ------------------------------------------------------------------------------
# 2) Đọc & transform bot.py
# ------------------------------------------------------------------------------
BOT_PATH = os.getenv("BOT_PATH") or os.path.join(HERE, "bot.py")
try:
    src = pathlib.Path(BOT_PATH).read_text(encoding="utf-8", errors="replace")
except FileNotFoundError:
    print(f"[start] FATAL: không tìm thấy {BOT_PATH}", flush=True)
    raise SystemExit(1)

# 2a) Thay AGENT_SYSTEM → prompt RE-AGENT + CodeFactory + ZAKA + XAI
m = re.search(
    r'(AGENT_SYSTEM\s*=\s*)([fFrR]{0,2})("""|\'\'\')(.*?)(\3)',
    src, re.DOTALL,
)
if m:
    prefix = m.group(2) or ""
    uses_format = (
        ("f" in prefix.lower())
        or bool(re.search(r'AGENT_SYSTEM\s*\.format\s*\(', src))
    )
    try:
        new_prompt = prod_extras.build_agent_prompt(uses_format)
    except Exception:
        traceback.print_exc()
        new_prompt = m.group(4)

    for mod_name, builder in (("zaka_tools", "build_prompt_suffix"),
                              ("xai_tools",  "build_prompt_suffix")):
        try:
            mod = __import__(mod_name)
            suffix_fn = getattr(mod, builder, None)
            if callable(suffix_fn):
                new_prompt += suffix_fn(uses_format)
                print(f"[start] {mod_name} prompt suffix appended", flush=True)
            else:
                print(f"[start] WARN: {mod_name}.{builder} không tồn tại", flush=True)
        except Exception as e:
            print(f"[start] WARN {mod_name} prompt lỗi: {e}", flush=True)

    quote = m.group(3)
    src = (
        src[: m.start()]
        + f"{m.group(1)}{quote}{new_prompt}{quote}"
        + src[m.end():]
    )
    print(f"[start] AGENT_SYSTEM replaced (format={uses_format})", flush=True)
else:
    print("[start] WARN: không thấy AGENT_SYSTEM trong bot.py", flush=True)

# 2b) Thay system prompt chat thường (route_text) → CHAT_SYSTEM
try:
    src2 = re.sub(
        r'system\s*=\s*\(\s*"Bạn là V89[^)]*\)',
        "system = prod_extras.CHAT_SYSTEM",
        src, count=1, flags=re.DOTALL,
    )
    if src2 != src:
        print("[start] chat prompt replaced", flush=True)
        src = src2
    else:
        print("[start] WARN: không khớp regex chat prompt — giữ nguyên", flush=True)
except Exception as e:
    print(f"[start] WARN chat prompt: {e}", flush=True)

# 2c) UPLOADS / LAST_RESULT → PersistentDict (SQLite, chống mất khi restart)
for var in ("UPLOADS", "LAST_RESULT"):
    pattern = re.compile(
        r'\b' + var + r'\s*:\s*Dict\[[^\]]+\]\s*=\s*\{\s*\}'
    )
    if pattern.search(src):
        src = pattern.sub(
            f'{var} = __import__("prod_extras").PersistentDict("{var}")',
            src, count=1,
        )
        print(f"[start] {var} → PersistentDict", flush=True)
    else:
        # fallback: gán kiểu khác
        pattern2 = re.compile(r'\b' + var + r'\s*=\s*\{\s*\}')
        if pattern2.search(src):
            src = pattern2.sub(
                f'{var} = __import__("prod_extras").PersistentDict("{var}")',
                src, count=1,
            )
            print(f"[start] {var} → PersistentDict (fallback)", flush=True)

# ------------------------------------------------------------------------------
# 3) exec bot.py với __name__="bot_module" (main() KHÔNG tự chạy)
# ------------------------------------------------------------------------------
ns: dict = {
    "__name__": "bot_module",
    "__file__": BOT_PATH,
    "__builtins__": __builtins__,
    "__package__": None,
    "__doc__": None,
    "__spec__": None,
}
try:
    code = compile(src, BOT_PATH, "exec")
    exec(code, ns, ns)
    print("[start] bot.py executed (name=bot_module)", flush=True)
except Exception:
    traceback.print_exc()
    print("[start] FATAL: exec bot.py lỗi", flush=True)
    raise SystemExit(1)

# ------------------------------------------------------------------------------
# 4) Register zaka_tools + xai_tools vào ToolBox41 & TOOL_SPECS
# ------------------------------------------------------------------------------
for mod_name in ("zaka_tools", "xai_tools"):
    try:
        mod = __import__(mod_name)
        reg = getattr(mod, "register", None)
        if callable(reg):
            reg(ns)
            print(f"[start] {mod_name} registered", flush=True)
        else:
            print(f"[start] WARN: {mod_name}.register không tồn tại", flush=True)
    except Exception as e:
        print(f"[start] WARN {mod_name} register lỗi: {e}", flush=True)
        traceback.print_exc()

# ------------------------------------------------------------------------------
# 5) Bypass wrapper (phải làm TRƯỚC khi main() chạy)
# ------------------------------------------------------------------------------
try:
    import bypass
    res = bypass.install(ns)
    llm_chat_obj = ns.get("llm_chat")
    print(
        f"[start] bypass installed: {res} "
        f"llm_chat={type(llm_chat_obj).__name__} "
        f"patched={getattr(llm_chat_obj, '__llm_bypass__', False)}",
        flush=True,
    )
except Exception as e:
    print(f"[start] WARN bypass install lỗi: {e}", flush=True)
    traceback.print_exc()

# ------------------------------------------------------------------------------
# 6) Chạy main() thủ công
# ------------------------------------------------------------------------------
main_fn = ns.get("main") or ns.get("amain") or ns.get("start")
if callable(main_fn):
    print("[start] calling main()...", flush=True)
    try:
        res = main_fn()
        if asyncio.iscoroutine(res) or hasattr(res, "__await__"):
            asyncio.run(res)
    except KeyboardInterrupt:
        print("[start] KeyboardInterrupt, bye", flush=True)
    except SystemExit:
        raise
    except Exception:
        traceback.print_exc()
        raise SystemExit(1)
else:
    print("[start] WARN: không tìm thấy main()/amain()/start() trong bot.py", flush=True)