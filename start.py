# start.py — wrapper cho Render, đọc bot.py, thay prompt + state, chạy bot
import re, pathlib
import prod_extras

prod_extras.bootstrap()

src = pathlib.Path("bot.py").read_text(encoding="utf-8", errors="replace")

# 1. Thay AGENT_SYSTEM (prompt agent) — giữ {mode_hint}/{max_steps}/{catalog}
m = re.search(
    r'(AGENT_SYSTEM\s*=\s*)([fFrR]{0,2})("""|\'\'\')(.*?)(\3)',
    src, re.DOTALL,
)
if m:
    prefix = m.group(2) or ""
    uses_format = ("f" in prefix.lower()) or bool(
        re.search(r'AGENT_SYSTEM\s*\.format\s*\(', src)
    )
    new_prompt = prod_extras.build_agent_prompt(uses_format)
    quote = m.group(3)
    src = src[:m.start()] + f"{m.group(1)}{quote}{new_prompt}{quote}" + src[m.end():]
    print(f"[start] AGENT_SYSTEM replaced (format={uses_format})")
else:
    print("[start] WARN: không thấy AGENT_SYSTEM")

# 2. Đổi UPLOADS / LAST_RESULT sang PersistentDict (SQLite)
src = re.sub(
    r'\bUPLOADS\s*:\s*Dict\[[^\]]+\]\s*=\s*\{\s*\}',
    'UPLOADS = __import__("prod_extras").PersistentDict("UPLOADS")',
    src, count=1,
)
src = re.sub(
    r'\bLAST_RESULT\s*:\s*Dict\[[^\]]+\]\s*=\s*\{\s*\}',
    'LAST_RESULT = __import__("prod_extras").PersistentDict("LAST_RESULT")',
    src, count=1,
)

ns = {"__name__": "__main__", "__file__": "bot.py"}
exec(compile(src, "bot.py", "exec"), ns)