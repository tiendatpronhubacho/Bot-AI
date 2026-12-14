# start.py — wrapper cho Render
import re, pathlib
import prod_extras

prod_extras.bootstrap()

src = pathlib.Path("bot.py").read_text(encoding="utf-8", errors="replace")

# Tìm SYSTEM_PROMPT = """...""" (hoặc '''...'''), có thể có prefix f/r
m = re.search(
    r'(SYSTEM_PROMPT\s*=\s*)([fFrR]{0,2})("""|\'\'\')(.*?)(\3)',
    src, re.DOTALL
)

if m:
    old_prompt = m.group(4)
    prefix = m.group(2) or ""
    had_catalog = "{catalog}" in old_prompt
    uses_format = ("f" in prefix.lower()) or bool(re.search(r"SYSTEM_PROMPT\s*\.format", src))
    new_prompt = prod_extras.build_new_system_prompt(had_catalog, uses_format)

    quote = m.group(3)
    replacement = f"{m.group(1)}{quote}{new_prompt}{quote}"
    src = src[:m.start()] + replacement + src[m.end():]
    print(f"[start] SYSTEM_PROMPT replaced (had_catalog={had_catalog}, format={uses_format})")
else:
    print("[start] WARN: không tìm thấy SYSTEM_PROMPT, giữ nguyên")

# Chuyển state sang SQLite
src = re.sub(
    r'\bUSER_FILES\s*=\s*\{\s*\}',
    'USER_FILES = __import__("prod_extras").PersistentDict("USER_FILES")',
    src, count=1
)
src = re.sub(
    r'\bBOT_STATE\s*=\s*\{\s*\}',
    'BOT_STATE = __import__("prod_extras").PersistentDict("BOT_STATE")',
    src, count=1
)

# Chạy bot.py trong cùng namespace
ns = {"__name__": "__main__", "__file__": "bot.py"}
exec(compile(src, "bot.py", "exec"), ns)
