#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""[VIP-INTEGRATION] llm.py — OpenAI-compat đa provider, fallback, reasoning_effort.

Module này độc lập (không import bot.py, không import aiogram) để test được
riêng và để bot.py import lại.

Env dùng đúng các biến sẵn có của bot:
    GEMINI_API_KEY, GROQ_API_KEY, OPENROUTER_KEY, NVIDIA_KEY / NVIDIA_API_KEY,
    DEEPSEEK_KEY, DEEPINFRA_KEY, CF_ACCOUNT_ID, CF_API_TOKEN, AGNES_KEY,
    LLM_API_KEY / OPENAI_API_KEY
Env thêm của phần tích hợp:
    FAST_MODEL, THINK_MODEL, LLM_MODEL, REASONING_EFFORT,
    OPENROUTER_THINK_MODEL, OPENROUTER_FAST_MODEL, LLM_URL
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence

import httpx

TIMEOUT_S = 90.0
MAX_RETRIES = 2          # 429/5xx: thử lại tối đa 2 lần / provider
MAX_RETRY_AFTER = 8.0    # giây, tôn trọng Retry-After nhưng cap 8s

DEFAULT_FAST_MODEL = "llama-3.3-70b-versatile"
DEFAULT_THINK_MODEL = "deepseek-reasoner"
DEFAULT_OPENROUTER_THINK = "anthropic/claude-sonnet-4"
DEFAULT_OPENROUTER_FAST = "meta-llama/llama-3.3-70b-instruct"

_FILTER_WORDS = (
    "content_filter",
    "content policy",
    "safety",
    "policy violation",
    "moderation",
    "flagged",
    "prohibited",
)


def clean_key(value: Optional[str]) -> str:
    """Giống hệt clean_key của bot.py: bỏ khoảng trắng, nháy, tiền tố Bearer/Token."""
    s = (value or "").strip().strip('"').strip("'")
    if s.lower().startswith("bearer "):
        s = s[7:].strip()
    if s.lower().startswith("token "):
        s = s[6:].strip()
    return s


def _env(name: str, default: str = "") -> str:
    return clean_key(os.getenv(name)) or default


def _env_any(*names: str, default: str = "") -> str:
    for n in names:
        v = _env(n)
        if v:
            return v
    return default


# ───────────────────────────────────────────────────────────────────────────────
# PROVIDERS
# ───────────────────────────────────────────────────────────────────────────────
def build_providers() -> List[Dict[str, Any]]:
    """Dựng danh sách provider từ env. Chỉ giữ provider có key khác rỗng.

    Mỗi entry: {name, key, url, model, tier: "think"|"fast"}.
    Thứ tự trong list = thứ tự ưu tiên fallback trong cùng tier.
    """
    fast_model = _env("FAST_MODEL")
    think_model = _env("THINK_MODEL")
    llm_model = _env("LLM_MODEL")

    out: List[Dict[str, Any]] = []

    def add(name: str, key: str, url: str, model: str, tier: str) -> None:
        if not key:
            return
        out.append({"name": name, "key": key, "url": url, "model": model or "", "tier": tier})

    # ── think tier ──
    ds_think = think_model if (think_model and "deepseek" in think_model.lower()) else "deepseek-reasoner"
    add("DeepSeek", _env_any("DEEPSEEK_KEY", "DEEPSEEK_API_KEY"),
        "https://api.deepseek.com/v1/chat/completions", ds_think, "think")
    add("DeepSeek-fast", _env_any("DEEPSEEK_KEY", "DEEPSEEK_API_KEY"),
        "https://api.deepseek.com/v1/chat/completions", "deepseek-chat", "fast")

    add("Gemini", _env("GEMINI_API_KEY"),
        "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
        "gemini-2.5-pro", "think")
    add("Gemini-flash", _env("GEMINI_API_KEY"),
        "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
        "gemini-2.5-flash", "fast")

    or_think = _env("OPENROUTER_THINK_MODEL", DEFAULT_OPENROUTER_THINK)
    or_fast = _env("OPENROUTER_FAST_MODEL", DEFAULT_OPENROUTER_FAST)
    add("OpenRouter", _env_any("OPENROUTER_KEY", "OPENROUTER_API_KEY"),
        "https://openrouter.ai/api/v1/chat/completions", or_think, "think")
    add("OpenRouter-fast", _env_any("OPENROUTER_KEY", "OPENROUTER_API_KEY"),
        "https://openrouter.ai/api/v1/chat/completions", or_fast, "fast")

    nvidia_model = _env("NVIDIA_MODEL", "meta/llama-3.1-70b-instruct")
    add("NVIDIA", _env_any("NVIDIA_KEY", "NVIDIA_API_KEY"),
        "https://integrate.api.nvidia.com/v1/chat/completions", nvidia_model, "fast")

    add("Groq", _env_any("GROQ_KEY", "GROQ_API_KEY"),
        "https://api.groq.com/openai/v1/chat/completions",
        fast_model or DEFAULT_FAST_MODEL, "fast")

    add("DeepInfra", _env_any("DEEPINFRA_KEY", "DEEPINFRA_API_KEY"),
        "https://api.deepinfra.com/v1/openai/chat/completions",
        "meta-llama/Meta-Llama-3.1-70B-Instruct", "fast")

    cf_id = _env("CF_ACCOUNT_ID")
    cf_tok = _env("CF_API_TOKEN")
    if cf_id and cf_tok:
        add("Cloudflare", cf_tok,
            f"https://api.cloudflare.com/client/v4/accounts/{cf_id}/ai/v1/chat/completions",
            "@cf/meta/llama-3.1-70b-instruct", "fast")

    add("Agnes", _env_any("AGNES_KEY", "AGNES_API_KEY"),
        "https://apihub.agnes-ai.com/v1/chat/completions", "agnes-2.5-flash", "fast")

    # ── OpenAI-compat ──
    compat_url = _env("LLM_URL", "https://api.openai.com/v1").rstrip("/") + "/chat/completions"
    compat_key = _env_any("LLM_API_KEY", "OPENAI_API_KEY")
    compat_model = llm_model or "gpt-4o-mini"
    add("OpenAI-compat", compat_key, compat_url, compat_model, "fast")

    return out


PROVIDERS: List[Dict[str, Any]] = build_providers()


def reload_providers() -> List[Dict[str, Any]]:
    """Dựng lại PROVIDERS (dùng khi test hoặc khi đổi env runtime)."""
    global PROVIDERS
    PROVIDERS = build_providers()
    return PROVIDERS


def available(providers: Optional[Sequence[Dict[str, Any]]] = None) -> bool:
    return bool(providers if providers is not None else PROVIDERS)


def order_for_tier(tier: str, providers: Optional[Sequence[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
    """Provider khớp tier trước, tier còn lại sau (giữ nguyên thứ tự nội bộ)."""
    plist = list(providers if providers is not None else PROVIDERS)
    first = [p for p in plist if p.get("tier") == tier]
    rest = [p for p in plist if p.get("tier") != tier]
    return first + rest


def _looks_like_filter(data: Any) -> bool:
    """Phát hiện response bị content_filter / safety / policy (không retry cùng provider).

    Chỉ xét dấu hiệu thật: finish_reason là content_filter/safety, hoặc error object,
    hoặc message rỗng kèm từ khoá filter — KHÔNG quét lung tung phần content trả lời.
    """
    if not isinstance(data, dict):
        return False
    for ch in (data.get("choices") or []):
        if not isinstance(ch, dict):
            continue
        reason = str(ch.get("finish_reason") or "").lower()
        if reason in ("content_filter", "safety", "policy", "blocked"):
            return True
        msg = ch.get("message") or {}
        if not (msg.get("content") or "").strip() and not msg.get("tool_calls"):
            blob = json.dumps(ch, ensure_ascii=False).lower()
            if any(w in blob for w in _FILTER_WORDS):
                return True
    err = data.get("error")
    if err:
        blob = json.dumps(err, ensure_ascii=False).lower()
        if any(w in blob for w in _FILTER_WORDS):
            return True
    return False


def _msg_has_text(msg: Optional[Dict[str, Any]]) -> bool:
    if not isinstance(msg, dict):
        return False
    return bool((msg.get("content") or "").strip())


def _retry_after_seconds(resp: Any) -> float:
    try:
        raw = (resp.headers or {}).get("Retry-After") or ""
        val = float(str(raw).strip() or 0)
    except Exception:  # noqa: BLE001
        val = 0.0
    return max(0.0, min(val, MAX_RETRY_AFTER))


def normalize_tool_calls(raw_calls: Any) -> List[Dict[str, Any]]:
    """Chuẩn hoá tool_calls về [{id, name, arguments(list[str])}]."""
    out: List[Dict[str, Any]] = []
    for i, c in enumerate(raw_calls or []):
        if not isinstance(c, dict):
            continue
        fn = c.get("function") or {}
        name = str(fn.get("name") or c.get("name") or "").strip()
        if not name:
            continue
        args_raw = fn.get("arguments", c.get("arguments"))
        out.append({
            "id": str(c.get("id") or f"call_{i}"),
            "name": name,
            "arguments": parse_arguments(args_raw),
        })
    return out


def parse_arguments(raw: Any) -> List[str]:
    """arguments (JSON string/dict/list) → list[str] cho tools.execute()."""
    if raw is None:
        return []
    if isinstance(raw, (list, tuple)):
        return [str(x) for x in raw]
    if isinstance(raw, dict):
        if isinstance(raw.get("args"), (list, tuple)):
            return [str(x) for x in raw["args"]]
        return [f"{k}={v}" if not isinstance(v, (dict, list)) else f"{k}={json.dumps(v, ensure_ascii=False)}"
                for k, v in raw.items()]
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return []
        try:
            obj = json.loads(s)
        except Exception:  # noqa: BLE001
            return [x for x in re.split(r"\s+", s) if x]
        return parse_arguments(obj)
    return [str(raw)]


def _build_payload(model: str, messages: List[Dict[str, Any]],
                   tools: Optional[List[Dict[str, Any]]], effort: Optional[str]) -> Dict[str, Any]:
    payload: Dict[str, Any] = {"model": model, "messages": messages}
    if tools:
        payload["tools"] = tools
        payload["tool_choice"] = "auto"
    if effort:
        payload["reasoning_effort"] = effort
    return payload


def _headers(key: str) -> Dict[str, str]:
    return {
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json",
        "HTTP-Referer": "https://t.me/",
        "X-Title": "V89 Code Factory",
    }


def _extract_message(data: Any) -> Dict[str, Any]:
    if not isinstance(data, dict):
        return {}
    choices = data.get("choices") or []
    if not choices:
        return {}
    choice = choices[0] or {}
    msg = choice.get("message") or {}
    out: Dict[str, Any] = {
        "role": "assistant",
        "content": msg.get("content") or "",
    }
    if msg.get("reasoning_content"):
        out["reasoning_content"] = msg["reasoning_content"]
    elif msg.get("reasoning"):
        out["reasoning_content"] = msg["reasoning"]
    if msg.get("tool_calls"):
        out["tool_calls"] = normalize_tool_calls(msg["tool_calls"])
    return out


class LLMError(RuntimeError):
    pass


def _fail(name: str) -> LLMError:
    return LLMError(f"all providers failed: {name}")


# ───────────────────────────────────────────────────────────────────────────────
# ASYNC (dùng trong bot)
# ───────────────────────────────────────────────────────────────────────────────
async def achat(
    messages: List[Dict[str, Any]],
    tools: Optional[List[Dict[str, Any]]] = None,
    effort: Optional[str] = None,
    tier: str = "fast",
    providers: Optional[Sequence[Dict[str, Any]]] = None,
    timeout: float = TIMEOUT_S,
    model: Optional[str] = None,
) -> Dict[str, Any]:
    """Gọi LLM theo tier + fallback. Trả message dict (content/tool_calls/reasoning)."""
    plist = order_for_tier(tier, providers)
    if not plist:
        raise LLMError("all providers failed: no_provider")

    last_error_name = "unknown"
    async with httpx.AsyncClient(timeout=timeout) as client:
        for p in plist:
            payload = _build_payload(model or p["model"], messages, tools, effort)
            url = p["url"]
            headers = _headers(p["key"])
            for attempt in range(MAX_RETRIES + 1):
                try:
                    resp = await client.post(url, json=payload, headers=headers)
                except Exception as exc:  # noqa: BLE001
                    last_error_name = f"{p['name']}: {type(exc).__name__}"
                    if attempt < MAX_RETRIES:
                        await asyncio.sleep(min(1.5 * (attempt + 1), MAX_RETRY_AFTER))
                        continue
                    break

                code = resp.status_code
                if code == 200:
                    try:
                        data = resp.json()
                    except Exception:  # noqa: BLE001
                        last_error_name = f"{p['name']}: json"
                        break
                    msg = _extract_message(data)
                    if msg and (_msg_has_text(msg) or msg.get("tool_calls")):
                        msg["provider"] = p["name"]
                        msg["model"] = p["model"]
                        return msg
                    if _looks_like_filter(data):
                        last_error_name = f"{p['name']}: content_filter"
                    else:
                        last_error_name = f"{p['name']}: empty"
                    break  # không retry cùng provider

                if code in (401, 403, 404):
                    last_error_name = f"{p['name']}: HTTP {code}"
                    break
                if code == 429 or 500 <= code < 600:
                    last_error_name = f"{p['name']}: HTTP {code}"
                    if attempt < MAX_RETRIES:
                        wait = _retry_after_seconds(resp) or min(1.5 * (attempt + 1), MAX_RETRY_AFTER)
                        await asyncio.sleep(wait)
                        continue
                    break
                last_error_name = f"{p['name']}: HTTP {code}"
                break
    raise _fail(last_error_name)


# ───────────────────────────────────────────────────────────────────────────────
# SYNC wrapper (script, test, CLI)
# ───────────────────────────────────────────────────────────────────────────────
def chat(
    messages: List[Dict[str, Any]],
    tools: Optional[List[Dict[str, Any]]] = None,
    effort: Optional[str] = None,
    tier: str = "fast",
    providers: Optional[Sequence[Dict[str, Any]]] = None,
    timeout: float = TIMEOUT_S,
    model: Optional[str] = None,
) -> Dict[str, Any]:
    """Bản sync của achat(). Dùng được ngoài event loop (script/test)."""
    plist = order_for_tier(tier, providers)
    if not plist:
        raise LLMError("all providers failed: no_provider")

    last_error_name = "unknown"
    with httpx.Client(timeout=timeout) as client:
        for p in plist:
            payload = _build_payload(model or p["model"], messages, tools, effort)
            headers = _headers(p["key"])
            for attempt in range(MAX_RETRIES + 1):
                try:
                    resp = client.post(p["url"], json=payload, headers=headers)
                except Exception as exc:  # noqa: BLE001
                    last_error_name = f"{p['name']}: {type(exc).__name__}"
                    if attempt < MAX_RETRIES:
                        time.sleep(min(1.5 * (attempt + 1), MAX_RETRY_AFTER))
                        continue
                    break

                code = resp.status_code
                if code == 200:
                    try:
                        data = resp.json()
                    except Exception:  # noqa: BLE001
                        last_error_name = f"{p['name']}: json"
                        break
                    msg = _extract_message(data)
                    if msg and (_msg_has_text(msg) or msg.get("tool_calls")):
                        msg["provider"] = p["name"]
                        msg["model"] = p["model"]
                        return msg
                    if _looks_like_filter(data):
                        last_error_name = f"{p['name']}: content_filter"
                    else:
                        last_error_name = f"{p['name']}: empty"
                    break

                if code in (401, 403, 404):
                    last_error_name = f"{p['name']}: HTTP {code}"
                    break
                if code == 429 or 500 <= code < 600:
                    last_error_name = f"{p['name']}: HTTP {code}"
                    if attempt < MAX_RETRIES:
                        wait = _retry_after_seconds(resp) or min(1.5 * (attempt + 1), MAX_RETRY_AFTER)
                        time.sleep(wait)
                        continue
                    break
                last_error_name = f"{p['name']}: HTTP {code}"
                break
    raise _fail(last_error_name)


# ───────────────────────────────────────────────────────────────────────────────
# STATUS (cho /models)
# ───────────────────────────────────────────────────────────────────────────────
def models_status(providers: Optional[Sequence[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
    """Thông tin provider để hiển thị /models (KHÔNG bao giờ trả key)."""
    plist = list(providers if providers is not None else PROVIDERS)
    rows: List[Dict[str, Any]] = []
    for p in plist:
        rows.append({
            "name": p["name"],
            "tier": p.get("tier", "fast"),
            "model": p.get("model", ""),
            "url": p.get("url", ""),
            "key_set": bool(p.get("key")),
        })
    return rows


__all__ = [
    "PROVIDERS", "LLMError", "achat", "available", "build_providers", "chat",
    "clean_key", "models_status", "normalize_tool_calls", "order_for_tier",
    "parse_arguments", "reload_providers",
]
