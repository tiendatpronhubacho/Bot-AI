# -*- coding: utf-8 -*-
"""[AGENT-MODE] agent/actions.py — ACTION_TOOLS (think/model/quiet/persona/memory/stop…)."""

from __future__ import annotations

from typing import Any, Dict

try:
    import memory as _memory  # type: ignore
except Exception:  # pragma: no cover
    _memory = None  # type: ignore


ACTION_SCHEMAS = {
    "act_set_think": {"effort": {"type": "string", "enum": ["low", "medium", "high"]}},
    "act_set_model": {"model": {"type": "string"}},
    "act_set_quiet": {"quiet": {"type": "boolean"}},
    "act_set_persona": {"name": {"type": "string"}},
    "act_remember": {"key": {"type": "string"}, "value": {"type": "string"}},
    "act_forget": {"key": {"type": "string"}},
    "act_clear": {},
    "act_stop": {},
    "act_compact": {},
    "act_download": {"url": {"type": "string"}},
    "act_skill": {"name": {"type": "string"}, "args": {"type": "array", "items": {"type": "string"}}},
}

ACTION_TOOLS = set(ACTION_SCHEMAS)


async def dispatch(name: str, args: Dict[str, Any], ctx: Dict[str, Any]) -> str:
    chat_id = ctx.get("chat_id")
    st = ctx.get("store")
    args = args or {}
    if st is None or chat_id is None:
        return "err: thiếu store/chat_id"

    try:
        if name == "act_set_think":
            effort = str(args.get("effort") or "").lower()
            if effort not in ("low", "medium", "high"):
                return "err: effort phải low|medium|high"
            await st.set_prefs(chat_id, effort=effort)
            return f"ok: effort = {effort}"

        if name == "act_set_model":
            model = str(args.get("model") or "").strip()
            if not model:
                return "err: thiếu model"
            await st.set_prefs(chat_id, model=None if model.lower() in ("auto", "reset")
                               else model)
            return f"ok: model = {model}"

        if name == "act_set_quiet":
            q = bool(args.get("quiet", True))
            await st.set_prefs(chat_id, quiet=q)
            return f"ok: quiet = {q}"

        if name == "act_set_persona":
            nm = str(args.get("name") or "").strip()
            if not nm:
                return "err: thiếu tên persona"
            await st.set_fact(chat_id, "_persona", nm)
            return f"ok: persona = {nm}"

        if name == "act_remember":
            k = str(args.get("key") or "").strip()
            v = str(args.get("value") or "").strip()
            if not k:
                return "err: thiếu key"
            await st.set_fact(chat_id, k, v)
            return f"ok: đã nhớ {k}"

        if name == "act_forget":
            k = str(args.get("key") or "").strip()
            ok = await st.forget_fact(chat_id, k)
            return f"ok: đã quên {k}" if ok else f"err: không có fact {k}"

        if name == "act_clear":
            n = await st.clear(chat_id)
            return f"ok: đã xoá {n} tin history"

        if name == "act_stop":
            return "STOP"

        if name == "act_compact":
            return "COMPACT"

        if name == "act_download":
            url = str(args.get("url") or "").strip()
            if not url:
                return "err: thiếu url"
            try:
                import downloader as _dl  # type: ignore
                res = await _dl.download_url(url, ctx.get("ws"))
                return str(res)[:2000]
            except Exception as exc:  # noqa: BLE001
                return f"err: {exc}"

        if name == "act_skill":
            try:
                import tools as _tools  # type: ignore
                import asyncio
                nm = str(args.get("name") or "")
                a = args.get("args") or []
                out = await asyncio.to_thread(_tools.execute, nm,
                                              [str(x) for x in (a or [])])
                return str(out)[:6000]
            except Exception as exc:  # noqa: BLE001
                return f"err: {exc}"

    except Exception as exc:  # noqa: BLE001
        return f"err: {type(exc).__name__}: {exc}"

    return f"err: action {name} không tồn tại"
