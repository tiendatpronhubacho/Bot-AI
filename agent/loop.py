# -*- coding: utf-8 -*-
"""[AGENT-MODE] agent/loop.py — vòng lặp agent UNIFIED (≤25 bước / 480s)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

log = logging.getLogger("vip.agent.loop")

try:
    from . import task_registry, progress as _progress, crack_flow, actions
except Exception:  # pragma: no cover
    task_registry = None  # type: ignore
    _progress = None  # type: ignore
    crack_flow = None  # type: ignore
    actions = None  # type: ignore

try:
    import llm as _llm  # type: ignore
except Exception:  # pragma: no cover
    _llm = None  # type: ignore

try:
    import memory as _memory  # type: ignore
except Exception:  # pragma: no cover
    _memory = None  # type: ignore

try:
    import compact as _compact  # type: ignore
except Exception:  # pragma: no cover
    _compact = None  # type: ignore

try:
    import format as _fmt  # type: ignore
except Exception:  # pragma: no cover
    _fmt = None  # type: ignore

try:
    import routing as _routing  # type: ignore
except Exception:  # pragma: no cover
    _routing = None  # type: ignore

try:
    import tools as _tools  # type: ignore
except Exception:  # pragma: no cover
    _tools = None  # type: ignore

try:
    from env import workspace as _env_ws  # type: ignore
    from env import bash as _env_bash  # type: ignore
except Exception:  # pragma: no cover
    _env_ws = None  # type: ignore
    _env_bash = None  # type: ignore

try:
    import tools_re as _tools_re  # type: ignore
except Exception:  # pragma: no cover
    _tools_re = None  # type: ignore

MAX_STEPS = int(str(os.getenv("AGENT_MAX_STEPS", "25")).strip() or 25)
MAX_SECONDS = int(str(os.getenv("AGENT_MAX_SECONDS", "480")).strip() or 480)


# ── schema building ──────────────────────────────────────────────────────────
def _fn_schema(name: str, desc: str, props: Dict[str, Any], required: List[str]) -> Dict[str, Any]:
    params: Dict[str, Any] = {"type": "object", "properties": props}
    if required:
        params["required"] = required
    return {"type": "function",
            "function": {"name": name, "description": desc[:900], "parameters": params}}


def env_schemas() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for name in ("file_list", "tree", "file_read", "file_write", "file_delete", "search"):
        props = {}
        if _env_ws is not None:
            for k, v in (_env_ws.ENV_SCHEMAS.get(name) or {}).items():
                props[k] = dict(v)
        out.append(_fn_schema(name, f"workspace tool {name}", props, []))
    out.append(_fn_schema("bash", "chạy lệnh shell trong allowlist (ls/cat/strings/python3…)",
                          {"cmd": {"type": "string"}}, ["cmd"]))
    out.append(_fn_schema("python_exec", "chạy code python trong workspace",
                          {"code": {"type": "string"}}, ["code"]))
    return out


def action_schemas() -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for name, props in (actions.ACTION_SCHEMAS if actions else {}).items():
        out.append(_fn_schema(name, f"agent action {name}",
                              {k: dict(v) for k, v in props.items()}, []))
    return out


def re_schemas() -> List[Dict[str, Any]]:
    if _tools_re is None:
        return []
    return [_tools_re.RE_SCHEMAS["re_analyze"], _tools_re.RE_SCHEMAS["re_patch"]]


def build_schemas_for(user_text: str) -> List[Dict[str, Any]]:
    ENV = env_schemas()
    ACT = action_schemas()
    RE = re_schemas()
    label = "other"
    with contextlib.suppress(Exception):
        label = _routing.classify(user_text or "")
    if label in ("rea", "crack", "macho", "elf", "plist"):
        return (ENV + ACT + RE)[:15]
    if label == "other" and len(user_text or "") < 50:
        return (ENV + ACT)[:15]
    # code / text / ocr: thêm 1 group skill theo nhãn (nếu có)
    names = []
    with contextlib.suppress(Exception):
        names = _routing.skills_for(label)[:4]
    extra = []
    if names and _tools is not None:
        with contextlib.suppress(Exception):
            extra = _tools.tool_schemas(names)
    return (ENV + ACT + RE + extra)[:15]


# ── arg parsing ──────────────────────────────────────────────────────────────
def _to_dict(arguments: Any) -> Dict[str, Any]:
    """tool_calls arguments (list[str] từ llm.parse_arguments) → dict."""
    if isinstance(arguments, dict):
        return dict(arguments)
    out: Dict[str, Any] = {}
    if not isinstance(arguments, (list, tuple)):
        return out
    for item in arguments:
        s = str(item)
        if s.strip().startswith("{"):
            try:
                got = json.loads(s)
                if isinstance(got, dict):
                    out.update(got)
                    continue
            except Exception:  # noqa: BLE001
                pass
        if "=" in s:
            k, _, v = s.partition("=")
            k = k.strip()
            v = v.strip()
            if v.lower() in ("true", "false"):
                out[k] = v.lower() == "true"
            elif v.isdigit():
                out[k] = int(v)
            else:
                out[k] = v
        elif s:
            out.setdefault("path", s)
    return out


# ── tool execution ───────────────────────────────────────────────────────────
async def execute_tool(name: str, arguments: Any, ws: Path,
                       ctx: Dict[str, Any]) -> str:
    name = str(name or "")
    args = _to_dict(arguments)

    if name in ("file_list", "tree", "file_read", "file_write", "file_delete", "search"):
        if _env_ws is None:
            return "err: env/workspace không có"
        return await _env_ws.dispatch(name, args, ws)

    if name in ("bash", "python_exec"):
        if _env_bash is None:
            return "err: env/bash không có"
        return await _env_bash.dispatch(name, args, ws)

    if actions is not None and name in actions.ACTION_TOOLS:
        return await actions.dispatch(name, args, ctx)

    if _tools_re is not None and name in _tools_re.RE_TOOLS:
        return await _tools_re.dispatch(name, args, ws)

    if _tools is not None:
        try:
            argv = arguments if isinstance(arguments, (list, tuple)) else [
                str(v) for v in (args.get("args") or [])]
            if isinstance(arguments, (list, tuple)) and len(arguments) == 1 \
                    and str(arguments[0]).strip().startswith("{"):
                argv = [str(v) for v in (args.get("args") or [])]
            out = await asyncio.to_thread(_tools.execute, name, [str(x) for x in argv])
            return str(out)[:8000]
        except Exception as exc:  # noqa: BLE001
            return f"err: {exc}"

    return f"err: tool {name} không tồn tại"


# ── system prompt ────────────────────────────────────────────────────────────
def _system_prompt() -> str:
    p = Path(__file__).resolve().parent.parent / "prompts" / "prompt-custom.json"
    try:
        data = json.loads(p.read_text("utf-8"))
        text = str(data.get("text") or "").strip()
        if text:
            return text
    except Exception:  # noqa: BLE001
        pass
    try:
        import bot as _botmod  # type: ignore
        return str(_botmod.vip_system_prompt())
    except Exception:  # noqa: BLE001
        return "Bạn là agent có workspace. Gọi tool khi cần hành động."


def _assistant_msg(content: str, calls: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "role": "assistant",
        "content": content or "",
        "tool_calls": [{
            "id": c.get("id") or f"call_{i}",
            "type": "function",
            "function": {"name": c.get("name") or "",
                         "arguments": json.dumps({"args": c.get("arguments") or []},
                                                 ensure_ascii=False)},
        } for i, c in enumerate(calls)],
    }


# ── main loop ────────────────────────────────────────────────────────────────
async def run_agent(message: Any, bot: Any, chat_id: Any, user_text: str,
                    ws: Path) -> None:
    st = _memory.store() if _memory is not None else None
    if st is not None:
        with contextlib.suppress(Exception):
            await st.init()

    cur = asyncio.current_task()
    if task_registry is not None and cur is not None:
        task_registry.register(chat_id, cur)

    prog = None
    messages: List[Dict[str, Any]] = []
    final_text = ""
    steps = 0
    t0 = time.time()

    try:
        # ── BƯỚC 1: pending crack_choice? ────────────────────────────────────
        pending = None
        if _memory is not None:
            with contextlib.suppress(Exception):
                pending = await _memory.get_pending(chat_id)
        if pending and pending.get("action") == "crack_choice":
            choice = crack_flow.parse_crack_choice(user_text, pending.get("args") or {})
            if choice == "cancel":
                with contextlib.suppress(Exception):
                    await _memory.clear_pending(chat_id)
                await message.answer("Đã huỷ.")
                return
            if choice is None:
                await message.answer("Chọn số (1-7) hoặc mô tả đường muốn crack, hoặc 'huỷ'.")
                return
            with contextlib.suppress(Exception):
                await _memory.clear_pending(chat_id)
            user_text = (f"[USER CHỌN ĐƯỜNG CRACK: {choice.get('approach')}]\n"
                         f"target_method={choice.get('target_method', '')}\n"
                         f"target_url={choice.get('target_url', '')}\n" + str(user_text))

        sys_prompt = _system_prompt()
        hist: List[Dict[str, Any]] = []
        if st is not None:
            with contextlib.suppress(Exception):
                hist = await st.get(chat_id, 20)
        messages = ([{"role": "system", "content": sys_prompt}]
                    + [{"role": m.get("role"), "content": m.get("content")}
                       for m in hist if m.get("role") in ("user", "assistant")]
                    + [{"role": "user", "content": user_text}])

        if _compact is not None:
            try:
                messages, compacted = _compact.compact(messages, sys_prompt, "")
                if compacted:
                    with contextlib.suppress(Exception):
                        await bot.send_message(chat_id, "Đã tóm tắt lịch sử cũ để giữ ngữ cảnh.")
            except Exception:  # noqa: BLE001
                log.debug("compact lỗi", exc_info=True)

        ws = Path(ws)
        ws.mkdir(parents=True, exist_ok=True)
        ctx = {"chat_id": str(chat_id), "store": st, "bot": bot, "message": message,
               "ws": ws}

        while steps < MAX_STEPS and (time.time() - t0) < MAX_SECONDS:
            schemas = build_schemas_for(user_text)
            try:
                reply = await _llm.achat(messages, tools=schemas or None,
                                         tier="think", effort="high")
            except Exception as exc:  # noqa: BLE001
                final_text = f"LLM lỗi: {type(exc).__name__}: {exc}"
                break

            calls = reply.get("tool_calls") or []
            content = str(reply.get("content") or "").strip()

            if calls:
                if prog is None and _progress is not None:
                    prog = _progress.ProgressUI(chat_id, bot)
                messages.append(_assistant_msg(content, calls))
                for c in calls:
                    steps += 1
                    cname = str(c.get("name") or "")
                    if prog is not None:
                        with contextlib.suppress(Exception):
                            await prog.step_start(steps, cname)
                    out = await execute_tool(cname, c.get("arguments"), ws, ctx)
                    if out == "STOP":
                        if prog is not None:
                            await prog.finish("🚫 Đã dừng theo yêu cầu.")
                        return
                    if prog is not None:
                        with contextlib.suppress(Exception):
                            await prog.step_done(steps, cname,
                                                 ok=not str(out).startswith("err:"))
                    messages.append({"role": "tool", "tool_call_id": c.get("id") or "call_0",
                                     "content": str(out)[:6000]})
                continue

            if not content:
                final_text = "Agent không trả nội dung."
                break

            if content.startswith("[THOUGHT]") or content.startswith("💡"):
                if prog is not None:
                    with contextlib.suppress(Exception):
                        await prog.comment(content.lstrip("💡 ").replace("[THOUGHT]", ""))
                messages.append({"role": "assistant", "content": content})
                steps += 1
                continue

            final_text = content
            break

        if not final_text:
            final_text = "⚠️ Đã đạt giới hạn bước/thời gian."

        # lưu pending crack choice nếu câu trả lời là HỎI đường crack
        low = final_text.lower()
        if ("bạn muốn crack đường nào" in low or "crack đường nào" in low) \
                and _memory is not None and crack_flow is not None:
            try:
                report = crack_flow.find_latest_iparev_report(ws)
                await crack_flow.save_crack_choice_pending(chat_id, report, _memory)
            except Exception:  # noqa: BLE001
                log.debug("save pending crack_choice lỗi", exc_info=True)

        if prog is not None:
            await prog.finish(final_text)
        else:
            if _fmt is not None:
                with contextlib.suppress(Exception):
                    await bot.send_message(
                        chat_id, _fmt.md_to_html(final_text),
                        parse_mode="HTML", disable_web_page_preview=True)
                    final_text = None
            if final_text:
                await bot.send_message(chat_id, str(final_text)[:3900],
                                       disable_web_page_preview=True)

        # save history
        if st is not None:
            with contextlib.suppress(Exception):
                await st.append(chat_id, "user", user_text)
                await st.append(chat_id, "assistant", final_text or "",
                                pinned=bool(re.search(r"0x[0-9a-fA-F]{4,}", final_text or "")))

    except asyncio.CancelledError:
        if prog is not None:
            with contextlib.suppress(Exception):
                await prog.finish("🚫 Đã dừng agent theo yêu cầu.")
        else:
            with contextlib.suppress(Exception):
                await bot.send_message(chat_id, "🚫 Đã dừng agent theo yêu cầu.")
    except Exception as exc:  # noqa: BLE001
        log.warning("agent loop lỗi", exc_info=True)
        with contextlib.suppress(Exception):
            await bot.send_message(chat_id, f"❌ agent lỗi: {type(exc).__name__}")
    finally:
        if task_registry is not None:
            task_registry.unregister(chat_id)
