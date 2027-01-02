#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""[VIP-INTEGRATION] compact.py — nén history khi > 80% context window, giữ mạch.

Hợp đồng công khai:
    tokens_estimate(messages) -> int
    CAPACITY -> dict model -> token window
    compact(messages, system_prompt, model) -> (messages, compacted: bool)

Quy tắc nén (theo yêu cầu tích hợp):
- tokens < 80% capacity → trả nguyên, False.
- Ngược lại: gộp 4–10 lượt cũ (trừ 2–4 lượt gần nhất và tin pinned) thành 1 tin
  system tóm tắt: Goal / Quyết định / Dữ kiện kỹ thuật (offset, hàm, file, lệnh) /
  Việc còn lại.
- Không cắt giữa cặp assistant(tool_calls) + tool(result) — bỏ cả cặp.
- Chèn lại system_prompt GỐC ở đầu danh sách sau khi nén.
- Chèn tin system ngắn "[context compacted; system rules kept]" sau system_prompt.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

CAPACITY: Dict[str, int] = {
    "deepseek-reasoner": 64000,
    "deepseek-chat": 64000,
    "gemini-2.5-pro": 1000000,
    "gemini-2.5-flash": 1000000,
    "llama-3.3-70b-versatile": 128000,
    "gpt-4o-mini": 128000,
    "claude-sonnet-4": 200000,
    "_default": 64000,
}

THRESHOLD = 0.80
KEEP_RECENT = 4           # giữ 2–4 lượt gần nhất
MERGE_MIN = 4             # gộp tối thiểu 4 tin
MERGE_MAX = 10            # gộp tối đa 10 tin / lần nén

_RX_OFFSET = re.compile(r"0x[0-9a-fA-F]{3,}")
_RX_FILE = re.compile(r"[\w./-]+\.(?:py|js|ts|md|json|plist|dylib|ipa|apk|h|c|cpp|swift|m|mm|elf|bin|txt|yml|yaml|sh)")
_RX_CMD = re.compile(r"(?:^|\s)((?:python3?|pip|npm|npx|git|bash|sh|otool|lipo|nm|strings|codesign|ldid|frida|grep|curl|ssh|scp)\s+[^\n]{2,80})")
_RX_DECISION = re.compile(r"(?i)\b(chọn|quyết định|dùng|dùng luôn|chốt|thay vì|instead|decision|choose|use )\b.{3,80}")


def tokens_estimate(messages: List[Dict[str, Any]]) -> int:
    """~4 ký tự / token (bỏ reasoning_content vì không gửi lại cho model)."""
    total = 0
    for m in messages or []:
        if not isinstance(m, dict):
            continue
        content = m.get("content")
        if isinstance(content, (list, tuple)):
            content = "".join(str(x) for x in content)
        total += len(str(content or ""))
    return total // 4


def capacity_for(model: str) -> int:
    name = (model or "").strip()
    if name in CAPACITY:
        return CAPACITY[name]
    low = name.lower()
    for key, val in CAPACITY.items():
        if key != "_default" and key.lower() in low:
            return val
    return CAPACITY["_default"]


def _is_pinned(m: Dict[str, Any]) -> bool:
    return bool(m.get("pinned"))


def _has_tool_call(m: Dict[str, Any]) -> bool:
    return bool(m.get("tool_calls"))


def _piece(m: Dict[str, Any]) -> str:
    role = str(m.get("role") or "?")
    content = m.get("content")
    if isinstance(content, (list, tuple)):
        content = " ".join(str(x) for x in content)
    text = str(content or "").strip()
    if m.get("tool_calls"):
        try:
            calls = json.dumps(m["tool_calls"], ensure_ascii=False)[:400]
        except Exception:  # noqa: BLE001
            calls = str(m["tool_calls"])[:400]
        text = (text + " " + calls).strip()
    return f"[{role}] {text}"


def _extract_tech(pieces: List[str], cap: int = 12) -> List[str]:
    seen: List[str] = []
    for p in pieces:
        for rx in (_RX_OFFSET, _RX_FILE, _RX_CMD):
            for hit in rx.findall(p):
                hit = hit.strip()
                if hit and hit not in seen:
                    seen.append(hit)
                if len(seen) >= cap:
                    return seen
    return seen


def _extract_decisions(pieces: List[str], cap: int = 5) -> List[str]:
    out: List[str] = []
    for p in pieces:
        for hit in _RX_DECISION.findall(p):
            hit = " ".join(str(hit).split())[:140]
            if hit and hit not in out:
                out.append(hit)
            if len(out) >= cap:
                return out
    return out


def summarize_block(removed: List[Dict[str, Any]], goal_hint: str = "") -> str:
    """Tóm tắt deterministic (không gọi LLM) khối tin bị gộp."""
    pieces = [_piece(m) for m in removed]
    user_pieces = [p for p in pieces if p.startswith("[user]")]
    goal = goal_hint.strip()
    if not goal and user_pieces:
        goal = user_pieces[0][len("[user]"):].strip()[:400]

    decisions = _extract_decisions(pieces)
    tech = _extract_tech(pieces)
    remaining = user_pieces[-1][len("[user]"):].strip()[:300] if user_pieces else ""

    lines = ["[TÓM TẮT NGỮ CẢNH CŨ — do compact.py nén]"]
    lines.append(f"Goal: {goal or '(không rõ)'}")
    lines.append("Quyết định: " + ("; ".join(decisions) if decisions else "(không có)"))
    lines.append("Dữ kiện kỹ thuật: " + (", ".join(tech) if tech else "(không có)"))
    lines.append(f"Việc còn lại: {remaining or '(tiếp tục theo yêu cầu mới nhất)'}")
    lines.append(f"Đã gộp {len(removed)} tin cũ để giải phóng ngữ cảnh.")
    return "\n".join(lines)


def _drop_tool_pairs(chunk: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Bỏ trọn cặp assistant(tool_calls) + tool(result) — không để sót nửa cặp."""
    out: List[Dict[str, Any]] = []
    i = 0
    n = len(chunk)
    while i < n:
        m = chunk[i]
        if _has_tool_call(m):
            # bỏ assistant + mọi tool message liền sau
            i += 1
            while i < n and str(chunk[i].get("role")) == "tool":
                i += 1
            continue
        if str(m.get("role")) == "tool":
            # tool mồ côi (assistant của nó đã bị cắt) → bỏ
            i += 1
            continue
        out.append(m)
        i += 1
    return out


def _reensure_system(messages: List[Dict[str, Any]], system_prompt: str,
                     compacted: bool) -> List[Dict[str, Any]]:
    """Chèn lại system_prompt GỐC ở đầu; nếu vừa nén thì thêm dòng báo nén."""
    body = list(messages)
    head: List[Dict[str, Any]] = []
    if system_prompt:
        head.append({"role": "system", "content": system_prompt})
    if compacted:
        head.append({"role": "system", "content": "[context compacted; system rules kept]"})
    return head + body


def compact(messages: List[Dict[str, Any]], system_prompt: str, model: str,
            force: bool = False) -> Tuple[List[Dict[str, Any]], bool]:
    """Nén messages nếu vượt 80% context window. Trả (messages_mới, đã_nén?).

    force=True: nén ngay cả khi chưa tới ngưỡng (dùng cho lệnh /compact).
    """
    msgs = [dict(m) for m in (messages or [])]
    cap = capacity_for(model)
    tokens = tokens_estimate(msgs)
    if not force and tokens < int(cap * THRESHOLD):
        return msgs, False

    # tách system + phần hội thoại
    holder = list(msgs)
    while holder and str(holder[0].get("role")) == "system":
        holder.pop(0)

    pinned = [m for m in holder if _is_pinned(m)]
    rest = [m for m in holder if not _is_pinned(m)]

    # giữ KEEP_RECENT tin gần nhất, nhưng không cắt giữa cặp tool_calls/tool
    keep_n = min(KEEP_RECENT, len(rest))
    cut = len(rest) - keep_n
    while cut > 0 and str(rest[cut].get("role")) == "tool":
        cut -= 1            # lùi thêm để không mất assistant(tool_calls) đi kèm

    old = rest[:cut]
    recent = rest[cut:]

    # gộp từ 4 tới 10 tin cũ nhất mỗi lần; nếu còn nhiều thì gộp nhiều đợt
    summaries: List[str] = []
    goal_hint = ""
    while len(old) >= MERGE_MIN:
        take = min(MERGE_MAX, len(old))
        chunk, old = old[:take], old[take:]
        chunk = _drop_tool_pairs(chunk)
        if not chunk:
            continue
        summaries.append(summarize_block(chunk, goal_hint))
        if not goal_hint:
            for m in chunk:
                if str(m.get("role")) == "user" and (m.get("content") or "").strip():
                    goal_hint = str(m["content"]).strip()[:400]
                    break

    leftover = _drop_tool_pairs(old) if old else []

    if not summaries:
        return msgs, False

    new_body: List[Dict[str, Any]] = []
    if summaries:
        new_body.append({"role": "system", "content": "\n\n".join(summaries)})
    new_body.extend(leftover)
    new_body.extend(pinned)
    new_body.extend(recent)

    out_msgs = _reensure_system(new_body, system_prompt, compacted=True)
    return out_msgs, True


__all__ = ["CAPACITY", "THRESHOLD", "capacity_for", "compact", "summarize_block", "tokens_estimate"]
