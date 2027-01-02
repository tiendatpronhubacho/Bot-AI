#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""[VIP-INTEGRATION] format.py — markdown→Telegram HTML, chia ≤3900, cắt grapheme.

Hợp đồng công khai:
    md_to_html(s) -> str
    split_message(text, limit=3900) -> list[str]
    truncate_grapheme(s, n) -> str
"""

from __future__ import annotations

import re
import unicodedata
from typing import List

# ── grapheme ─────────────────────────────────────────────────────────────────
_COMBINING = {"Mn", "Mc", "Me"}
_VARIATION = {"\ufe0e", "\ufe0f"}
_ZWJ = "\u200d"


def _is_regional(ch: str) -> bool:
    return "\U0001F1E6" <= ch <= "\U0001F1FF"


def _graphemes(s: str) -> List[str]:
    """Tách chuỗi thành cụm grapheme (không phụ thuộc lib ngoài)."""
    out: List[str] = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        cluster = ch
        i += 1
        # regional indicator pair (cờ)
        if _is_regional(ch) and i < n and _is_regional(s[i]):
            cluster += s[i]
            i += 1
        while i < n:
            nxt = s[i]
            if unicodedata.category(nxt) in _COMBINING or nxt in _VARIATION:
                cluster += nxt
                i += 1
                continue
            if nxt == _ZWJ:
                cluster += nxt
                i += 1
                if i < n:
                    cluster += s[i]
                    i += 1
                continue
            if "\U0001F3FB" <= nxt <= "\U0001F3FF":   # skin tone modifier
                cluster += nxt
                i += 1
                continue
            break
        out.append(cluster)
    return out


def truncate_grapheme(s: str, n: int) -> str:
    """Cắt còn tối đa n grapheme, không tách combining mark / emoji."""
    if n <= 0:
        return ""
    clusters = _graphemes(s or "")
    if len(clusters) <= n:
        return s or ""
    return "".join(clusters[:n])


def grapheme_len(s: str) -> int:
    return len(_graphemes(s or ""))


# ── markdown → Telegram HTML ─────────────────────────────────────────────────
_FENCE = re.compile(r"```([A-Za-z0-9_+\-.#]*)[ \t]*\n?(.*?)(?:```|\Z)", re.DOTALL)
_INLINE = re.compile(r"`([^`\n]+)`")


def _esc(s: str) -> str:
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def md_to_html(s: str) -> str:
    """Escape <,>,& ; giữ ```...``` → <pre>, `code` inline → <code>.

    Không cố parse bold/italic để tránh làm vỡ HTML của Telegram; an toàn trước.
    """
    text = s or ""
    out: List[str] = []
    pos = 0
    for m in _FENCE.finditer(text):
        if m.start() > pos:
            out.append(_inline_to_html(text[pos:m.start()]))
        lang = (m.group(1) or "").strip()
        body = m.group(2) or ""
        if body.endswith("\n"):
            body = body[:-1]
        cls = f' class="language-{_esc(lang)}"' if lang else ""
        out.append(f"<pre><code{cls}>{_esc(body)}</code></pre>")
        pos = m.end()
    if pos < len(text):
        out.append(_inline_to_html(text[pos:]))
    return "".join(out)


def _inline_to_html(chunk: str) -> str:
    parts: List[str] = []
    pos = 0
    for m in _INLINE.finditer(chunk):
        if m.start() > pos:
            parts.append(_esc(chunk[pos:m.start()]))
        parts.append(f"<code>{_esc(m.group(1))}</code>")
        pos = m.end()
    if pos < len(chunk):
        parts.append(_esc(chunk[pos:]))
    return "".join(parts)


# ── chia tin ─────────────────────────────────────────────────────────────────
_OPEN_FENCE = re.compile(r"^```[A-Za-z0-9_+\-.#]*\s*$")
_FENCE_LINE = "```"


def split_message(text: str, limit: int = 3900) -> List[str]:
    """Chia text theo grapheme, đóng/mở lại code block nếu cắt giữa block.

    Tin thứ 2 trở đi bắt đầu bằng "(tiếp)…".
    """
    text = text or ""
    if limit <= 0:
        raise ValueError("limit phải > 0")
    if not text.strip():
        return [""]
    if grapheme_len(text) <= limit:
        return [text]

    chunks: List[str] = []
    remaining = text
    continuation = False
    guard = 0
    while remaining and guard < 200:
        guard += 1
        prefix = "(tiếp)…\n" if continuation else ""
        budget = limit - grapheme_len(prefix)
        piece = _take_prefix(remaining, budget)
        remaining = remaining[len(piece):]

        # nếu cắt giữa code block thì đóng lại & mở lại ở phần sau
        fences = len(re.findall(r"^```", piece, flags=re.M))
        open_block = fences % 2 == 1
        if open_block and remaining:
            piece += "\n```"
            remaining = "```\n" + remaining.lstrip("\n")

        chunks.append((prefix + piece).strip("\n"))
        continuation = True

    if remaining:
        chunks[-1] += "\n[…]"
    return chunks


def _take_prefix(text: str, budget: int) -> str:
    """Lấy phần đầu dài tối đa `budget` grapheme, ưu tiên cắt ở xuống dòng."""
    if budget <= 0:
        return truncate_grapheme(text, 1)
    clusters = _graphemes(text)
    if len(clusters) <= budget:
        return text
    head = "".join(clusters[:budget])
    nl = head.rfind("\n")
    if nl >= budget * 0.5:            # cắt ở xuống dòng nếu không mất quá nửa
        return head[:nl + 1]
    sp = head.rfind(" ")
    if sp >= budget * 0.75:
        return head[:sp + 1]
    return head


__all__ = ["grapheme_len", "md_to_html", "split_message", "truncate_grapheme"]
