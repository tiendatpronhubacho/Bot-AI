#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""[VIP-INTEGRATION] routing.py — phân loại task bằng từ khoá (KHÔNG gọi LLM).

Hợp đồng công khai:
    classify(text) -> "rea" | "crack" | "plist" | "macho" | "elf" | "code" |
                      "text" | "ocr" | "other"
    skills_for(label) -> list tên skill ∈ TOOLS, thứ tự ưu tiên
"""

from __future__ import annotations

import re
from typing import Dict, Iterable, List, Optional, Sequence

LABELS = ("rea", "crack", "plist", "macho", "elf", "code", "text", "ocr", "other")

# Từ khoá lớp đơn giản (đúng danh sách yêu cầu)
KEYWORDS: Dict[str, Sequence[str]] = {
    "crack": (
        "crack", "license", "licence", "keygen", "bypass", "patch", "patcher",
        "hook", "frida", "il2cpp", "objc", "dylib", "inject", "unlock", "premium",
        "paywall", "subscription", "gate", "kiểm tra bản quyền", "bản quyền",
        "vượt", "mở khóa", "kích hoạt",
    ),
    "rea": (
        "reverse", "dịch ngược", "dich nguoc", "decompile", "disasm", "ghidra",
        "ida", "hopper", "objdump", "otool", "chức năng", "hàm", "class-dump",
        "phân tích app", "phan tich app", "phân tích ipa", "ipa", "apk", "binary",
        "macho", "mach-o", "mã máy", "assembly",
    ),
    "plist": ("plist", "info.plist", "entitlements", "mobileprovision", "provision"),
    "macho": ("macho", "mach-o", "mach_o", "load command", "lc_load_dylib", "fat binary"),
    "elf": ("elf", "so file", "shared object", "linux binary"),
    "code": ("code", "code.", "python", "javascript", "c++", "script", "hàm", "function", "viết", "sửa code", "bug", "compile", "build"),
    "ocr": ("ocr", "chữ trong ảnh", "đọc ảnh", "text trong ảnh", "screenshot", "ảnh chụp"),
    "text": ("text", "dịch", "tóm tắt", "viết", "văn bản", "email", "bảng", "dàn ý"),
}

# Thứ tự ưu tiên tool/skill cho từng nhãn (lọc theo TOOLS đang có)
PRIORITY: Dict[str, Sequence[str]] = {
    "rea": ("iparev", "ipa_info", "macho", "strings", "plist", "hex", "security-audit", "rea"),
    "crack": ("iparev", "keyhunt", "strings", "macho", "plist", "hex", "crack"),
    "plist": ("plist", "hex", "base64", "text"),
    "macho": ("macho", "strings", "hex"),
    "elf": ("elf", "strings", "hex"),
    "code": ("text", "regex", "base64", "hex"),
    "text": ("text", "regex", "base64"),
    "ocr": ("ocr", "text"),
    "other": (),
}

_RX_LABEL: Dict[str, re.Pattern] = {
    "crack": re.compile(
        r"(crack|license|licence|keygen|bypass|patcher|patch key|frida|il2cpp|objc|"
        r"hook|dylib|inject|premium|paywall|subscription|\bgate\b|bản quyền|ban quyen|"
        r"mở khóa|mo khoa|kích hoạt|kich hoat|vượt|vuot)", re.I),
    "rea": re.compile(
        r"(reverse|dịch ngược|dich nguoc|decompile|disasm|ghidra|\bida\b|hopper|objdump|"
        r"otool|class-dump|macho|mach-o|ipa|apk|binary|ý nghĩa hàm|phan tich|phân tích)", re.I),
    "plist": re.compile(r"(plist|entitlements|mobileprovision)", re.I),
    "macho": re.compile(r"(mach-o|macho|load command|lc_load|fat binary|spawn|slide)", re.I),
    "elf": re.compile(r"(\belf\b|shared object|\.so\b)", re.I),
    "ocr": re.compile(r"(\bocr\b|chữ trong ảnh|chu trong anh|đọc ảnh|doc anh|screenshot)", re.I),
    "code": re.compile(
        r"(code|python|javascript|c\+\+|javscript|script|compile|build|bug|traceback|"
        r"hàm|function|class |api)", re.I),
}


def classify(text: str) -> str:
    """Phân loại câu người dùng. Không gọi LLM. Luôn trả 1 nhãn hợp lệ."""
    t = (text or "").strip()
    if not t:
        return "other"

    # ưu tiên: crack → rea → plist → macho → elf → ocr → code → text
    for label in ("crack", "plist", "macho", "elf", "ocr", "rea", "code"):
        rx = _RX_LABEL.get(label)
        if rx is not None and rx.search(t):
            # "ipa" một mình vẫn là rea; crack thắng vì đứng trước
            return label

    low = t.lower()
    for label, words in KEYWORDS.items():
        if label in ("crack", "rea", "plist", "macho", "elf", "ocr", "code"):
            continue
        for w in words:
            if w and w in low:
                return label
    return "text" if len(t) <= 400 else "other"


def _tool_names(available: Optional[Iterable[str]] = None) -> List[str]:
    if available is not None:
        return list(available)
    try:
        import tools  # lazy: tránh import vòng
        return list(tools.tool_names())
    except Exception:  # noqa: BLE001
        return []


def skills_for(label: str, available: Optional[Iterable[str]] = None) -> List[str]:
    """Danh sách tên skill (∈ TOOLS) theo thứ tự ưu tiên cho nhãn này."""
    names = _tool_names(available)
    if label not in LABELS:
        label = "other"
    ordered: List[str] = []
    for name in PRIORITY.get(label, ()):
        for real in names:
            if real == name or real.endswith("/" + name) or real.startswith(name):
                if real not in ordered:
                    ordered.append(real)
    # bổ sung tool có tên chứa từ khoá của nhãn (nếu còn)
    for kw in KEYWORDS.get(label, ()):
        if len(kw) < 4:
            continue
        for real in names:
            if kw in real.lower() and real not in ordered:
                ordered.append(real)
    return ordered


def tier_for(label: str, text: str = "") -> str:
    """think cho rea/crack/code/macho/elf/plist hoặc câu dài >300 ký tự."""
    if label in ("rea", "crack", "code", "macho", "elf", "plist"):
        return "think"
    if len(text or "") > 300:
        return "think"
    return "fast"


__all__ = ["KEYWORDS", "LABELS", "PRIORITY", "classify", "skills_for", "tier_for"]
