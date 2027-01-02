# -*- coding: utf-8 -*-
"""[AGENT-MODE] tools_re — RE tools viết mới (re_analyze / re_patch) + helper.

Không route qua bất kỳ handler crack cũ nào.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

from .re_analyze import re_analyze
from .re_patch import re_patch

RE_SCHEMAS = {
    "re_analyze": {
        "type": "function",
        "function": {
            "name": "re_analyze",
            "description": (
                "Phân tích IPA/APK/binary: trích class ObjC, endpoint, chuỗi license, "
                "symbol nghi vấn, crypto, kiểu kiểm key, sinh kế hoạch crack. "
                "Dùng MỘT LẦN cho mỗi file."),
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "depth": {"type": "string", "enum": ["quick", "full"], "default": "full"},
                },
                "required": ["path"],
            },
        },
    },
    "re_patch": {
        "type": "function",
        "function": {
            "name": "re_patch",
            "description": ("Thực hiện patch crack theo đường user đã chọn. Chỉ gọi "
                            "SAU khi user xác nhận."),
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "approach": {"type": "string",
                                 "enum": ["on_device_patch", "frida_hook", "bypass_remote",
                                          "fake_receipt", "jwt_none", "keychain_mock",
                                          "udid_spoof"]},
                    "target_method": {"type": "string"},
                    "target_url": {"type": "string"},
                },
                "required": ["path", "approach"],
            },
        },
    },
}

RE_TOOLS = set(RE_SCHEMAS)

RE_FUNCS = {
    "re_analyze": re_analyze,
    "re_patch": re_patch,
}


async def dispatch(name: str, args: Dict[str, Any], cwd: Path) -> str:
    fn = RE_FUNCS.get(str(name))
    if fn is None:
        return f"err: tool {name} không tồn tại"
    return await fn(args or {}, Path(cwd))
