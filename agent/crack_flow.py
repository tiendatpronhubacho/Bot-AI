# -*- coding: utf-8 -*-
"""[AGENT-MODE] agent/crack_flow.py — pending 'crack_choice' (7 đường crack)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

DEFAULT_TTL = 600


def find_latest_iparev_report(ws: Path) -> Dict[str, Any]:
    """Tìm file iparev_*.json mới nhất trong workspace."""
    try:
        files = sorted(Path(ws).glob("iparev_*.json"), key=lambda p: p.stat().st_mtime,
                       reverse=True)
        for f in files:
            try:
                rep = json.loads(f.read_text("utf-8"))
                if isinstance(rep, dict):
                    return rep
            except Exception:  # noqa: BLE001
                continue
    except Exception:  # noqa: BLE001
        pass
    return {}


def build_crack_options(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    kt = str(report.get("server_key_type") or "on-device")
    opts: List[Dict[str, Any]] = []

    if kt in ("on-device-rsa", "HMAC", "keychain-license", "license-key"):
        opts.append({"id": "1", "approach": "on_device_patch",
                     "label": "Patch on-device (mov w0,#1; ret)", "recommended": True})
        opts.append({"id": "2", "approach": "frida_hook",
                     "label": "Hook Frida (Interceptor.attach)"})
    if kt == "remote-signature":
        opts.append({"id": "3", "approach": "bypass_remote",
                     "label": "Bypass remote (hook NSURLSession)", "recommended": True})
        opts.append({"id": "1", "approach": "on_device_patch",
                     "label": "Patch local verify"})
    if kt == "JWT":
        opts.append({"id": "4", "approach": "jwt_none",
                     "label": "Forge JWT (alg=none)", "recommended": True})
    if kt == "app-store-receipt":
        opts.append({"id": "4", "approach": "fake_receipt",
                     "label": "Fake App Store receipt", "recommended": True})
    if kt == "UDID-bound":
        opts.append({"id": "1", "approach": "on_device_patch",
                     "label": "Patch getUDID trả giá trị giả"})
        opts.append({"id": "6", "approach": "udid_spoof",
                     "label": "Spoof UDID"})

    if not opts:
        opts.append({"id": "1", "approach": "on_device_patch",
                     "label": "Patch on-device (mov w0,#1; ret)"})
        opts.append({"id": "2", "approach": "frida_hook",
                     "label": "Hook Frida (Interceptor.attach)"})

    opts.append({"id": "7", "approach": "cancel",
                 "label": "Chỉ xem báo cáo, không crack"})
    return opts


async def save_crack_choice_pending(chat_id: Any, report: Dict[str, Any],
                                    memory: Any) -> bool:
    """Lưu pending action='crack_choice' vào SQLite (TTL 600s)."""
    if not report:
        return False
    options = build_crack_options(report)
    args = {
        "path": report.get("file") or (report.get("bundle") or {}).get("exe", ""),
        "report_path": f"iparev_{Path(str(report.get('file') or 'unknown')).stem}.json",
        "options": options,
    }
    ttl = int(str(os.getenv("CRACK_CHOICE_TTL", str(DEFAULT_TTL))).strip() or DEFAULT_TTL)
    await memory.set_pending(chat_id, "crack_choice", args, ttl=ttl)
    return True


def parse_crack_choice(text: str, args: Dict[str, Any]) -> Any:
    """Trả option dict, hoặc 'cancel', hoặc None."""
    t = (text or "").strip().lower()
    if t in ("huỷ", "huy", "cancel", "thôi", "thoi", "dừng", "dung", "7"):
        return "cancel"
    for o in (args or {}).get("options", []):
        if t == str(o.get("id", "")).lower():
            return o
    for o in (args or {}).get("options", []):
        if str(o.get("approach", "")) and str(o.get("approach", "")) in t:
            return o
    kw_map = {
        "patch": "on_device_patch", "on-device": "on_device_patch",
        "frida": "frida_hook", "hook": "frida_hook",
        "remote": "bypass_remote", "bypass": "bypass_remote",
        "jwt": "jwt_none", "receipt": "fake_receipt",
        "keychain": "keychain_mock", "udid": "udid_spoof",
    }
    for kw, ap in kw_map.items():
        if kw in t:
            for o in (args or {}).get("options", []):
                if o.get("approach") == ap:
                    return o
    return None
