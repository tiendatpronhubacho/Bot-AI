# -*- coding: utf-8 -*-
"""[AGENT-MODE] tools_re/full_scan.py — phân tích sâu (lief/capstone) cho re_analyze depth=full."""

from __future__ import annotations

import asyncio
import json
import re
from pathlib import Path
from typing import Any, Dict, List

from ._macho import MachOImage
from .objc_classes import find_app_binary
from .strings_scan import scan

AUTH_HINTS = ("auth", "license", "licence", "key", "login", "unlock", "activate",
              "verify", "gate", "challenge", "token", "receipt", "udid", "devicecheck",
              "attest", "signature", "sign", "iap", "purchase", "subscription")


def _score(name: str) -> int:
    n = (name or "").lower()
    return sum(1 for h in AUTH_HINTS if h in n)


async def objc_classes_full(path: Any, cwd: Path) -> Dict[str, Any]:
    """Trả class + method (kèm địa chỉ IMP) — dùng để chọn target patch/hook."""
    p = find_app_binary(Path(path), Path(cwd))
    if p is None:
        return {"ok": False, "error": "không tìm thấy binary trong IPA"}
    try:
        img = MachOImage(str(p))
        cs = await asyncio.to_thread(img.classes)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}
    out = []
    for c in cs:
        out.append({
            "class": c.get("name"),
            "addr": hex(c.get("addr") or 0),
            "methods": [{"name": m.get("name"), "types": m.get("types"),
                         "imp": hex(m.get("imp") or 0)}
                        for m in (c.get("methods") or [])],
        })
    return {"ok": True, "binary": str(p), "count": len(out), "classes": out}


async def strings_scan_full(path: Any, cwd: Path) -> Dict[str, Any]:
    p = find_app_binary(Path(path), Path(cwd)) or Path(path)
    try:
        strs = await asyncio.to_thread(scan, str(p), 5, 20000)
    except Exception:  # noqa: BLE001
        strs = []
    rx_url = re.compile(r"https?://[^\s\"'<>\\)]{4,300}")
    rx_b64 = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")
    urls, b64, kw = [], [], []
    for s in strs:
        for u in rx_url.findall(s):
            if u not in urls:
                urls.append(u)
        if rx_b64.fullmatch(s) and s not in b64:
            b64.append(s[:200])
        low = s.lower()
        if any(h in low for h in AUTH_HINTS) and len(kw) < 300:
            kw.append(s[:200])
    return {"ok": True, "total": len(strs), "urls": urls[:100],
            "base64": b64[:100], "auth_keywords": kw[:200]}


async def extract_endpoints_full(rep: Dict[str, Any], cwd: Path) -> Dict[str, Any]:
    urls: List[str] = []
    for key in ("endpoints",):
        v = rep.get(key)
        if isinstance(v, list):
            urls.extend(str(x) for x in v)
        elif isinstance(v, dict):
            urls.extend(str(x) for x in (v.get("urls") or []))
    return {"urls": sorted(set(urls))[:100]}


async def detect_crypto_full(rep: Dict[str, Any], cwd: Path) -> Dict[str, Any]:
    words = ["AES", "AESGCM", "AES_CBC", "CommonCrypto", "CCCrypt", "SHA256", "SHA1",
             "MD5", "HMAC", "CCHmac", "SecKeyVerifySignature", "SecKeyCreateSignature",
             "SecItemCopyMatching", "SecItemAdd", "SecKeyRawVerify", "Curve25519",
             "RSA", "ECDSA", "ChaCha20", "base64", "NSUserDefaults"]
    found = sorted({w for w in words if w in str(rep.get("crypto") or "")})
    return {"present": found, "note": "binary obfuscated → chỉ dựa vào import/string"}


async def detect_protections_full(rep: Dict[str, Any], cwd: Path) -> Dict[str, Any]:
    prot = rep.get("protections") or {}
    out = dict(prot) if isinstance(prot, dict) else {}
    out["obfuscated_strings"] = True if not (rep.get("endpoints")) else False
    out["symbols_stripped"] = not bool(rep.get("symbol_candidates"))
    return out


async def classify_key_type_full(rep: Dict[str, Any], cwd: Path) -> Dict[str, Any]:
    """Phân loại kiểu kiểm key → dùng cho build_crack_options()."""
    objc = str(rep.get("objc") or "")
    classes = json.dumps(rep.get("objc_extended") or rep.get("objc") or {},
                         ensure_ascii=False)
    low = (classes + " " + objc).lower()
    has_auth_gate = "authgate" in low or "licenseview" in low or "unlock" in low
    api_base = ""
    auth_json = Path(cwd) / "_extracted_ipa" / "Payload"
    for cand in auth_json.glob("*.app/AuthRelease.json") if auth_json.exists() else []:
        try:
            data = json.loads(cand.read_text("utf-8"))
            api_base = data.get("api_base") or ""
        except Exception:  # noqa: BLE001
            pass
    if api_base or has_auth_gate:
        return {"key_type": "remote-signature", "api_base": api_base,
                "auth_gate": has_auth_gate,
                "reason": "server license (api_base/AuthGateViewController)"}
    skt = str(rep.get("server_key_type") or "on-device")
    return {"key_type": skt, "api_base": api_base, "auth_gate": has_auth_gate,
            "reason": "iparev classify"}


async def rank_candidates_full(rep: Dict[str, Any], cwd: Path) -> Dict[str, Any]:
    ext = rep.get("objc_extended") or {}
    classes = ext.get("classes") if isinstance(ext, dict) else None
    if not classes:
        classes = (rep.get("objc") or {}).get("classes") or []
    cands = []
    for c in classes:
        if isinstance(c, dict):
            cname = c.get("class") or c.get("name") or ""
            for m in c.get("methods") or []:
                mn = m.get("name") if isinstance(m, dict) else str(m)
                s = _score(cname) * 2 + _score(mn)
                if s > 0:
                    cands.append({"method": f"-[{cname} {mn}]", "score": s,
                                  "imp": (m or {}).get("imp", "") if isinstance(m, dict) else ""})
        else:
            s = _score(str(c)) * 2
            if s > 0:
                cands.append({"class": str(c), "score": s})
    cands.sort(key=lambda x: -x.get("score", 0))
    return {"methods": cands[:200]}


async def disasm_candidates(rep: Dict[str, Any], path: Any, cwd: Path) -> List[str]:
    try:
        import capstone  # type: ignore
    except Exception:  # noqa: BLE001
        return ["thiếu capstone"]
    p = find_app_binary(Path(path), Path(cwd))
    if p is None:
        return []
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    data = p.read_bytes()
    out: List[str] = []
    for c in (rep.get("candidates") or {}).get("methods", [])[:5]:
        imp = str(c.get("imp") or "")
        if not imp.startswith("0x"):
            continue
        addr = int(imp, 16)
        off = addr - 0x100000000
        if off <= 0 or off >= len(data):
            continue
        out.append(f"--- {c.get('method')} @ {imp}")
        n = 0
        for i in md.disasm(data[off:off + 64 * 4], addr):
            out.append(f"  {i.address:x}: {i.mnemonic}\t{i.op_str}")
            n += 1
            if n >= 24:
                break
    return out[:200]
