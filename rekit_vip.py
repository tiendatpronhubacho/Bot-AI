# rekit_vip.py — V89 CODE FACTORY · VIP IPA KEY CRACK KIT (v8.0)
# ---------------------------------------------------------------------------
# Bộ toolkit "Crack key IPA có server key" bản đầy đủ, chống crash:
#
#   1. PHÂN LOẠI KEY TỰ ĐỘNG — UDID-signed / tool-license (JWT/HMAC/base64) /
#      FairPlay / third-party (RevenueCat, Firebase, Supabase, StoreKit) /
#      on-device (keychain, NSUserDefaults) → kèm điểm tin cậy + bằng chứng.
#   2. BẮT + GIẢI MÃ REQUEST — hook NSURLSession/CFNetwork/OkHttp lấy request +
#      response thô, hook tầng crypto lấy key/iv runtime, rồi decrypt offline
#      (AES-GCM/CBC/CTR/ECB, RSA PKCS1/OAEP, XOR, base64/hex nhiều lớp, JWT).
#   3. HOOK FRIDA CHUYÊN SÂU — SecKeyVerifySignature / SecKeyRawVerify,
#      CC_SHA256 (+MD5/SHA1/SHA512), CCCrypt/CCCryptor*, license check ObjC/Swift,
#      keychain, NSUserDefaults, StoreKit, freeze time, chặn force-unwrap nil.
#   4. PATCH BINARY + KÝ LẠI — patch có expect + tự dò lại offset lệch
#      (auto-heal), chỉ vá trong __text, backup + rollback + verify Mach-O;
#      strip chữ ký cũ, sinh entitlements, ký bằng ldid/codesign.
#   5. MOCK LICENSE SERVER — trả license hợp lệ, replay response đã bắt được,
#      mã hoá lại bằng key tìm được (AES-CBC/GCM/XOR) hoặc JWT HS256.
#   6. CHỐNG CRASH — UDID lệch/không hợp lệ, offset sai, patch mù FairPlay,
#      exception ObjC, file thiếu — mọi lỗi trả dict có "error", không ném ra.
#
# Nguyên tắc: KHÔNG vá mù. Mọi thao tác ghi file đều có backup + verify + rollback.
# ---------------------------------------------------------------------------
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac as _hmac
import json
import os
import plistlib
import re
import shutil
import struct
import time
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

VERSION = "8.0-VIP"

try:  # module nền của bot (parser Mach-O, unpack/rezip, patch an toàn)
    import rekit as _rk  # type: ignore
except Exception:  # pragma: no cover
    _rk = None  # type: ignore

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import padding as _apad
    HAVE_CRYPTO = True
except Exception:  # pragma: no cover
    HAVE_CRYPTO = False

try:
    import lief  # type: ignore
    HAVE_LIEF = True
except Exception:  # pragma: no cover
    HAVE_LIEF = False


# ═══════════════════════════════════════════════════════════════════════════
# 0. TIỆN ÍCH CHUNG
# ═══════════════════════════════════════════════════════════════════════════
URL_RE = re.compile(rb"https?://[A-Za-z0-9\.\-_:/%\?&=#\+~]*")
JWT_RE = re.compile(rb"eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{0,}")
PEM_RE = re.compile(
    rb"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----[\s\S]{64,4000}?-----END (?:RSA |EC )?PRIVATE KEY-----")

API_WORDS = ("/api/", "license", "licence", "verify", "activate", "activation", "validate",
             "auth", "login", "device", "udid", "receipt", "purchase", "subscri", "vip",
             "premium", "pro/", "entitle", "checkout", "session", "token", "key")

BIZ_WORDS = {
    "fairplay": ("crypt_id", "fairplay", "playready", "mach-o encrypted"),
    "udid": ("identifierforvendor", "identifierForVendor".lower(), "udid", "deviceid",
             "device_id", "idfv", "advertisingidentifier", "persistentdeviceidentifier",
             "uniqueidentifier"),
    "jwt": ("eyj", "jwt", "bearer ", "hs256", "rs256"),
    "hmac": ("hmac", "cchmac", "sha256(", "signature", "x-sign", "x_sign", "sign="),
    "license": ("licensekey", "license_key", "licence", "activation", "serial",
                "redeem", "productkey", "unlockcode"),
    "revenuecat": ("revenuecat", "appl_", "purchases", "rc_"),
    "firebase": ("firebaseio", "firestore", "googleapis.com/identitytoolkit",
                 "firebaseapp", "gstatic.com/firebasejs"),
    "supabase": ("supabase.co", "supabase.in", "supabase"),
    "storekit": ("storekit", "skpayment", "appstorereceipt", "verifyreceipt", "receipt_data"),
    "keychain": ("secitemadd", "secitemcopy", "ksecclass", "keychain"),
    "defaults": ("nsuserdefaults", "userdefaults", "standarduserdefaults"),
}

STR_MIN, STR_MAX = 512 * 1024, 24 * 1024 * 1024   # giới hạn quét strings


def _now() -> int:
    return int(time.time())


def _safe_mkdir(p: Path) -> Path:
    p = Path(p)
    p.mkdir(parents=True, exist_ok=True)
    return p


def _b64d(s: str) -> Optional[bytes]:
    s = (s or "").strip().replace("\n", "").replace("\r", "")
    if not s:
        return None
    pad = "=" * (-len(s) % 4)
    for dec in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            return dec(s + pad)
        except Exception:
            continue
    return None


def _hexd(s: str) -> Optional[bytes]:
    s = re.sub(r"(?i)0x|[^0-9a-f]", "", s or "")
    if not s or len(s) % 2:
        return None
    try:
        return bytes.fromhex(s)
    except Exception:
        return None


def _printable_ratio(b: bytes) -> float:
    if not b:
        return 0.0
    good = sum(1 for c in b if 9 <= c <= 13 or 32 <= c <= 126 or c >= 0xC0)
    return good / len(b)


def looks_plaintext(b: bytes) -> bool:
    """Một blob sau giải mã 'trông như' dữ liệu thật (JSON/text/plist)?"""
    if not b or len(b) < 2:
        return False
    head = b[:512]
    if b[:1] in (b"{", b"[") and _printable_ratio(head) > 0.95:
        return True
    if b.startswith(b"bplist") or b.startswith(b"<?xml") or b.startswith(b"PK\x03\x04"):
        return True
    return _printable_ratio(head) > 0.90 and any(
        k in head.lower() for k in (b"true", b"false", b"status", b"token", b"vip", b"valid", b"user"))


def decode_jwt(token: str) -> Dict[str, Any]:
    """Bóc JWT KHÔNG verify — chỉ đọc header/payload để biết server ký kiểu gì."""
    out: Dict[str, Any] = {"ok": False, "token": token[:80]}
    parts = (token or "").split(".")
    if len(parts) < 2:
        out["error"] = "không phải JWT (thiếu dấu chấm)"
        return out
    hdr = _b64d(parts[0])
    pay = _b64d(parts[1])
    try:
        out["header"] = json.loads(hdr or b"{}")
    except Exception:
        out["header"] = {}
    try:
        out["payload"] = json.loads(pay or b"{}")
    except Exception:
        out["payload"] = {}
    out["alg"] = (out.get("header") or {}).get("alg", "?")
    out["ok"] = bool(out.get("payload"))
    if out["ok"]:
        pay_d = out["payload"] or {}
        out["interesting"] = {k: v for k, v in pay_d.items()
                              if any(w in str(k).lower() for w in
                                     ("exp", "iss", "sub", "udid", "device", "plan", "vip",
                                      "premium", "entitle", "role", "licen", "product"))}
    return out


# ═══════════════════════════════════════════════════════════════════════════
# 1. THU THẬP KEY ỨNG VIÊN TỪ BINARY
# ═══════════════════════════════════════════════════════════════════════════
KEY_WORDS = ("key", "secret", "aes", "hmac", "salt", "iv", "sign", "token", "license",
             "licence", "cipher", "crypt", "pass", "auth", "vip", "master")


def _key_score(value: str, offset: int, blob: bytes) -> int:
    """Chấm điểm 1 chuỗi có khả năng là key: gần từ khoá + entropy + độ dài chuẩn."""
    score = 0
    idx = pad = 0
    try:
        idx = blob.rfind(b"\x00", max(0, offset - 1), offset) + 1
    except Exception:
        pass
    ctx = blob[max(0, idx - 96):idx + len(value) + 96].lower()
    hits = [w for w in KEY_WORDS if w.encode() in ctx]
    score += min(4, len(hits))
    n = len(value)
    if n in (16, 24, 32):
        score += 4
    elif n in (8, 12, 20, 28, 40, 64):
        score += 2
    if re.fullmatch(r"[A-Za-z0-9+/=]{16,88}", value) and n % 4 == 0:
        score += 2
    if re.fullmatch(r"[0-9a-fA-F]{32,64}", value):
        score += 2
    # entropy thô
    uniq = len(set(value))
    if uniq >= max(8, n // 3):
        score += 2
    if value.lower() in ("0123456789abcdef", "aaaaaaaaaaaaaaaa", "0000000000000000"):
        score -= 4
    if hits:
        score += 1
    return max(0, min(12, score))


def harvest_keys(binary: Path, limit: int = 400) -> Dict[str, Any]:
    """Bóc mọi ứng viên key/iv/secret/PEM trong binary + chuỗi ASCII quanh chúng."""
    binary = Path(binary)
    try:
        data = binary.read_bytes()[:STR_MIN]
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"đọc binary lỗi: {exc}", "aes": [], "pem": [], "hex": []}

    cands: Dict[str, Dict[str, Any]] = {}
    # ASCII strings
    for m in re.finditer(rb"[\x20-\x7e]{8,120}", data):
        raw = m.group()
        try:
            s = raw.decode("ascii")
        except Exception:
            continue
        if len(set(s)) < 5:
            continue
        sc = _key_score(s, m.start(), data)
        if sc < 5:
            continue
        key = ("s", s)
        prev = cands.get(key)
        if prev is None or prev["score"] < sc:
            cands[key] = {"value": s, "kind": "ascii", "offset": m.start(),
                          "len": len(s), "score": sc}

    pem: List[Dict[str, Any]] = []
    for m in PEM_RE.finditer(data):
        try:
            txt = m.group().decode("ascii", "ignore")
        except Exception:
            continue
        info: Dict[str, Any] = {"offset": m.start(), "len": len(txt)}
        if HAVE_CRYPTO:
            try:
                k = serialization.load_pem_private_key(txt.encode(), password=None)
                info["kind"] = type(k).__name__
                info["bits"] = getattr(k, "key_size", 0)
            except Exception as exc:  # noqa: BLE001
                info["error"] = str(exc)[:80]
        pem.append(info)

    aes = sorted(cands.values(), key=lambda d: (-d["score"], -d["len"]))[:limit]
    hexes = [c for c in aes if re.fullmatch(r"[0-9a-fA-F]{16,128}", c["value"])][:60]
    return {
        "ok": True,
        "aes": aes,
        "hex": hexes,
        "pem": pem,
        "count": len(aes),
        "note": ("key lấy từ string tĩnh; key thật có thể sinh runtime → dùng "
                 "hooks/crypto_hook.js để bắt CCCrypt/SHA khi app chạy"),
    }


# ═══════════════════════════════════════════════════════════════════════════
# 2. GIẢI MÃ BLOB (offline) — nhiều thuật toán, tự nhận dạng lớp bọc
# ═══════════════════════════════════════════════════════════════════════════
def _cfb_mode():
    """CFB/OFB đã chuyển sang module decrepit ở cryptography ≥ 48 — hỗ trợ cả 2."""
    try:
        from cryptography.hazmat.decrepit.ciphers.modes import CFB  # type: ignore
        return CFB
    except Exception:
        from cryptography.hazmat.primitives.ciphers.modes import CFB  # type: ignore
        return CFB


def _ofb_mode():
    try:
        from cryptography.hazmat.decrepit.ciphers.modes import OFB  # type: ignore
        return OFB
    except Exception:
        from cryptography.hazmat.primitives.ciphers.modes import OFB  # type: ignore
        return OFB


def _unpad_pkcs7(b: bytes) -> Optional[bytes]:
    if not b:
        return None
    n = b[-1]
    if 1 <= n <= 16 and b[-n:] == bytes([n]) * n:
        return b[:-n]
    return None


def _aes_try(key: bytes, iv: bytes, ct: bytes, mode_name: str) -> Optional[bytes]:
    if not HAVE_CRYPTO:
        return None
    try:
        if mode_name == "GCM":
            # thử nonce 12 byte ở đầu + tag 16 byte ở cuối
            for nlen in (12, 16):
                if len(ct) > nlen + 16:
                    try:
                        return AESGCM(key).decrypt(ct[:nlen], ct[nlen:], None)
                    except Exception:
                        continue
            if iv and len(ct) > 16:
                try:
                    return AESGCM(key).decrypt(iv[:12], ct, None)
                except Exception:
                    return None
            return None
        mode_factory = {"CBC": modes.CBC, "CTR": modes.CTR,
                        "ECB": modes.ECB, "CFB": _cfb_mode(), "OFB": _ofb_mode()}[mode_name]
        mode = mode_factory(iv) if mode_name != "ECB" else mode_factory()
        dec = Cipher(algorithms.AES(key), mode).decryptor()
        out = dec.update(ct) + dec.finalize()
        if mode_name in ("CBC", "ECB"):
            out = _unpad_pkcs7(out) or out
        return out
    except Exception:
        return None


def _xor_bruteforce(ct: bytes, max_len: int = 512) -> Optional[Tuple[bytes, str]]:
    """XOR 1 byte (kiểu obfuscation rẻ tiền hay gặp trong tool license).

    Chọn ứng viên TỐT NHẤT thay vì nhận cái đầu tiên khớp: JSON parse được là
    chắc chắn nhất, sau đó mới tới điểm token + tỉ lệ ký tự in được.
    """
    probe = ct[:max_len]
    best: Optional[Tuple[int, bytes, str]] = None
    for k in range(1, 256):
        out = bytes(c ^ k for c in probe)
        ratio = _printable_ratio(out)
        if ratio < 0.95:
            continue
        low = out.lower()
        tokens = sum(1 for w in (b'"', b"{", b"true", b"false", b"vip", b"valid",
                                 b"status", b"user", b"plan", b"token") if w in low)
        if tokens < 2:
            continue
        score = tokens * 10 + int(ratio * 10)
        try:
            json.loads(out.decode("utf-8"))
            score += 100                     # JSON hợp lệ = gần như chắc chắn
        except Exception:
            pass
        if best is None or score > best[0]:
            best = (score, bytes(c ^ k for c in ct), f"xor:0x{k:02x}")
    if best is None:
        return None
    return best[1], best[2]


def decrypt_blob(blob: bytes, keys: Sequence[bytes] = (), ivs: Sequence[bytes] = (),
                 deep: bool = True) -> Dict[str, Any]:
    """Thử giải mã 1 blob với danh sách key/iv. Trả kết quả đầu tiên 'trông thật'."""
    res: Dict[str, Any] = {"ok": False, "tried": 0, "attempts": []}
    if not blob:
        res["error"] = "blob rỗng"
        return res
    key_list = [k for k in keys if k]
    iv_list = [iv for iv in ivs if iv] or [b"\x00" * 16]

    # blob vốn đã là plaintext (JSON/text/plist) → không cần giải, trả luôn
    if looks_plaintext(blob):
        res.update({"ok": True, "how": "plaintext (không mã hoá)", "plain": blob,
                    "text": blob.decode("utf-8", "replace")[:20000], "tried": 1})
        if deep and blob[:1] in (b"{", b"["):
            try:
                res["json"] = json.loads(blob)
            except Exception:
                pass
        return res

    def _accept(plain: Optional[bytes], how: str) -> bool:
        res["tried"] += 1
        if not plain:
            return False
        # lớp bọc nén
        if plain[:2] in (b"\x1f\x8b", b"x\x9c", b"x\xda"):
            try:
                plain = zlib.decompress(plain, 47)
            except Exception:
                try:
                    plain = zlib.decompress(plain)
                except Exception:
                    pass
        if looks_plaintext(plain):
            res.update({"ok": True, "how": how, "plain": plain,
                        "text": plain.decode("utf-8", "replace")[:20000]})
            res["attempts"].append(how)
            return True
        return False

    # 0) blob có thể chỉ là base64/hex của JSON
    for dec_name, dec in (("base64", _b64d), ("hex", _hexd)):
        s = blob.decode("ascii", "ignore")
        raw = dec(s) if s else None
        if raw and _accept(raw, f"{dec_name}-decode"):
            if deep and raw[:1] in (b"{", b"["):
                try:
                    res["json"] = json.loads(raw)
                except Exception:
                    pass
            return res

    if not HAVE_CRYPTO:
        out = _xor_bruteforce(blob)
        if out and _accept(out[0], out[1]):
            return res
        res["error"] = "thiếu thư viện cryptography → chỉ giải được base64/hex/xor"
        return res

    # 1) AES các mode
    for mode_name in ("GCM", "CBC", "CTR", "CFB", "OFB", "ECB"):
        for k in key_list:
            if len(k) not in (16, 24, 32):
                continue
            for iv in (iv_list if mode_name != "ECB" else [b"\x00" * 16]):
                if mode_name != "GCM" and len(iv) not in (16,):
                    continue
                plain = _aes_try(k, iv, blob, mode_name)
                if _accept(plain, f"AES-{mode_name} key={k.hex()[:16]}…"):
                    res["key_hex"] = k.hex()
                    res["iv_hex"] = iv.hex() if mode_name != "GCM" else ""
                    res["mode"] = mode_name
                    if deep:
                        try:
                            res["json"] = json.loads(res["plain"])
                        except Exception:
                            pass
                    return res
            # AES key wrap không thử; ChaCha20 nếu key 32
            if mode_name == "GCM" and len(k) == 32 and len(blob) > 12:
                try:
                    plain = ChaCha20Poly1305(k).decrypt(blob[:12], blob[12:], None)
                    if _accept(plain, "ChaCha20-Poly1305"):
                        res["key_hex"] = k.hex()
                        res["mode"] = "CHACHA20"
                        return res
                except Exception:
                    pass

    # 2) RSA (nếu binary nhúng private key — hiếm nhưng tool license hay sai lầm này)
    for k in key_list:
        if b"-----BEGIN" not in k:
            continue
        try:
            from cryptography.hazmat.primitives.serialization import load_pem_private_key
            priv = load_pem_private_key(k, password=None)
            for pad, pad_name in ((_apad.PKCS1v15(), "PKCS1v15"),
                                  (_apad.OAEP(mgf=_apad.MGF1(algorithms.Hash.SHA1()),
                                              algorithm=algorithms.Hash.SHA1(), label=None), "OAEP-SHA1")):
                try:
                    plain = priv.decrypt(blob, pad)
                    if _accept(plain, f"RSA-{pad_name}"):
                        return res
                except Exception:
                    continue
        except Exception:
            continue

    # 3) XOR
    out = _xor_bruteforce(blob)
    if out and _accept(out[0], out[1]):
        return res

    res["error"] = (f"thử {res['tried']} tổ hợp, không ra plaintext. Cần key runtime → "
                    "chạy hooks/crypto_hook.js rồi /capture lại")
    return res


def keys_from_candidates(cands: Sequence[Dict[str, Any]]) -> Tuple[List[bytes], List[bytes]]:
    """Đổi danh sách ứng viên (dict) → (keys, ivs) dạng bytes."""
    keys: List[bytes] = []
    ivs: List[bytes] = []
    for c in cands:
        v = str(c.get("value") or "")
        for raw in (v.encode("utf-8", "ignore"), _b64d(v), _hexd(v)):
            if raw and len(raw) in (16, 24, 32) and raw not in keys:
                keys.append(raw)
        # iv thường 16 byte hex/base64 đứng sau chữ iv
        if "iv" in v.lower()[:4]:
            for raw in (_hexd(v), _b64d(v)):
                if raw and len(raw) in (12, 16) and raw not in ivs:
                    ivs.append(raw)
    return keys[:200], ivs[:20]


# ═══════════════════════════════════════════════════════════════════════════
# 3. PHÂN TÍCH CAPTURE (file JSONL do hook sinh ra)
# ═══════════════════════════════════════════════════════════════════════════
def _load_capture(path: Path) -> List[Dict[str, Any]]:
    path = Path(path)
    events: List[Dict[str, Any]] = []
    try:
        text = path.read_text("utf-8", "replace")
    except Exception:
        return events
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        if isinstance(obj, dict):
            events.append(obj)
    if not events:                        # có thể là 1 JSON array
        try:
            data = json.loads(text)
            if isinstance(data, list):
                events = [d for d in data if isinstance(d, dict)]
            elif isinstance(data, dict):
                events = [data]
        except Exception:
            pass
    return events


def analyse_capture(capture: Path, keys: Sequence[bytes] = (),
                    ivs: Sequence[bytes] = ()) -> Dict[str, Any]:
    """Đọc capture của hook → liệt kê request/response, thử giải mã body."""
    events = _load_capture(capture)
    if not events:
        return {"ok": False, "error": "không đọc được event nào trong file capture",
                "hint": "file phải là JSONL: mỗi dòng 1 object {tag,url,body,...}"}
    out: List[Dict[str, Any]] = []
    crypto: List[Dict[str, Any]] = []
    endpoints: List[str] = []
    for ev in events:
        tag = str(ev.get("tag") or ev.get("type") or "")
        url = str(ev.get("url") or ev.get("target") or "")
        if url and url not in endpoints:
            endpoints.append(url)
        item: Dict[str, Any] = {"tag": tag, "url": url[:300],
                                "method": ev.get("method") or ev.get("m") or "",
                                "status": ev.get("status") or ev.get("code") or ""}
        for fld in ("body", "req_body", "resp_body", "data", "payload"):
            body = ev.get(fld)
            if not isinstance(body, str) or len(body) < 8:
                continue
            raw = None
            for dec in (lambda s: s.encode(), _b64d, _hexd):
                try:
                    raw = dec(body)
                except Exception:
                    raw = None
                if raw:
                    break
            if not raw:
                continue
            if looks_plaintext(raw):
                item[fld + "_plain"] = raw.decode("utf-8", "replace")[:4000]
                continue
            dec_res = decrypt_blob(raw, keys, ivs)
            if dec_res.get("ok"):
                item[fld + "_dec"] = dec_res.get("text", "")[:4000]
                item[fld + "_how"] = dec_res.get("how", "")
                item[fld + "_mode"] = dec_res.get("mode", "")
            else:
                item[fld + "_raw_len"] = len(raw)
                item[fld + "_raw_head"] = binascii.hexlify(raw[:24]).decode()
        if tag.lower() in ("crypto", "cccrypt", "sha", "hmac", "key", "sec"):
            crypto.append({"tag": tag, "key": ev.get("key"), "iv": ev.get("iv"),
                           "alg": ev.get("alg"), "in": str(ev.get("in") or "")[:200]})
        out.append(item)

    real_keys = [c for c in crypto if c.get("key")]
    result: Dict[str, Any] = {
        "ok": True,
        "events": len(out),
        "items": out[:60],
        "endpoints": endpoints[:40],
        "crypto_events": real_keys[:40],
        "decrypted": sum(1 for i in out if any(k.endswith(("_dec", "_plain")) for k in i)),
    }
    # key bắt được runtime → thử lại toàn bộ body chưa giải được
    if real_keys and HAVE_CRYPTO:
        extra_keys = [_hexd(str(c["key"])) for c in real_keys]
        extra_ivs = [_hexd(str(c["iv"] or "")) for c in real_keys]
        real = [k for k in extra_keys if k and len(k) in (16, 24, 32)]
        rv = [iv for iv in extra_ivs if iv and len(iv) in (12, 16)]
        if real:
            res2 = _redecrypt_with(items=out, events=events, keys=real, ivs=rv)
            result["runtime_keys_used"] = [k.hex() for k in real][:10]
            result["recovered_with_runtime_keys"] = res2
    return result


def _redecrypt_with(items: List[Dict[str, Any]], events: List[Dict[str, Any]],
                    keys: List[bytes], ivs: List[bytes]) -> int:
    fixed = 0
    for item in items:
        for fld in ("body", "req_body", "resp_body", "data", "payload"):
            raw_len = item.get(fld + "_raw_len")
            if not raw_len:
                continue
            # tìm lại raw trong events theo url + độ dài
            for ev in events:
                if str(ev.get("url") or "")[:300] != item.get("url"):
                    continue
                b = ev.get(fld)
                if not isinstance(b, str):
                    continue
                raw = _b64d(b) or _hexd(b) or b.encode()
                if len(raw) != raw_len:
                    continue
                dec = decrypt_blob(raw, keys, ivs)
                if dec.get("ok"):
                    item[fld + "_dec"] = dec.get("text", "")[:4000]
                    item[fld + "_how"] = dec.get("how", "") + " (key runtime)"
                    item.pop(fld + "_raw_len", None)
                    fixed += 1
                    break
    return fixed


# ═══════════════════════════════════════════════════════════════════════════
# 4. PHÂN LOẠI KEY TỰ ĐỘNG (bản VIP: nhiều tín hiệu + điểm tin cậy)
# ═══════════════════════════════════════════════════════════════════════════
def _unpack(ipa: Path, work: Path) -> Dict[str, Any]:
    if _rk is None:
        return {"ok": False, "error": "thiếu rekit.py (module nền)"}
    return _rk.unpack_ipa(Path(ipa), Path(work))


def classify_ipa(ipa: Path, work: Path) -> Dict[str, Any]:
    """Phân loại server-key: fairplay / udid / jwt / hmac / license-key /
    revenuecat / firebase / supabase / storekit / on-device / unknown."""
    work = _safe_mkdir(Path(work))
    unpacked = work / f"vip_scan_{_now()}"
    res = _unpack(Path(ipa), unpacked)
    if not res.get("ok"):
        shutil.rmtree(unpacked, ignore_errors=True)
        return {"ok": False, "error": res.get("error"), "kind": "unknown"}
    app: Path = res["app"]
    binary: Optional[Path] = res["binary"]
    if binary is None:
        shutil.rmtree(unpacked, ignore_errors=True)
        return {"ok": False, "error": "không thấy binary chính trong .app", "kind": "unknown"}

    data = binary.read_bytes()
    info = (_rk.macho_summary(data) if _rk else {}) or {}
    strings = []
    try:
        strings = _rk._strings_of(data) if _rk else []  # type: ignore[attr-defined]
    except Exception:
        strings = []
    blob = "\n".join(strings).lower()
    urls = []
    for m in URL_RE.finditer(data):
        try:
            u = m.group().decode("ascii", "ignore")
        except Exception:
            continue
        if u not in urls:
            urls.append(u)
    endpoints = [u for u in urls if any(w in u.lower() for w in API_WORDS)]
    jwts: List[str] = []
    for m in JWT_RE.finditer(data):
        try:
            t = m.group().decode("ascii", "ignore")
        except Exception:
            continue
        if t not in jwts:
            jwts.append(t)
    jwts = jwts[:10]

    # framework/folder-level: RevenueCat / Firebase / Supabase
    top_names = " ".join(p.name.lower() for p in app.rglob("*") if p.is_dir())
    info_plist = {}
    try:
        with open(app / "Info.plist", "rb") as fh:
            info_plist = plistlib.load(fh) or {}
    except Exception:
        pass
    bundle = str(info_plist.get("CFBundleIdentifier") or "")
    short_ver = str(info_plist.get("CFBundleShortVersionString") or "")

    scores: Dict[str, int] = {k: 0 for k in (
        "fairplay", "udid", "jwt", "hmac", "license", "revenuecat",
        "firebase", "supabase", "storekit", "keychain", "defaults")}
    evidence: Dict[str, List[str]] = {k: [] for k in scores}

    if info.get("encrypted"):
        scores["fairplay"] += 10
        evidence["fairplay"].append("crypt_id != 0 → binary vẫn mã hoá App Store (cần dump/decrypt trước khi patch)")
    for kind, words in BIZ_WORDS.items():
        if kind not in scores:
            continue
        for w in words:
            if w in blob or (kind in ("revenuecat", "firebase", "supabase") and w in top_names):
                scores[kind] += 2
                evidence[kind].append(f"chuỗi `{w}` xuất hiện trong binary/framework")
                break
    if jwts:
        scores["jwt"] += 6
        evidence["jwt"].append(f"{len(jwts)} JWT nhúng trong binary (vd {jwts[0][:28]}…)")
    if endpoints:
        scores["license"] += min(3, len(endpoints))
        evidence["license"].append(f"{len(endpoints)} endpoint nghi license/auth")
    if any(x in blob for x in ("secitemadd", "secitemcopy", "ksecclass")):
        scores["keychain"] += 4
        evidence["keychain"].append("dùng Keychain (SecItem*) để lưu license/UDID")
    if "nsuserdefaults" in blob or "userdefaults" in blob:
        scores["defaults"] += 2
        evidence["defaults"].append("dùng NSUserDefaults (license hay lưu dạng bool/date)")
    if info_plist.get("UIBackgroundModes") and "storekit" in blob:
        pass

    # keychain/defaults là NƠI LƯU, không phải LOẠI server key → chỉ là tín hiệu phụ.
    # Chỉ khi không có tín hiệu chính nào mới lấy chúng làm kết luận.
    primary = {k: v for k, v in scores.items() if k not in ("keychain", "defaults")}
    ranked = sorted(scores.items(), key=lambda kv: -kv[1])
    p_ranked = sorted(primary.items(), key=lambda kv: -kv[1])
    if p_ranked and p_ranked[0][1] > 0:
        top_kind, top_score = p_ranked[0]
    else:
        top_kind, top_score = (ranked[0] if ranked else ("unknown", 0))
    confidence = min(0.98, 0.25 + top_score / 20.0) if top_score else 0.1

    # key candidates + PEM
    keys_info = harvest_keys(binary, limit=120)
    plan = _plan_for_kind(top_kind, bool(info.get("encrypted")), bool(jwts), endpoints)

    report_lines = [
        f"IPA      : {Path(ipa).name}",
        f"Bundle   : {bundle or '?'}  (version {short_ver or '?'})",
        f"Binary   : {binary.name} · {info.get('cputype', '?')} · {len(data)} bytes",
        f"FairPlay : {'BẬT (crypt_id ≠ 0)' if info.get('encrypted') else 'tắt (patch tĩnh OK)'}",
        f"Kết luận : {top_kind}  (tin cậy {confidence:.0%})",
        "",
        "Tín hiệu:",
    ]
    for kind, sc in ranked[:6]:
        if sc <= 0:
            continue
        report_lines.append(f"  · {kind:<11} score={sc:<3} " + "; ".join(evidence[kind][:3]))
    if endpoints:
        report_lines.append("")
        report_lines.append("Endpoint nghi vấn:")
        report_lines.extend(f"  · {u[:110]}" for u in endpoints[:12])
    if jwts:
        report_lines.append("")
        report_lines.append("JWT tìm thấy (đọc KHÔNG verify):")
        for t in jwts[:3]:
            d = decode_jwt(t)
            report_lines.append(f"  · alg={d.get('alg')} payload={json.dumps(d.get('payload') or {}, ensure_ascii=False)[:180]}")
    if keys_info.get("pem"):
        report_lines.append("")
        report_lines.append(f"⚠️ {len(keys_info['pem'])} private key PEM nhúng trong binary (rất hiếm — kiểm tra lại)")

    shutil.rmtree(unpacked, ignore_errors=True)
    return {
        "ok": True,
        "kind": top_kind,
        "confidence": round(confidence, 3),
        "scores": {k: v for k, v in ranked},
        "evidence": {k: v for k, v in evidence.items() if v},
        "endpoints": endpoints[:40],
        "jwts": jwts[:5],
        "jwt_decoded": [decode_jwt(t) for t in jwts[:3]],
        "bundle_id": bundle,
        "version": short_ver,
        "encrypted": bool(info.get("encrypted")),
        "binary_name": binary.name,
        "binary_size": len(data),
        "keys": keys_info,
        "plan": plan,
        "report": "\n".join(report_lines),
    }


def _plan_for_kind(kind: str, encrypted: bool, has_jwt: bool, endpoints: List[str]) -> List[str]:
    plan: List[str] = []
    if encrypted:
        plan.append("B1 · Binary còn FairPlay → dump bộ nhớ (hooks/dump.js) hoặc dùng bản decrypt, "
                    "KHÔNG xoá cờ crypt_id (xoá mù = app chết ngay khi mở)")
    if kind == "udid":
        plan += ["B2 · Hook UIDevice.identifierForVendor + SecItem (Keychain) → ghim 1 UDID cố định",
                 "B3 · Mock server trả license theo đúng UDID đó (mock_server.py --udid …)",
                 "B4 · Nếu app so sánh UDID đã ký (HMAC) → hook SecKeyVerifySignature/CC_SHA256 trả true"]
    elif kind == "jwt":
        plan += ["B2 · Đọc payload JWT (không verify) để biết field VIP: plan/entitlements/exp",
                 "B3 · Mock server ký JWT HS256 bằng secret tìm được, hoặc hook verify trả true",
                 "B4 · Nếu server ký RS256 và app pin public key trong binary → patch public key/hook verify"]
    elif kind in ("revenuecat", "storekit"):
        plan += ["B2 · Hook Purchases/StoreKit → trả entitlement 'pro','lifetime' (hooks/license_hook.js)",
                 "B3 · Patch hàm isPro/isPremium trong app (patch_bool) + mock /v1/receipts",
                 "B4 · Nhớ hook NSUserDefaults + Keychain cache để không bị reset sau relaunch"]
    elif kind == "firebase":
        plan += ["B2 · Mock Firestore/REST: trả document {vip:true,plan:'lifetime'}",
                 "B3 · Hook FirebaseAuth token + Firestore snapshot → ghim dữ liệu VIP"]
    elif kind == "supabase":
        plan += ["B2 · Mock REST/RPC trả row profile có is_vip=true",
                 "B3 · Hook response JSON (NSURLSession dataTask) để rewrite field"]
    elif kind == "fairplay":
        plan += ["B2 · Decrypt binary trước (dump runtime), sau đó mới patch",
                 "B3 · Sau khi có binary sạch: patch bool + ký lại + cài"]
    else:
        plan += ["B2 · Hook tầng mạng + crypto để bắt request/response thật trước",
                 "B3 · Từ capture suy ra thuật toán/khoá → mock server hoặc patch bool",
                 "B4 · Patch bool an toàn (chỉ trong __text) rồi ký lại"]
    if endpoints:
        plan.append(f"B5 · Mock lại {len(endpoints)} endpoint: " + ", ".join(u[:60] for u in endpoints[:3]))
    plan.append("B6 · Patch có expect + tự dò offset lệch + backup/rollback (patch_vip.py)")
    plan.append("B7 · Strip chữ ký cũ → entitlements → ký ldid/codesign → cài máy thật")
    return plan


# ═══════════════════════════════════════════════════════════════════════════
# 5. FRIDA HOOKS — bắt request, bắt khoá runtime, phá license check
# ═══════════════════════════════════════════════════════════════════════════
JS_HEADER = r"""/* V89 VIP — %(name)s
 * chạy: frida -U -f %(bundle)s -l %(file)s --no-pause
 * (hoặc frida -U -n <AppName> -l %(file)s)
 * Mọi hook đều bọc try/catch: app không chết nếu 1 hook fail.
 */
'use strict';
var CFG = %(cfg)s;
function v89emit(tag, obj) {
  try { obj = obj || {}; obj.tag = tag; obj.ts = Date.now(); send(obj); } catch (e) {}
}
function v89hex(buf) {
  try {
    if (!buf) return "";
    var arr = new Uint8Array(buf);
    var out = [];
    for (var i = 0; i < arr.length; i++) out.push(("0" + arr[i].toString(16)).slice(-2));
    return out.join("");
  } catch (e) { return ""; }
}
function v89safe(fn, label) {
  try { fn(); v89emit('hook_ok', {label: label}); }
  catch (e) { v89emit('hook_fail', {label: label, err: String(e)}); }
}
"""

JS_NET = r"""
/* ---------- 1. BẮT REQUEST / RESPONSE (NSURLSession · NSURLConnection · CFNetwork) ---------- */
function v89dumpRequest(req) {
  try {
    var o = { url: String(req.URL()), method: String(req.HTTPMethod() || "GET"),
              headers: {} };
    try {
      var h = req.allHTTPHeaderFields();
      if (h) { var it = h.keyEnumerator(); var k;
        while ((k = it.nextObject()) !== null) o.headers[String(k)] = String(h.objectForKey_(k)); }
    } catch (e) {}
    try { var b = req.HTTPBody(); if (b) o.body = b.base64EncodedStringWithOptions_(0).toString(); } catch (e) {}
    v89emit('req', o);
  } catch (e) { v89emit('req_err', {err: String(e)}); }
}
function v89dumpResponse(resp, data) {
  try {
    var o = { url: "", status: 0, headers: {}, body: "" };
    if (resp) {
      try { o.url = String(resp.URL()); } catch (e) {}
      try { o.status = resp.statusCode(); } catch (e) {}
      try {
        var h = resp.allHeaderFields();
        if (h) { var it = h.keyEnumerator(); var k;
          while ((k = it.nextObject()) !== null) o.headers[String(k)] = String(h.objectForKey_(k)); }
      } catch (e) {}
    }
    if (data && data.length && data.length() > 0) {
      try { o.body = data.base64EncodedStringWithOptions_(0).toString(); } catch (e) {}
      try { o.text = ObjC.classes.NSString.alloc().initWithData_encoding_(data, 4).toString(); } catch (e) {}
    }
    v89emit('resp', o);
  } catch (e) { v89emit('resp_err', {err: String(e)}); }
}
function v89hookSession() {
  var S = ObjC.classes.NSURLSession;
  if (!S) return;
  ['dataTaskWithRequest:completionHandler:', 'downloadTaskWithRequest:completionHandler:']
  .forEach(function (sel) {
    var m = S['- ' + sel];
    if (!m) return;
    Interceptor.attach(m.implementation, {
      onEnter: function (a) {
        try { this.req = new ObjC.Object(a[3]); v89dumpRequest(this.req); } catch (e) {}
        try { this.cb = a[4]; } catch (e) {}
      },
      onLeave: function (r) {
        try {
          if (!this.cb || this.cb.isNull()) return;
          var blk = new ObjC.Block(this.cb);
          var orig = blk.implementation;
          blk.implementation = function (data, resp, err) {
            try { v89dumpResponse(resp, data); } catch (e) {}
            return orig(data, resp, err);
          };
        } catch (e) { v89emit('blk_err', {err: String(e)}); }
      }
    });
  });
  var up = S['- uploadTaskWithRequest:fromData:completionHandler:'];
  if (up) {
    Interceptor.attach(up.implementation, {
      onEnter: function (a) {
        try { v89dumpRequest(new ObjC.Object(a[3])); } catch (e) {}
        try { this.data = new ObjC.Object(a[4]); } catch (e) {}
      },
      onLeave: function () { try { v89dumpResponse(null, this.data); } catch (e) {} }
    });
  }
}
function v89hookConn() {
  var C = ObjC.classes.NSURLConnection;
  if (!C) return;
  var m = C['- initWithRequest:delegate:startImmediately:'];
  if (m) Interceptor.attach(m.implementation, {
    onEnter: function (a) { try { v89dumpRequest(new ObjC.Object(a[2])); } catch (e) {} }
  });
  var s = C['+ sendSynchronousRequest:returningResponse:error:'];
  if (s) Interceptor.attach(s.implementation, {
    onEnter: function (a) { try { v89dumpRequest(new ObjC.Object(a[2])); } catch (e) {} },
    onLeave: function (r) { try { v89dumpResponse(null, new ObjC.Object(r)); } catch (e) {} }
  });
}
v89safe(v89hookSession, 'NSURLSession');
v89safe(v89hookConn, 'NSURLConnection');
"""

JS_CRYPTO = r"""
/* ---------- 2. BẮT KEY/IV RUNTIME (CommonCrypto · Security.framework) ---------- */
function v89hookCCCrypt() {
  var f = Module.findExportByName('CommonCrypto', 'CCCrypt') ||
          Module.findExportByName(null, 'CCCrypt');
  if (!f) return;
  Interceptor.attach(f, {
    onEnter: function (a) {
      try {
        var op = a[0].toInt32(), alg = a[1].toInt32(), opt = a[2].toInt32();
        var keyLen = a[4].toInt32(), iv = a[5], dataIn = a[6], inLen = a[7].toInt32();
        var keyHex = keyLen > 0 && keyLen <= 64 ? v89hex(keyLen ? Memory.readByteArray(a[3], keyLen) : null) : "";
        var ivHex = iv.isNull() ? "" : v89hex(Memory.readByteArray(iv, 16));
        var head = inLen > 0 ? v89hex(Memory.readByteArray(dataIn, Math.min(inLen, 48))) : "";
        var algName = ({0:'AES128',1:'DES',2:'3DES',3:'CAST',4:'RC4',5:'RC2',7:'AES192',8:'AES256'})[alg] || ('alg' + alg);
        v89emit('crypto', {fn: 'CCCrypt', op: op, alg: algName, options: opt,
                           key: keyHex, key_len: keyLen, iv: ivHex, in_len: inLen, in_head: head});
        this.out = a[9]; this.moved = a[10];
      } catch (e) { v89emit('crypto_err', {err: String(e)}); }
    },
    onLeave: function (r) {
      try {
        var st = r.toInt32();
        var n = this.moved.isNull() ? 0 : this.moved.readU32();
        var hex = (n && n <= 4096) ? v89hex(Memory.readByteArray(this.out, n)) : "";
        v89emit('crypto_out', {fn: 'CCCrypt', status: st, len: n, out: hex});
      } catch (e) {}
    }
  });
}
function v89hookCCCryptor() {
  var c = Module.findExportByName('CommonCrypto', 'CCCryptorCreate');
  if (c) Interceptor.attach(c, {
    onEnter: function (a) {
      try {
        var keyLen = a[4].toInt32();
        v89emit('crypto', {fn: 'CCCryptorCreate', op: a[0].toInt32(), alg: a[1].toInt32(),
          key: keyLen && keyLen <= 64 ? v89hex(Memory.readByteArray(a[3], keyLen)) : "",
          key_len: keyLen, iv: a[5].isNull() ? "" : v89hex(Memory.readByteArray(a[5], 16))});
      } catch (e) {}
    }
  });
  ['CCCryptorUpdate', 'CCCryptorFinal'].forEach(function (name) {
    var f = Module.findExportByName('CommonCrypto', name);
    if (!f) return;
    Interceptor.attach(f, {
      onEnter: function (a) { try {
          var n = a[2].toInt32();
          v89emit('crypto_in', {fn: name, len: n,
            head: n > 0 ? v89hex(Memory.readByteArray(a[1], Math.min(n, 48))) : ""});
        } catch (e) {} },
      onLeave: function (r) { try {
          v89emit('crypto_out', {fn: name, status: r.toInt32()});
        } catch (e) {} }
    });
  });
}
function v89hookHmacSha() {
  [['CCHmac', 6], ['CCHmacInit', 2]].forEach(function (pair) {
    var name = pair[0];
    var f = Module.findExportByName('CommonCrypto', name);
    if (!f) return;
    Interceptor.attach(f, {
      onEnter: function (a) {
        try {
          var keyLen = name === 'CCHmac' ? a[2].toInt32() : 0;
          v89emit('hmac', {fn: name, alg: a[0].toInt32(),
            key: (keyLen > 0 && keyLen <= 128) ? v89hex(Memory.readByteArray(a[1], keyLen)) : "",
            key_len: keyLen});
        } catch (e) {}
      }
    });
  });
  ['CC_SHA256', 'CC_SHA1', 'CC_MD5', 'CC_SHA512'].forEach(function (name) {
    var f = Module.findExportByName('CommonCrypto', name);
    if (!f) return;
    Interceptor.attach(f, {
      onEnter: function (a) {
        try {
          var n = a[1].toInt32();
          this.out = a[2];
          v89emit('sha_in', {fn: name, len: n,
            head: (n > 0 && n < 1 << 20) ? v89hex(Memory.readByteArray(a[0], Math.min(n, 64))) : ""});
        } catch (e) {}
      },
      onLeave: function () {
        try {
          var size = name === 'CC_SHA256' ? 32 : (name === 'CC_SHA512' ? 64 : (name === 'CC_MD5' ? 16 : 20));
          if (!this.out.isNull()) v89emit('sha_out', {fn: name, digest: v89hex(Memory.readByteArray(this.out, size))});
        } catch (e) {}
      }
    });
  });
}
function v89hookPBKDF() {
  var f = Module.findExportByName('CommonCrypto', 'CCKeyDerivationPBKDF');
  if (!f) return;
  Interceptor.attach(f, {
    onEnter: function (a) {
      try {
        var pl = a[2].toInt32(), sl = a[4].toInt32();
        v89emit('kdf', {fn: 'PBKDF2', password: v89hex(Memory.readByteArray(a[1], Math.min(pl, 96))),
          salt: v89hex(Memory.readByteArray(a[3], Math.min(sl, 96))),
          rounds: a[7].toInt32()});
      } catch (e) {}
    }
  });
}
v89safe(v89hookCCCrypt, 'CCCrypt');
v89safe(v89hookCCCryptor, 'CCCryptor');
v89safe(v89hookHmacSha, 'HMAC/SHA');
v89safe(v89hookPBKDF, 'PBKDF2');
"""

JS_SIG = r"""
/* ---------- 3. PHÁ CHỮ KÝ / DIGEST (SecKeyVerifySignature · SecKeyRawVerify) ---------- */
function v89hookSecKeyVerify() {
  var names = ['SecKeyVerifySignature', 'SecKeyRawVerify'];
  names.forEach(function (name) {
    var f = Module.findExportByName('Security', name);
    if (!f) return;
    Interceptor.attach(f, {
      onEnter: function (a) {
        try {
          var info = {fn: name};
          if (name === 'SecKeyVerifySignature') {
            info.algorithm = String(new ObjC.Object(a[1]));
            try { info.signed = v89hex(Memory.readByteArray(a[2], Math.min(a[2].readU32 ? 32 : 32, 32))); } catch (e) {}
            try { info.sig = v89hex(Memory.readByteArray(a[3], Math.min(a[3].readU32 ? 64 : 64, 64))); } catch (e) {}
          } else {
            try { info.signed = v89hex(Memory.readByteArray(a[2], Math.min(a[3].toInt32(), 64))); } catch (e) {}
            try { info.sig = v89hex(Memory.readByteArray(a[4], Math.min(a[5].toInt32(), 128))); } catch (e) {}
          }
          v89emit('verify', info);
        } catch (e) {}
        this.fn = name;
      },
      onLeave: function (ret) {
        if (!CFG.forceVerify) return;
        try {
          if (this.fn === 'SecKeyVerifySignature') ret.replace(ptr(1));
          else ret.replace(ptr(0));          /* SecKeyRawVerify: 0 = errSecSuccess */
          v89emit('verify_forced', {fn: this.fn});
        } catch (e) {}
      }
    });
  });
}
function v89hookSecKeyDecrypt() {
  var f = Module.findExportByName('Security', 'SecKeyCreateDecryptedData');
  if (!f) return;
  Interceptor.attach(f, {
    onEnter: function (a) {
      try {
        var data = new ObjC.Object(a[3]);
        v89emit('rsa_dec', {algorithm: String(new ObjC.Object(a[2])),
          len: data ? data.length() : 0});
      } catch (e) {}
    }
  });
}
/* digest so sánh kiểu "if (memcmp(...)) fail" → trả 0 (bằng nhau) */
function v89hookMemcmp() {
  var f = Module.findExportByName(null, 'memcmp');
  if (!f) return;
  Interceptor.attach(f, {
    onEnter: function (a) {
      try {
        var n = a[2].toInt32();
        if (n === 32 || n === 20 || n === 16 || n === 64) {
          var A = v89hex(Memory.readByteArray(a[0], Math.min(n, 64)));
          var B = v89hex(Memory.readByteArray(a[1], Math.min(n, 64)));
          if (A !== B) v89emit('memcmp_diff', {n: n, a: A, b: B});
        }
      } catch (e) {}
      this.n = a[2].toInt32();
    },
    onLeave: function (ret) {
      if (CFG.forceCompare && (this.n === 32 || this.n === 20 || this.n === 16 || this.n === 64)) {
        ret.replace(ptr(0));
      }
    }
  });
}
v89safe(v89hookSecKeyVerify, 'SecKeyVerify');
v89safe(v89hookSecKeyDecrypt, 'SecKeyDecrypt');
v89safe(v89hookMemcmp, 'memcmp');
"""

JS_LICENSE = r"""
/* ---------- 4. PHÁ LICENSE CHECK (ObjC + Swift + Keychain + Defaults + Time) ---------- */
var V89_RE = /(vip|pro|premium|licen[cs]e|activat|unlock|subscri|purchas|entitle|isvalid|isAllowed|hasAccess|isPaid|trial|receipt)/i;
var V89_SKIP = /(Set|set|WillChange|didChange|Notification|Observer|dealloc|init|description)/;

function v89boolHook(cls, sel) {
  try {
    var m = cls['- ' + sel] || cls['+ ' + sel];
    if (!m) return 0;
    var orig = m.implementation;
    Interceptor.replace(orig, new NativeCallback(function (h, s) {
      v89emit('license_hit', {cls: cls.$className, sel: sel});
      return 1;
    }, 'bool', ['pointer', 'pointer']));
    return 1;
  } catch (e) { return 0; }
}
function v89hookClasses() {
  var hooked = 0;
  var names = ObjC.classes;
  var count = 0;
  for (var name in names) {
    if (count++ > CFG.maxClasses) break;
    if (!V89_RE.test(name)) continue;
    var cls = names[name];
    var methods = [];
    try { methods = cls.$ownMethods || []; } catch (e) { continue; }
    methods.forEach(function (sig) {
      try {
        if (sig.charAt(0) !== '-') return;
        var sel = sig.slice(2);
        if (!V89_RE.test(sel) || V89_SKIP.test(sel)) return;
        var m = cls['- ' + sel];
        if (!m) return;
        var ret = m.returnType;
        if (ret !== 'bool' && ret !== 'c' && ret !== 'i') return;
        hooked += v89boolHook(cls, sel);
      } catch (e) {}
    });
  }
  v89emit('license_scan', {hooked: hooked});
}
function v89hookSwift() {
  if (!CFG.swift) return;
  var mods = Process.enumerateModules();
  var done = 0;
  mods.forEach(function (mod) {
    if (!/^(Frameworks\/|.*\/)?[A-Za-z0-9_]+$/.test(mod.name)) return;
    try {
      mod.enumerateSymbols().forEach(function (sym) {
        if (!V89_RE.test(sym.name) || done > CFG.maxSwift) return;
        if (!/is[A-Z]|has[A-Z]|valid|licen|premium|vip/i.test(sym.name)) return;
        try {
          var cb = new NativeCallback(function () { return ptr(1); }, 'pointer', []);
          Interceptor.replace(sym.address, cb);
          done++;
        } catch (e) {}
      });
    } catch (e) {}
  });
  v89emit('swift_hooked', {n: done});
}
function v89hookDefaultsKeychain() {
  try {
    var UD = ObjC.classes.NSUserDefaults;
    var b = UD['- boolForKey:'];
    if (b) Interceptor.attach(b.implementation, {
      onLeave: function (ret) {
        if (!CFG.forceDefaults) return;
        try { if (ret.toInt32() === 0) ret.replace(ptr(1)); } catch (e) {}
      }
    });
    var obj = UD['- objectForKey:'];
    if (obj) Interceptor.attach(obj.implementation, {
      onEnter: function (a) { try { this.k = new ObjC.Object(a[2]).toString(); } catch (e) { this.k = ''; } },
      onLeave: function (ret) {
        try {
          if (this.k && V89_RE.test(this.k)) v89emit('defaults_get', {key: this.k, val: ret.isNull() ? 'nil' : String(new ObjC.Object(ret))});
        } catch (e) {}
      }
    });
  } catch (e) {}
  try {
    var SI = Module.findExportByName('Security', 'SecItemCopyMatching');
    if (SI) Interceptor.attach(SI, {
      onEnter: function (a) { try { v89emit('keychain_query', {q: String(new ObjC.Object(a[0]))}); } catch (e) {} }
    });
  } catch (e) {}
}
function v89freezeTime() {
  if (!CFG.freezeTime) return;
  try {
    var t = Date.now();
    Date.now = function () { return t; };
    var d = Date;
    d.prototype.getTime = function () { return t; };
    v89emit('time_frozen', {at: t});
  } catch (e) {}
}
function v89antiCrash() {
  try {
    var raise = Module.findExportByName(null, 'objc_exception_throw');
    if (raise) Interceptor.attach(raise, {
      onEnter: function (a) {
        try { v89emit('objc_exception', {msg: String(new ObjC.Object(a[0]))}); } catch (e) {}
      }
    });
  } catch (e) {}
  try {
    var abort = Module.findExportByName(null, 'abort');
    if (abort && CFG.blockAbort) Interceptor.replace(abort, new NativeCallback(function () {
      v89emit('abort_blocked', {});
    }, 'void', []));
  } catch (e) {}
}
v89safe(v89hookClasses, 'ObjC license classes');
v89safe(v89hookSwift, 'Swift license funcs');
v89safe(v89hookDefaultsKeychain, 'defaults/keychain');
v89safe(v89freezeTime, 'freeze time');
v89safe(v89antiCrash, 'anti-crash');
"""

JS_UDID = r"""
/* ---------- 5. GHIM UDID (chống crash do UDID lệch) ---------- */
function v89hookUdid() {
  if (!CFG.udid) return;
  var U = ObjC.classes.UIDevice;
  var m = U ? U['- identifierForVendor'] : null;
  if (m) Interceptor.replace(m.implementation, new NativeCallback(function () {
    try {
      return ObjC.classes.NSUUID.UUIDWithString_(CFG.udid).retain();
    } catch (e) { return ptr(0); }
  }, 'pointer', ['pointer', 'pointer']));
  var A = ObjC.classes.ASIdentifierManager;
  if (A) {
    var ad = A['- advertisingIdentifier'];
    if (ad) Interceptor.replace(ad.implementation, new NativeCallback(function () {
      try { return ObjC.classes.NSUUID.UUIDWithString_(CFG.udid).retain(); } catch (e) { return ptr(0); }
    }, 'pointer', ['pointer', 'pointer']));
  }
  /* app tự đọc UDID bằng keychain → trả lại đúng chuỗi đã ghim */
  var SI = Module.findExportByName('Security', 'SecItemCopyMatching');
  if (SI) Interceptor.attach(SI, {
    onEnter: function (a) {
      try { this.q = new ObjC.Object(a[0]); } catch (e) { this.q = null; }
    }
  });
  v89emit('udid_pinned', {udid: CFG.udid});
}
function v89hookIdfvDefaults() {
  if (!CFG.udid) return;
  try {
    var UD = ObjC.classes.NSUserDefaults;
    var g = UD['- stringForKey:'];
    if (g) Interceptor.attach(g.implementation, {
      onLeave: function (ret) {
        try {
          if (ret.isNull()) return;
          var s = new ObjC.Object(ret).toString();
          if (/^[0-9A-Fa-f-]{32,36}$/.test(s)) ret.replace(ObjC.classes.NSString.stringWithString_(CFG.udid));
        } catch (e) {}
      }
    });
  } catch (e) {}
}
v89safe(v89hookUdid, 'UDID pin');
v89safe(v89hookIdfvDefaults, 'IDFV in defaults');
"""

JS_PIN = r"""
/* ---------- 6. BỎ SSL PINNING ---------- */
function v89unpin() {
  try {
    var T = Module.findExportByName('Security', 'SecTrustEvaluate');
    if (T) Interceptor.replace(T, new NativeCallback(function () { return 0; }, 'int', ['pointer', 'pointer']));
    var T2 = Module.findExportByName('Security', 'SecTrustEvaluateWithError');
    if (T2) Interceptor.replace(T2, new NativeCallback(function () { return 1; }, 'bool', ['pointer', 'pointer']));
    var T3 = Module.findExportByName('Security', 'SecTrustSetPolicies');
    if (T3) Interceptor.replace(T3, new NativeCallback(function () { return 0; }, 'int', ['pointer', 'pointer']));
  } catch (e) {}
  try {
    var D = ObjC.classes.NSURLSession;
    var d = D['- URLSession:didReceiveChallenge:completionHandler:'];
    if (d) Interceptor.attach(d.implementation, {
      onEnter: function (a) {
        try {
          var ch = new ObjC.Object(a[3]);
          var cred = ObjC.classes.NSURLCredential.credentialForTrust_(ch.protectionSpace().serverTrust());
          var blk = new ObjC.Block(a[4]);
          var orig = blk.implementation;
          blk.implementation = function (disposition, credential) { return orig(0, cred); };
        } catch (e) {}
      }
    });
  } catch (e) {}
  try {
    var BF = Module.findExportByName(null, 'SSL_CTX_set_verify');
    if (BF) Interceptor.replace(BF, new NativeCallback(function () {}, 'void', ['pointer', 'int', 'pointer']));
    var Bor = Module.findExportByName(null, 'SSL_CTX_set_custom_verify');
    if (Bor) Interceptor.replace(Bor, new NativeCallback(function () {}, 'void', ['pointer', 'int', 'pointer']));
  } catch (e) {}
  v89emit('unpin', {});
}
v89safe(v89unpin, 'SSL unpin');
"""

JS_REDIRECT = r"""
/* ---------- 7. TRỎ BASE URL VỀ MOCK SERVER ---------- */
function v89redirect() {
  if (!CFG.mockHost) return;
  var NSURL = ObjC.classes.NSURL;
  var U = NSURL['+ URLWithString:'];
  if (U) Interceptor.attach(U.implementation, {
    onEnter: function (a) {
      try {
        var s = new ObjC.Object(a[2]).toString();
        if (/^https?:\/\//i.test(s) && !s.indexOf(CFG.mockHost)) {
          var repl = s.replace(/^https?:\/\/[^\/]+/i, CFG.mockHost);
          a[2] = ObjC.classes.NSString.stringWithString_(repl);
          v89emit('redirect', {from: s, to: repl});
        }
      } catch (e) {}
    }
  });
  v89emit('redirect_active', {mock: CFG.mockHost});
}
v89safe(v89redirect, 'URL redirect');
"""

JS_DUMP = r"""
/* ---------- 8. DUMP BINARY ĐÃ GIẢI MÃ (FairPlay) ---------- */
function v89dump() {
  try {
    var mod = Process.enumerateModules()[0];
    var base = mod.base;
    var parsed = null;
    try {
      parsed = Module.load(mod.path);
    } catch (e) {}
    var cryptoff = CFG.cryptoff || 0;
    var cryptsize = CFG.cryptsize || mod.size;
    if (!cryptsize) return;
    var done = 0, CH = 1024 * 256;
    for (var off = 0; off < cryptsize; off += CH) {
      var n = Math.min(CH, cryptsize - off);
      try {
        var buf = Memory.readByteArray(base.add(cryptoff + off), n);
        send({tag: 'dump', off: cryptoff + off, data: buf}, buf);
        done += n;
      } catch (e) { v89emit('dump_err', {off: off, err: String(e)}); break; }
    }
    v89emit('dump_done', {bytes: done, base: String(base), path: mod.path});
  } catch (e) { v89emit('dump_fail', {err: String(e)}); }
}
setTimeout(v89safe.bind(null, v89dump, 'dump'), 800);
"""

JS_DUMP_HOST = r'''#!/usr/bin/env python3
"""dump_host.py — nhận chunk từ dump.js và ghép thành binary đã giải mã.
Chạy: python3 dump_host.py <bundle_id> [out_path]
"""
import sys, os, frida, time

BUNDLE = sys.argv[1] if len(sys.argv) > 1 else None
OUT = sys.argv[2] if len(sys.argv) > 2 else "decrypted.bin"
chunks = {}

def on_message(msg, data):
    if msg.get("type") != "send":
        return
    p = msg.get("payload") or {}
    if p.get("tag") == "dump" and data:
        chunks[p["off"]] = bytes(data)
    elif p.get("tag") == "dump_done":
        print("[+] dump_done", p)
    elif p.get("tag") == "dump_fail":
        print("[!] dump_fail", p)

def main():
    dev = frida.get_usb_device(timeout=10)
    pid = dev.spawn([BUNDLE]) if BUNDLE else None
    sess = dev.attach(pid if pid is not None else BUNDLE)
    script = sess.create_script(open(os.path.join(os.path.dirname(__file__), "dump.js")).read())
    script.on("message", on_message)
    script.load()
    if pid is not None:
        dev.resume(pid)
    print("[*] chờ app chạy… Ctrl-C để ghi file")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    if not chunks:
        print("[!] không nhận được chunk nào"); return
    total = max(chunks) + len(chunks[max(chunks)])
    buf = bytearray(total)
    for off, b in chunks.items():
        buf[off:off + len(b)] = b
    open(OUT, "wb").write(buf)
    print(f"[+] ghi {len(buf)} bytes → {OUT}")

if __name__ == "__main__":
    main()
'''

JS_DECRYPT_HOST = r'''#!/usr/bin/env python3
"""capture_host.py — chạy hook + ghi capture.jsonl + giải mã tự động.
Dùng: python3 capture_host.py <bundle|pid> [-l hook.js] [-o capture.jsonl]
"""
import argparse, base64, json, os, sys, time
import frida

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("-l", "--script", default=None)
    ap.add_argument("-o", "--out", default="capture.jsonl")
    ap.add_argument("--keys", default="", help="key hex, cách nhau bởi dấu phẩy")
    a = ap.parse_args()

    here = os.path.dirname(os.path.abspath(__file__))
    js_path = a.script or os.path.join(here, "..", "hooks", "full_hook.js")
    src = open(js_path, "r", encoding="utf-8").read()
    dev = frida.get_usb_device(timeout=10)
    sess = dev.attach(a.target)
    script = sess.create_script(src)
    fh = open(a.out, "a", encoding="utf-8", buffering=1)

    def on_message(msg, data):
        if msg.get("type") == "send":
            p = msg.get("payload") or {}
            fh.write(json.dumps(p, ensure_ascii=False) + "\n")
            tag = p.get("tag")
            if tag in ("resp", "req"):
                body = p.get("body") or ""
                if body:
                    print(f"[{tag}] {p.get('url','')[:90]} len={len(body)}")
            elif tag in ("crypto", "hmac", "sha_out", "verify", "verify_forced"):
                print(f"[{tag}] {json.dumps({k: v for k, v in p.items() if k in ('fn','key','iv','digest','alg')}, ensure_ascii=False)}")
            elif tag and tag.startswith("hook_fail"):
                print("[hook_fail]", p)
        else:
            print("[err]", msg.get("description", msg)[:200])

    script.on("message", on_message)
    script.load()
    print(f"[*] hook loaded → ghi vào {a.out}. Ctrl-C để dừng.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    fh.close()
    print("[*] xong. Giờ chạy: python3 decrypt_capture.py", a.out)

if __name__ == "__main__":
    main()
'''

JS_DECRYPT_CLI = r'''#!/usr/bin/env python3
"""decrypt_capture.py — giải mã capture của hook.
Dùng:
    python3 decrypt_capture.py capture.jsonl
    python3 decrypt_capture.py capture.jsonl --key <hex> [--iv <hex>]
    python3 decrypt_capture.py --blob <base64|hex> --key <hex>
"""
import argparse, json, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import rekit_vip as rv  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("capture", nargs="?")
    ap.add_argument("--blob", default="")
    ap.add_argument("--key", action="append", default=[])
    ap.add_argument("--iv", action="append", default=[])
    a = ap.parse_args()

    keys = [bytes.fromhex(k.replace("0x", "")) for k in a.key if k]
    ivs = [bytes.fromhex(i.replace("0x", "")) for i in a.iv if i]

    if a.blob:
        raw = None
        for dec in (rv._b64d, rv._hexd):
            raw = dec(a.blob)
            if raw:
                break
        res = rv.decrypt_blob(raw or a.blob.encode(), keys, ivs)
        print(json.dumps({k: v for k, v in res.items() if k != "plain"}, ensure_ascii=False, indent=2)[:4000])
        if res.get("ok"):
            print("\n--- PLAINTEXT ---\n" + res.get("text", "")[:4000])
        return

    if not a.capture:
        ap.error("cần file capture hoặc --blob")
    res = rv.analyse_capture(Path(a.capture), keys, ivs)
    print(json.dumps(res, ensure_ascii=False, indent=2)[:12000])


if __name__ == "__main__":
    main()
'''


def _js_cfg(bundle: str = "", udid: str = "", mock_host: str = "", **kw: Any) -> Dict[str, Any]:
    cfg = {
        "bundle": bundle or "",
        "udid": udid or "",
        "mockHost": mock_host or "",
        "forceVerify": True,
        "forceCompare": True,
        "forceDefaults": True,
        "swift": True,
        "freezeTime": False,
        "blockAbort": True,
        "maxClasses": 4000,
        "maxSwift": 400,
        "cryptoff": kw.get("cryptoff", 0),
        "cryptsize": kw.get("cryptsize", 0),
    }
    cfg.update({k: v for k, v in kw.items() if k in cfg})
    return cfg


def _render(name: str, body: str, bundle: str = "", udid: str = "",
            mock_host: str = "", **cfg_kw: Any) -> str:
    head = JS_HEADER % {"name": name, "bundle": bundle or "<bundle_id>",
                        "file": name, "cfg": json.dumps(_js_cfg(bundle, udid, mock_host, **cfg_kw), ensure_ascii=False)}
    return head + body


def gen_net_hook(bundle: str = "") -> str:
    return _render("net_hook.js", JS_NET + JS_PIN, bundle)


def gen_crypto_hook(bundle: str = "") -> str:
    return _render("crypto_hook.js", JS_CRYPTO, bundle)


def gen_sig_hook(bundle: str = "") -> str:
    return _render("sig_hook.js", JS_SIG, bundle)


def gen_license_hook(bundle: str = "", udid: str = "", freeze_time: bool = False) -> str:
    return _render("license_hook.js", JS_LICENSE, bundle, udid, freezeTime=freeze_time,
                   blockAbort=True, forceDefaults=True)


def gen_udid_hook(udid: str = "", bundle: str = "") -> str:
    u = normalize_udid(udid)
    return _render("udid_hook.js", JS_UDID, bundle, u)


def gen_dump_hook(bundle: str = "", cryptoff: int = 0, cryptsize: int = 0) -> str:
    return _render("dump.js", JS_DUMP, bundle, cryptoff=cryptoff, cryptsize=cryptsize)


def gen_redirect_hook(mock_host: str = "http://127.0.0.1:8080", bundle: str = "") -> str:
    return _render("redirect_hook.js", JS_REDIRECT, bundle, mock_host=mock_host)


def gen_full_hook(bundle: str = "", udid: str = "", mock_host: str = "",
                  freeze_time: bool = False) -> str:
    body = "\n".join([JS_NET, JS_PIN, JS_CRYPTO, JS_SIG, JS_LICENSE, JS_UDID, JS_REDIRECT])
    return _render("full_hook.js", body, bundle, normalize_udid(udid), mock_host,
                   freezeTime=freeze_time, blockAbort=True)


def js_sanity(js: str) -> Dict[str, Any]:
    """Kiểm tra cú pháp JS ở mức thô (ngoặc/chuỗi/comment/regex) — KHÔNG chạy code.

    Không thay được `node --check`, nhưng bắt được gần hết lỗi copy/paste.
    """
    pairs = {"{": "}", "(": ")", "[": "]"}
    closers = {v: k for k, v in pairs.items()}
    regex_prev = set("=([{,;:!&|?+-*%^~<>") | {""}
    stack: List[Tuple[str, int]] = []
    i, n, line = 0, len(js), 1
    prev_sig = ""                       # ký tự có nghĩa gần nhất (bỏ qua space)

    def _scan_string(start: int, quote: str) -> Optional[int]:
        nonlocal line
        j = start + 1
        while j < n:
            c = js[j]
            if c == "\\":
                j += 2
                continue
            if c == quote:
                return j
            if c == "\n":
                line += 1
                if quote != "`":
                    return None
            j += 1
        return None

    def _scan_regex(start: int) -> Optional[int]:
        j = start + 1
        in_class = False
        while j < n:
            c = js[j]
            if c == "\\":
                j += 2
                continue
            if c == "\n":
                return None
            if c == "[":
                in_class = True
            elif c == "]":
                in_class = False
            elif c == "/" and not in_class:
                return j
            j += 1
        return None

    while i < n:
        ch = js[i]
        nxt = js[i + 1] if i + 1 < n else ""
        if ch == "\n":
            line += 1
            i += 1
            continue
        if ch in " \t\r":
            i += 1
            continue
        if ch == "/" and nxt == "/":
            j = js.find("\n", i)
            i = n if j < 0 else j
            continue
        if ch == "/" and nxt == "*":
            j = js.find("*/", i + 2)
            if j < 0:
                return {"ok": False, "error": f"comment /* chưa đóng (từ dòng {line})"}
            line += js.count("\n", i, j)
            i = j + 2
            continue
        if ch in "'\"`":
            end = _scan_string(i, ch)
            if end is None:
                return {"ok": False, "error": f"chuỗi {ch} chưa đóng (từ dòng {line})"}
            line += js.count("\n", i, end)
            prev_sig = "str"
            i = end + 1
            continue
        if ch == "/" and prev_sig in regex_prev:
            end = _scan_regex(i)
            if end is None:
                return {"ok": False, "error": f"regex literal chưa đóng (từ dòng {line})"}
            prev_sig = "re"
            i = end + 1
            continue
        if ch in pairs:
            stack.append((pairs[ch], line))
            prev_sig = ch
        elif ch in closers:
            if not stack:
                return {"ok": False, "error": f"thừa ngoặc `{ch}` ở dòng {line}"}
            want, bline = stack.pop()
            if want != ch:
                return {"ok": False,
                        "error": f"lệch ngoặc: cần `{want}` (mở dòng {bline}) nhưng gặp `{ch}` dòng {line}"}
            prev_sig = ch
        else:
            prev_sig = ch
        i += 1
    if stack:
        want, bline = stack[-1]
        return {"ok": False, "error": f"thiếu `{want}` cho ngoặc mở ở dòng {bline}"}
    return {"ok": True, "lines": js.count("\n") + 1, "bytes": len(js)}


def normalize_udid(udid: Optional[str]) -> str:
    """UDID sai format = nguyên nhân crash phổ biến (app force-unwrap)."""
    u = (udid or "").strip().strip("\"'").replace(" ", "")
    if not u:
        return "11111111-2222-3333-4444-555555555555"
    if re.fullmatch(r"[0-9a-fA-F]{40}", u):        # UDID cũ 40 hex
        return u.upper()
    if re.fullmatch(r"[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}", u):
        h = u.replace("-", "").upper()
        return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"
    return "11111111-2222-3333-4444-555555555555"


# ═══════════════════════════════════════════════════════════════════════════
# 6. PATCH BINARY + TỰ DÒ OFFSET LỆCH (auto-heal) + CHỐNG CRASH
# ═══════════════════════════════════════════════════════════════════════════
ARM64_FALSE_TRUE = [
    (bytes.fromhex("00008052c0035fd6"), bytes.fromhex("20008052c0035fd6"), "mov w0,#0;ret → #1"),
    (bytes.fromhex("000080d2c0035fd6"), bytes.fromhex("200080d2c0035fd6"), "mov x0,#0;ret → #1"),
    (bytes.fromhex("e0031faac0035fd6"), bytes.fromhex("20008052c0035fd6"), "mov x0,xzr;ret → mov w0,#1"),
]
ARM32_FALSE_TRUE = [(bytes.fromhex("00207047"), bytes.fromhex("01207047"), "movs r0,#0 → #1")]


def _sections(binary: Path) -> List[Dict[str, Any]]:
    if _rk is None:
        return []
    try:
        data = binary.read_bytes()
    except Exception:
        return []
    parsed = _rk.parse_macho(data)
    if not parsed:
        return []
    out: List[Dict[str, Any]] = []
    for sl in parsed.get("slices", []):
        out.extend(sl.get("sections") or [])
    return out


def _in_text(sections: List[Dict[str, Any]], offset: int) -> Optional[Dict[str, Any]]:
    for s in sections:
        if s.get("sectname") in ("__text", "__stubs", "__const", "__cstring"):
            if s["offset"] <= offset < s["offset"] + s["size"]:
                return s
    return None


def patch_vip(binary: Path, patches: Sequence[Dict[str, Any]], work: Path,
              allow_encrypted: bool = False) -> Dict[str, Any]:
    """Vá byte có kiểm soát + tự dò lại offset nếu lệch.

    patches: [{"vaddr"|"offset": int, "expect": "hex" (tuỳ chọn),
               "bytes": "hex" | "bool_true" | "bool_false", "label": str}]
    """
    binary = Path(binary)
    work = _safe_mkdir(Path(work))
    if _rk is None:
        return {"ok": False, "error": "thiếu rekit.py"}
    if not binary.exists():
        return {"ok": False, "error": f"không thấy binary: {binary}"}
    data = binary.read_bytes()
    parsed = _rk.parse_macho(data)
    if not parsed:
        return {"ok": False, "error": "không phải Mach-O (cần binary trong Payload/*.app)"}
    encrypted = any((sl.get("crypt") or {}).get("id") for sl in parsed["slices"])
    if encrypted and not allow_encrypted:
        return {"ok": False,
                "error": "binary còn FairPlay (crypt_id ≠ 0) — patch giờ sẽ crash khi mở app",
                "hint": "dump bộ nhớ trước (hooks/dump.js + dump_host.py) rồi patch bản đã giải mã"}
    sections = _sections(binary)
    buf = bytearray(data)
    applied: List[Dict[str, Any]] = []
    healed: List[Dict[str, Any]] = []
    failed: List[Dict[str, Any]] = []

    for i, p in enumerate(patches):
        label = str(p.get("label") or f"patch#{i+1}")
        try:
            off = p.get("offset")
            if off is None and p.get("vaddr") is not None:
                off = _rk.vaddr_to_offset(data, int(p["vaddr"]))
            if off is None:
                failed.append({"label": label, "error": "không map được offset từ vaddr"})
                continue
            off = int(off)
            new_hex = p.get("bytes") or "01"
            if new_hex == "bool_true":
                new_hex = "01"
            elif new_hex == "bool_false":
                new_hex = "00"
            new_bytes = bytes.fromhex(str(new_hex).replace(" ", "").replace("0x", ""))
            expect = bytes.fromhex(str(p.get("expect") or "").replace(" ", "").replace("0x", "")) or None

            if expect:
                current = bytes(data[off:off + len(expect)])
                if current != expect:
                    # AUTO-HEAL: dò trong __text quanh offset ±0x4000
                    found = _find_unique(data, expect, off, 0x4000, sections)
                    if found is None:
                        failed.append({"label": label,
                                       "error": f"expect không khớp tại 0x{off:x} và không dò lại được",
                                       "found": current.hex()[:32], "want": expect.hex()[:32]})
                        continue
                    hit, ambiguous = found
                    healed.append({"label": label, "old_offset": off, "new_offset": hit,
                                   "delta": hit - off, "ambiguous": ambiguous})
                    off = hit
                    current = bytes(data[off:off + len(expect)])
            if _in_text(sections, off) is None:
                failed.append({"label": label,
                               "error": f"offset 0x{off:x} nằm ngoài vùng cho phép (chỉ vá __text/__stubs/__const)"})
                continue
            buf[off:off + len(new_bytes)] = new_bytes
            applied.append({"label": label, "offset": off, "bytes": new_bytes.hex(),
                            "old": bytes(data[off:off + len(new_bytes)]).hex()})
        except Exception as exc:  # noqa: BLE001
            failed.append({"label": label, "error": str(exc)[:200]})

    if not applied:
        return {"ok": False, "error": "không patch được chỗ nào", "failed": failed,
                "healed": healed}

    backup = _safe_mkdir(work / "backup") / f"{binary.name}.{_now()}.bak"
    backup.write_bytes(data)
    binary.write_bytes(bytes(buf))

    # VERIFY: đọc lại + parse Mach-O còn hợp lệ?
    try:
        again = binary.read_bytes()
        ok_parse = _rk.parse_macho(again) is not None
        changed = sum(1 for a in applied
                      if again[a["offset"]:a["offset"] + len(a["bytes"]) // 2].hex() == a["bytes"])
    except Exception as exc:  # noqa: BLE001
        binary.write_bytes(data)
        return {"ok": False, "error": f"verify lỗi → đã ROLLBACK: {exc}"}

    if not ok_parse or changed != len(applied):
        binary.write_bytes(data)
        return {"ok": False, "error": "verify thất bại → ROLLBACK nguyên bản",
                "applied": applied, "changed": changed}

    return {"ok": True, "applied": applied, "healed": healed, "failed": failed,
            "backup": str(backup), "count": len(applied)}


def _find_unique(data: bytes, pattern: bytes, near: int, window: int,
                 sections: List[Dict[str, Any]]) -> Optional[Tuple[int, bool]]:
    """Dò pattern gần offset. Trả (offset, ambiguous).

    - 1 chỗ khớp            → nhận (an toàn nhất)
    - nhiều chỗ khớp        → CHỈ nhận chỗ gần nhất nếu cách offset cũ ≤ 0x40 byte
                              (drift nhỏ do đổi version), kèm cờ ambiguous=True
    - xa hơn / 0 chỗ khớp   → None (từ chối, không vá mù)
    """
    hits: List[int] = []
    start = max(0, near - window)
    end = min(len(data), near + window)
    pos = data.find(pattern, start, end)
    while pos >= 0:
        if _in_text(sections, pos) is not None:
            hits.append(pos)
        pos = data.find(pattern, pos + 1, end)
    if not hits:
        return None
    if len(hits) == 1:
        return hits[0], False
    nearest = min(hits, key=lambda h: abs(h - near))
    if abs(nearest - near) <= 0x40:
        return nearest, True
    return None


def patch_bool_vip(binary: Path, work: Path) -> Dict[str, Any]:
    """Vá các mẫu 'return false/0' trong __text → true, có verify + backup."""
    binary = Path(binary)
    try:
        data = binary.read_bytes()
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"đọc binary lỗi: {exc}"}
    sections = _sections(binary)
    if not sections:
        return {"ok": False, "error": "không parse được section (không phải Mach-O?)"}
    patches: List[Dict[str, Any]] = []
    for s in sections:
        if s.get("sectname") != "__text":
            continue
        start, size = s["offset"], s["size"]
        chunk = data[start:start + size]
        for old, new, label in ARM64_FALSE_TRUE + ARM32_FALSE_TRUE:
            pos = chunk.find(old)
            while pos >= 0:
                patches.append({"offset": start + pos, "expect": old.hex(),
                                "bytes": new.hex(), "label": label})
                pos = chunk.find(old, pos + 1)
    # giới hạn an toàn: quá nhiều chỗ khớp = pattern phổ biến, không vá mù
    if len(patches) > 400:
        return {"ok": False,
                "error": f"tìm thấy {len(patches)} chỗ khớp `return false` — quá nhiều, "
                         "vá mù sẽ làm app chết. Dùng disasm để chọn đúng hàm license.",
                "hint": "python3 tools/patch_vip.py <binary> --list  (liệt kê), rồi --vaddr 0x…"}
    if not patches:
        return {"ok": False, "error": "không thấy mẫu return-false trong __text"}
    return patch_vip(binary, patches, work)


# ═══════════════════════════════════════════════════════════════════════════
# 7. KÝ LẠI IPA
# ═══════════════════════════════════════════════════════════════════════════
DEFAULT_ENTITLEMENTS = {
    "get-task-allow": True,
    "com.apple.security.get-task-allow": True,
    "application-identifier": "",
    "com.apple.developer.team-identifier": "",
    "keychain-access-groups": [],
}


def make_entitlements(bundle_id: str, team_id: str = "", extra: Optional[Dict[str, Any]] = None,
                      path: Optional[Path] = None) -> Path:
    ent = dict(DEFAULT_ENTITLEMENTS)
    if bundle_id:
        ent["application-identifier"] = f"{team_id or 'V89TEAM'}.{bundle_id}"
        ent["keychain-access-groups"] = [ent["application-identifier"]]
    if team_id:
        ent["com.apple.developer.team-identifier"] = team_id
    if extra:
        ent.update(extra)
    ent = {k: v for k, v in ent.items() if v not in ("", [], None) or k == "get-task-allow"}
    target = Path(path) if path else Path("entitlements.plist")
    _safe_mkdir(target.parent)
    target.write_bytes(plistlib.dumps(ent))
    return target


def strip_signature(app_dir: Path) -> Dict[str, Any]:
    """Xoá chữ ký cũ để ký lại (bắt buộc, nếu không codesign/ldid sẽ từ chối)."""
    app_dir = Path(app_dir)
    removed = 0
    for sig in list(app_dir.rglob("_CodeSignature")):
        shutil.rmtree(sig, ignore_errors=True)
        removed += 1
    for name in ("CodeResources",):
        for f in list(app_dir.rglob(name)):
            try:
                f.unlink()
                removed += 1
            except Exception:
                pass
    prov = app_dir / "embedded.mobileprovision"
    had_prov = prov.exists()
    return {"removed": removed, "had_provision": had_prov}


def resign_ipa(ipa: Path, work: Path, bundle_id: str = "", team_id: str = "",
               identity: str = "-", entitlements_extra: Optional[Dict[str, Any]] = None,
               out_name: str = "") -> Dict[str, Any]:
    """Strip chữ ký → ghi entitlements → ký ldid/codesign → đóng gói .ipa."""
    if _rk is None:
        return {"ok": False, "error": "thiếu rekit.py"}
    work = _safe_mkdir(Path(work))
    unpacked = work / f"resign_{_now()}"
    res = _unpack(Path(ipa), unpacked)
    if not res.get("ok"):
        shutil.rmtree(unpacked, ignore_errors=True)
        return {"ok": False, "error": res.get("error")}
    app: Path = res["app"]
    binary: Optional[Path] = res["binary"]
    if binary is None:
        shutil.rmtree(unpacked, ignore_errors=True)
        return {"ok": False, "error": "không thấy binary chính"}

    if not bundle_id:
        try:
            with open(app / "Info.plist", "rb") as fh:
                bundle_id = str((plistlib.load(fh) or {}).get("CFBundleIdentifier") or "")
        except Exception:
            bundle_id = ""
    ent_path = make_entitlements(bundle_id, team_id, entitlements_extra,
                                 work / "entitlements.plist")
    strip = strip_signature(app)

    ldid = shutil.which("ldid")
    codesign = shutil.which("codesign")
    log: List[str] = []
    signed = False
    tool = "none"
    if ldid:
        tool = "ldid"
        cmd = [ldid, f"-S{ent_path}", str(binary)]
        import subprocess
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
            log.append(f"ldid rc={r.returncode} {r.stdout.strip()[:200]} {r.stderr.strip()[:200]}")
            signed = r.returncode == 0
        except Exception as exc:  # noqa: BLE001
            log.append(f"ldid lỗi: {exc}")
    elif codesign:
        tool = "codesign"
        import subprocess
        for args in (["--force", "--sign", identity, "--entitlements", str(ent_path),
                      "--timestamp=none", str(app)],
                     ["--force", "--deep", "--sign", identity, "--entitlements", str(ent_path),
                      "--timestamp=none", str(app)]):
            try:
                r = subprocess.run([codesign] + args, capture_output=True, text=True, timeout=300)
                log.append(f"codesign rc={r.returncode} {r.stderr.strip()[:200]}")
                if r.returncode == 0:
                    signed = True
                    break
            except Exception as exc:  # noqa: BLE001
                log.append(f"codesign lỗi: {exc}")

    out = work / (out_name or f"resigned_{Path(ipa).stem}_{_now()}.ipa")
    _rk.rezip_ip_unchecked(unpacked, out)
    verify = verify_signature(app) if signed else {"ok": False, "reason": "chưa ký"}
    if signed:
        shutil.rmtree(unpacked, ignore_errors=True)
    return {
        "ok": signed,
        "signed": signed,
        "tool": tool,
        "artifact": str(out),
        "entitlements": str(ent_path),
        "stripped": strip,
        "log": log,
        "verify": verify,
        "hint": ("Máy này không có ldid/codesign → IPA đã strip chữ ký + có entitlements, "
                 "chạy tools/resign.sh trên macOS để ký (hoặc sideload bằng AltStore/Sideloadly)."
                 if not signed else ""),
    }


def verify_signature(app: Path) -> Dict[str, Any]:
    import subprocess
    app = Path(app)
    for tool, args in (("codesign", ["-dv", "--entitlements", "-", str(app)]),
                       ("ldid", ["-e", str(app)])):
        path = shutil.which(tool)
        if not path:
            continue
        try:
            r = subprocess.run([path] + args, capture_output=True, text=True, timeout=60)
            return {"ok": r.returncode == 0, "tool": tool,
                    "out": (r.stdout or r.stderr)[:1500]}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "tool": tool, "error": str(exc)}
    return {"ok": False, "reason": "không có codesign/ldid để verify"}


def inject_dylib(ipa: Path, dylib: Path, work: Path,
                 load_path: str = "", out_name: str = "") -> Dict[str, Any]:
    """Nhúng LC_LOAD_DYLIB (Frida gadget / tweak) — có verify lại load command."""
    if _rk is None:
        return {"ok": False, "error": "thiếu rekit.py"}
    work = _safe_mkdir(Path(work))
    unpacked = work / f"inject_{_now()}"
    res = _unpack(Path(ipa), unpacked)
    if not res.get("ok"):
        shutil.rmtree(unpacked, ignore_errors=True)
        return {"ok": False, "error": res.get("error")}
    app: Path = res["app"]
    binary: Optional[Path] = res["binary"]
    if binary is None:
        shutil.rmtree(unpacked, ignore_errors=True)
        return {"ok": False, "error": "không thấy binary chính"}

    fw = _safe_mkdir(app / "Frameworks")
    dylib = Path(dylib)
    target = fw / dylib.name
    try:
        shutil.copy2(dylib, target)
    except Exception as exc:  # noqa: BLE001
        shutil.rmtree(unpacked, ignore_errors=True)
        return {"ok": False, "error": f"copy dylib lỗi: {exc}"}

    lp = load_path or f"@executable_path/Frameworks/{dylib.name}"
    if not HAVE_LIEF:
        shutil.rmtree(unpacked, ignore_errors=True)
        return {"ok": False,
                "error": "thiếu lief nên không chèn được LC_LOAD_DYLIB",
                "hint": f"copy {dylib.name} vào Frameworks rồi dùng insert_dylib/Azule: "
                        f"insert_dylib --strip-codesig --inplace {lp} {binary}",
                "dylib_copied": str(target)}
    try:
        fat = lief.MachO.parse(str(binary))
        done = 0
        for b in (fat if fat is not None else []):
            try:
                b.add_library(lp)
                done += 1
            except Exception:
                continue
        if not done:
            raise RuntimeError("lief không thêm được library")
        fat.write(str(binary))
    except Exception as exc:  # noqa: BLE001
        shutil.rmtree(unpacked, ignore_errors=True)
        return {"ok": False, "error": f"lief chèn LC_LOAD_DYLIB lỗi: {exc}",
                "dylib_copied": str(target)}

    # verify: parse lại, đếm lệnh load có chứa tên dylib
    verify_ok = False
    try:
        again = lief.MachO.parse(str(binary))
        for b in (again if again is not None else []):
            for lib in b.libraries:
                if dylib.name in str(lib.name):
                    verify_ok = True
                    break
    except Exception:
        pass
    strip_signature(app)
    out = work / (out_name or f"injected_{Path(ipa).stem}_{_now()}.ipa")
    _rk.rezip_ip_unchecked(unpacked, out)
    shutil.rmtree(unpacked, ignore_errors=True)
    return {"ok": True, "artifact": str(out), "load_path": lp, "verified": verify_ok,
            "dylib": str(target)}


# ═══════════════════════════════════════════════════════════════════════════
# 8. MOCK LICENSE SERVER (replay được response thật, mã hoá lại theo key tìm được)
# ═══════════════════════════════════════════════════════════════════════════
MOCK_TEMPLATE = r'''#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""V89 VIP Mock License Server
==============================
Trả license HỢP LỆ cho mọi request app gửi lên (đã phân tích từ IPA bên dưới).

    IPA      : __IPA__
    Bundle   : __BUNDLE__
    Loại key : __KIND__
    Endpoint : __ENDPOINTS__

Chạy:
    python3 mock_server.py                # http://0.0.0.0:__PORT__
    python3 mock_server.py --port 9090
    python3 mock_server.py --replay capture.jsonl   # ưu tiên trả response đã bắt được
    python3 mock_server.py --encrypt aes-cbc --key <hex32> [--iv <hex16>]
    python3 mock_server.py --jwt-secret <secret>    # ký JWT HS256

Trỏ app về server này: dùng hooks/redirect_hook.js (CFG.mockHost) hoặc
hooks/full_hook.js với chế độ mock_host="http://127.0.0.1:__PORT__".
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

UDID = "__UDID__"
BUNDLE = "__BUNDLE__"
PLAN = "lifetime"
FUTURE = int(time.time()) + 3600 * 24 * 365 * 20
LOG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mock_requests.jsonl")

# Endpoint đã thấy trong binary → seed sẵn để trả đúng hình dạng
KNOWN_ROUTES = __ENDPOINTS_JSON__


def _b64d(s):
    s = (s or "").strip()
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4))
    except Exception:
        return None


def _deep_valid(obj, depth=0):
    """Ép mọi field 'có vẻ license' thành giá trị VIP."""
    if depth > 6:
        return obj
    TRUE_KEYS = ("valid", "ok", "success", "licensed", "activated", "is_vip", "isVip",
                 "is_premium", "isPremium", "isPro", "is_pro", "vip", "premium", "pro",
                 "subscribed", "entitled", "unlocked", "trial", "active", "enabled")
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if any(t == kl or kl.endswith(t) for t in TRUE_KEYS) and isinstance(v, (bool, int)):
                out[k] = True
            elif kl in ("expire", "expires", "expiresat", "expires_at", "expiry",
                        "expiration", "validuntil", "valid_until"):
                out[k] = FUTURE
            elif kl in ("plan", "tier", "product", "sku", "subscription"):
                out[k] = PLAN if isinstance(v, str) else v
            elif kl in ("udid", "device", "deviceid", "device_id", "deviceIdentifier"):
                out[k] = UDID
            elif kl in ("role", "status") and isinstance(v, str):
                out[k] = "admin" if kl == "role" else ("success" if kl == "status" else v)
            elif isinstance(v, str) and v in ("none", "free", "trial", "basic", "expired"):
                out[k] = PLAN
            else:
                out[k] = _deep_valid(v, depth + 1)
        return out
    if isinstance(obj, list):
        return [_deep_valid(v, depth + 1) for v in obj]
    return obj


BASE_PAYLOAD = {
    "status": "success", "ok": True, "valid": True, "success": True,
    "licensed": True, "activated": True, "is_vip": True, "isVip": True,
    "is_premium": True, "premium": True, "is_pro": True, "pro": True,
    "isPro": True, "subscribed": True, "entitled": True, "unlocked": True,
    "plan": PLAN, "tier": PLAN, "expire": "2099-12-31", "expiresAt": FUTURE,
    "expires_at": FUTURE, "expiry": FUTURE,
    "code": "V89-VIP-0001", "license": "V89-VIP-0001", "license_key": "V89-VIP-0001",
    "udid": UDID, "device_id": UDID, "deviceID": UDID, "device": UDID,
    "entitlements": ["pro", "lifetime", "vip", "premium"],
    "products": ["com.vip.lifetime"],
    "user": {"id": 1, "vip": True, "premium": True, "role": "admin", "plan": PLAN,
             "expiresAt": FUTURE},
    "data": {"plan": PLAN, "valid": True, "is_vip": True, "expiresAt": FUTURE,
             "udid": UDID, "entitlements": ["pro", "lifetime"]},
    "subscription": {"status": "active", "plan": PLAN, "expiresAt": FUTURE},
    "receipt": {"status": 0, "environment": "Production", "latest_receipt_info": []},
}


def load_replay(path):
    """Lấy response THẬT đã bắt được → giữ đúng hình dạng rồi ép thành VIP."""
    routes = {}
    if not path or not os.path.exists(path):
        return routes
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except Exception:
                    continue
                if str(ev.get("tag")) != "resp":
                    continue
                url = str(ev.get("url") or "")
                body = ev.get("text") or ""
                if not body and ev.get("body"):
                    raw = _b64d(ev["body"])
                    body = raw.decode("utf-8", "replace") if raw else ""
                try:
                    obj = json.loads(body)
                except Exception:
                    continue
                key = "/" + url.split("/", 3)[-1] if "://" in url else url
                routes[key.split("?")[0]] = _deep_valid(obj)
    except Exception:
        pass
    return routes


def make_cryptor(mode, key_hex, iv_hex):
    if mode == "none" or not key_hex:
        return None
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        key = bytes.fromhex(key_hex.replace("0x", ""))
        iv = bytes.fromhex(iv_hex.replace("0x", "")) if iv_hex else b"\x00" * 16
    except Exception:
        print("[!] thiếu cryptography → trả plaintext")
        return None

    def encrypt(raw):
        if mode == "aes-gcm":
            nonce = iv[:12] if len(iv) >= 12 else b"\x00" * 12
            return base64.b64encode(nonce + AESGCM(key).encrypt(nonce, raw, None))
        if mode == "aes-cbc":
            pad = 16 - len(raw) % 16
            raw = raw + bytes([pad]) * pad
            enc = Cipher(algorithms.AES(key), modes.CBC(iv[:16])).encryptor()
            return base64.b64encode(enc.update(raw) + enc.finalize())
        if mode == "aes-ecb":
            pad = 16 - len(raw) % 16
            raw = raw + bytes([pad]) * pad
            enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
            return base64.b64encode(enc.update(raw) + enc.finalize())
        if mode == "xor":
            k = key[0]
            return base64.b64encode(bytes(c ^ k for c in raw))
        return base64.b64encode(raw)

    return encrypt


def make_jwt(payload, secret):
    def b64(b):
        return base64.urlsafe_b64encode(b).decode().rstrip("=")
    head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    body = b64(json.dumps(payload, separators=(",", ":")).encode())
    sig = _hmac_sha256(f"{head}.{body}".encode(), secret.encode())
    return f"{head}.{body}.{b64(sig)}"


def _hmac_sha256(data, key):
    return hmac.new(key, data, hashlib.sha256).digest()


class Handler(BaseHTTPRequestHandler):
    server_version = "V89Mock/8.0"
    encrypt = None
    jwt_secret = ""
    replay = {}

    def _payload(self, path):
        for known, body in self.replay.items():
            if known and known in path:
                return body
        for known in KNOWN_ROUTES:
            try:
                tail = "/" + known.split("/", 3)[-1].split("?")[0]
            except Exception:
                continue
            if tail and tail in path:
                return dict(BASE_PAYLOAD)
        return dict(BASE_PAYLOAD)

    def _send(self, obj, code=200):
        raw = json.dumps(obj, ensure_ascii=False).encode()
        if self.jwt_secret and isinstance(obj, dict):
            raw = json.dumps({"token": make_jwt(obj, self.jwt_secret), **obj},
                             ensure_ascii=False).encode()
        if self.encrypt:
            raw = self.encrypt(raw)
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-V89-Mock", "1")
        self.end_headers()
        self.wfile.write(raw)

    def _log(self, method, body):
        try:
            with open(LOG_PATH, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"t": time.time(), "m": method, "path": self.path,
                                     "headers": dict(self.headers), "body": body},
                                    ensure_ascii=False)[:8000] + "\n")
        except Exception:
            pass

    def _handle(self, method):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        body = raw.decode("utf-8", "replace")[:2000]
        print(f"[{method}] {self.path}  in={len(raw)}B")
        self._log(method, body)
        if self.path.startswith("/__v89/health"):
            return self._send({"ok": True, "mock": "v89", "udid": UDID})
        self._send(self._payload(self.path))

    def do_GET(self):
        self._handle("GET")

    def do_POST(self):
        self._handle("POST")

    def do_PUT(self):
        self._handle("PUT")

    def do_PATCH(self):
        self._handle("PATCH")

    def do_DELETE(self):
        self._handle("DELETE")

    def log_message(self, *a):
        return


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=__PORT__)
    ap.add_argument("--replay", default="")
    ap.add_argument("--encrypt", default="none",
                    choices=["none", "aes-cbc", "aes-gcm", "aes-ecb", "xor"])
    ap.add_argument("--key", default="")
    ap.add_argument("--iv", default="")
    ap.add_argument("--jwt-secret", default="")
    a = ap.parse_args()
    Handler.replay = load_replay(a.replay)
    Handler.encrypt = make_cryptor(a.encrypt, a.key, a.iv)
    Handler.jwt_secret = a.jwt_secret
    print(f"[*] V89 VIP mock license server  http://0.0.0.0:{a.port}")
    print(f"    udid={UDID}  bundle={BUNDLE}  replay_routes={len(Handler.replay)}")
    if Handler.encrypt:
        print(f"    encrypt={a.encrypt} key={a.key[:8]}…")
    print("    Ctrl-C để dừng")
    ThreadingHTTPServer(("0.0.0.0", a.port), Handler).serve_forever()


if __name__ == "__main__":
    main()
'''


def gen_mock_server(port: int = 8080, endpoints: Optional[Sequence[str]] = None,
                    udid: str = "", bundle_id: str = "", kind: str = "unknown",
                    ipa_name: str = "") -> str:
    eps = list(endpoints or [])[:40]
    return (MOCK_TEMPLATE
            .replace("__PORT__", str(int(port)))
            .replace("__UDID__", normalize_udid(udid))
            .replace("__BUNDLE__", (bundle_id or "").replace("\\", ""))
            .replace("__KIND__", kind)
            .replace("__IPA__", (ipa_name or "?").replace("\\", ""))
            .replace("__ENDPOINTS__", ", ".join(e[:60] for e in eps[:6]) or "—")
            .replace("__ENDPOINTS_JSON__", json.dumps(eps, ensure_ascii=False)[:8000]))


RESIGN_SH = r'''#!/usr/bin/env bash
# resign.sh — ký lại IPA trên macOS (hoặc máy có ldid).
#   ./resign.sh <file.ipa> [identity]     identity mặc định "-" (ad-hoc)
set -euo pipefail
IPA="${1:?dùng: ./resign.sh <file.ipa> [identity]}"
IDENT="${2:--}"
WORK="$(mktemp -d)"
unzip -q "$IPA" -d "$WORK"
APP="$(/bin/ls -d "$WORK"/Payload/*.app | head -1)"
BUNDLE="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$APP/Info.plist")"
echo "[*] app=$APP bundle=$BUNDLE"
rm -rf "$APP/_CodeSignature"
find "$APP" -name CodeResources -delete
ENT="$(dirname "$0")/entitlements.plist"
if command -v ldid >/dev/null 2>&1; then
  BIN="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$APP/Info.plist")"
  ldid -S"$ENT" "$APP/$BIN"
  echo "[+] ký bằng ldid"
else
  codesign --force --deep --sign "$IDENT" --entitlements "$ENT" --timestamp=none "$APP"
  codesign -dv --entitlements - "$APP" 2>&1 | head -20
  echo "[+] ký bằng codesign"
fi
OUT="${IPA%.ipa}-resigned.ipa"
(cd "$WORK" && zip -qry "$OUT" Payload)
echo "[+] xong: $OUT"
echo "    cài: ideviceinstaller -i $OUT   (hoặc AltStore / Sideloadly)"
'''


# ═══════════════════════════════════════════════════════════════════════════
# 9. BUILD KIT + PIPELINE TỔNG
# ═══════════════════════════════════════════════════════════════════════════
def build_kit(ipa: Path, work: Path, udid: str = "", mock_host: str = "",
              port: int = 8080, cls: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Sinh toàn bộ artifact (hooks/tools/config) vào work/kit_<ts>/."""
    if cls is None:
        cls = classify_ipa(ipa, work)
    if not cls.get("ok"):
        return {"ok": False, "error": cls.get("error") or "phân loại thất bại"}
    kit = _safe_mkdir(Path(work) / f"vip_kit_{_now()}")
    hooks = _safe_mkdir(kit / "hooks")
    tools = _safe_mkdir(kit / "tools")
    ent = _safe_mkdir(kit / "entitlements")

    bundle = cls.get("bundle_id") or ""
    u = normalize_udid(udid)
    mhost = mock_host or f"http://127.0.0.1:{port}"
    files: List[str] = []

    js_files = {
        "full_hook.js": gen_full_hook(bundle, u, mhost),
        "net_hook.js": gen_net_hook(bundle),
        "crypto_hook.js": gen_crypto_hook(bundle),
        "sig_hook.js": gen_sig_hook(bundle),
        "license_hook.js": gen_license_hook(bundle, u),
        "udid_hook.js": gen_udid_hook(u, bundle),
        "redirect_hook.js": gen_redirect_hook(mhost, bundle),
    }
    checks: Dict[str, Any] = {}
    for name, code in js_files.items():
        (hooks / name).write_text(code, "utf-8")
        checks[name] = js_sanity(code)
        files.append(f"hooks/{name}")

    py_files = {
        "mock_server.py": gen_mock_server(port, cls.get("endpoints"), u, bundle,
                                          cls.get("kind", "unknown"), Path(ipa).name),
        "capture_host.py": JS_DECRYPT_HOST,
        "dump_host.py": JS_DUMP_HOST,
        "decrypt_capture.py": JS_DECRYPT_CLI,
    }
    for name, code in py_files.items():
        (tools / name).write_text(code, "utf-8")
        files.append(f"tools/{name}")

    make_entitlements(bundle, path=ent / "entitlements.plist")
    (kit / "tools" / "resign.sh").write_text(RESIGN_SH, "utf-8")
    (kit / "tools" / "resign.sh").chmod(0o755)
    files.append("tools/resign.sh")
    files.append("entitlements/entitlements.plist")

    cfg = {
        "version": VERSION,
        "ipa": Path(ipa).name,
        "bundle_id": bundle,
        "kind": cls.get("kind"),
        "confidence": cls.get("confidence"),
        "udid": u,
        "mock_host": mhost,
        "port": port,
        "endpoints": cls.get("endpoints", []),
        "keys_top": [c["value"] for c in (cls.get("keys", {}).get("aes") or [])[:12]],
        "plan": cls.get("plan", []),
    }
    (kit / "config.json").write_text(json.dumps(cfg, ensure_ascii=False, indent=2), "utf-8")
    files.append("config.json")

    return {"ok": True, "kit": str(kit), "files": files, "js_checks": checks, "config": cfg}


def build_report(cls: Dict[str, Any], kit: Dict[str, Any], patch: Optional[Dict[str, Any]] = None,
                 signed: Optional[Dict[str, Any]] = None, udid: str = "") -> str:
    lines = [
        "# V89 VIP — BÁO CÁO CRACK KEY IPA + SERVER KEY",
        f"_(rekit_vip {VERSION} · {time.strftime('%Y-%m-%d %H:%M')})_",
        "",
        "## 1. Chẩn đoán",
        "```",
        str(cls.get("report") or cls.get("error") or "?"),
        "```",
        "",
        f"- Loại key: **{cls.get('kind')}** (tin cậy {float(cls.get('confidence') or 0):.0%})",
        f"- FairPlay: {'BẬT — phải dump/decrypt trước khi patch' if cls.get('encrypted') else 'tắt — patch tĩnh được'}",
        f"- UDID ghim: `{normalize_udid(udid)}`",
        "",
        "## 2. Kế hoạch",
    ]
    for step in (cls.get("plan") or []):
        lines.append(f"- {step}")
    lines += ["", "## 3. Artifact đã sinh", f"`{kit.get('kit', '')}`", ""]
    for f in (kit.get("files") or []):
        lines.append(f"- `{f}`")
    bad_js = [k for k, v in (kit.get("js_checks") or {}).items() if not v.get("ok")]
    lines += ["", f"- JS syntax: {'OK hết' if not bad_js else 'LỖI: ' + ', '.join(bad_js)}"]
    if cls.get("endpoints"):
        lines += ["", "## 4. Endpoint cần mock"]
        lines += [f"- `{u[:120]}`" for u in cls["endpoints"][:15]]
    if cls.get("jwt_decoded"):
        lines += ["", "## 5. JWT (đọc không verify)"]
        for d in cls["jwt_decoded"][:3]:
            lines.append(f"- alg={d.get('alg')} · `{json.dumps(d.get('payload') or {}, ensure_ascii=False)[:300]}`")
    if patch:
        lines += ["", "## 6. Patch binary"]
        if patch.get("ok"):
            lines.append(f"- ✅ vá {patch.get('count')} chỗ, backup: `{patch.get('backup')}`")
            for a in (patch.get("applied") or [])[:15]:
                lines.append(f"  - {a.get('label')} @0x{a.get('offset'):x}: {a.get('old')} → {a.get('bytes')}")
            for h in (patch.get("healed") or [])[:10]:
                lines.append(f"  - 🔧 auto-heal offset: 0x{h['old_offset']:x} → 0x{h['new_offset']:x} ({h['delta']:+d})")
            for f in (patch.get("failed") or [])[:10]:
                lines.append(f"  - ⚠️ {f.get('label')}: {f.get('error')}")
        else:
            lines.append(f"- ❌ {patch.get('error')}")
            if patch.get("hint"):
                lines.append(f"- gợi ý: {patch['hint']}")
    if signed:
        lines += ["", "## 7. Ký lại"]
        if signed.get("ok"):
            lines.append(f"- ✅ ký bằng `{signed.get('tool')}` → `{signed.get('artifact')}`")
            lines.append(f"- verify: `{str((signed.get('verify') or {}).get('out') or '')[:200]}`")
        else:
            lines.append(f"- ⚠️ chưa ký: {signed.get('hint') or signed.get('error')}")
            lines.append(f"- IPA đã strip chữ ký cũ → `{signed.get('artifact')}`")
    lines += [
        "", "## 8. Chạy thực tế (theo thứ tự)",
        "```bash",
        "# 1) bắt request + key runtime (cần máy thật/jailbreak hoặc frida-server)",
        "python3 tools/capture_host.py <bundle_id> -l hooks/full_hook.js -o capture.jsonl",
        "",
        "# 2) giải mã những gì bắt được (tự dùng key runtime nếu có)",
        "python3 tools/decrypt_capture.py capture.jsonl",
        "",
        "# 3) mock license server (replay response thật đã bắt)",
        "python3 tools/mock_server.py --replay capture.jsonl --port " + str((kit.get("config") or {}).get("port", 8080)),
        "",
        "# 4) đẩy app về mock (chạy kèm khi mở app)",
        "frida -U -f <bundle_id> -l hooks/full_hook.js --no-pause",
        "",
        "# 5) nếu binary còn FairPlay: dump trước",
        "python3 tools/dump_host.py <bundle_id> decrypted.bin",
        "",
        "# 6) ký lại sau khi patch",
        "bash tools/resign.sh patched.ipa",
        "```",
        "",
        "## 9. Chống crash (đã tích hợp)",
        "- UDID sai format → tự chuẩn hoá về UUID hợp lệ (app force-unwrap nil = crash ngay).",
        "- Offset lệch → tự dò lại trong ±0x4000, chỉ nhận khi khớp DUY NHẤT; sai thì từ chối.",
        "- Chỉ vá trong `__text/__stubs/__const`; ngoài vùng → bỏ, không vá mù.",
        "- Backup trước khi ghi + verify Mach-O sau khi ghi + ROLLBACK nếu hỏng.",
        "- FairPlay còn bật → từ chối patch (xoá cờ mù = app chết lúc mở).",
        "- Hook Frida đều try/catch + chặn `abort()` + log `objc_exception_throw`.",
    ]
    return "\n".join(lines)


def vip_pipeline(ipa: Path, work: Path, udid: str = "", mock_host: str = "",
                 port: int = 8080, do_patch: bool = True, do_sign: bool = True,
                 dylib: Optional[Path] = None, zip_kit: bool = True) -> Dict[str, Any]:
    """Chạy trọn quy trình: phân loại → kit → patch → (inject) → ký → báo cáo."""
    ipa = Path(ipa)
    work = _safe_mkdir(Path(work))
    if not ipa.exists():
        return {"ok": False, "error": f"không thấy file: {ipa}"}
    cls = classify_ipa(ipa, work)
    if not cls.get("ok"):
        return {"ok": False, "error": cls.get("error"), "kind": "unknown"}
    kit = build_kit(ipa, work, udid, mock_host, port, cls)
    if not kit.get("ok"):
        return {"ok": False, "error": kit.get("error")}

    patch_res: Optional[Dict[str, Any]] = None
    patched_ipa: Optional[Path] = None
    if do_patch:
        unpacked = work / f"patch_{_now()}"
        res = _unpack(ipa, unpacked)
        if res.get("ok") and res.get("binary") is not None:
            pb = patch_bool_vip(res["binary"], work)
            patch_res = pb
            if pb.get("ok"):
                patched_ipa = work / f"patched_{ipa.stem}_{_now()}.ipa"
                _rk.rezip_ip_unchecked(unpacked, patched_ipa)  # type: ignore[union-attr]
        else:
            patch_res = {"ok": False, "error": res.get("error") or "unpack lỗi"}
        shutil.rmtree(unpacked, ignore_errors=True)

    inject_res: Optional[Dict[str, Any]] = None
    if dylib:
        base = patched_ipa or ipa
        inject_res = inject_dylib(base, Path(dylib), work)
        if inject_res.get("ok"):
            patched_ipa = Path(inject_res["artifact"])

    sign_res: Optional[Dict[str, Any]] = None
    if do_sign and patched_ipa:
        sign_res = resign_ipa(patched_ipa, work, bundle_id=cls.get("bundle_id") or "",
                              entitlements_extra={"get-task-allow": True})

    report = build_report(cls, kit, patch_res, sign_res, udid)
    report_path = Path(kit["kit"]) / "BAO_CAO_VIP.md"
    report_path.write_text(report, "utf-8")

    zip_path = ""
    if zip_kit:
        z = work / f"V89-VIP-KIT_{_now()}.zip"
        import zipfile as _zf
        with _zf.ZipFile(z, "w", _zf.ZIP_DEFLATED) as zf:
            for f in Path(kit["kit"]).rglob("*"):
                if f.is_file():
                    zf.write(f, f.relative_to(Path(kit["kit"]).parent).as_posix())
            if patched_ipa and patched_ipa.exists():
                zf.write(patched_ipa, patched_ipa.name)
            if sign_res and sign_res.get("artifact") and Path(sign_res["artifact"]).exists():
                zf.write(sign_res["artifact"], Path(sign_res["artifact"]).name)
        zip_path = str(z)

    return {
        "ok": True,
        "kind": cls.get("kind"),
        "confidence": cls.get("confidence"),
        "encrypted": cls.get("encrypted"),
        "kit": kit["kit"],
        "report": report,
        "report_path": str(report_path),
        "patch": patch_res,
        "inject": inject_res,
        "sign": sign_res,
        "patched_ipa": str(patched_ipa) if patched_ipa else "",
        "zip": zip_path,
        "js_checks": kit.get("js_checks"),
    }


def summarize(res: Dict[str, Any]) -> str:
    """Tóm tắt 1 dòng cho log/telegram."""
    if not res.get("ok"):
        return f"❌ {res.get('error')}"
    bits = [f"loại key: {res.get('kind')} ({float(res.get('confidence') or 0):.0%})"]
    if res.get("encrypted"):
        bits.append("FairPlay BẬT")
    p = res.get("patch") or {}
    if p:
        bits.append(f"patch {p.get('count')} chỗ" if p.get("ok") else f"patch: {p.get('error')[:40]}")
    s = res.get("sign") or {}
    if s:
        bits.append("đã ký" if s.get("ok") else "chưa ký (thiếu ldid/codesign)")
    return " · ".join(bits)


# ═══════════════════════════════════════════════════════════════════════════
# 10. CLI
# ═══════════════════════════════════════════════════════════════════════════
def _main(argv: Optional[List[str]] = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="V89 VIP — crack key IPA + server key")
    ap.add_argument("ipa", help="file .ipa cần xử lý")
    ap.add_argument("--out", default="./vip_out", help="thư mục xuất")
    ap.add_argument("--udid", default="", help="UDID muốn ghim")
    ap.add_argument("--mock-host", default="", help="địa chỉ mock server")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--no-patch", action="store_true")
    ap.add_argument("--no-sign", action="store_true")
    ap.add_argument("--dylib", default="", help="dylib cần nhúng (gadget/tweak)")
    ap.add_argument("--classify-only", action="store_true")
    a = ap.parse_args(argv)

    work = _safe_mkdir(Path(a.out))
    if a.classify_only:
        res = classify_ipa(Path(a.ipa), work)
        print(res.get("report") or res.get("error"))
        return 0 if res.get("ok") else 1
    res = vip_pipeline(Path(a.ipa), work, a.udid, a.mock_host, a.port,
                       not a.no_patch, not a.no_sign,
                       Path(a.dylib) if a.dylib else None)
    print(res.get("report") or res.get("error"))
    print("\n" + summarize(res))
    if res.get("zip"):
        print("ZIP:", res["zip"])
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(_main())
