#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""[VIP-INTEGRATION] iparev.py — dịch ngược IPA để crack key (pipeline tĩnh, không GUI).

Mục tiêu: từ 1 file .ipa / Mach-O / app bundle → báo cáo có địa chỉ & hàm cụ thể:
  1. Thông tin bundle: bundle id, executable, archs, encrypted (FairPlay cryptid).
  2. Load commands: dylibs, sections, symtab.
  3. Bề mặt license/key: endpoint HTTP, URL path, chuỗi thông báo lỗi license,
     class/method ObjC liên quan, symbol liên quan (license/check/verify/auth…).
  4. Crypto đang dùng: SecKeyVerifySignature / SecKeyRawVerify / CC_SHA256 /
     CCCrypt / CCHmac / CommonCrypto / CryptoKit / certificate pinning.
  5. Ứng viên "key": JWT, base64 blob, hex key, PEM, hằng số trong __cstring.
  6. Phân loại kiểu kiểm tra key: on-device / HMAC / JWT / license-key / UDID /
     remote-signature / FairPlay.
  7. Kế hoạch crack (patch plan): chỗ vá cụ thể (selector, offset section,
     symbol) + lệnh kiểm chứng.

Dùng stdlib + lief (nếu có). Không phụ thuộc aiogram/bot.py để test độc lập.
"""

from __future__ import annotations

import json
import os
import plistlib
import re
import struct
import zipfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

try:  # optional, repo đã có trong requirements
    import lief  # type: ignore
    HAS_LIEF = True
except Exception:  # noqa: BLE001
    lief = None  # type: ignore
    HAS_LIEF = False

# ── Mach-O constants ─────────────────────────────────────────────────────────
MH_MAGIC = 0xFEEDFACE
MH_CIGAM = 0xCEFAEDFE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA

LC_SEGMENT = 0x1
LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C
LC_SYMTAB = 0x02

CPU_ARCH = {
    12: "arm", 0x0100000C: "arm64", 0x0200000C: "arm64_32",
    7: "i386", 0x01000007: "x86_64",
}


def _u32(buf: bytes, off: int) -> int:
    return struct.unpack_from("<I", buf, off)[0]


def _u16(buf: bytes, off: int) -> int:
    return struct.unpack_from("<H", buf, off)[0]


def _cstr(buf: bytes, off: int, max_len: int = 64) -> str:
    if off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\x00", off, min(len(buf), off + max_len))
    if end < 0:
        end = min(len(buf), off + max_len)
    return buf[off:end].decode("utf-8", "replace")


def _fix_dylib_name(name: str) -> str:
    return name.split("(", 1)[0].strip()


# ── Mach-O parser ────────────────────────────────────────────────────────────
def parse_macho(data: bytes, depth: int = 0) -> Dict[str, Any]:
    """Parse 1 slice Mach-O (64-bit hoặc 32-bit). Trả dict info."""
    info: Dict[str, Any] = {
        "arch": "?", "cputype": 0, "filetype": 0, "ncmds": 0,
        "sections": [], "dylibs": [], "encrypted": False, "cryptid": 0,
        "symtab": {"symoff": 0, "nsyms": 0, "stroff": 0, "strsize": 0},
        "symbols": [], "size": len(data),
    }
    if len(data) < 28:
        return info
    magic = _u32(data, 0)
    is64 = magic in (MH_MAGIC_64, MH_CIGAM_64)
    if magic not in (MH_MAGIC, MH_CIGAM, MH_MAGIC_64, MH_CIGAM_64):
        return info
    cputype = _u32(data, 4)
    info["cputype"] = cputype
    info["arch"] = CPU_ARCH.get(cputype, f"cpu_{cputype:x}")
    info["filetype"] = _u32(data, 12)
    ncmds = _u32(data, 16)
    info["ncmds"] = ncmds
    off = 32 if is64 else 28

    for _ in range(min(ncmds, 512)):
        if off + 8 > len(data):
            break
        cmd = _u32(data, off)
        cmdsize = _u32(data, off + 4)
        if cmdsize < 8:
            break

        if cmd == LC_SEGMENT_64 and off + 72 <= len(data):
            segname = data[off + 8:off + 24].split(b"\x00")[0].decode("utf-8", "replace")
            nsects = _u32(data, off + 64)
            soff = off + 72
            for _s in range(min(nsects, 64)):
                if soff + 80 > len(data):
                    break
                sectname = data[soff:soff + 16].split(b"\x00")[0].decode("utf-8", "replace")
                sseg = data[soff + 16:soff + 32].split(b"\x00")[0].decode("utf-8", "replace") or segname
                addr = struct.unpack_from("<Q", data, soff + 32)[0]
                size = struct.unpack_from("<Q", data, soff + 40)[0]
                foff = _u32(data, soff + 48)
                info["sections"].append({
                    "seg": sseg, "sect": sectname, "addr": addr, "size": size, "offset": foff,
                })
                soff += 80

        elif cmd == LC_SEGMENT and off + 56 <= len(data):
            segname = data[off + 8:off + 24].split(b"\x00")[0].decode("utf-8", "replace")
            nsects = _u32(data, off + 48)
            soff = off + 56
            for _s in range(min(nsects, 64)):
                if soff + 68 > len(data):
                    break
                sectname = data[soff:soff + 16].split(b"\x00")[0].decode("utf-8", "replace")
                sseg = data[soff + 16:soff + 32].split(b"\x00")[0].decode("utf-8", "replace") or segname
                addr = _u32(data, soff + 32)
                size = _u32(data, soff + 40)
                foff = _u32(data, soff + 48)
                info["sections"].append({
                    "seg": sseg, "sect": sectname, "addr": addr, "size": size, "offset": foff,
                })
                soff += 68

        elif cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB):
            if off + 12 <= len(data):
                name_off = _u32(data, off + 8)
                info["dylibs"].append(_fix_dylib_name(_cstr(data, off + name_off, 256)))

        elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
            if off + 20 <= len(data):
                cryptid = _u32(data, off + 16)
                info["cryptid"] = cryptid
                info["encrypted"] = cryptid != 0

        elif cmd == LC_SYMTAB:
            if off + 24 <= len(data):
                info["symtab"] = {
                    "symoff": _u32(data, off + 8), "nsyms": _u32(data, off + 12),
                    "stroff": _u32(data, off + 16), "strsize": _u32(data, off + 20),
                }
        off += cmdsize

    # symbol names
    st = info["symtab"]
    if st["nsyms"] and st["symoff"] and st["stroff"] and st["stroff"] < len(data):
        entry = 16 if is64 else 12
        names: List[str] = []
        max_syms = min(st["nsyms"], 200000)
        for i in range(max_syms):
            pos = st["symoff"] + i * entry
            if pos + entry > len(data):
                break
            n_strx = _u32(data, pos)
            if n_strx == 0:
                continue
            name = _cstr(data, st["stroff"] + n_strx, 200)
            if name:
                names.append(name)
        info["symbols"] = names
    return info


def parse_binary(data: bytes) -> Dict[str, Any]:
    """Parse thin hoặc fat Mach-O. Trả {'slices': [...], 'fat': bool}."""
    out: Dict[str, Any] = {"fat": False, "slices": [], "ok": False}
    if not data:
        return out
    magic = struct.unpack_from(">I", data, 0)[0] if len(data) >= 4 else 0
    if magic in (FAT_MAGIC, FAT_CIGAM) and len(data) >= 8:
        out["fat"] = True
        nfat = struct.unpack_from(">I", data, 4)[0]
        if 0 < nfat <= 32:
            for i in range(nfat):
                base = 8 + i * 20
                if base + 20 > len(data):
                    break
                cputype, cpusub, offset, size, align = struct.unpack_from(">IIIII", data, base)
                blob = data[offset:offset + size]
                sl = parse_macho(blob)
                sl["fat_offset"] = offset
                sl["fat_size"] = size
                sl["cputype_fat"] = cputype
                out["slices"].append(sl)
            out["ok"] = bool(out["slices"])
            return out
    sl = parse_macho(data)
    out["slices"].append(sl)
    out["ok"] = sl["arch"] != "?" or len(data) > 0
    return out


# ── trích chuỗi ──────────────────────────────────────────────────────────────
_RX_PRINTABLE = re.compile(rb"[\x20-\x7e]{4,}")
_RX_URL = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,200}")
_RX_JWT = re.compile(rb"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}")
_RX_B64 = re.compile(r"^[A-Za-z0-9+/]{24,}={0,2}$")
_RX_HEXKEY = re.compile(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$")
_RX_PEM = re.compile(rb"-----BEGIN [A-Z ]+-----")

LICENSE_WORDS = (
    "license", "licence", "key", "serial", "activate", "activation", "verify",
    "validate", "validation", "trial", "expire", "expired", "premium", "pro",
    "purchase", "receipt", "entitlement", "subscription", "unauthorized",
    "unlicensed", "invalid", "signature", "udid", "device", "bản quyền",
    "không hợp lệ", "hết hạn", "kích hoạt", "chưa mua",
)
CRYPTO_WORDS = (
    "SecKeyVerifySignature", "SecKeyRawVerify", "SecKeyCreateSignature",
    "SecKeyCopyPublicKey", "SecPolicyCreateSSL", "SecTrustEvaluate",
    "SecTrustEvaluateWithError", "CC_SHA256", "CC_SHA1", "CC_MD5", "CCCrypt",
    "CCHmac", "CCHmacInit", "CCHmacUpdate", "CCKeyDerivationPBKDF",
    "CommonCrypto", "CryptoKit", "SecRandomCopyBytes", "AES", "AESGCM",
    "ChaChaPoly", "RSA", "ECDSA", "Ed25519", "Curve25519", "HMAC", "base64",
    "NSURLSession", "URLSession", "NSURLRequest", "AFNetworking", "Alamofire",
    "MMKV", "UserDefaults", "Keychain", "SecItemCopyMatching", "NSUserDefaults",
)
OBJC_RX = re.compile(
    r"(licen[cs]e|key|serial|activat|verif|validat|auth|premium|pro\b|trial|"
    r"expire|purchase|receipt|entitle|subscri|udid|device|gate|crack|bypass|check)",
    re.I,
)
ENDPOINT_HINTS = (
    "/api/", "/v1/", "/v2/", "validate", "verify", "activate", "license",
    "check", "auth", "key", "login", "device", "register", "sign",
)


def extract_strings_from_binary(data: bytes, limit: int = 8000) -> List[str]:
    out: List[str] = []
    for m in _RX_PRINTABLE.finditer(data):
        s = m.group(0).decode("ascii", "replace")
        out.append(s)
        if len(out) >= limit:
            break
    return out


def read_symbol_strings(bininfo: Dict[str, Any]) -> List[str]:
    """Đọc các section chứa chuỗi ObjC (__cstring, __objc_methname, __objc_classname)."""
    return list(bininfo.get("symbols") or [])


def _section_bytes(data: bytes, sec: Dict[str, Any]) -> bytes:
    off = int(sec.get("offset") or 0)
    size = int(sec.get("size") or 0)
    if off <= 0 or size <= 0 or off >= len(data):
        return b""
    return data[off:off + min(size, 16 * 1024 * 1024)]


def scan_protections(info: Dict[str, Any], strings: Iterable[str]) -> Dict[str, Any]:
    blob = "\n".join(strings)
    found = {w: (w in blob) for w in CRYPTO_WORDS}
    return {
        "encrypted": bool(info.get("encrypted")),
        "crypto": [k for k, v in found.items() if v],
        "pinning": any(x in blob for x in ("SecTrustEvaluate", "SecPolicyCreateSSL", "TrustKit", "SSLKillSwitch")),
        "anti_debug": any(x in blob for x in ("PT_DENY_ATTACH", "sysctl", "P_TRACED", "ptrace")),
        "jailbreak": any(x in blob for x in ("/var/jb", "Cydia", "cydia://", "Sileo", "substrate", "libhooker")),
        "integrity": any(x in blob for x in ("CodeDirectory", "csops", "SecCodeCheckValidity", "hash")),
    }


def classify_server_key(strings: Iterable[str], crypto: List[str], endpoints: List[str],
                        symbols: Iterable[str]) -> str:
    blob = "\n".join(strings).lower()
    symblob = "\n".join(symbols).lower()
    if any(x in blob for x in ("eyj", "jwt")) or "jwt" in symblob:
        return "JWT"
    if endpoints and any(k in blob for k in ("signature", "chữ ký", "sign", "rsa", "ed25519", "verify")):
        return "remote-signature"
    if "SeckeyVerifySignature".lower() in blob or "seckeyrawverify" in blob:
        return "on-device-rsa"
    if any(k in blob for k in ("cc_hmac", "cchmac", "hmac")):
        return "HMAC"
    if any(k in blob for k in ("udid", "identifierforvendor", "devicecheck")):
        return "UDID-bound"
    if any(k in blob for k in ("receipt", "appstorereceipt", "sandboxreceipt")):
        return "app-store-receipt"
    if "keychain" in blob or "SecItemCopyMatching".lower() in blob:
        return "keychain-license"
    if any(k in blob for k in ("license", "licensekey", "activation", "serial")):
        return "license-key"
    return "on-device" if not endpoints else "remote-check"


def key_candidates(strings: Iterable[str]) -> List[Dict[str, str]]:
    seen = set()
    out: List[Dict[str, str]] = []
    for s in strings:
        if s in seen:
            continue
        if _RX_JWT.fullmatch(s.encode("ascii", "ignore")):
            seen.add(s)
            out.append({"value": s[:80], "kind": "jwt"})
            continue
        if len(s) == 32 and re.fullmatch(r"[A-Za-z0-9]{32}", s) and any(c.isdigit() for c in s):
            seen.add(s)
            out.append({"value": s, "kind": "static_key_32"})
            continue
        if _RX_HEXKEY.fullmatch(s):
            seen.add(s)
            out.append({"value": s, "kind": "hex_key"})
            continue
        if _RX_B64.fullmatch(s) and len(s) >= 32 and not s.startswith("http"):
            try:
                import base64
                dec = base64.b64decode(s + "=" * (-len(s) % 4), validate=False)
            except Exception:  # noqa: BLE001
                continue
            if len(dec) >= 16:
                seen.add(s)
                out.append({"value": s[:96], "kind": f"base64({len(dec)}B)"})
        if len(out) >= 40:
            break
    return out


def endpoint_list(strings: Iterable[str]) -> List[str]:
    found: List[str] = []
    seen = set()
    for s in strings:
        if "http://" in s or "https://" in s:
            for m in _RX_URL.finditer(s):
                url = m.group(0).rstrip(").,;\"'")
                if url not in seen:
                    seen.add(url)
                    found.append(url)
        elif s.startswith("/") and any(h in s.lower() for h in ENDPOINT_HINTS):
            if s not in seen and len(s) <= 120:
                seen.add(s)
                found.append(s)
        if len(found) >= 80:
            break
    return found


def license_strings(strings: Iterable[str], cap: int = 60) -> List[str]:
    out: List[str] = []
    for s in strings:
        low = s.lower()
        if any(w in low for w in LICENSE_WORDS) and len(s) <= 160:
            out.append(s)
            if len(out) >= cap:
                break
    return out


def objc_surface(symbols: Iterable[str], binary_strings: Iterable[str]) -> Dict[str, Any]:
    """Class/selector ObjC liên quan license từ symtab + __objc_*strings."""
    classes: List[str] = []
    methods: List[str] = []
    candidates: List[str] = []
    for s in list(symbols):
        if s.startswith("_OBJC_CLASS_$_"):
            cls = s[len("_OBJC_CLASS_$_"):]
            if cls not in classes:
                classes.append(cls)
        if s.startswith("-[") or s.startswith("+["):
            if s not in methods:
                methods.append(s)
    for s in list(binary_strings):
        if OBJC_RX.search(s) and len(s) <= 80 and " " not in s.strip():
            if s not in candidates:
                candidates.append(s)
    for m in methods:
        if OBJC_RX.search(m) and m not in candidates:
            candidates.append(m)
    return {
        "classes": classes[:200],
        "methods": methods[:200],
        "candidates": candidates[:120],
    }


def crack_plan(report: Dict[str, Any]) -> List[str]:
    """Sinh kế hoạch crack cụ thể từ báo cáo."""
    plan: List[str] = []
    ktype = report.get("server_key_type")
    enc = report.get("protections", {}).get("encrypted")
    methods = report.get("objc", {}).get("candidates") or []
    syms = report.get("symbol_candidates") or []
    eps = report.get("endpoints") or []

    if enc:
        plan.append("0) Binary bị FairPlay mã hoá (cryptid=1): dump bản giải mã từ thiết bị "
                    "(frida-ios-dump / ipatool / dumpdecrypted) trước khi vá.")
    if ktype == "remote-signature":
        plan.append("1) Key kiểm tra phía server: chặn ở lớp mạng hoặc vá hàm verify local — "
                    "hook NSURLSession/URLSession + trả response tự ký; hoặc patch hàm gọi "
                    "verify để luôn trả true.")
    if ktype in ("on-device-rsa", "HMAC", "keychain-license", "license-key"):
        plan.append("1) Key kiểm tra on-device: tìm hàm verify (xem objc.candidates) → "
                    "ép kết quả true ở prologue (arm64: `mov w0,#1; ret` = 20 00 80 52 C0 03 5F D6) "
                    "hoặc hook bằng Frida Interceptor.")
    if ktype == "JWT":
        plan.append("1) JWT: decode header/payload, thay alg thành none/patch chỗ verify chữ ký, "
                    "hoặc tự ký bằng key trích từ binary.")
    if ktype == "app-store-receipt":
        plan.append("1) Receipt: hook receipt validation → true, hoặc mock response JSON.")
    if eps:
        plan.append("2) Endpoint nghi vấn: " + ", ".join(eps[:6]))
    if methods:
        plan.append("3) Selector ObjC nghi kiểm license: " + ", ".join(methods[:8]))
    if syms:
        plan.append("4) Symbol nghi kiểm license: " + ", ".join(syms[:8]))
    plan.append("5) Kiểm chứng: chạy trên máy jailbreak/Inject 3uTools → log Frida "
                "Interceptor thấy hàm trả true; thử key sai vẫn pass.")
    plan.append("6) Re-sign sau khi vá: ldid -S / codesign --force --sign - + "
                "inject dylib vào Frameworks/ nếu dùng hook.")
    return plan


def analyze_binary(path: Path) -> Dict[str, Any]:
    """Phân tích 1 file binary (Mach-O/ELF) → report."""
    data = Path(path).read_bytes()
    parsed = parse_binary(data)
    slices = parsed.get("slices") or []
    first = slices[0] if slices else parse_macho(data)
    strings = extract_strings_from_binary(data)
    objc = objc_surface(first.get("symbols") or [], strings)
    endpoints = endpoint_list(strings)
    lic = license_strings(strings)
    keys = key_candidates(strings)
    prot = scan_protections(first, strings)

    sym_candidates = [s for s in (first.get("symbols") or [])
                      if OBJC_RX.search(s) and ("[" in s or "_OBJC" in s or "check" in s.lower())]

    report: Dict[str, Any] = {
        "ok": True,
        "file": str(path),
        "size": len(data),
        "fat": parsed.get("fat", False),
        "archs": [s.get("arch") for s in slices] or [first.get("arch")],
        "slices": [{
            "arch": s.get("arch"), "cputype": s.get("cputype"),
            "ncmds": s.get("ncmds"), "dylibs": s.get("dylibs", []),
            "sections": s.get("sections", []), "symbol_count": len(s.get("symbols") or []),
        } for s in slices],
        "dylibs": first.get("dylibs", []),
        "encrypted": bool(first.get("encrypted")),
        "protections": prot,
        "crypto": prot.get("crypto", []),
        "endpoints": endpoints,
        "license_strings": lic,
        "objc": objc,
        "symbol_candidates": sym_candidates[:80],
        "key_candidates": keys,
    }
    report["server_key_type"] = classify_server_key(
        strings, prot.get("crypto", []), endpoints, first.get("symbols") or [])
    report["crack_plan"] = crack_plan(report)
    return report


def analyze_ipa(path: Path, work_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Phân tích IPA: zip → Info.plist + binary chính → report tổng."""
    path = Path(path)
    out: Dict[str, Any] = {"ok": False, "file": str(path), "sha_like": "", "bundle": {}, "findings": {}}
    if not path.exists() or path.stat().st_size == 0:
        out["error"] = "không thấy file / file rỗng"
        return out
    if not zipfile.is_zipfile(path):
        out["error"] = "không phải zip/IPA"
        return out

    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        app_dirs = sorted({n.split("/")[0] + "/" + n.split("/")[1] for n in names
                           if n.endswith(".app/") or "/.app/" in n})[:5]
        plist_name = next((n for n in names if n.endswith(".app/Info.plist")), "")
        info: Dict[str, Any] = {}
        if plist_name:
            try:
                info = plistlib.loads(z.read(plist_name))
            except Exception as exc:  # noqa: BLE001
                out["plist_error"] = f"{type(exc).__name__}: {exc}"
        exe = str(info.get("CFBundleExecutable") or "")
        bundle_id = str(info.get("CFBundleIdentifier") or "")
        exe_path = ""
        if exe:
            cands = [n for n in names
                     if n.endswith(f"/{exe}") and "Frameworks/" not in n and n.count("/") <= 2]
            exe_path = cands[0] if cands else ""

        out["bundle"] = {
            "app_dirs": app_dirs,
            "bundle_id": bundle_id,
            "executable": exe,
            "version": str(info.get("CFBundleShortVersionString") or ""),
            "build": str(info.get("CFBundleVersion") or ""),
            "minimum_os": str(info.get("MinimumOSVersion") or ""),
            "info_plist": plist_name,
            "executable_path": exe_path,
            "files": len(names),
        }
        out["findings"]["bundle"] = out["bundle"]

        # dylibs đi kèm trong Frameworks
        fw = sorted({n.split("/")[-1] for n in names
                     if "/Frameworks/" in n and n.endswith(".dylib")})
        out["findings"]["bundled_dylibs"] = fw

        # dấu hiệu hack/tweak có sẵn
        out["findings"]["patches_present"] = [n for n in names
                                              if any(k in n.lower() for k in
                                                     ("frida", "substrate", "cydia", "inject", "dylib"))][:30]

        # binary
        if exe_path:
            try:
                with z.open(exe_path) as fh:
                    tmp_bin = Path(work_dir or "/tmp") / (Path(path).stem + "__" + Path(exe).name)
                    tmp_bin.parent.mkdir(parents=True, exist_ok=True)
                    tmp_bin.write_bytes(fh.read())
                brep = analyze_binary(tmp_bin)
                brep["file"] = exe_path
                out["binary"] = brep
                out["ok"] = True
                try:
                    tmp_bin.unlink()
                except Exception:  # noqa: BLE001
                    pass
            except Exception as exc:  # noqa: BLE001
                out["error"] = f"lỗi đọc binary: {type(exc).__name__}: {exc}"
        else:
            out["error"] = "không tìm thấy binary chính trong .app"

    if out.get("binary"):
        b = out["binary"]
        out["archs"] = b.get("archs")
        out["encrypted"] = b.get("encrypted")
        out["protections"] = b.get("protections")
        out["crypto"] = b.get("crypto")
        out["endpoints"] = b.get("endpoints")
        out["license_strings"] = b.get("license_strings")
        out["objc"] = b.get("objc")
        out["symbol_candidates"] = b.get("symbol_candidates")
        out["key_candidates"] = b.get("key_candidates")
        out["server_key_type"] = b.get("server_key_type")
        out["crack_plan"] = b.get("crack_plan")
    return out


# ── render ───────────────────────────────────────────────────────────────────
def render_report(rep: Dict[str, Any], max_lines: int = 60) -> str:
    """Render report → text gọn cho Telegram/console."""
    if not rep.get("ok"):
        return f"❌ {rep.get('error') or 'không phân tích được'}"
    b = rep.get("bundle") or {}
    binr = rep.get("binary") or rep
    lines: List[str] = []
    lines.append(f"📦 {Path(str(rep.get('file', ''))).name}")
    lines.append(f"• bundle: {b.get('bundle_id') or '?'} · v{b.get('version') or '?'} "
                 f"· minOS {b.get('minimum_os') or '?'}")
    lines.append(f"• executable: {b.get('executable') or '?'} · archs: {rep.get('archs')}")
    lines.append(f"• encrypted(FairPlay): {rep.get('encrypted')}")
    prot = rep.get("protections") or {}
    if prot:
        _prot_on = [k for k in ("pinning", "anti_debug", "jailbreak", "integrity") if prot.get(k)]
        lines.append("• protections: " + (", ".join(_prot_on) if _prot_on else "—"))
    lines.append(f"• kiểu kiểm key: {rep.get('server_key_type')}")
    if rep.get("endpoints"):
        lines.append("• endpoint:")
        for e in rep["endpoints"][:10]:
            lines.append(f"   - {e}")
    if rep.get("license_strings"):
        lines.append("• chuỗi license:")
        for s in rep["license_strings"][:8]:
            lines.append(f"   - {s[:110]}")
    objc = rep.get("objc") or {}
    if objc.get("candidates"):
        lines.append("• nghi kiểm license (ObjC/selector):")
        for c in objc["candidates"][:8]:
            lines.append(f"   - {c[:110]}")
    if rep.get("symbol_candidates"):
        lines.append("• symbol nghi vấn:")
        for s in rep["symbol_candidates"][:8]:
            lines.append(f"   - {s[:110]}")
    if rep.get("key_candidates"):
        lines.append("• ứng viên key:")
        for k in rep["key_candidates"][:6]:
            lines.append(f"   - [{k['kind']}] {k['value'][:60]}")
    if rep.get("crack_plan"):
        lines.append("• kế hoạch crack:")
        for p in rep["crack_plan"][:8]:
            lines.append(f"   {p}")
    return "\n".join(lines[:max_lines])


def analyze_to_file(path: Path, out_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Chạy analyze (ipa hoặc binary) và ghi report JSON + txt cạnh nhau."""
    path = Path(path)
    out_dir = Path(out_dir) if out_dir else Path(os.getenv("WORKSPACE_DIR") or (Path.cwd() / "workspace"))
    out_dir.mkdir(parents=True, exist_ok=True)
    if path.suffix.lower() == ".ipa":
        rep = analyze_ipa(path)
    else:
        rep = analyze_binary(path)
    try:
        stem = re.sub(r"[^\w.\-]+", "_", path.stem)[:60]
        (out_dir / f"iparev_{stem}.json").write_text(
            json.dumps(rep, ensure_ascii=False, indent=1, default=str), "utf-8")
        (out_dir / f"iparev_{stem}.txt").write_text(render_report(rep), "utf-8")
    except Exception:  # noqa: BLE001
        pass
    return rep


__all__ = [
    "analyze_binary", "analyze_ipa", "analyze_to_file", "classify_server_key",
    "crack_plan", "extract_strings_from_binary", "key_candidates", "parse_binary",
    "parse_macho", "render_report",
]
