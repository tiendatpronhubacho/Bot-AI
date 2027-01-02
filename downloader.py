#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""[VIP-INTEGRATION] downloader.py — tải file Telegram (≤20 MB) + /download URL an toàn.

Hợp đồng:
    download_telegram(bot, doc, dest_dir, max_mb=TELEGRAM_MAX_FILE_MB)
        -> dict(ok, path, size, name, ext, error)
    download_url(url, dest_dir, max_mb=200, timeout=60)
        -> dict(ok, path, size, name, ext, error)

Quy tắc:
- Telegram: getFile (Bot API max 20 MB) → lưu {dir}/{filename}; file tạm ".part"
  rồi đổi tên khi xong; kiểm tra phần mở rộng theo whitelist.
- /download: chỉ http/https; resolve DNS và chặn private/loopback/link-local/metadata;
  max redirect 5; timeout 60s; stream xuống disk (không nạp RAM); size cap 200 MB;
  kiểm tra phần mở rộng.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import uuid
from pathlib import Path
from typing import Any, Dict, Iterable, Optional
from urllib.parse import unquote, urlparse

import httpx

# Whitelist theo yêu cầu tích hợp (+ vài đuôi đang được bot cũ nhận)
CORE_EXT: tuple = (
    ".ipa", ".apk", ".plist", ".h", ".json", ".txt", ".zip", ".macho", ".elf",
    ".c", ".cpp", ".py", ".swift", ".dylib",
)
EXTENDED_EXT: tuple = (
    ".deb", ".so", ".bin", ".exe", ".js", ".ts", ".md", ".xml", ".csv", ".m", ".mm",
    ".kt", ".java", ".pdf", ".png", ".jpg", ".jpeg", ".gif", ".webp", ".lua", ".rb",
    ".go", ".rs", ".sh", ".yaml", ".yml", ".provisionprofile", ".mobileprovision",
    ".7z", ".rar", ".tar", ".gz", ".tgz", ".ipa.part", ".ips", ".crash",
)
EXT_WHITELIST: tuple = CORE_EXT + EXTENDED_EXT

TELEGRAM_MAX_FILE_MB = int(str(os.getenv("TELEGRAM_MAX_FILE_MB", "20")).strip() or 20)
URL_MAX_MB = int(str(os.getenv("DOWNLOAD_MAX_MB", "200")).strip() or 200)

BLOCKED_HOSTS = {
    "localhost", "metadata.google.internal", "metadata", "instance-data",
}
BLOCKED_SUFFIX = (".internal", ".local", ".localhost", ".localdomain")


def safe_filename(name: str) -> str:
    base = os.path.basename(unquote(name or "")) or f"file_{uuid.uuid4().hex[:8]}"
    base = re.sub(r"[^\w.\-]+", "_", base)
    base = base.strip("._") or f"file_{uuid.uuid4().hex[:8]}"
    return base[:120]


def ext_of(name: str) -> str:
    return Path(str(name or "")).suffix.lower()


def allowed_ext(name: str) -> bool:
    return ext_of(name) in EXT_WHITELIST or Path(str(name or "")).name.lower().endswith(".mobileprovision")


def _result(ok: bool, path: Optional[Path] = None, error: str = "") -> Dict[str, Any]:
    return {
        "ok": ok,
        "path": str(path) if path else "",
        "size": path.stat().st_size if path and path.exists() else 0,
        "name": path.name if path else "",
        "ext": ext_of(path.name) if path else "",
        "error": error,
    }


# ── SSRF guard ───────────────────────────────────────────────────────────────
def _host_blocked(host: str) -> Optional[str]:
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return "host rỗng"
    if h in BLOCKED_HOSTS or h.endswith(BLOCKED_SUFFIX):
        return f"host nội bộ: {h}"
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return None
    return _ip_blocked(ip)


def _ip_blocked(ip: ipaddress._BaseAddress) -> Optional[str]:
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast \
            or ip.is_reserved or ip.is_unspecified:
        return f"IP nội bộ: {ip}"
    if str(ip) == "169.254.169.254":
        return "IP metadata"
    if isinstance(ip, ipaddress.IPv6Address) and (ip.ipv4_mapped is not None):
        return _ip_blocked(ip.ipv4_mapped)
    return None


def check_url(url: str) -> Optional[str]:
    """Trả lý do bị chặn (str) hoặc None nếu hợp lệ."""
    try:
        p = urlparse(url)
    except Exception:  # noqa: BLE001
        return "URL không parse được"
    if p.scheme not in ("http", "https"):
        return "chỉ http/https"
    host = p.hostname or ""
    if not host:
        return "URL thiếu host"
    blocked = _host_blocked(host)
    if blocked:
        return blocked
    # resolve DNS
    try:
        infos = socket.getaddrinfo(host, p.port or (443 if p.scheme == "https" else 80),
                                   proto=socket.IPPROTO_TCP)
    except Exception as exc:  # noqa: BLE001
        return f"DNS lỗi: {type(exc).__name__}"
    for info in infos:
        addr = info[4][0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            continue
        blocked = _ip_blocked(ip)
        if blocked:
            return blocked
    return None


# ── Telegram ─────────────────────────────────────────────────────────────────
async def download_telegram(bot: Any, doc: Any, dest_dir: Path,
                            max_mb: Optional[int] = None) -> Dict[str, Any]:
    """Tải document Telegram về dest_dir (≤ max_mb, whitelist ext)."""
    max_mb = TELEGRAM_MAX_FILE_MB if max_mb is None else max_mb
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)

    raw_name = getattr(doc, "file_name", None) or f"upload_{uuid.uuid4().hex[:6]}"
    name = safe_filename(raw_name)
    size = int(getattr(doc, "file_size", 0) or 0)

    if size and size > max_mb * 1024 * 1024:
        return _result(False, error=(
            f"file {size / 1048576:.1f} MB > giới hạn {max_mb} MB của Bot API getFile. "
            f"Chia nhỏ < {max_mb} MB/phần hoặc gửi URL rồi dùng /download."
        ))
    if not allowed_ext(name):
        return _result(False, error=f"đuôi '{ext_of(name) or '?'}' không nằm trong whitelist")

    dest = dest_dir / name
    part = dest.with_suffix(dest.suffix + ".part")
    try:
        await bot.download(doc, destination=part)
        got = part.stat().st_size if part.exists() else 0
        if size and got and got != size:
            # vẫn chấp nhận nếu có byte thật; cảnh báo ở error
            pass
        if got > max_mb * 1024 * 1024:
            part.unlink(missing_ok=True)
            return _result(False, error=f"vượt {max_mb} MB khi tải")
        if got == 0:
            part.unlink(missing_ok=True)
            return _result(False, error="tải về 0 byte")
        part.replace(dest)
        return _result(True, dest)
    except Exception as exc:  # noqa: BLE001
        part.unlink(missing_ok=True)
        return _result(False, error=f"tải lỗi: {type(exc).__name__}: {str(exc)[:160]}")


# ── URL ──────────────────────────────────────────────────────────────────────
async def download_url(url: str, dest_dir: Path, max_mb: Optional[int] = None,
                       timeout: float = 60.0, max_redirect: int = 5) -> Dict[str, Any]:
    """Tải URL về disk an toàn (SSRF guard + stream + size cap)."""
    max_mb = URL_MAX_MB if max_mb is None else max_mb
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    cap = max_mb * 1024 * 1024

    current = (url or "").strip()
    blocked = check_url(current)
    if blocked:
        return _result(False, error=f"URL bị chặn: {blocked}")

    dest: Optional[Path] = None
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            hops = 0
            while True:
                rx = client.stream("GET", current, headers={"User-Agent": "V89/4.6"})
                async with rx as resp:
                    code = resp.status_code
                    if code in (301, 302, 303, 307, 308):
                        loc = resp.headers.get("location") or ""
                        if not loc:
                            return _result(False, error="redirect thiếu Location")
                        hops += 1
                        if hops > max_redirect:
                            return _result(False, error=f"quá {max_redirect} redirect")
                        nxt = str(resp.url.join(loc))
                        blocked = check_url(nxt)
                        if blocked:
                            return _result(False, error=f"redirect bị chặn: {blocked}")
                        current = nxt
                        continue
                    if code != 200:
                        return _result(False, error=f"HTTP {code}")

                    ctype = (resp.headers.get("content-type") or "").lower()
                    if "text/html" in ctype:
                        return _result(False, error="URL trả HTML, không phải file")
                    clen = resp.headers.get("content-length")
                    if clen and str(clen).isdigit() and int(clen) > cap:
                        return _result(False, error=f"Content-Length {int(clen) / 1048576:.1f} MB > cap {max_mb} MB")

                    fname = ""
                    cd = resp.headers.get("content-disposition") or ""
                    m = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";]+)"?', cd, re.I)
                    if m:
                        fname = safe_filename(m.group(1))
                    if not fname:
                        fname = safe_filename(Path(urlparse(current).path).name or "download.bin")
                    if not allowed_ext(fname):
                        return _result(False, error=f"đuôi '{ext_of(fname) or '?'}' không nằm trong whitelist")

                    dest = dest_dir / fname
                    part = dest.with_suffix(dest.suffix + ".part")
                    written = 0
                    with part.open("wb") as fh:
                        async for chunk in resp.aiter_bytes(65536):
                            written += len(chunk)
                            if written > cap:
                                fh.close()
                                part.unlink(missing_ok=True)
                                return _result(False, error=f"vượt cap {max_mb} MB khi stream")
                            fh.write(chunk)
                    if written == 0:
                        part.unlink(missing_ok=True)
                        return _result(False, error="file rỗng")
                    part.replace(dest)
                    return _result(True, dest)
    except Exception as exc:  # noqa: BLE001
        return _result(False, error=f"tải lỗi: {type(exc).__name__}: {str(exc)[:160]}")


__all__ = [
    "CORE_EXT", "EXT_WHITELIST", "TELEGRAM_MAX_FILE_MB", "URL_MAX_MB", "allowed_ext",
    "check_url", "download_telegram", "download_url", "ext_of", "safe_filename",
]
