#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ipasign.py — Ký lại IPA không cần macOS (ad-hoc CodeDirectory).

Vì sao cần: máy Linux/VPS không có `ldid` lẫn `codesign`, nên bản trước chỉ
strip chữ ký rồi bảo user "chạy resign.sh trên macOS". Module này ký thật:

  · Mach-O 64 (arm64/arm64e/x86_64) — đọc/ghi load command LC_CODE_SIGNATURE
  · Nếu binary chưa có LC_CODE_SIGNATURE mà header còn chỗ trống → tự thêm cmd
  · Sinh CodeDirectory (version 0x20400, SHA-256, page 4096)
  · SuperBlob: CodeDirectory (slot 0) + Entitlements (slot 5)
  · Special slots: -1 Info.plist, -5 entitlements (các slot khác = 0)
  · Cập nhật __LINKEDIT (filesize/vmsize) để file vẫn hợp lệ
  · verify_binary() tự parse lại blob và so hash từng page → chứng minh ký đúng
  · sign_ipa(): ưu tiên ldid → codesign → zsign, không có thì dùng ký ad-hoc nội bộ
    (ký cả Frameworks/*.framework, *.dylib, PlugIns/*.appex trước binary chính)

Giới hạn nói thật: ad-hoc signature không có CMS của Apple nên KHÔNG cài được
bằng App Store; dùng để sideload (AltStore/Sideloadly) với máy đã jailbreak
hoặc dùng làm bước cuối trước khi ký bằng cert thật.
"""
from __future__ import annotations

import hashlib
import json
import os
import plistlib
import shutil
import struct
import subprocess
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

VERSION = "2.8"

MH_MAGIC_64 = 0xFEEDFACF
MH_MAGIC = 0xFEEDFACE
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF
LC_SEGMENT_64 = 0x19
LC_SEGMENT = 0x01
LC_CODE_SIGNATURE = 0x1D

CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
CSMAGIC_BLOBWRAPPER = 0xFADE0B01

CSSLOT_CODEDIRECTORY = 0
CSSLOT_ENTITLEMENTS = 5
CD_VERSION = 0x20400
PAGE_SIZE = 4096
PAGE_SHIFT = 12
HASH_SIZE = 32  # SHA-256
HASH_TYPE = 2   # CS_HASHTYPE_SHA256
CD_FLAG_ADHOC = 0x2


def _u32(d: bytes, o: int) -> int:
    return struct.unpack_from("<I", d, o)[0]


def _u64(d: bytes, o: int) -> int:
    return struct.unpack_from("<Q", d, o)[0]


def _align(v: int, n: int) -> int:
    return (v + n - 1) // n * n


# ═══════════════════════════════════════════════════════════════════════════
# 1. ĐỌC MACH-O
# ═══════════════════════════════════════════════════════════════════════════
def parse_macho(data: bytes) -> Dict[str, Any]:
    """Trả header + danh sách load command + segment/section (chỉ thin 64-bit)."""
    if len(data) < 32:
        return {"ok": False, "error": "file quá nhỏ, không phải Mach-O"}
    magic = _u32(data, 0)
    if magic in (FAT_MAGIC, FAT_MAGIC_64):
        return {"ok": False, "error": "fat binary (nhiều arch) — dùng lipo -thin trước, "
                                      "hoặc ký bằng ldid/zsign", "fat": True}
    if magic == MH_MAGIC:
        return {"ok": False, "error": "Mach-O 32-bit — iOS hiện tại chỉ nhận 64-bit"}
    if magic != MH_MAGIC_64:
        return {"ok": False, "error": f"không phải Mach-O 64 (magic=0x{magic:08x})"}

    ncmds = _u32(data, 16)
    sizeofcmds = _u32(data, 20)
    if ncmds > 4096 or sizeofcmds > len(data):
        return {"ok": False, "error": "header load command hỏng (ncmds/sizeofcmds sai)"}

    cmds: List[Dict[str, Any]] = []
    segs: List[Dict[str, Any]] = []
    off = 32
    end = 32 + sizeofcmds
    for _ in range(ncmds):
        if off + 8 > end:
            return {"ok": False, "error": "load command vượt quá sizeofcmds"}
        cmd = _u32(data, off)
        cmdsize = _u32(data, off + 4)
        if cmdsize < 8 or off + cmdsize > len(data):
            return {"ok": False, "error": "load command có cmdsize rác"}
        item = {"off": off, "cmd": cmd, "cmdsize": cmdsize}
        if cmd == LC_SEGMENT_64 and cmdsize >= 72:
            name = data[off + 8:off + 24].split(b"\x00")[0].decode("utf-8", "ignore")
            item.update({
                "name": name,
                "vmaddr": _u64(data, off + 24),
                "vmsize": _u64(data, off + 32),
                "fileoff": _u64(data, off + 40),
                "filesize": _u64(data, off + 48),
                "nsects": _u32(data, off + 64),
            })
            sects = []
            q = off + 72
            for _i in range(item["nsects"]):
                if q + 80 > off + cmdsize:
                    break
                sects.append({
                    "sectname": data[q:q + 16].split(b"\x00")[0].decode("utf-8", "ignore"),
                    "offset": _u32(data, q + 48),
                    "size": _u64(data, q + 40),
                })
                q += 80
            item["sections"] = sects
            segs.append(item)
        elif cmd == LC_CODE_SIGNATURE and cmdsize >= 16:
            item.update({"dataoff": _u32(data, off + 8), "datasize": _u32(data, off + 12)})
        cmds.append(item)
        off += cmdsize
    return {"ok": True, "ncmds": ncmds, "sizeofcmds": sizeofcmds,
            "cmds": cmds, "segments": segs, "cmds_end": 32 + sizeofcmds}


def _find(data: bytes, info: Dict[str, Any], cmd: int) -> Optional[Dict[str, Any]]:
    for c in info["cmds"]:
        if c["cmd"] == cmd:
            return c
    return None


# ═══════════════════════════════════════════════════════════════════════════
# 2. SINH BLOB
# ═══════════════════════════════════════════════════════════════════════════
def _page_hashes(data: bytes, code_limit: int) -> List[bytes]:
    out = []
    for start in range(0, code_limit, PAGE_SIZE):
        out.append(hashlib.sha256(data[start:min(start + PAGE_SIZE, code_limit)]).digest())
    return out


def _entitlements_blob(plist_bytes: bytes) -> bytes:
    return struct.pack("<II", CSMAGIC_EMBEDDED_ENTITLEMENTS, 8 + len(plist_bytes)) + plist_bytes


def _build_cd(identifier: str, code_limit: int, page_hashes: List[bytes],
              special: List[bytes], code_limit64: int = 0) -> bytes:
    ident = identifier.encode("utf-8") + b"\x00"
    n_special = len(special)
    header_len = 88
    ident_off = header_len
    hash_off = _align(ident_off + len(ident), 8)
    n_code = len(page_hashes)
    total = hash_off + (n_special + n_code) * HASH_SIZE
    head = struct.pack(
        "<IIIIIIIIIBBBBIIIIQQQQ",
        CSMAGIC_CODEDIRECTORY, total, CD_VERSION, CD_FLAG_ADHOC,
        hash_off, ident_off, n_special, n_code, code_limit,
        HASH_SIZE, HASH_TYPE, 0, PAGE_SHIFT,
        0, 0, 0, 0,
        code_limit64, 0, 0, 0,
    )
    body = bytearray(total)
    body[0:len(head)] = head
    body[ident_off:ident_off + len(ident)] = ident
    q = hash_off
    for h in special:            # slot -n … -1
        body[q:q + HASH_SIZE] = h
        q += HASH_SIZE
    for h in page_hashes:        # slot 0 … n-1
        body[q:q + HASH_SIZE] = h
        q += HASH_SIZE
    return bytes(body)


def _build_superblob(cd: bytes, ent: Optional[bytes]) -> bytes:
    entries = [(CSSLOT_CODEDIRECTORY, cd)]
    if ent:
        entries.append((CSSLOT_ENTITLEMENTS, ent))
    header_len = 12 + 8 * len(entries)
    body = bytearray()
    index = []
    cursor = header_len
    for slot, blob in entries:
        index.append((slot, cursor))
        body += blob
        cursor += len(blob)
        pad = _align(len(body), 4) - len(body)
        body += b"\x00" * pad
    head = struct.pack("<III", CSMAGIC_EMBEDDED_SIGNATURE, cursor, len(entries))
    for slot, off in index:
        head += struct.pack("<II", slot, off)
    return head + bytes(body)


# ═══════════════════════════════════════════════════════════════════════════
# 3. KÝ 1 BINARY
# ═══════════════════════════════════════════════════════════════════════════
def adhoc_sign_binary(binary: Path, identifier: str = "", entitlements: Optional[bytes] = None,
                      info_plist: Optional[Path] = None) -> Dict[str, Any]:
    """Ký ad-hoc 1 binary Mach-O. Trả {ok, size, n_code_slots, ident, kept_linkedit}."""
    binary = Path(binary)
    try:
        data = bytearray(binary.read_bytes())
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"đọc file lỗi: {exc}"}
    info = parse_macho(bytes(data))
    if not info.get("ok"):
        return {"ok": False, "error": info.get("error")}

    ident = identifier or binary.name
    ent_blob = _entitlements_blob(entitlements) if entitlements else None
    sig_cmd = _find(bytes(data), info, LC_CODE_SIGNATURE)
    linkedit = next((s for s in info["segments"] if s["name"] == "__LINKEDIT"), None)

    # ── thiếu LC_CODE_SIGNATURE → chèn vào padding của header ──────────────
    added_cmd = False
    if sig_cmd is None:
        min_off = len(data)
        for s in info["segments"]:
            if s["fileoff"] > 0:
                min_off = min(min_off, s["fileoff"])
            for sec in s.get("sections", []):
                if sec["offset"] > 0:
                    min_off = min(min_off, sec["offset"])
        insert_at = info["cmds_end"]
        if min_off - insert_at < 16:
            return {"ok": False,
                    "error": "binary không có LC_CODE_SIGNATURE và header không còn chỗ trống "
                             "để thêm — cần ldid/zsign",
                    "hint": "dùng: ldid -S<ent.plist> binary (hoặc zsign)"}
        struct.pack_into("<IIII", data, insert_at, LC_CODE_SIGNATURE, 16, 0, 0)
        struct.pack_into("<II", data, 16, info["ncmds"] + 1, info["sizeofcmds"] + 16)
        info = parse_macho(bytes(data))
        if not info.get("ok"):
            return {"ok": False, "error": "chèn LC_CODE_SIGNATURE xong parse lại lỗi"}
        sig_cmd = _find(bytes(data), info, LC_CODE_SIGNATURE)
        linkedit = next((s for s in info["segments"] if s["name"] == "__LINKEDIT"), None)
        added_cmd = True

    code_limit = int(sig_cmd["dataoff"]) if sig_cmd.get("dataoff") else len(data)
    if code_limit > len(data):
        return {"ok": False, "error": "LC_CODE_SIGNATURE trỏ ra ngoài file (file bị cắt?)"}
    data = data[:code_limit]

    # ── hash special slots: -1 Info.plist, -5 entitlements ────────────────
    info_bytes = b""
    if info_plist and Path(info_plist).exists():
        info_bytes = Path(info_plist).read_bytes()
    zero = b"\x00" * HASH_SIZE
    special: List[bytes] = []
    # thứ tự lưu: -5, -4, -3, -2, -1
    special.append(hashlib.sha256(ent_blob).digest() if ent_blob else zero)  # -5
    special.append(zero)  # -4
    special.append(zero)  # -3
    special.append(zero)  # -2
    special.append(hashlib.sha256(info_bytes).digest() if info_bytes else zero)  # -1

    # ── PASS 1: độ dài blob không phụ thuộc giá trị hash → tính trước ─────
    pages = _page_hashes(bytes(data), code_limit)
    cd0 = _build_cd(ident, code_limit, pages, special, code_limit64=code_limit)
    blob_len = len(_build_superblob(cd0, ent_blob))

    # ── cập nhật LC_CODE_SIGNATURE + __LINKEDIT trước khi hash lại ────────
    new_total = code_limit + blob_len
    struct.pack_into("<II", data, sig_cmd["off"] + 8, code_limit, blob_len)
    kept_linkedit = bool(linkedit)
    if linkedit:
        fileoff = int(linkedit["fileoff"])
        filesize = max(0, new_total - fileoff)
        vmsize = _align(filesize, 0x4000)
        struct.pack_into("<Q", data, linkedit["off"] + 32, vmsize)
        struct.pack_into("<Q", data, linkedit["off"] + 48, filesize)

    # ── PASS 2: hash lại (header đã sửa) rồi dựng blob thật ───────────────
    pages = _page_hashes(bytes(data), code_limit)
    cd = _build_cd(ident, code_limit, pages, special, code_limit64=code_limit)
    blob = _build_superblob(cd, ent_blob)
    if len(blob) != blob_len:  # an toàn: không bao giờ lệch, nếu lệch thì báo
        return {"ok": False, "error": f"độ dài blob lệch ({len(blob)} != {blob_len})"}

    out = bytes(data) + blob
    try:
        binary.write_bytes(out)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"ghi file lỗi: {exc}"}

    ver = verify_binary(binary)
    return {"ok": bool(ver.get("ok")), "size": len(out), "code_limit": code_limit,
            "n_code_slots": len(pages), "ident": ident, "added_cmd": added_cmd,
            "kept_linkedit": kept_linkedit, "entitlements": bool(ent_blob),
            "verify": ver, "error": None if ver.get("ok") else ver.get("error")}


# ═══════════════════════════════════════════════════════════════════════════
# 4. VERIFY (tự parse lại, so hash từng page)
# ═══════════════════════════════════════════════════════════════════════════
def parse_superblob(blob: bytes) -> Dict[str, Any]:
    if len(blob) < 12:
        return {"ok": False, "error": "blob quá nhỏ"}
    magic, length, count = struct.unpack_from("<III", blob, 0)
    if magic != CSMAGIC_EMBEDDED_SIGNATURE:
        return {"ok": False, "error": f"magic superblob sai (0x{magic:08x})"}
    if length > len(blob) or count > 64:
        return {"ok": False, "error": "superblob header rác"}
    out: Dict[str, Any] = {"ok": True, "length": length, "slots": {}}
    for i in range(count):
        slot, off = struct.unpack_from("<II", blob, 12 + i * 8)
        out["slots"][slot] = blob[off:length]
    return out


def parse_codedirectory(cd: bytes) -> Dict[str, Any]:
    if len(cd) < 88:
        return {"ok": False, "error": "CodeDirectory quá nhỏ"}
    (magic, length, version, flags, hash_off, ident_off, n_special, n_code,
     code_limit, hash_size, hash_type, platform, page_size,
     spare2, scatter, team, spare3, code_limit64,
     esb, esl, esf) = struct.unpack_from("<IIIIIIIIIBBBBIIIIQQQQ", cd, 0)
    if magic != CSMAGIC_CODEDIRECTORY:
        return {"ok": False, "error": f"magic CodeDirectory sai (0x{magic:08x})"}
    if length > len(cd) or hash_size not in (20, 32):
        return {"ok": False, "error": "CodeDirectory field rác"}
    ident = cd[ident_off:].split(b"\x00")[0].decode("utf-8", "ignore")
    need = hash_off + (n_special + n_code) * hash_size
    if need > len(cd):
        return {"ok": False, "error": "hash table vượt quá blob"}
    hashes = [cd[hash_off + i * hash_size:hash_off + (i + 1) * hash_size]
              for i in range(n_special + n_code)]
    return {"ok": True, "length": length, "version": version, "flags": flags,
            "ident": ident, "n_special": n_special, "n_code": n_code,
            "code_limit": code_limit, "code_limit64": code_limit64,
            "hash_size": hash_size, "hash_type": hash_type,
            "page_size": 1 << page_size, "special": hashes[:n_special],
            "codes": hashes[n_special:], "adhoc": bool(flags & CD_FLAG_ADHOC)}


def verify_binary(binary: Path) -> Dict[str, Any]:
    """Kiểm tra chữ ký do chính module này tạo: magic, độ dài, hash từng page."""
    binary = Path(binary)
    try:
        data = binary.read_bytes()
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"đọc lỗi: {exc}"}
    info = parse_macho(data)
    if not info.get("ok"):
        return {"ok": False, "error": info.get("error")}
    sig = _find(data, info, LC_CODE_SIGNATURE)
    if not sig:
        return {"ok": False, "error": "không có LC_CODE_SIGNATURE"}
    dataoff, datasize = int(sig["dataoff"]), int(sig["datasize"])
    if dataoff + datasize > len(data) or datasize == 0:
        return {"ok": False, "error": "LC_CODE_SIGNATURE trỏ ra ngoài file"}
    sb = parse_superblob(data[dataoff:dataoff + datasize])
    if not sb.get("ok"):
        return sb
    cd_raw = sb["slots"].get(CSSLOT_CODEDIRECTORY)
    if not cd_raw:
        return {"ok": False, "error": "superblob thiếu CodeDirectory"}
    cd = parse_codedirectory(cd_raw)
    if not cd.get("ok"):
        return cd
    limit = int(cd["code_limit64"] or cd["code_limit"] or dataoff)
    limit = min(limit, dataoff, len(data))
    page = int(cd["page_size"]) or PAGE_SIZE
    hs = int(cd["hash_size"])
    bad = 0
    for i, want in enumerate(cd["codes"]):
        start = i * page
        got = hashlib.sha256(data[start:min(start + page, limit)]).digest()[:hs]
        if got != want:
            bad += 1
    ent = sb["slots"].get(CSSLOT_ENTITLEMENTS)
    return {"ok": bad == 0, "ident": cd["ident"], "n_code": cd["n_code"],
            "n_special": cd["n_special"], "bad_pages": bad, "adhoc": cd["adhoc"],
            "code_limit": limit, "entitlements": bool(ent),
            "error": None if bad == 0 else f"{bad}/{cd['n_code']} page hash sai"}


# ═══════════════════════════════════════════════════════════════════════════
# 5. KÝ CẢ IPA
# ═══════════════════════════════════════════════════════════════════════════
def _which(name: str) -> Optional[str]:
    return shutil.which(name)


def _iter_sign_targets(app: Path) -> List[Path]:
    """Binary trong app: Frameworks/*, PlugIns/*, Watch/*, .dylib, rồi binary chính."""
    out: List[Path] = []
    fw = app / "Frameworks"
    if fw.is_dir():
        for p in sorted(fw.rglob("*")):
            if not p.is_file():
                continue
            if p.suffix in (".dylib",) or (p.parent.name.endswith(".framework")
                                           and p.stem == p.parent.name[:-len(".framework")]):
                out.append(p)
    for sub in ("PlugIns", "Watch", "Extensions"):
        d = app / sub
        if d.is_dir():
            for p in sorted(d.rglob("*")):
                if p.is_file() and p.parent.name.endswith(".appex") and p.suffix == "":
                    out.append(p)
    main = _main_binary(app)
    if main:
        out.append(main)
    return out


def _main_binary(app: Path) -> Optional[Path]:
    exe = ""
    try:
        with open(app / "Info.plist", "rb") as fh:
            exe = str((plistlib.load(fh) or {}).get("CFBundleExecutable") or "")
    except Exception:
        exe = ""
    cand = app / exe if exe else None
    if cand and cand.exists():
        return cand
    files = [f for f in app.iterdir() if f.is_file()]
    if not files:
        return None
    return max(files, key=lambda f: f.stat().st_size)


def _bundle_id(app: Path) -> str:
    try:
        with open(app / "Info.plist", "rb") as fh:
            return str((plistlib.load(fh) or {}).get("CFBundleIdentifier") or "")
    except Exception:
        return ""


def sign_ipa(ipa: Path, work: Path, identity: str = "", bundle_id: str = "",
             entitlements: Optional[Path] = None, force_adhoc: bool = False) -> Dict[str, Any]:
    """Ký lại IPA. Trả {ok, artifact, tool, signed: [...], skipped: [...], verify}."""
    ipa = Path(ipa)
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    if not ipa.exists() or not zipfile.is_zipfile(ipa):
        return {"ok": False, "error": f"không phải IPA/zip: {ipa}"}
    tmp = Path(tempfile.mkdtemp(prefix="ipasign_", dir=str(work)))
    try:
        with zipfile.ZipFile(ipa) as zf:
            zf.extractall(tmp)
        payload = tmp / "Payload"
        apps = sorted(p for p in payload.glob("*.app")) if payload.is_dir() else []
        if not apps:
            return {"ok": False, "error": "IPA không có Payload/*.app"}
        app = apps[0]
        # bỏ chữ ký cũ
        stripped = []
        for cs in app.rglob("_CodeSignature"):
            if cs.is_dir():
                shutil.rmtree(cs, ignore_errors=True)
                stripped.append(str(cs.relative_to(app)))
        bid = bundle_id or _bundle_id(app)

        tool = "adhoc"
        if not force_adhoc:
            if _which("ldid"):
                tool = "ldid"
            elif _which("codesign"):
                tool = "codesign"
            elif _which("zsign"):
                tool = "zsign"

        ent_path = Path(entitlements) if entitlements else None
        if ent_path is None:
            ent_path = work / "entitlements.plist"
            if not ent_path.exists():
                ent = {"get-task-allow": True,
                       "com.apple.security.get-task-allow": True}
                if bid:
                    ent["application-identifier"] = f"V89TEAM.{bid}"
                    ent["keychain-access-groups"] = [ent["application-identifier"]]
                ent_path.write_bytes(plistlib.dumps(ent))

        signed: List[Dict[str, Any]] = []
        skipped: List[Dict[str, Any]] = []
        for target in _iter_sign_targets(app):
            if tool == "ldid":
                cmd = ["ldid", f"-S{ent_path}", str(target)] if ent_path else ["ldid", "-S", str(target)]
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
                ok = r.returncode == 0
                signed.append({"file": str(target.relative_to(app)), "tool": "ldid", "ok": ok,
                               "err": (r.stderr or "")[:200]})
            elif tool == "codesign":
                cmd = ["codesign", "--force", "--sign", identity or "-",
                       "--entitlements", str(ent_path), "--timestamp=none", str(target)]
                r = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
                ok = r.returncode == 0
                signed.append({"file": str(target.relative_to(app)), "tool": "codesign", "ok": ok,
                               "err": (r.stderr or "")[:200]})
            else:
                ent_bytes = ent_path.read_bytes() if ent_path and ent_path.exists() else None
                res = adhoc_sign_binary(target, identifier=bid or target.name,
                                        entitlements=ent_bytes, info_plist=app / "Info.plist")
                if res.get("ok"):
                    signed.append({"file": str(target.relative_to(app)), "tool": "adhoc",
                                   "ok": True, "pages": res.get("n_code_slots"),
                                   "added_cmd": res.get("added_cmd")})
                else:
                    skipped.append({"file": str(target.relative_to(app)),
                                    "error": res.get("error")})

        # 2.8: dựng lại _CodeSignature/CodeResources — thiếu nó iOS coi bundle
        # không hợp lệ; thêm gadget dylib cũng làm toàn bộ hash cũ sai.
        try:
            cr = write_code_resources(app)
        except Exception as exc:  # noqa: BLE001
            cr = {"ok": False, "error": str(exc)}

        out = work / f"{ipa.stem}-signed{ipa.suffix}"
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
            for f in sorted(payload.rglob("*")):
                if f.is_file():
                    zf.write(f, f.relative_to(tmp).as_posix())
        main = _main_binary(app)
        ver = verify_binary(main) if main else {"ok": False, "error": "không thấy binary chính"}
        all_ok = bool(signed) and all(s.get("ok") for s in signed) and ver.get("ok")
        return {"ok": bool(all_ok), "artifact": str(out), "tool": tool, "bundle_id": bid,
                "signed": signed, "skipped": skipped, "stripped": stripped,
                "verify": ver, "entitlements": str(ent_path), "code_resources": cr,
                "error": None if all_ok else (skipped[0]["error"] if skipped else ver.get("error"))}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def summarize(res: Dict[str, Any]) -> str:
    if not res.get("ok"):
        return f"❌ ký lỗi: {res.get('error')}"
    v = res.get("verify") or {}
    return (f"✅ ký bằng {res.get('tool')} · {len(res.get('signed') or [])} binary · "
            f"{v.get('n_code')} page OK · ident={v.get('ident')}")


def _main(argv: Optional[List[str]] = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Ký lại IPA (ad-hoc, không cần macOS)")
    ap.add_argument("ipa")
    ap.add_argument("--out", default="./sign_out")
    ap.add_argument("--identity", default="")
    ap.add_argument("--force-adhoc", action="store_true")
    ap.add_argument("--verify-only", action="store_true")
    a = ap.parse_args(argv)
    work = Path(a.out)
    work.mkdir(parents=True, exist_ok=True)
    if a.verify_only:
        p = Path(a.ipa)
        print(json.dumps(verify_binary(p), ensure_ascii=False, indent=2))
        return 0
    res = sign_ipa(Path(a.ipa), work, a.identity, force_adhoc=a.force_adhoc)
    print(json.dumps(res, ensure_ascii=False, indent=2)[:4000])
    print(summarize(res))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(_main())


# ═══════════════════════════════════════════════════════════════════
#  2.8 — dựng lại _CodeSignature/CodeResources
#  Vì sao: sign_ipa xoá _CodeSignature cũ nhưng không tạo lại. Bundle .app
#  thiếu CodeResources → iOS coi là bundle không hợp lệ (cài lỗi / mở là
#  thoát). Thêm dylib gadget cũng làm mọi hash cũ sai, nên phải dựng lại.
# ═══════════════════════════════════════════════════════════════════

def _file_hash_pair(path: Path) -> tuple:
    data = path.read_bytes()
    return hashlib.sha1(data).digest(), hashlib.sha256(data).digest()


def build_code_resources(app: Path, extra_exclude: Optional[List[str]] = None) -> Dict[str, Any]:
    """Sinh nội dung CodeResources (plist) cho 1 .app đã có binary đã ký."""
    app = Path(app)
    exclude = {"Info.plist"} | set(extra_exclude or [])
    files: Dict[str, Any] = {}
    files2: Dict[str, Any] = {}
    errors: List[str] = []
    n = 0
    for f in sorted(app.rglob("*")):
        if not f.is_file():
            continue
        rel = f.relative_to(app).as_posix()
        if rel.startswith("_CodeSignature/"):
            continue
        if rel in exclude:
            continue
        try:
            sha1, sha256 = _file_hash_pair(f)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{rel}: {exc}")
            continue
        files[rel] = sha1
        files2[rel] = {"hash2": sha256}
        n += 1

    # Info.plist: trong CodeResources chuẩn nằm ở files2 với hash SHA-256
    ip = app / "Info.plist"
    if ip.exists():
        try:
            _, ip256 = _file_hash_pair(ip)
            files2["Info.plist"] = {"hash2": ip256}
        except Exception as exc:  # noqa: BLE001
            errors.append(f"Info.plist: {exc}")

    rules = {
        "^": True,
        "^.*": True,
        "^.*\\.lproj/": {"optional": True, "weight": 1000.0},
        "^.*\\.lproj/locversion.plist$": {"omit": True, "weight": 1100.0},
        "^Base\\.lproj/": {"weight": 1010.0},
        "^version.plist$": True,
    }
    rules2 = {
        ".*\\.dSYM($|/)": {"weight": 11.0},
        "^(.*/)?\\.DS_Store$": {"omit": True, "weight": 2000.0},
        "^.*": True,
        "^.*\\.lproj/": {"optional": True, "weight": 1000.0},
        "^.*\\.lproj/locversion.plist$": {"omit": True, "weight": 1100.0},
        "^Base\\.lproj/": {"weight": 1010.0},
        "^Info\\.plist$": {"omit": True, "weight": 20.0},
        "^PkgInfo$": {"omit": True, "weight": 20.0},
        "^embedded\\.provisionprofile$": {"weight": 20.0},
        "^version\\.plist$": {"weight": 20.0},
    }
    payload = {"files": files, "files2": files2, "rules": rules, "rules2": rules2}
    blob = plistlib.dumps(payload, fmt=plistlib.FMT_XML, sort_keys=True)
    return {"ok": bool(n), "plist": blob, "count": n, "errors": errors[:10]}


def write_code_resources(app: Path, extra_exclude: Optional[List[str]] = None) -> Dict[str, Any]:
    """Ghi _CodeSignature/CodeResources vào .app."""
    app = Path(app)
    r = build_code_resources(app, extra_exclude)
    if not r.get("ok"):
        return {"ok": False, "error": "không có file nào để hash", "detail": r.get("errors")}
    cs = app / "_CodeSignature"
    cs.mkdir(parents=True, exist_ok=True)
    dst = cs / "CodeResources"
    dst.write_bytes(r["plist"])
    return {"ok": True, "path": str(dst), "files": r["count"], "bytes": len(r["plist"]),
            "errors": r.get("errors")}
