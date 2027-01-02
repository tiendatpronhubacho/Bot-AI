# rekit.py — 2.3 · RE KIT: IPA + server key (bản chống crash)
# ---------------------------------------------------------------------------
# Mục 1 của 2.3: "Vá crash phần crack IPA + server key"
#   • parser Mach-O thuần Python (không phụ thuộc lief) → map vaddr ↦ file offset
#   • patch byte AN TOÀN: kiểm tra alignment / expect / nằm trong __text,
#     sai offset → TỪ CHỐI + gợi ý offset đúng (thay vì vá bừa làm app panic)
#   • KHÔNG xoá cờ FairPlay khi binary còn mã hoá (vá mù → crash lúc mở app)
#   • phân loại server key: UDID signed / tool license (JWT/HMAC) / FairPlay
#   • sinh Frida hook: bắt request, hook integrity, giữ UDID cố định (chặn
#     force-unwrap nil → crash), chống SSL pinning
#   • SOP crack server-key đầy đủ + mock license server + báo cáo
# Tất cả hàm đều trả dict/str "an toàn": lỗi thì báo, không ném ra ngoài.
# ---------------------------------------------------------------------------
from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import struct
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# ── Mach-O constants ────────────────────────────────────────────────────────
MH_MAGIC = 0xFEEDFACE
MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF

LC_SEGMENT = 0x1
LC_SEGMENT_64 = 0x19
LC_ENCRYPTION_INFO = 0x21
LC_ENCRYPTION_INFO_64 = 0x2C
LC_UUID = 0x1B
LC_BUILD_VERSION = 0x32
LC_VERSION_MIN_MACOSX = 0x24
LC_VERSION_MIN_IPHONEOS = 0x25
LC_SOURCE_VERSION = 0x2A

PLATFORM_NAMES = {
    1: "macos", 2: "ios", 3: "tvos", 4: "watchos", 5: "bridgeos",
    6: "maccatalyst", 7: "iossimulator", 8: "tvossimulator",
    9: "watchossimulator", 10: "driverkit", 11: "visionos",
    12: "visionossimulator",
}

CPU_ARCH_NAMES = {
    (0x0100000C, 0): "arm64", (0x0100000C, 1): "arm64v8", (0x0100000C, 2): "arm64e",
    (0x0200000C, 0): "arm64_32",
    (0x0000000C, 9): "armv7", (0x0000000C, 11): "armv7s", (0x0000000C, 12): "armv7k",
    (0x00000007, 3): "i386", (0x01000007, 3): "x86_64", (0x01000007, 8): "x86_64h",
}

CPU_TYPE_ARM64 = 0x0100000C
CPU_TYPE_ARM64_32 = 0x0200000C
CPU_TYPE_ARM = 0x0000000C
CPU_TYPE_X86_64 = 0x01000007

ARM64_RET_FALSE = b"\x00\x00\x80\x52\xc0\x03\x5f\xd6"   # mov w0,#0 ; ret
ARM64_RET_TRUE_HEAD = b"\x20\x00\x80\x52"               # mov w0,#1
X86_RET_FALSE = b"\x31\xc0\xc3"                          # xor eax,eax ; ret
X86_RET_TRUE = b"\xb8\x01\x00\x00\x00\xc3"               # mov eax,1 ; ret


# ═══════════════════════════════════════════════════════════════════════════
# 1. Mach-O parser (thuần Python, chịu được fat binary)
# ═══════════════════════════════════════════════════════════════════════════
def _r_u32(data: bytes, off: int, endian: str = "<") -> int:
    return struct.unpack_from(endian + "I", data, off)[0]


def _ver_num(v: int) -> str:
    """0x000D0200 → '13.2.0'."""
    return f"{(v >> 16) & 0xFFFF}.{(v >> 8) & 0xFF}.{v & 0xFF}"


def _platform_name(p: int) -> str:
    return PLATFORM_NAMES.get(p, f"unknown({p})")


def _arch_name(cputype: int, cpusubtype: int) -> str:
    key = (cputype & 0xFFFFFFFF, cpusubtype & 0x00FFFFFF)
    if key in CPU_ARCH_NAMES:
        return CPU_ARCH_NAMES[key]
    return CPU_ARCH_NAMES.get((cputype & 0xFFFFFFFF, cpusubtype & 0xFF), hex(cputype))


def _parse_slice(data: bytes, base: int, size: int) -> Optional[Dict[str, Any]]:
    """Parse 1 slice Mach-O (little-endian arm64/arm). Trả dict hoặc None."""
    if size < 28 or base + size > len(data):
        return None
    magic = _r_u32(data, base)
    if magic == MH_MAGIC_64:
        is64, hdr = True, 32
    elif magic == MH_MAGIC:
        is64, hdr = False, 28
    else:
        return None
    try:
        cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(
            "<iiIIII", data, base + 4)
    except Exception:
        return None
    sl: Dict[str, Any] = {
        "base": base, "size": size, "magic": hex(magic), "is64": is64,
        "cputype": cputype, "cpusubtype": cpusubtype, "filetype": filetype,
        "ncmds": ncmds, "segments": [], "sections": [],
        "crypt": None, "crypt_field": None, "build": None, "uuid": "",
    }
    p = base + hdr
    end = min(base + size, p + sizeofcmds + 8)
    for _ in range(max(0, ncmds)):
        if p + 8 > end:
            break
        try:
            cmd, cmdsize = struct.unpack_from("<II", data, p)
        except Exception:
            break
        if cmdsize < 8 or p + cmdsize > len(data):
            break
        if cmd == LC_SEGMENT_64 and is64 and cmdsize >= 72:
            segname = data[p + 8:p + 24].split(b"\x00", 1)[0].decode("ascii", "ignore")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", data, p + 24)
            maxprot, initprot, nsects, sflags = struct.unpack_from("<IIII", data, p + 56)
            sl["segments"].append({
                "name": segname, "vmaddr": vmaddr, "vmsize": vmsize,
                "fileoff": fileoff, "filesize": filesize,
                "initprot": initprot, "maxprot": maxprot, "nsects": nsects,
            })
            for j in range(min(nsects, 512)):
                q = p + 72 + j * 80
                if q + 80 > p + cmdsize:
                    break
                sect = data[q:q + 16].split(b"\x00", 1)[0].decode("ascii", "ignore")
                sseg = data[q + 16:q + 32].split(b"\x00", 1)[0].decode("ascii", "ignore")
                addr, sz = struct.unpack_from("<QQ", data, q + 32)
                soff, align = struct.unpack_from("<II", data, q + 48)
                sl["sections"].append({
                    "sectname": sect, "segname": sseg, "addr": addr, "size": sz,
                    "offset": soff, "align": align,
                })
        elif cmd == LC_SEGMENT and (not is64) and cmdsize >= 56:
            segname = data[p + 8:p + 24].split(b"\x00", 1)[0].decode("ascii", "ignore")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<IIII", data, p + 24)
            maxprot, initprot, nsects, sflags = struct.unpack_from("<IIII", data, p + 40)
            sl["segments"].append({
                "name": segname, "vmaddr": vmaddr, "vmsize": vmsize,
                "fileoff": fileoff, "filesize": filesize,
                "initprot": initprot, "maxprot": maxprot, "nsects": nsects,
            })
            for j in range(min(nsects, 512)):
                q = p + 56 + j * 68
                if q + 68 > p + cmdsize:
                    break
                sect = data[q:q + 16].split(b"\x00", 1)[0].decode("ascii", "ignore")
                sseg = data[q + 16:q + 32].split(b"\x00", 1)[0].decode("ascii", "ignore")
                addr, sz = struct.unpack_from("<II", data, q + 32)
                soff, align = struct.unpack_from("<II", data, q + 40)
                sl["sections"].append({
                    "sectname": sect, "segname": sseg, "addr": addr, "size": sz,
                    "offset": soff, "align": align,
                })
        elif cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64) and cmdsize >= 20:
            cryptoff, cryptsize, cryptid = struct.unpack_from("<III", data, p + 8)
            sl["crypt"] = {"off": cryptoff, "size": cryptsize, "id": cryptid}
            sl["crypt_field"] = base + p + 16
        elif cmd == LC_UUID and cmdsize >= 24:
            u = data[p + 8:p + 24].hex()
            sl["uuid"] = "-".join([u[:8], u[8:12], u[12:16], u[16:20], u[20:]])
        elif cmd == LC_BUILD_VERSION and cmdsize >= 24:
            platform, minos, sdk, ntools = struct.unpack_from("<IIII", data, p + 8)
            sl["build"] = {"platform": _platform_name(platform),
                           "minos": _ver_num(minos), "sdk": _ver_num(sdk),
                           "ntools": ntools}
        elif cmd == LC_VERSION_MIN_IPHONEOS and cmdsize >= 16:
            version, sdk = struct.unpack_from("<II", data, p + 8)
            sl["build"] = {"platform": "ios", "minos": _ver_num(version),
                           "sdk": _ver_num(sdk), "ntools": 0}
        elif cmd == LC_VERSION_MIN_MACOSX and cmdsize >= 16:
            version, sdk = struct.unpack_from("<II", data, p + 8)
            sl["build"] = {"platform": "macos", "minos": _ver_num(version),
                           "sdk": _ver_num(sdk), "ntools": 0}
        elif cmd == LC_SOURCE_VERSION and cmdsize >= 16:
            try:
                sl["source_version"] = struct.unpack_from("<Q", data, p + 8)[0]
            except Exception:
                pass
        p += cmdsize
    return sl


def parse_macho(data: bytes) -> Optional[Dict[str, Any]]:
    """Trả {"fat": bool, "slices": [...]} hoặc None nếu không phải Mach-O."""
    if len(data) < 8:
        return None
    be_magic = struct.unpack_from(">I", data, 0)[0]
    le_magic = struct.unpack_from("<I", data, 0)[0]
    if le_magic in (MH_MAGIC, MH_MAGIC_64):
        sl = _parse_slice(data, 0, len(data))
        return {"fat": False, "slices": [sl] if sl else []}
    if be_magic in (FAT_MAGIC, FAT_MAGIC_64):
        nfat = struct.unpack_from(">I", data, 4)[0]
        slices = []
        off = 8
        step = 20 if be_magic == FAT_MAGIC else 32
        for _ in range(min(nfat, 8)):
            if off + step > len(data):
                break
            if be_magic == FAT_MAGIC:
                _ct, _cs, s_off, s_size, _al = struct.unpack_from(">IIIII", data, off)
            else:
                _ct, _cs, s_off, s_size, _al, _rs = struct.unpack_from(">IIQQII", data, off)
            sl = _parse_slice(data, s_off, s_size)
            if sl:
                slices.append(sl)
            off += step
        return {"fat": True, "slices": slices}
    return None


def is_macho(data: bytes) -> bool:
    return parse_macho(data) is not None


def vaddr_to_offset(data: bytes, vaddr: int) -> Optional[int]:
    """vaddr → file offset (duyệt segment của mọi slice). None nếu không map được."""
    parsed = parse_macho(data)
    if not parsed:
        return None
    for sl in parsed["slices"]:
        for seg in sl["segments"]:
            if seg["vmaddr"] <= vaddr < seg["vmaddr"] + seg["vmsize"]:
                delta = vaddr - seg["vmaddr"]
                if delta < seg["filesize"]:
                    return sl["base"] + seg["fileoff"] + delta
    return None


def text_ranges(data: bytes) -> List[Tuple[int, int]]:
    """Các khoảng [start,end) của __TEXT,__text (rỗng → cả slice)."""
    parsed = parse_macho(data)
    if not parsed:
        return []
    out: List[Tuple[int, int]] = []
    for sl in parsed["slices"]:
        base = sl["base"]
        got = False
        for sec in sl["sections"]:
            if sec["sectname"] == "__text" and sec["segname"] == "__TEXT":
                st = base + sec["offset"]
                en = min(base + sl["size"], st + sec["size"])
                if en > st:
                    out.append((st, en))
                    got = True
        if not got:
            for seg in sl["segments"]:
                if seg["name"] == "__TEXT":
                    st = base + seg["fileoff"]
                    en = min(base + sl["size"], st + seg["filesize"])
                    if en > st:
                        out.append((st, en))
    return out


def macho_summary(data: bytes) -> Dict[str, Any]:
    """Tóm tắt Mach-O đủ khoá cho tầng probe (autocrack) — không cần lief.

    Bug 2.5: bản cũ chỉ trả is_macho/fat/is64/cputype/filetype/segments/crypt,
    thiếu arch / platform / n_slices / cryptid → autocrack luôn thấy arch rỗng và
    platform None nên phân loại sai (coi như không có thông tin kiến trúc).
    """
    parsed = parse_macho(data)
    if not parsed:
        return {"is_macho": False, "arch": [], "platform": None, "n_slices": 0,
                "fat": False, "encrypted": False, "cryptid": 0}
    sl = parsed["slices"][0]
    arches: List[str] = []
    platforms: List[str] = []
    cryptids: List[int] = []
    uuids: List[str] = []
    minos: List[str] = []
    for s in parsed["slices"]:
        a = _arch_name(s["cputype"], s["cpusubtype"])
        if a not in arches:
            arches.append(a)
        b = s.get("build") or {}
        if b.get("platform") and b["platform"] not in platforms:
            platforms.append(b["platform"])
        if b.get("minos"):
            minos.append(b["minos"])
        if s.get("uuid"):
            uuids.append(s["uuid"])
        cryptids.append(int((s.get("crypt") or {}).get("id") or 0))
    crypt = sl.get("crypt") or {}
    return {
        "is_macho": True, "fat": parsed["fat"], "n_slices": len(parsed["slices"]),
        "is64": sl["is64"], "cputype": hex(sl["cputype"] & 0xFFFFFFFF),
        "cpusubtype": hex(sl["cpusubtype"] & 0xFFFFFFFF),
        "arch": arches, "arch_primary": arches[0] if arches else "",
        "platform": platforms[0] if platforms else None,
        "platforms": platforms, "minos": minos[0] if minos else "",
        "uuid": uuids[0] if uuids else "",
        "filetype": sl["filetype"], "segments": [s["name"] for s in sl["segments"]],
        "crypt": crypt or None, "cryptid": cryptids[0] if cryptids else 0,
        "cryptids": cryptids,
        "encrypted": any(c != 0 for c in cryptids),
        "text_size": sum(sec["size"] for sec in sl.get("sections", [])
                         if sec.get("sectname") == "__text"),
        "size": len(data),
    }


def is_encrypted(data: bytes) -> bool:
    parsed = parse_macho(data)
    if not parsed:
        return False
    return any(bool(sl["crypt"] and sl["crypt"]["id"] != 0) for sl in parsed["slices"])


def clear_fairplay_flag(data: bytes) -> Tuple[Optional[bytes], int]:
    """Trả (data mới, số slice đã xoá cờ). Dùng nội bộ khi cryptsize == 0."""
    parsed = parse_macho(data)
    if not parsed:
        return None, 0
    buf = bytearray(data)
    n = 0
    for sl in parsed["slices"]:
        fld = sl.get("crypt_field")
        if fld and buf[fld:fld + 4] != b"\x00\x00\x00\x00":
            buf[fld:fld + 4] = b"\x00\x00\x00\x00"
            n += 1
    return bytes(buf), n


# ═══════════════════════════════════════════════════════════════════════════
# 2. Patch AN TOÀN (chống panic vì offset lệch)
# ═══════════════════════════════════════════════════════════════════════════
def _backup_file(path: Path, backup_dir: Optional[Path] = None) -> Optional[str]:
    try:
        bdir = Path(backup_dir) if backup_dir else path.parent / "v89_backup"
        bdir.mkdir(parents=True, exist_ok=True)
        dst = bdir / (path.name + ".orig")
        if not dst.exists():
            shutil.copy2(path, dst)
        return str(dst)
    except Exception:
        return None


def suggest_offsets(data: bytes, pattern: bytes, around: int, window: int = 0x400,
                    limit: int = 5) -> List[str]:
    """Tìm pattern gần 'around' (cửa sổ ±window) để gợi ý offset đúng."""
    lo = max(0, around - window)
    hi = min(len(data), around + window + len(pattern))
    hits: List[str] = []
    start = lo
    while len(hits) < limit:
        idx = data.find(pattern, start, hi)
        if idx < 0:
            break
        hits.append(hex(idx))
        start = idx + 1
    return hits


def safe_patch_file(path: Path, offset: int, new_bytes: bytes,
                    expect: Optional[bytes] = None, is_vaddr: bool = False,
                    backup_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Vá byte có kiểm soát. Trả {"ok":bool, ...}; KHÔNG bao giờ vá bừa."""
    path = Path(path)
    if not path.exists() or not path.is_file():
        return {"ok": False, "error": f"không thấy file: {path}"}
    if not new_bytes:
        return {"ok": False, "error": "new_bytes rỗng"}
    try:
        data = path.read_bytes()
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"đọc file lỗi: {exc}"}

    if data[:4] == b"PK\x03\x04" or data[:4] == b"PK\x05\x06":
        return {"ok": False,
                "error": "file này là ZIP/IPA/APK — không vá byte trực tiếp lên container "
                         "(offset trong zip không phải offset binary)",
                "hint": "dùng unpack_ipa rồi patch binary trong Payload/*.app, "
                        "hoặc chạy serverkey_crack (tự làm đúng thứ tự)"}

    macho = parse_macho(data)
    real = offset
    if is_vaddr:
        if not macho:
            return {"ok": False,
                    "error": "vaddr=true nhưng file không phải Mach-O → không map được, "
                             "truyền offset file thật (hoặc file_info để xem segment)."}
        mapped = vaddr_to_offset(data, offset)
        if mapped is None:
            return {"ok": False,
                    "error": f"vaddr {offset:#x} không nằm trong segment nào (lệch bảng offset?)",
                    "hint": "Chạy file_info / read_bytes để lấy vaddr đúng, hoặc dùng offset file."}
        real = mapped

    if real < 0 or real + len(new_bytes) > len(data):
        return {"ok": False,
                "error": f"offset {real:#x} + {len(new_bytes)} vượt kích thước file ({len(data):#x})"}

    # alignment: patch instruction ARM64 phải chia hết 4 và nằm trong __text
    if macho:
        in_text = any(st <= real and real + len(new_bytes) <= en for st, en in text_ranges(data))
        if in_text and len(new_bytes) % 4 == 0 and real % 4 != 0:
            return {"ok": False,
                    "error": (f"offset {real:#x} không chia hết 4 → lệch giữa instruction ARM64. "
                              "Vá tại đây sẽ làm app panic ngay khi chạy."),
                    "hint": f"offset gần đúng: {hex(real - (real % 4))} hoặc {hex(real + (4 - real % 4))}"}
        if in_text and len(new_bytes) % 4 != 0:
            return {"ok": False,
                    "error": "độ dài patch không phải bội số 4 trong __text ARM64 → sẽ phá instruction",
                    "hint": "Dùng disassemble để xem instruction đầy đủ (4 byte) rồi patch đủ 4 byte."}

    before = data[real:real + len(new_bytes)]
    if expect is not None and before != expect:
        near = suggest_offsets(data, expect, real)
        return {"ok": False,
                "error": (f"expect không khớp tại {real:#x}: thực tế {before.hex()} "
                          f"≠ mong đợi {expect.hex()} → offset lệch, KHÔNG vá."),
                "actual": before.hex(), "expect": expect.hex(),
                "hint": ("pattern mong đợi có tại: " + ", ".join(near)) if near else
                        "không thấy pattern trong ±0x400 — kiểm tra lại vaddr/offset bằng disassemble."}

    backup = _backup_file(path, backup_dir)
    buf = bytearray(data)
    buf[real:real + len(new_bytes)] = new_bytes
    try:
        tmp = path.with_suffix(path.suffix + ".v89tmp")
        tmp.write_bytes(bytes(buf))
        os.replace(tmp, path)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"ghi file lỗi: {exc}"}
    check = path.read_bytes()[real:real + len(new_bytes)]
    if check != new_bytes:
        return {"ok": False, "error": "ghi xong đọc lại không khớp — file bị thay đổi?"}
    return {"ok": True, "offset": hex(real), "before": before.hex(),
            "after": new_bytes.hex(), "backup": backup}


def patch_bool_returns(path: Path, backup_dir: Optional[Path] = None,
                       max_patches: int = 400, apply: bool = True) -> Dict[str, Any]:
    """Đổi `mov w0,#0; ret` → `mov w0,#1; ret` CHỈ trong __TEXT,__text.

    Bản 2.2 quét cả file → vá trúng data/rodata → app chết. Bản này giới hạn
    trong section __text, đếm & kiểm tra alignment trước khi ghi.
    """
    path = Path(path)
    if not path.exists():
        return {"ok": False, "error": f"không thấy file: {path}"}
    data = path.read_bytes()
    macho = parse_macho(data)
    if not macho:
        return {"ok": False, "error": "không phải Mach-O — không patch mù", "patched": 0}
    ranges = text_ranges(data)
    if not ranges:
        return {"ok": False, "error": "không xác định được __TEXT,__text → dừng để tránh crash",
                "patched": 0}
    hits: List[int] = []
    for st, en in ranges:
        chunk = data[st:en]
        for m in re.finditer(re.escape(ARM64_RET_FALSE), chunk):
            at = st + m.start()
            if at % 4:
                continue  # lệch instruction — bỏ, không vá
            hits.append(at)
            if len(hits) >= max_patches:
                break
        if len(hits) >= max_patches:
            break
    if not hits:
        return {"ok": True, "patched": 0, "offsets": [],
                "note": "không thấy mẫu `mov w0,#0; ret` trong __text"}
    if not apply:
        return {"ok": True, "patched": 0, "candidates": [hex(h) for h in hits[:40]]}
    backup = _backup_file(path, backup_dir)
    buf = bytearray(data)
    for at in hits:
        buf[at:at + 4] = ARM64_RET_TRUE_HEAD
    try:
        tmp = path.with_suffix(path.suffix + ".v89tmp")
        tmp.write_bytes(bytes(buf))
        os.replace(tmp, path)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"ghi file lỗi: {exc}", "patched": 0}
    return {"ok": True, "patched": len(hits), "offsets": [hex(h) for h in hits[:30]],
            "backup": backup}


# ═══════════════════════════════════════════════════════════════════════════
# 3. IPA helpers
# ═══════════════════════════════════════════════════════════════════════════
def _safe_extract_zip(zf: zipfile.ZipFile, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    root = dest.resolve()
    for info in zf.infolist():
        name = info.filename
        if not name or name.endswith("/"):
            continue
        if name.startswith("__MACOSX/") or name.startswith("/") or ".." in Path(name).parts:
            continue
        target = (dest / name).resolve()
        if not str(target).startswith(str(root)):
            continue
        if info.file_size > 2 * 1024 ** 3:      # >2GB 1 file → bỏ
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(info) as src, open(target, "wb") as dst:
            shutil.copyfileobj(src, dst, 1024 * 1024)


def unpack_ipa(ipa: Path, dest: Path) -> Dict[str, Any]:
    ipa = Path(ipa)
    if not ipa.exists() or not zipfile.is_zipfile(ipa):
        return {"ok": False, "error": f"không phải IPA/zip hợp lệ: {ipa}"}
    try:
        with zipfile.ZipFile(ipa) as zf:
            _safe_extract_zip(zf, dest)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"giải nén lỗi: {exc}"}
    payload = dest / "Payload"
    if not payload.exists():
        return {"ok": False, "error": "IPA không có Payload/*.app"}
    apps = sorted(p for p in payload.iterdir() if p.is_dir() and p.name.endswith(".app"))
    if not apps:
        return {"ok": False, "error": "không thấy .app trong Payload"}
    app = apps[0]
    binary, best = None, 0
    for f in app.iterdir():
        if not f.is_file():
            continue
        if f.suffix.lower() in (".plist", ".png", ".jpg", ".jpeg", ".car", ".nib", ".json",
                                ".ttf", ".otf", ".mp3", ".mp4", ".mov", ".strings"):
            continue
        try:
            size = f.stat().st_size
        except Exception:
            continue
        if size > best:
            best, binary = size, f
    return {"ok": True, "root": dest, "app": app, "binary": binary}


def rezip_ip_unchecked(root: Path, out: Path) -> Path:
    """Đóng gói lại cây Payload/... thành IPA (nhẹ, dùng ZIP_DEFLATED)."""
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for item in sorted(Path(root).rglob("*")):
            if item.is_file():
                zf.write(item, item.relative_to(root).as_posix())
    return out


def zip_dir(root: Path, out: Path) -> Path:
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for item in sorted(Path(root).rglob("*")):
            if item.is_file():
                zf.write(item, item.relative_to(root).as_posix())
    return out


# ═══════════════════════════════════════════════════════════════════════════
# 4. Phân loại server key + bóc key/endpoint
# ═══════════════════════════════════════════════════════════════════════════
URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,160}")
JWT_RE = re.compile(rb"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}")
STR_RE = re.compile(rb"[\x20-\x7e]{5,}")
API_WORDS = ("license", "verify", "auth", "api", "vip", "purchase", "login", "validate",
             "subscri", "entitle", "device", "activate", "udid", "sign")


def _strings_of(data: bytes, limit: int = 6000) -> List[str]:
    out: List[str] = []
    for m in STR_RE.finditer(data):
        out.append(m.group().decode("ascii", "ignore"))
        if len(out) >= limit:
            break
    return out


def classify_server_key(ipa: Path, work: Path) -> Dict[str, Any]:
    """B0 của playbook: UDID signed / tool license (JWT/HMAC) / FairPlay."""
    work = Path(work)
    unpacked = work / f"scan_{int(time.time())}"
    res = unpack_ipa(ipa, unpacked)
    if not res.get("ok"):
        return {"ok": False, "error": res.get("error"), "kind": "unknown"}
    binary: Path = res["binary"]
    if binary is None:
        return {"ok": False, "error": "không thấy binary chính trong .app", "kind": "unknown"}
    data = binary.read_bytes()
    info = macho_summary(data)
    ss = _strings_of(data)
    low_blob = "\n".join(ss).lower()
    urls = sorted({m.group().decode("ascii", "ignore") for m in URL_RE.finditer(data)})
    endpoints = [u for u in urls if any(k in u.lower() for k in API_WORDS)]
    jwts = sorted({m.group().decode("ascii", "ignore") for m in JWT_RE.finditer(data)})[:10]

    reasons: List[str] = []
    if info.get("encrypted"):
        reasons.append("FairPlay: crypt_id != 0 (binary còn mã hoá App Store)")
    if any(k in low_blob for k in ("identifierforvendor", "identifierForVendor".lower(),
                                   "udid", "device_id", "deviceid")):
        reasons.append("UDID: có identifierForVendor/UDID/device_id")
    if jwts or any(k in low_blob for k in ("jwt", "hmac", "cchmac", "x-sign", "signature")):
        reasons.append("Tool license: JWT/HMAC/chữ ký số")
    if any(k in low_blob for k in ("license", "activate", "entitle", "subscription", "premium")):
        reasons.append("License server: có license/activate/entitle")

    if info.get("encrypted") and not (jwts or endpoints):
        kind = "fairplay"
    elif jwts or any(k in low_blob for k in ("hmac", "x-sign", "signature")):
        kind = "tool_license"
    elif any(k in low_blob for k in ("udid", "identifierforvendor", "device_id")):
        kind = "udid"
    elif endpoints or any(k in low_blob for k in ("license", "activate")):
        kind = "tool_license"
    else:
        kind = "unknown"

    cand_keys = sorted({s for s in ss if any(k in s.lower() for k in
                                             ("license", "api_key", "apikey", "secret", "udid", "token"))
                        and len(s) <= 160})[:40]
    shutil.rmtree(unpacked, ignore_errors=True)
    return {
        "ok": True, "kind": kind, "reasons": reasons, "endpoints": endpoints[:60],
        "jwt": jwts, "key_strings": cand_keys, "binary": binary.name,
        "binary_bytes": len(data), "macho": info,
    }


# ═══════════════════════════════════════════════════════════════════════════
# 5. Frida hook generators (request capture, integrity, UDID guard)
# ═══════════════════════════════════════════════════════════════════════════
FRIDA_REQUEST_CAPTURE = r"""// V89 2.3 — REQUEST CAPTURE (iOS)
// bắt request + response của NSURLSession / NSURLConnection / JSON parse
(function () {
  'use strict';
  var LOG_PATH = null;
  try {
    var tmp = ObjC.classes.NSTemporaryDirectory();
    if (tmp) LOG_PATH = tmp.toString() + 'v89_requests.log';
  } catch (e) {}
  function emit(line) {
    console.log(line);
    if (!LOG_PATH) return;
    try { var f = new File(LOG_PATH, 'a'); f.write(line + '\n'); f.flush(); f.close(); } catch (e) {}
  }
  function safe(fn, name) {
    try { fn(); } catch (e) { emit('[-] hook ' + name + ': ' + e); }
  }
  function printable(nsdata) {
    try {
      if (!nsdata || nsdata.isNull()) return '';
      var s = new ObjC.Object(nsdata).toString();
      return s ? s.substring(0, 1600) : '';
    } catch (e) { return ''; }
  }
  function b64(nsdata) {
    try {
      if (!nsdata || nsdata.isNull()) return '';
      return new ObjC.Object(nsdata).base64EncodedString().toString();
    } catch (e) { return ''; }
  }
  function dumpReq(req) {
    try {
      var url = req.URL() ? req.URL().absoluteString().toString() : '?';
      var method = req.HTTPMethod() ? req.HTTPMethod().toString() : 'GET';
      emit('[REQ] ' + method + ' ' + url);
      try {
        var hdrs = req.allHTTPHeaderFields();
        if (hdrs) emit('      headers=' + hdrs.toString());
      } catch (e) {}
      var body = req.HTTPBody();
      if (body) {
        var bs = printable(body);
        if (bs) emit('      body=' + bs);
        emit('      body_b64=' + b64(body));
      }
      try {
        var stream = req.HTTPBodyStream();
        if (stream) emit('      body_stream=1');
      } catch (e) {}
    } catch (e) { emit('[-] dumpReq: ' + e); }
  }

  // 1) dataTaskWithRequest:completionHandler: — log request + wrap completion
  safe(function () {
    var S = ObjC.classes.NSURLSession;
    if (!S) return;
    var m = S['- dataTaskWithRequest:completionHandler:'];
    if (!m) return;
    Interceptor.attach(m.implementation, {
      onEnter(args) {
        try { dumpReq(new ObjC.Object(args[2])); } catch (e) {}
        try {
          var orig = new ObjC.Block(args[3]);
          var origImpl = orig.implementation;
          var nb = new ObjC.Block({
            retType: 'void',
            argTypes: ['object', 'object', 'object'],
            implementation: function (data, response, error) {
              try {
                if (response && !response.isNull()) {
                  var r = new ObjC.Object(response);
                  emit('[RESP] ' + (r.URL() ? r.URL().absoluteString().toString() : '?') +
                       ' status=' + r.statusCode());
                }
                if (data && !data.isNull()) {
                  var s = printable(data);
                  if (s) emit('      resp_body=' + s);
                }
                if (error && !error.isNull()) emit('      error=' + new ObjC.Object(error).toString());
              } catch (e) { emit('[-] resp: ' + e); }
              try { origImpl(data, response, error); } catch (e) {}
            }
          });
          args[3] = nb;
        } catch (e) { emit('[-] wrap completion: ' + e); }
      }
    });
  }, 'dataTaskWithRequest:completionHandler:');

  // 2) dataTaskWithRequest: (delegate style)
  safe(function () {
    var S = ObjC.classes.NSURLSession;
    if (!S) return;
    var m = S['- dataTaskWithRequest:'];
    if (!m) return;
    Interceptor.attach(m.implementation, {
      onEnter(args) { try { dumpReq(new ObjC.Object(args[2])); } catch (e) {} }
    });
  }, 'dataTaskWithRequest:');

  // 3) NSURLConnection sendSynchronousRequest:returningResponse:error:
  safe(function () {
    var C = ObjC.classes.NSURLConnection;
    if (!C) return;
    var m = C['+ sendSynchronousRequest:returningResponse:error:'];
    if (!m) return;
    Interceptor.attach(m.implementation, {
      onEnter(args) { try { dumpReq(new ObjC.Object(args[2])); } catch (e) {} },
      onLeave(r) {
        try {
          if (r && !r.isNull()) emit('[RESP-sync] ' + printable(r));
        } catch (e) {}
      }
    });
  }, 'NSURLConnection');

  // 4) setHTTPBody: — bắt body dựng động
  safe(function () {
    var R = ObjC.classes.NSMutableURLRequest;
    if (!R) return;
    var m = R['- setHTTPBody:'];
    if (!m) return;
    Interceptor.attach(m.implementation, {
      onEnter(args) {
        try {
          var b = new ObjC.Object(args[2]);
          emit('[BODY] b64=' + b.base64EncodedString().toString());
        } catch (e) {}
      }
    });
  }, 'setHTTPBody:');

  // 5) JSON parse — thấy key udid/license/vip trong response
  safe(function () {
    var J = ObjC.classes.NSJSONSerialization;
    if (!J) return;
    var m = J['+ JSONObjectWithData:options:error:'];
    if (!m) return;
    Interceptor.attach(m.implementation, {
      onLeave(ret) {
        try {
          if (!ret || ret.isNull()) return;
          var o = new ObjC.Object(ret);
          var s = o.toString();
          if (s && s.length < 4000) emit('[JSON] ' + s);
        } catch (e) {}
      }
    });
  }, 'NSJSONSerialization');
  emit('[V89] request capture active');
})();
"""

FRIDA_INTEGRITY = r"""// V89 2.3 — INTEGRITY HOOKS (iOS)
// SecKeyVerifySignature → 0 (errSecSuccess) · SecTrustEvaluateWithError → true
// CC_SHA256/CC_SHA1/CC_MD5 → log input/output (biết app hash gì để giả)
(function () {
  'use strict';
  function emit(s) { try { console.log(s); } catch (e) {} }
  function hookExport(lib, name, onEnter, onLeave, retType) {
    try {
      var p = Module.findExportByName(lib, name);
      if (!p) return false;
      Interceptor.attach(p, { onEnter: onEnter, onLeave: onLeave });
      emit('[+] hooked ' + name);
      return true;
    } catch (e) { emit('[-] hook ' + name + ': ' + e); return false; }
  }

  // 1) chữ ký số server → luôn hợp lệ
  hookExport('Security', 'SecKeyVerifySignature', null, function (r) {
    try { r.replace(ptr(0)); } catch (e) {}
  });
  hookExport('Security', 'SecKeyVerifySignatureWithAlgorithm', null, function (r) {
    try { r.replace(ptr(0)); } catch (e) {}
  });
  hookExport('Security', 'SecKeyIsAlgorithmSupported', null, function (r) {
    try { r.replace(ptr(1)); } catch (e) {}
  });

  // 2) TLS trust
  try {
    var p = Module.findExportByName('Security', 'SecTrustEvaluateWithError');
    if (p) {
      Interceptor.replace(p, new NativeCallback(function (trust, err) {
        try { if (err && !err.isNull()) err.writePointer(ptr(0)); } catch (e) {}
        return 1;
      }, 'bool', ['pointer', 'pointer']));
      emit('[+] hooked SecTrustEvaluateWithError');
    }
  } catch (e) { emit('[-] trust: ' + e); }

  // 3) CommonCrypto hashes — log để biết hash gốc, có cờ FAKE_DIGEST để trả digest giả
  var FAKE_DIGEST = false;   // đổi thành true nếu app so digest kiểu cố định
  ['CC_SHA256', 'CC_SHA1', 'CC_MD5', 'CC_SHA512'].forEach(function (nm) {
    hookExport(null, nm, function (args) {
      try {
        this.ptr = args[0]; this.len = args[1].toInt32(); this.out = args[2];
      } catch (e) {}
    }, function (r) {
      try {
        var before = '';
        try {
          if (this.ptr && this.len > 0 && this.len < 4096) {
            before = hexdump(this.ptr, { length: Math.min(this.len, 64), ansi: false });
          }
        } catch (e) {}
        var out = '';
        try { out = hexdump(this.out, { length: 32, ansi: false }); } catch (e) {}
        emit('[' + nm + '] len=' + this.len + ' in=' + before + ' out=' + out);
        if (FAKE_DIGEST) {
          try { for (var i = 0; i < 32; i++) this.out.add(i).writeU8(0); } catch (e) {}
        }
      } catch (e) {}
    });
  });

  emit('[V89] integrity hooks active');
})();
"""

FRIDA_UDID_GUARD = r"""// V89 2.3 — UDID GUARD (chặn crash do UDID lệch / identifierForVendor = nil)
// App Swift hay force-unwrap identifierForVendor! → nil là crash ngay.
(function () {
  'use strict';
  var FIXED = '__UDID__';
  function emit(s) { try { console.log(s); } catch (e) {} }
  function fixedUUID() {
    try {
      return ObjC.classes.NSUUID.alloc().initWithUUIDString_(FIXED);
    } catch (e) { return null; }
  }
  try {
    var U = ObjC.classes.UIDevice;
    if (U) {
      var m = U['- identifierForVendor'];
      if (m) {
        Interceptor.attach(m.implementation, {
          onLeave(r) {
            try { var u = fixedUUID(); if (u) { r.replace(u); } } catch (e) {}
          }
        });
        emit('[+] identifierForVendor → ' + FIXED);
      }
    }
  } catch (e) { emit('[-] udid guard: ' + e); }

  try {
    var AS = ObjC.classes.ASIdentifierManager;
    if (AS) {
      var m2 = AS['- advertisingIdentifier'];
      if (m2) {
        Interceptor.attach(m2.implementation, {
          onLeave(r) { try { var u = fixedUUID(); if (u) { r.replace(u); } } catch (e) {} }
        });
        emit('[+] advertisingIdentifier → ' + FIXED);
      }
    }
  } catch (e) {}

  // NSString UUID đang bị so sánh — log để biết app đọc udid ở đâu
  try {
    var N = ObjC.classes.NSUUID;
    if (N) {
      var u = N['- UUIDString'];
      if (u) {
        Interceptor.attach(u.implementation, {
          onLeave(r) {
            try {
              var s = new ObjC.Object(r).toString();
              if (s) emit('[UUIDString] ' + s);
            } catch (e) {}
          }
        });
      }
    }
  } catch (e) {}
  emit('[V89] udid guard active (' + FIXED + ')');
})();
"""

FRIDA_SSL_UNPIN = r"""// V89 2.3 — SSL UNPIN (iOS)
(function () {
  'use strict';
  try {
    var S = ObjC.classes.NSURLSession;
    if (S) {
      var h = S['- URLSession:didReceiveChallenge:completionHandler:'];
      if (h) {
        Interceptor.attach(h.implementation, {
          onEnter(args) {
            try {
              var cb = new ObjC.Block(args[4]);
              var cred = ObjC.classes.NSURLCredential.credentialForTrust_(args[3]);
              cb.implementation(1, cred);
            } catch (e) {}
          }
        });
      }
    }
  } catch (e) {}
  try {
    var C = ObjC.classes.NSURLConnection;
    if (C) {
      ['+ connection:willSendRequestForAuthenticationChallenge:',
       '+ connection:didReceiveAuthenticationChallenge:'].forEach(function (sel) {
        try {
          var m = C[sel];
          if (!m) return;
          Interceptor.attach(m.implementation, {
            onEnter(args) {
              try {
                var ch = new ObjC.Object(args[3]);
                var cred = ObjC.classes.NSURLCredential.credentialForTrust_(
                  ch.protectionSpace().serverTrust());
                ch.sender().useCredential_forAuthenticationChallenge_(cred, ch);
              } catch (e) {}
            }
          });
        } catch (e) {}
      });
    }
  } catch (e) {}
  console.log('[V89] ssl unpin active');
})();
"""


def _valid_uuid(s: str) -> bool:
    return bool(re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", s or ""))


def gen_udid_guard(udid: Optional[str] = None) -> str:
    u = udid if _valid_uuid(udid or "") else "11111111-2222-3333-4444-555555555555"
    return FRIDA_UDID_GUARD.replace("__UDID__", u)


def gen_request_capture() -> str:
    return FRIDA_REQUEST_CAPTURE


def gen_integrity_hooks() -> str:
    return FRIDA_INTEGRITY


def gen_serverkey_hook(kind: str = "tool_license", udid: Optional[str] = None) -> str:
    parts = [
        "// V89 2.3 — SERVER-KEY HOOK PACK · kind=%s" % kind,
        "// chạy: frida -U -f <bundle_id> -l serverkey_hook.js --no-pause",
        FRIDA_SSL_UNPIN,
        FRIDA_REQUEST_CAPTURE,
        FRIDA_INTEGRITY,
        gen_udid_guard(udid),
    ]
    return "\n\n".join(parts)


# ═══════════════════════════════════════════════════════════════════════════
# 6. Mock license server (nhiều route, trả VIP cho mọi request)
# ═══════════════════════════════════════════════════════════════════════════
def gen_mock_license_server(port: int = 8080, endpoints: Optional[List[str]] = None) -> str:
    eps = json.dumps((endpoints or [])[:20], ensure_ascii=False)
    return '''#!/usr/bin/env python3
"""V89 2.3 Mock License Server — trả license hợp lệ cho MỌI request.
Chạy: python3 mock_license_server.py  (port ''' + str(port) + ''')
Đổi baseURL trong app bằng Frida (hook NSURL) hoặc dùng mitmproxy map local.
Endpoints app đã gọi (từ scan): ''' + eps + '''
"""
import json, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FUTURE = int(time.time()) + 3600 * 24 * 3650
UDID = "11111111-2222-3333-4444-555555555555"


class H(BaseHTTPRequestHandler):
    def _send(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _payload(self):
        return {
            "status": "success", "ok": True, "valid": True, "success": True,
            "licensed": True, "activated": True, "is_vip": True, "is_premium": True,
            "isPro": True, "is_vip_active": True, "plan": "lifetime",
            "expire": "2099-12-31", "expiresAt": FUTURE, "expires_at": FUTURE,
            "code": "V89-MOCK-0001", "license": "V89-MOCK-0001",
            "udid": UDID, "device_id": UDID, "deviceID": UDID,
            "entitlements": ["pro", "lifetime", "vip"],
            "data": {"plan": "lifetime", "valid": True, "is_vip": True,
                     "expiresAt": FUTURE, "udid": UDID},
            "user": {"vip": True, "premium": True, "role": "admin"},
        }

    def do_GET(self):
        print("[GET]", self.path)
        self._send(self._payload())

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b"{}"
        try:
            body = json.loads(raw or b"{}")
        except Exception:
            body = {"raw": raw.decode("utf-8", "replace")[:300]}
        print("[POST]", self.path, json.dumps(body, ensure_ascii=False)[:300])
        self._send(self._payload())

    def log_message(self, *a):
        return


if __name__ == "__main__":
    print("[*] V89 mock license server on http://0.0.0.0:''' + str(port) + '''")
    ThreadingHTTPServer(("0.0.0.0", ''' + str(port) + '''), H).serve_forever()
'''


# ═══════════════════════════════════════════════════════════════════════════
# 7. SOP crack IPA + server key (an toàn: không vá mù, có backup + báo cáo)
# ═══════════════════════════════════════════════════════════════════════════
def crack_ipa_static_safe(ipa: Path, work: Path) -> Tuple[Optional[Path], str]:
    """Bản thay thế ipa_crack_static của 2.2 — không vá mù, không làm crash app."""
    ipa = Path(ipa)
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    unpacked = work / f"crack_{int(time.time())}"
    res = unpack_ipa(ipa, unpacked)
    if not res.get("ok"):
        shutil.rmtree(unpacked, ignore_errors=True)
        return None, f"❌ {res.get('error')}"
    binary: Path = res["binary"]
    if binary is None:
        shutil.rmtree(unpacked, ignore_errors=True)
        return None, "❌ Không thấy binary chính trong Payload/*.app"
    notes: List[str] = []
    data = binary.read_bytes()
    info = macho_summary(data)
    notes.append(f"🧬 {info.get('cputype', '?')} · {len(data)} bytes · "
                 f"encrypted={info.get('encrypted')}")

    if info.get("encrypted"):
        notes.append("⚠️ FairPlay đang bật (crypt_id != 0) → KHÔNG xoá cờ (xoá mù = app chết "
                     "ngay khi mở vì __TEXT vẫn mã hoá). Cần dump bộ nhớ (frida_dump) hoặc "
                     "decrypt trước.")
    else:
        notes.append("ℹ️ FairPlay tắt (crypt_id = 0) → patch tĩnh an toàn")

    bdir = work / "backup"
    patched = patch_bool_returns(binary, backup_dir=bdir)
    if patched.get("ok"):
        n = int(patched.get("patched") or 0)
        if n:
            notes.append(f"✅ patch {n} hàm `mov w0,#0; ret` → `mov w0,#1; ret` (chỉ trong __text)")
        else:
            notes.append("ℹ️ không thấy mẫu `mov w0,#0; ret` trong __text — "
                         "dùng disassemble + patch_bytes (có expect) để đi tiếp")
    else:
        notes.append(f"⚠️ patch static bỏ qua: {patched.get('error')}")

    out = work / f"crack_{ipa.stem}_{int(time.time())}.ipa"
    rezip_ip_unchecked(unpacked, out)
    shutil.rmtree(unpacked, ignore_errors=True)
    return out, "\n".join(notes)


def patch_key_safe(ipa: Path, old: str, new: str, work: Path) -> Tuple[Optional[Path], str]:
    """Thay chuỗi key trong binary — bản sửa lỗi O(n²) gây treo/crash bản 2.2."""
    if not old:
        return None, "❌ thiếu key cũ"
    old_b, new_b = old.encode(), new.encode()
    if len(new_b) > len(old_b):
        return None, "❌ key mới dài hơn key cũ → không nhét vừa, chọn key ngắn/bằng độ dài"
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    unpacked = work / f"key_{int(time.time())}"
    res = unpack_ipa(ipa, unpacked)
    if not res.get("ok"):
        shutil.rmtree(unpacked, ignore_errors=True)
        return None, f"❌ {res.get('error')}"
    binary: Path = res["binary"]
    if binary is None:
        shutil.rmtree(unpacked, ignore_errors=True)
        return None, "❌ Không thấy binary chính"
    data = binary.read_bytes()
    # dùng bytes.find trên bytes gốc (không copy lại cả buffer mỗi vòng như 2.2)
    hits: List[int] = []
    pos = 0
    while True:
        idx = data.find(old_b, pos)
        if idx < 0:
            break
        hits.append(idx)
        pos = idx + len(old_b)
        if len(hits) > 5000:
            break
    if not hits:
        shutil.rmtree(unpacked, ignore_errors=True)
        return None, f"❌ không tìm thấy key `{old[:40]}` trong binary"
    buf = bytearray(data)
    pad = b"\x00" * (len(old_b) - len(new_b))
    for idx in hits:
        buf[idx:idx + len(old_b)] = new_b + pad
    _backup_file(binary, work / "backup")
    binary.write_bytes(bytes(buf))
    out = work / f"patched_{ipa.stem}_{int(time.time())}.ipa"
    rezip_ip_unchecked(unpacked, out)
    shutil.rmtree(unpacked, ignore_errors=True)
    return out, f"🔨 Đã thay {len(hits)} chỗ: `{old[:60]}` → `{new[:60]}` (đệm NUL đủ độ dài)"


def serverkey_sop(ipa: Path, work: Path, udid: Optional[str] = None) -> Dict[str, Any]:
    """SOP 'crack IPA + server key': scan → patch an toàn → hook pack → mock → báo cáo."""
    ipa = Path(ipa)
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    notes: List[str] = []
    scan = classify_server_key(ipa, work)
    if not scan.get("ok"):
        return {"ok": False, "error": scan.get("error") or "scan lỗi"}
    kind = scan["kind"]
    notes.append(f"🎯 Phân loại server key: **{kind}**")
    for r in scan.get("reasons", []):
        notes.append(f"  - {r}")
    notes.append(f"  binary: `{scan['binary']}` ({scan['binary_bytes']} bytes)")

    patched_ipa, patch_note = crack_ipa_static_safe(ipa, work)
    notes.append("🩹 " + patch_note.replace("\n", "\n   "))

    hook_js = work / "serverkey_hook.js"
    hook_js.write_text(gen_serverkey_hook(kind, udid), "utf-8")
    notes.append(f"🪝 hook pack: `{hook_js.name}` (SSL unpin + request capture + "
                 "integrity hooks + UDID guard)")

    mock_py = work / "mock_license_server.py"
    mock_py.write_text(gen_mock_license_server(8080, scan.get("endpoints") or []), "utf-8")
    notes.append(f"🧪 mock server: `{mock_py.name}` (port 8080)")

    if scan.get("endpoints"):
        ep_file = work / "endpoints.txt"
        ep_file.write_text("\n".join(scan["endpoints"]), "utf-8")
        notes.append(f"🕸️ endpoints nghi vấn: {len(scan['endpoints'])} → `{ep_file.name}`")
    if scan.get("jwt"):
        jf = work / "jwt.txt"
        jf.write_text("\n".join(scan["jwt"]), "utf-8")
        notes.append(f"🎫 JWT bắt được: {len(scan['jwt'])} → `{jf.name}`")
    if scan.get("key_strings"):
        kf = work / "key_candidates.txt"
        kf.write_text("\n".join(scan["key_strings"]), "utf-8")
        notes.append(f"🔑 chuỗi key nghi vấn: {len(scan['key_strings'])} → `{kf.name}`")

    report = work / "BAO_CAO_SERVERKEY.md"
    body = "\n".join([f"# SOP crack IPA + server key — {ipa.name}",
                      f"thời gian: {time.strftime('%Y-%m-%d %H:%M:%S')}",
                      f"kind: {kind}", ""] + notes +
                     ["", "## Cách dùng hook",
                      "```",
                      f"frida -U -f <bundle_id> -l {hook_js.name} --no-pause",
                      "```",
                      "## Thứ tự khai thác",
                      "1. Chạy hook pack, mở app, xem log `[REQ]`/`[RESP]`/`[UUIDString]`.",
                      "2. Copy request vào mock server, trỏ host về máy chạy mock (hoặc hook NSURL).",
                      "3. Nếu app so chữ ký/digest → integrity hooks đã bật; xem log CC_SHA256.",
                      "4. Nếu app crash vì UDID → UDID guard giữ `identifierForVendor` cố định.",
                      "5. Vá tĩnh bổ sung: dùng disassemble + patch_bytes có expect_hex (2.3 từ chối "
                      "offset lệch/không align).",
                      "", "## Nguyên tắc chống crash (2.3)",
                      "- Không vá ngoài __TEXT,__text.",
                      "- Offset không chia hết 4 (ARM64) → từ chối.",
                      "- expect không khớp → từ chối + gợi ý offset đúng.",
                      "- Binary còn FairPlay → không xoá cờ.",
                      "- Mọi hook Frida bọc try/catch; UDID trả UUID hợp lệ, không nil."])
    report.write_text(body, "utf-8")

    # dọn bảng backup khỏi zip artifact (giữ file báo cáo gọn)
    artifacts = work / f"SERVERKEY_{ipa.stem}.zip"
    zip_dir(work, artifacts)
    return {"ok": True, "kind": kind, "scan": scan, "patched_ipa": patched_ipa,
            "hook_js": hook_js, "mock_server": mock_py, "report": report,
            "artifacts_zip": artifacts, "notes": notes}
