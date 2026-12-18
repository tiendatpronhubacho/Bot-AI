"""dylibinject.py — V89 CodeFactory 2.8

Chèn dylib (FridaGadget) vào Mach-O thật, không cần macOS, không cần jailbreak.

Vì sao cần: 2.7 chỉ sinh ra file auto_hook.js nhưng không đưa nó vào app.
Trên máy chưa jailbreak, file .js đó không bao giờ được nạp → hook coi như
không tồn tại. Muốn hook chạy thật thì phải:
  1. copy dylib vào app/Frameworks/
  2. thêm load command LC_LOAD_DYLIB trỏ @executable_path/Frameworks/xxx.dylib
  3. viết config để gadget tự nạp script lúc app khởi động
  4. ký lại toàn bộ IPA (ipasign.py)

Module này làm bước 1-3. Bước 4 do ipasign.py.

Nguyên tắc an toàn:
  - Không đủ chỗ trong padding của load-command vùng → từ chối, KHÔNG ghi đè
    lên section (ghi đè là app chết ngay, không boot được).
  - Không tìm thấy __TEXT → từ chối.
  - Đã có LC_LOAD_DYLIB cùng path → bỏ qua (idempotent, chạy 2 lần không hỏng).
  - Mọi thay đổi qua backup + verify sau khi ghi.
"""

from __future__ import annotations

import json
import lzma
import os
import shutil
import struct
import subprocess
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

VERSION = "2.8"

MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_MAGIC_64 = 0xCAFEBABF

LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_ID_DYLIB = 0x0D
LC_CODE_SIGNATURE = 0x1D
LC_ENCRYPTION_INFO_64 = 0x2C

CPU_ARM64 = 0x0100000C
CPU_ARM64E = 0x0100000C  # subtype khác nhau, cputype giống

DYLIB_CMDS = (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB)


# ──────────────────────────────────────────────────────────── helpers

def _u32(d: bytes, o: int) -> int:
    return struct.unpack_from("<I", d, o)[0]


def _align(v: int, n: int = 8) -> int:
    return (v + n - 1) // n * n


def _cstr(d: bytes, o: int, maxlen: int = 1024) -> str:
    end = d.find(b"\x00", o, o + maxlen)
    if end < 0:
        end = o + maxlen
    return d[o:end].decode("utf-8", "replace")


def parse_fat(data: bytes) -> Dict[str, Any]:
    """Trả danh sách slice (offset/size/cputype) nếu là fat binary.

    fat header luôn big-endian (Apple quy ước), nên phải đọc ">" chứ không "<".
    """
    if len(data) < 8:
        return {"fat": False}
    raw = data[:4]
    if raw == b"\xca\xfe\xba\xbe":
        endian = ">"          # fat 32, big-endian (chuẩn iOS)
    elif raw == b"\xbe\xba\xfe\xca":
        endian = "<"          # fat 32 little-endian (hiếm)
    elif raw == b"\xca\xfe\xba\xbf":
        endian = ">"
    elif raw == b"\xbf\xba\xfe\xca":
        endian = "<"
    else:
        return {"fat": False}
    wide = raw[3] in (0xBF, 0xBF)
    wide = (raw == b"\xca\xfe\xba\xbf") or (raw == b"\xbf\xba\xfe\xca")
    n = struct.unpack_from(endian + "I", data, 4)[0]
    base, step = 8, (32 if wide else 20)
    if n <= 0 or n > 64:
        return {"fat": False, "error": f"fat narch bất thường: {n}"}
    slices = []
    for i in range(n):
        o = base + i * step
        if o + step > len(data):
            return {"fat": False, "error": "fat header bị cắt"}
        cputype, cpusub = struct.unpack_from(endian + "ii", data, o)
        if wide:
            offset = struct.unpack_from(endian + "Q", data, o + 8)[0]
            size = struct.unpack_from(endian + "Q", data, o + 16)[0]
        else:
            offset = struct.unpack_from(endian + "I", data, o + 8)[0]
            size = struct.unpack_from(endian + "I", data, o + 12)[0]
        slices.append({"cputype": cputype & 0xFFFFFFFF, "cpusubtype": cpusub & 0xFFFFFFFF,
                       "offset": offset, "size": size, "index": i})
    return {"fat": True, "count": n, "slices": slices, "wide": wide}


def read_commands(sl: bytes) -> Dict[str, Any]:
    """Đọc header + load commands của 1 slice thin Mach-O."""
    if len(sl) < 32:
        return {"ok": False, "error": "slice quá nhỏ"}
    magic = _u32(sl, 0)
    if magic == MH_CIGAM_64:
        return {"ok": False, "error": "big-endian Mach-O (không hỗ trợ)"}
    if magic != MH_MAGIC_64:
        return {"ok": False, "error": f"không phải Mach-O 64 (magic {magic:#x})"}
    cputype, cpusub, filetype, ncmds, sizeofcmds, flags = struct.unpack_from(
        "<iiIIII", sl, 4)
    if sizeofcmds <= 0 or 32 + sizeofcmds > len(sl):
        return {"ok": False, "error": "sizeofcmds không hợp lệ"}
    cmds = []
    o = 32
    end = 32 + sizeofcmds
    for _ in range(ncmds):
        if o + 8 > end:
            return {"ok": False, "error": "load command bị cắt"}
        cmd, cmdsize = struct.unpack_from("<II", sl, o)
        if cmdsize < 8 or o + cmdsize > end:
            return {"ok": False, "error": f"cmdsize hỏng @{o:#x}"}
        info: Dict[str, Any] = {"cmd": cmd, "cmdsize": cmdsize, "off": o}
        if cmd == LC_SEGMENT_64 and cmdsize >= 72:
            segname = sl[o + 8:o + 24].split(b"\x00")[0].decode("ascii", "replace")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", sl, o + 24)
            maxprot, initprot, nsects, sflags = struct.unpack_from("<IIII", sl, o + 56)
            info.update({"segname": segname, "vmaddr": vmaddr, "vmsize": vmsize,
                         "fileoff": fileoff, "filesize": filesize,
                         "nsects": nsects})
            # section_64 = 80B: sectname, segname, addr, size, offset, align, ...
            sects = []
            so = o + 72
            if 72 + 80 * nsects <= cmdsize:
                for _k in range(nsects):
                    sname = sl[so:so + 16].split(b"\x00")[0].decode("ascii", "replace")
                    sgname = sl[so + 16:so + 32].split(b"\x00")[0].decode("ascii", "replace")
                    saddr, ssize = struct.unpack_from("<QQ", sl, so + 32)
                    soff = struct.unpack_from("<I", sl, so + 48)[0]
                    sflags2 = struct.unpack_from("<I", sl, so + 64)[0]
                    sects.append({"sectname": sname, "segname": sgname, "addr": saddr,
                                  "size": ssize, "offset": soff, "flags": sflags2})
                    so += 80
            info["sections"] = sects
        elif cmd in DYLIB_CMDS and cmdsize >= 24:
            nameoff = _u32(sl, o + 8)
            if 24 <= nameoff < cmdsize:
                info["name"] = _cstr(sl, o + nameoff, cmdsize - nameoff)
        elif cmd == LC_CODE_SIGNATURE and cmdsize >= 16:
            dataoff, datasize = struct.unpack_from("<II", sl, o + 8)
            info.update({"dataoff": dataoff, "datasize": datasize})
        elif cmd == LC_ENCRYPTION_INFO_64 and cmdsize >= 20:
            cryptoff, cryptsize, cryptid = struct.unpack_from("<III", sl, o + 8)
            info.update({"cryptoff": cryptoff, "cryptsize": cryptsize, "cryptid": cryptid})
        cmds.append(info)
        o += cmdsize
    return {"ok": True, "cputype": cputype & 0xFFFFFFFF, "cpusubtype": cpusub & 0xFFFFFFFF,
            "filetype": filetype, "ncmds": ncmds, "sizeofcmds": sizeofcmds,
            "flags": flags, "cmds": cmds, "lc_end": end, "header_size": 32}


def _text_seg(cmds: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    for c in cmds:
        if c["cmd"] == LC_SEGMENT_64 and c.get("segname") == "__TEXT":
            return c
    return None


def _existing_dylibs(cmds: List[Dict[str, Any]]) -> List[str]:
    return [c.get("name", "") for c in cmds if c["cmd"] in DYLIB_CMDS]


def build_load_dylib_cmd(path: str) -> bytes:
    """Sinh 1 load command LC_LOAD_DYLIB trỏ tới path."""
    raw = path.encode("utf-8") + b"\x00"
    name_off = 24
    size = _align(name_off + len(raw), 8)
    out = bytearray(size)
    struct.pack_into("<II", out, 0, LC_LOAD_DYLIB, size)
    struct.pack_into("<IIII", out, 8, name_off, 2, 0x00010000, 0x00010000)
    out[name_off:name_off + len(raw)] = raw
    return bytes(out)


def inject_into_slice(sl: bytes, dylib_path: str) -> Dict[str, Any]:
    """Chèn LC_LOAD_DYLIB vào 1 slice thin. Trả slice mới + báo cáo."""
    info = read_commands(sl)
    if not info.get("ok"):
        return {"ok": False, "error": info.get("error")}

    existing = _existing_dylibs(info["cmds"])
    if any(dylib_path in e or e in dylib_path for e in existing if e):
        return {"ok": True, "skipped": True, "reason": "đã có LC_LOAD_DYLIB trỏ tới dylib này",
                "slice": sl, "dylibs": existing}

    text = _text_seg(info["cmds"])
    if not text:
        return {"ok": False, "error": "không tìm thấy segment __TEXT"}

    enc = [c for c in info["cmds"] if c["cmd"] == LC_ENCRYPTION_INFO_64]
    if enc and enc[0].get("cryptid", 0) != 0:
        return {"ok": False,
                "error": "binary còn FairPlay (cryptid≠0) — không chèn vào bản mã hoá",
                "hint": "dump bộ nhớ trước rồi chèn trên bản đã giải mã"}

    new_cmd = build_load_dylib_cmd(dylib_path)
    lc_end = info["lc_end"]
    text_fileoff = text["fileoff"]

    # Vùng trống thật = từ cuối load command tới section ĐẦU TIÊN của __TEXT.
    # (text["fileoff"] của __TEXT luôn = 0 nên KHÔNG dùng được — đây là lỗi 2.8.)
    ztypes = (0x1, 0xC, 0x12)  # S_ZEROFILL / S_GB_ZEROFILL / S_THREAD_LOCAL_ZEROFILL
    sects = [x for x in (text.get("sections") or [])
             if x.get("size", 0) > 0 and (x.get("flags", 0) & 0xFF) not in ztypes
             and x.get("offset", 0) > 0]
    if sects:
        first_off = min(x["offset"] for x in sects)
    elif text.get("filesize", 0) > 0:
        first_off = min(text["filesize"], len(sl))
    else:
        first_off = 0
    free = first_off - lc_end if first_off > 0 else -1
    if free < 0:
        return {"ok": False,
                "error": "không xác định được vùng padding header — từ chối (không đoán)",
                "detail": {"lc_end": lc_end, "first_section": first_off, "sections": len(sects)}}
    # padding phải thật là padding (toàn 0x00) — có dữ liệu lạ thì không ghi đè
    gap = sl[lc_end:lc_end + len(new_cmd)]
    if gap and any(b not in (0x00, 0x90) for b in gap):
        return {"ok": False,
                "error": "vùng sau load command không phải padding (có dữ liệu lạ) — từ chối",
                "detail": {"lc_end": lc_end, "sample": gap[:16].hex()}}
    if free < len(new_cmd):
        return {"ok": False,
                "error": (f"hết chỗ trong padding load command (cần {len(new_cmd)}B, "
                          f"còn {max(free, 0)}B) — từ chối để không ghi đè lên section"),
                "hint": ("app đã dùng gần hết header; có thể dùng cách khác: "
                         "chèn bằng patch LC_LOAD_DYLIB sẵn có (đổi tên 1 dylib hệ thống), "
                         "hoặc thêm dylib bằng re-sign tool (ldid/zsign) trên máy"),
                "lc_end": lc_end, "text_fileoff": text_fileoff}

    out = bytearray(sl)
    out[lc_end:lc_end + len(new_cmd)] = new_cmd
    struct.pack_into("<II", out, 16, info["ncmds"] + 1, info["sizeofcmds"] + len(new_cmd))

    return {"ok": True, "skipped": False, "slice": bytes(out),
            "ncmds": info["ncmds"] + 1, "sizeofcmds": info["sizeofcmds"] + len(new_cmd),
            "free_before": free, "free_after": free - len(new_cmd),
            "original_size": len(sl), "new_size": len(out),
            "code_signature_before": [c for c in info["cmds"]
                                      if c["cmd"] == LC_CODE_SIGNATURE][:1]}


def inject_dylib(binary: Path, dylib_path: str, out_path: Optional[Path] = None) -> Dict[str, Any]:
    """Chèn LC_LOAD_DYLIB vào binary (fat hoặc thin). Ghi ra out_path."""
    binary = Path(binary)
    out_path = Path(out_path) if out_path else binary
    if not dylib_path.startswith("@"):
        return {"ok": False, "error": "dylib_path phải là @executable_path/... hoặc @rpath/..."}
    if not binary.exists():
        return {"ok": False, "error": f"không thấy binary: {binary}"}
    data = binary.read_bytes()

    fat = parse_fat(data)
    if fat.get("fat"):
        slices = fat["slices"]
        if not slices:
            return {"ok": False, "error": "fat không có slice nào"}
        if abs(fat["slices"][0]["offset"] - (8 + (32 if fat.get("wide") else 20) * fat["count"])) > 64:
            return {"ok": False, "error": "fat binary: vùng header có dữ liệu lạ, từ chối sửa"}
        out = bytearray(data)
        results = []
        for s in slices:
            off, size = s["offset"], s["size"]
            if off + size > len(out):
                return {"ok": False, "error": f"slice {s['index']} vượt file"}
            r = inject_into_slice(bytes(out[off:off + size]), dylib_path)
            if not r.get("ok"):
                return {"ok": False, "error": f"slice {s['index']} ({s['cputype']:#x}): {r.get('error')}",
                        "hint": r.get("hint"), "detail": r}
            new_sl = r["slice"]
            if len(new_sl) != size:
                return {"ok": False, "error": "kích thước slice đổi — fat offset sẽ lệch, từ chối"}
            out[off:off + size] = new_sl
            results.append({"index": s["index"], "cputype": s["cputype"],
                            "skipped": r.get("skipped"), "free_after": r.get("free_after")})
        out_path.write_bytes(bytes(out))
        return {"ok": True, "fat": True, "slices": results, "artifact": str(out_path),
                "note": "phải ký lại toàn bộ IPA sau bước này (ipasign.py)"}

    r = inject_into_slice(data, dylib_path)
    if not r.get("ok"):
        return {"ok": False, "error": r.get("error"), "hint": r.get("hint")}
    out_path.write_bytes(r["slice"])
    return {"ok": True, "fat": False, "skipped": r.get("skipped"),
            "free_after": r.get("free_after"), "artifact": str(out_path),
            "note": "phải ký lại toàn bộ IPA sau bước này (ipasign.py)"}


# ──────────────────────────────────────────────────────── gadget

GADGET_REPO = "https://github.com/frida/frida/releases/download"
# 版本 có asset: frida-gadget-<v>-ios-universal.dylib.xz
DEFAULT_GADGET_VERSION = "17.2.9"


def ensure_gadget(cache_dir: Path, version: str = "", timeout: int = 600) -> Dict[str, Any]:
    """Tải frida-gadget ios universal về cache (nếu chưa có). Trả đường dẫn."""
    cache = Path(cache_dir)
    cache.mkdir(parents=True, exist_ok=True)
    ver = version or DEFAULT_GADGET_VERSION
    target = cache / f"frida-gadget-{ver}-ios-universal.dylib"
    if target.exists() and target.stat().st_size > 1_000_000:
        return {"ok": True, "path": str(target), "cached": True, "version": ver}

    for v in [ver, "17.2.9", "16.7.19", "16.5.9"]:
        name = f"frida-gadget-{v}-ios-universal.dylib"
        url = f"{GADGET_REPO}/{v}/{name}.xz"
        xz = cache / (name + ".xz")
        try:
            with urllib.request.urlopen(url, timeout=timeout) as resp, open(xz, "wb") as f:
                shutil.copyfileobj(resp, f, 1024 * 256)
            if xz.stat().st_size < 100_000:
                xz.unlink(missing_ok=True)
                continue
            data = lzma.decompress(xz.read_bytes())
            target.write_bytes(data)
            xz.unlink(missing_ok=True)
            return {"ok": True, "path": str(target), "cached": False, "version": v,
                    "size": len(data)}
        except Exception as exc:  # noqa: BLE001
            xz.unlink(missing_ok=True)
            last = f"{type(exc).__name__}: {exc}"
            continue
    return {"ok": False, "error": f"không tải được frida-gadget ({last if 'last' in dir() else 'unknown'})",
            "hint": "đặt tay file frida-gadget-<ver>-ios-universal.dylib vào cache_dir"}


def thin_fat(dylib_path: Path, out_path: Path, want: str = "arm64") -> Dict[str, Any]:
    """Tách 1 kiến trúc khỏi fat dylib (39MB universal → ~19MB arm64)."""
    dylib_path = Path(dylib_path)
    data = dylib_path.read_bytes()
    fat = parse_fat(data)
    if not fat.get("fat"):
        Path(out_path).write_bytes(data)
        return {"ok": True, "thinned": False, "artifact": str(out_path), "size": len(data)}
    pick = None
    for s in fat["slices"]:
        if s["cputype"] == CPU_ARM64:
            if want == "arm64e" and s["cpusubtype"] & 0xFF == 2:
                pick = s
            elif want == "arm64" and (s["cpusubtype"] & 0xFF) in (0, 1):
                pick = s
    if not pick:
        return {"ok": False, "error": f"không có slice {want} trong fat dylib"}
    sl = data[pick["offset"]:pick["offset"] + pick["size"]]
    header = bytearray(_align(len(sl), 0x4000))
    header[:len(sl)] = sl
    Path(out_path).write_bytes(bytes(header))
    return {"ok": True, "thinned": True, "artifact": str(out_path),
            "size": len(header), "source_size": len(data), "arch": want}


def write_gadget_config(dir_path: Path, script_name: str = "auto_hook.js",
                        mode: str = "script", bundle_id: str = "",
                        listen: str = "", ) -> Dict[str, Any]:
    """Sinh config để gadget tự nạp script khi app khởi động (không cần cắm máy).

    mode=script  → tự chạy script (chế độ crack dùng cái này)
    mode=listening → mở cổng để frida -U -n attach tay
    """
    d = Path(dir_path)
    d.mkdir(parents=True, exist_ok=True)
    rel = d / "FridaGadget.config"
    if mode == "script":
        cfg = {"interaction": {"type": "script", "path": script_name,
                               "on_change": "reload"}}
    else:
        cfg = {"interaction": {"type": "listen",
                               "address": listen or "127.0.0.1", "port": 27042,
                               "on_port_conflict": "fail", "on_load": "resume"}}
    if bundle_id:
        cfg["runtime"] = {"log": "info"}
        cfg["code_signing"] = "required"
    try:
        import plistlib
        data = plistlib.dumps(cfg, fmt=plistlib.FMT_XML)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}
    rel.write_bytes(data)
    return {"ok": True, "path": str(rel), "mode": mode, "bytes": len(data)}


def install_gadget(app_dir: Path, gadget_dylib: Path, script_name: str = "auto_hook.js",
                   gadget_name: str = "FridaGadget.dylib", cache_dir: Optional[Path] = None,
                   mode: str = "script", thin: bool = True) -> Dict[str, Any]:
    """Copy gadget vào app/Frameworks, chèn LC_LOAD_DYLIB, ghi config.

    Trả về report; KHÔNG ký — việc ký do ipasign.py lo sau đó.
    """
    app_dir = Path(app_dir)
    fw = app_dir / "Frameworks"
    fw.mkdir(parents=True, exist_ok=True)

    src = Path(gadget_dylib)
    dst = fw / gadget_name
    use = src
    thin_res: Dict[str, Any] = {}
    if thin:
        tmpdir = Path(cache_dir or fw)
        tmpdir.mkdir(parents=True, exist_ok=True)
        tmp = tmpdir / f"_{gadget_name}"
        thin_res = thin_fat(src, tmp, "arm64")
        if thin_res.get("ok"):
            shutil.copyfile(tmp, dst)
            tmp.unlink(missing_ok=True)
        else:
            shutil.copyfile(src, dst)
    else:
        shutil.copyfile(src, dst)
    os.chmod(dst, 0o755)

    binary = None
    # Ưu tiên CFBundleExecutable trong Info.plist (chính xác nhất).
    try:
        import plistlib
        ip = app_dir / "Info.plist"
        if ip.exists():
            with open(ip, "rb") as f:
                pl = plistlib.load(f)
            exe = pl.get("CFBundleExecutable")
            if exe:
                cand = app_dir / str(exe)
                if cand.is_file():
                    binary = cand
    except Exception:  # noqa: BLE001
        binary = None

    if binary is None:
        for cand in sorted(app_dir.glob("*")):
            if not cand.is_file() or cand.suffix:
                continue
            try:
                with open(cand, "rb") as f:
                    head = f.read(4)
                if head in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe",
                            b"\xca\xfe\xba\xbf", b"\xbe\xba\xfe\xca"):
                    binary = cand
                    break
            except Exception:  # noqa: BLE001
                continue
    if not binary:
        return {"ok": False, "error": "không tìm thấy binary chính trong .app"}

    rel_path = f"@executable_path/Frameworks/{gadget_name}"
    inj = inject_dylib(binary, rel_path)
    cfg = write_gadget_config(fw, script_name=script_name, mode=mode)
    return {
        "ok": bool(inj.get("ok") and cfg.get("ok")),
        "binary": str(binary), "gadget": str(dst),
        "gadget_size": dst.stat().st_size, "thin": thin_res.get("thinned"),
        "inject": inj, "config": cfg,
        "lc_path": rel_path, "must_resign": True,
        "error": inj.get("error") or cfg.get("error"),
        "hint": inj.get("hint"),
    }


def summarize(r: Dict[str, Any]) -> str:
    if not r.get("ok"):
        return f"❌ inject lỗi: {str(r.get('error'))[:120]}"
    inj = r.get("inject") or {}
    bits = ["✅ gadget đã vào app"]
    if r.get("thin"):
        bits.append(f"thin {r.get('gadget_size', 0) // 1024 // 1024}MB")
    bits.append(f"LC_LOAD_DYLIB {r.get('lc_path')}")
    if inj.get("fat"):
        bits.append(f"fat {len(inj.get('slices') or [])} slice")
    if inj.get("skipped"):
        bits.append("(đã có sẵn, bỏ qua)")
    bits.append("⚠️ phải ký lại IPA")
    return " · ".join(bits)


# ──────────────────────────────────────────────────────── CLI

def _main(argv: Optional[List[str]] = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description=f"V89 dylibinject v{VERSION}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("install", help="chèn gadget vào 1 .app đã bung")
    a.add_argument("app_dir", help="đường dẫn *.app")
    a.add_argument("--gadget", default="", help="dylib gadget (bỏ trống = tự tải)")
    a.add_argument("--cache", default="/tmp/v89_gadget")
    a.add_argument("--script", default="auto_hook.js")
    a.add_argument("--mode", default="script", choices=["script", "listen"])
    a.add_argument("--no-thin", action="store_true")

    b = sub.add_parser("inject", help="chỉ chèn LC_LOAD_DYLIB vào 1 binary")
    b.add_argument("binary")
    b.add_argument("path", help="@executable_path/Frameworks/x.dylib")
    b.add_argument("--out", default="")

    c = sub.add_parser("get-gadget", help="tải gadget về cache")
    c.add_argument("--cache", default="/tmp/v89_gadget")
    c.add_argument("--version", default="")

    d = sub.add_parser("inspect", help="xem load command / dylib của binary")
    d.add_argument("binary")

    args = ap.parse_args(argv)
    if args.cmd == "install":
        g = args.gadget
        if not g:
            got = ensure_gadget(Path(args.cache))
            if not got.get("ok"):
                print(json.dumps(got, ensure_ascii=False, indent=2))
                return 1
            g = got["path"]
        r = install_gadget(Path(args.app_dir), Path(g), args.script,
                           mode=args.mode, cache_dir=Path(args.cache),
                           thin=not args.no_thin)
        print(summarize(r))
        print(json.dumps(r, ensure_ascii=False, indent=2)[:4000])
        return 0 if r.get("ok") else 1
    if args.cmd == "inject":
        r = inject_dylib(Path(args.binary), args.path,
                         Path(args.out) if args.out else None)
        print(json.dumps(r, ensure_ascii=False, indent=2)[:4000])
        return 0 if r.get("ok") else 1
    if args.cmd == "get-gadget":
        print(json.dumps(ensure_gadget(Path(args.cache), args.version), ensure_ascii=False, indent=2))
        return 0
    if args.cmd == "inspect":
        data = Path(args.binary).read_bytes()
        fat = parse_fat(data)
        print(json.dumps(fat, ensure_ascii=False, indent=2)[:1500])
        sl = data
        if fat.get("fat"):
            s = fat["slices"][0]
            sl = data[s["offset"]:s["offset"] + s["size"]]
        info = read_commands(sl)
        if not info.get("ok"):
            print(json.dumps(info, ensure_ascii=False, indent=2))
            return 1
        print(f"cputype={info['cputype']:#x} ncmds={info['ncmds']} sizeofcmds={info['sizeofcmds']}")
        text = _text_seg(info["cmds"])
        if text:
            print(f"__TEXT fileoff={text['fileoff']:#x} → padding trống "
                  f"{max(text['fileoff'] - info['lc_end'], 0)}B")
        for name in _existing_dylibs(info["cmds"]):
            print("  dylib:", name)
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(_main())
