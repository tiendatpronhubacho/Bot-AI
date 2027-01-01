#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ipa_master.py — PIPELINE crack IPA đầy đủ cho Bot-AI.

crack(ipa, work, mode=, extra_selectors=, max_patches=) -> report dict
format_report(report) -> str

Luồng: giải nén -> chọn .app/ -> Mach-O (universal.py parser) -> FairPlay cryptid
-> ObjC metadata (objcmeta.ObjCImage) quét selector gate -> vá ARM64 `mov w0,#1; ret`
tại IMP (objcmeta.patch_method) -> strip LC_CODE_SIGNATURE -> ký ad-hoc (ldid)
-> repack zip Payload/ -> verify byte trên file ĐẦU RA.

Giữ nguyên tên module + CLI cũ (analyze/strings/crack --symbol/--patch) để bot gọi được.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

# ── parser Mach-O đa slice + ObjC metadata (local, cùng package) ─────────────
try:
    from universal import parse_macho_slices as _parse_slices, find_app as _find_app, main_binary as _main_binary
except Exception:  # pragma: no cover
    _parse_slices = None
    _find_app = None
    _main_binary = None
try:
    import objcmeta as _om
except Exception:  # pragma: no cover
    _om = None

FAIRPLAY_CRYPTID_LOAD = 0x2C
FAIRPLAY_CRYPTID_LOAD_64 = 0x2D

# Selector gate mặc định: hàm bool/void nghi vấn license/VIP/jailbreak/tamper.
GATE_PATTERNS = (
    r"^isPremium$", r"^isPro$", r"^isVip$", r"^isPaid", r"^isLicensed",
    r"^isRegistered", r"^isActivated", r"^isValid", r"^checkLicense",
    r"^validateLicense", r"^verifyLicense", r"^licenseOK", r"^isTrialExpired",
    r"^canUse", r"^hasPro", r"^isUnlocked", r"^isFullVersion",
    r"^isJailbroken", r"^isDebuggerAttached", r"^isEmulator", r"^checkTamper",
    r"^isTrusted", r"^allowOffline", r"^checkSubscription",
)
GATE_RE = re.compile("|".join(GATE_PATTERNS), re.IGNORECASE)

ARM64_RET_TRUE = bytes.fromhex("20008052C0035FD6")   # mov w0,#1 ; ret
ARM64_RET_FALSE = bytes.fromhex("00008052C0035FD6")  # mov w0,#0 ; ret
ARM64_RET_VOID = bytes.fromhex("C0035FD6")           # ret
X64_RET_TRUE = bytes.fromhex("B801000000C3")
X64_RET_VOID = bytes.fromhex("C3")


# ============================================================================
# PIPELINE PIPE — API cho bot.py
# ============================================================================

class _Report(dict):
    """dict tiện đọc key."""


def _iter_binaries(root: Path) -> List[Path]:
    out: List[Path] = []
    for app in sorted(root.rglob("*.app")):
        exe = _main_binary(app) if _main_binary else None
        if exe:
            out.append(exe)
        for p in app.rglob("*"):
            if p.is_file() and (".framework/" in p.as_posix() or "/Frameworks/" in p.as_posix()):
                out.append(p)
        break
    return out


def _slice_for_arch(data: bytes, arch_hint: str = "arm64"):
    slices = _parse_slices(data) if _parse_slices else []
    for s in slices:
        try:
            if arch_hint in (getattr(s, "arch", "") or "") or "arm" in (getattr(s, "arch", "") or ""):
                return s
        except Exception:
            continue
    return slices[0] if slices else None


def _find_gate_methods(img: "_om.ObjCImage", extra: List[str], limit: int) -> List[Any]:
    """Quét method ObjC theo tên selector gate."""
    pats = [re.compile(p, re.IGNORECASE) for p in GATE_PATTERNS]
    if extra:
        pats.extend(re.compile(re.escape(e), re.IGNORECASE) for e in extra)
    seen = set()
    out = []
    try:
        methods = img.all_methods()
    except Exception:
        methods = []
    for m in methods:
        sel = getattr(m, "sel", "") or ""
        if sel in seen:
            continue
        if any(p.search(sel) for p in pats):
            seen.add(sel)
            out.append(m)
            if len(out) >= limit:
                break
    return out


def _repack(root: Path, out_ipa: Path) -> None:
    if out_ipa.exists():
        out_ipa.unlink()
    with zipfile.ZipFile(out_ipa, "w", zipfile.ZIP_DEFLATED) as z:
        for p in sorted(root.rglob("*")):
            if p.is_file():
                z.write(p, p.relative_to(root).as_posix())


def _strip_code_signature_and_sign(app: Path) -> Dict[str, Any]:
    info: Dict[str, Any] = {"signed": False, "tool": None, "error": ""}
    sigdir = app / "_CodeSignature"
    if sigdir.exists():
        shutil.rmtree(sigdir, ignore_errors=True)
        info["stripped"] = True
    if shutil.which("ldid"):
        try:
            r = subprocess.run(["ldid", "-S", str(app)], capture_output=True, timeout=120)
            info["signed"] = r.returncode == 0
            info["tool"] = "ldid"
            if r.returncode != 0:
                info["error"] = r.stderr.decode(errors="replace")[:200]
        except Exception as e:  # noqa: BLE001
            info["error"] = str(e)
    return info


def crack(ipa: str, work: str, mode: str = "auto",
          extra_selectors: Optional[List[str]] = None,
          max_patches: int = 600) -> Dict[str, Any]:
    """Pipeline đầy đủ. Trả report dict: ok, ipa, app, cryptid, gates, patched,
    verified, sign, out_ipa, warnings."""
    rep = _Report(ok=False, warnings=[], gates=[], patches=[],
                  mode=mode, max_patches=max_patches)
    ipa_p = Path(ipa)
    if not ipa_p.exists():
        rep["error"] = f"không thấy IPA: {ipa_p}"
        return rep
    work_p = Path(work)
    work_p.mkdir(parents=True, exist_ok=True)

    # 1. giải nén
    root = work_p / "root"
    if root.exists():
        shutil.rmtree(root, ignore_errors=True)
    root.mkdir(parents=True)
    try:
        with zipfile.ZipFile(ipa_p) as z:
            z.extractall(root)
    except Exception as e:  # noqa: BLE001
        rep["error"] = f"giải nén lỗi: {e}"
        return rep
    if not (root / "Payload").exists():
        # có thể là zip app đã giải nén sẵn
        pass

    # 2. chọn app
    app = _find_app(root) if _find_app else None
    if app is None:
        apps = sorted(root.rglob("*.app"))
        app = apps[0] if apps else None
    if app is None:
        rep["error"] = "không tìm thấy Payload/*.app"
        return rep
    rep["app"] = str(app.relative_to(root))

    # 3. scan binary + FairPlay + vá ObjC gate
    exe = _main_binary(app) if _main_binary else None
    if exe is None or not exe.exists():
        rep["error"] = "không tìm thấy binary chính trong .app"
        return rep
    data = bytearray(exe.read_bytes())
    slices = _parse_slices(bytes(data)) if _parse_slices else []
    rep["slices"] = len(slices)
    if not slices and _om is not None:
        rep["warnings"].append("không parse được slice Mach-O — bỏ qua vá tĩnh")
    else:
        # FairPlay check trên slice đầu
        m0 = _slice_for_arch(bytes(data))
        try:
            enc = None
            for lc in m0.load_commands:
                if getattr(lc, "cmd", 0) in (FAIRPLAY_CRYPTID_LOAD, FAIRPLAY_CRYPTID_LOAD_64):
                    enc = getattr(lc, "cryptid", None)
                    break
            rep["cryptid"] = enc if enc is not None else 0
            if rep["cryptid"]:
                rep["warnings"].append(
                    f"FairPlay cryptid={rep['cryptid']} — cần decrypt trước, patch tĩnh không chạy trên device")
        except Exception:
            rep["cryptid"] = None

        # vá trên từng slice qua objcmeta
        total = 0
        for s in slices:
            try:
                off0, size0 = getattr(s, "fileoff", 0), getattr(s, "filesize", 0)
                slice_data = bytearray(data[off0:off0 + size0])
            except Exception:
                continue
            try:
                img = _om.ObjCImage(bytes(slice_data)) if _om else None
            except Exception as e:  # noqa: BLE001
                rep["warnings"].append(f"ObjCImage lỗi: {e}")
                continue
            if img is None or not getattr(img, "ok", False):
                continue
            methods = _find_gate_methods(img, extra_selectors or [], max_patches)
            for m in methods:
                if total >= max_patches:
                    break
                try:
                    res = _om.patch_method(slice_data, img.macho, m, dry_run=False)
                except Exception:  # noqa: BLE001
                    continue
                if res.get("ok"):
                    total += 1
                    rep["patches"].append({
                        "cls": res.get("cls"), "sel": res.get("sel"),
                        "off": res.get("off"), "vaddr": res.get("vaddr"),
                        "before": res.get("before"), "after": res.get("after"),
                        "kind": res.get("kind"),
                    })
                    rep["gates"].append(f"{res.get('cls')} {res.get('sel')}")
            data[off0:off0 + size0] = slice_data
        rep["patched"] = total

    if not rep["patches"]:
        rep["warnings"].append("không tìm/vá được hàm gate ObjC — gửi thêm --extra_selectors hoặc dùng keybypass/licensecrack")

    # 4. strip signature + ký ad-hoc
    exe.write_bytes(bytes(data))
    rep["sign"] = _strip_code_signature_and_sign(app)

    # 5. repack + verify byte trên file ĐẦU RA
    out_ipa = work_p / "out" / (ipa_p.stem + "_cracked.ipa")
    out_ipa.parent.mkdir(parents=True, exist_ok=True)
    _repack(root, out_ipa)
    rep["out_ipa"] = str(out_ipa)

    with zipfile.ZipFile(out_ipa) as z:
        names = set(z.namelist())
        exe_arc = None
        for n in names:
            if n.endswith("/" + exe.name) and n.startswith("Payload/"):
                exe_arc = n
                break
        verified = 0
        for p in rep["patches"]:
            try:
                raw = z.read(exe_arc) if exe_arc else b""
            except Exception:
                continue
            off = p["off"]
            if isinstance(off, int) and off + 8 <= len(raw):
                if raw[off:off + 8].hex() == (p["after"] or ""):
                    verified += 1
        rep["verified"] = verified
    rep["ok"] = rep["patched"] > 0 and verified == len(rep["patches"])
    return rep


def format_report(rep: Dict[str, Any]) -> str:
    lines = []
    ok = rep.get("ok")
    lines.append(("✅ IPA cracked thành công" if ok else "⚠️ Pipeline chạy nhưng chưa vá được")
                 + f" (mode={rep.get('mode')})")
    if rep.get("error"):
        lines.append(f"❌ Lỗi: {rep['error']}")
        return "\n".join(lines)
    lines.append(f"App: {rep.get('app')} · slices={rep.get('slices')} · cryptid={rep.get('cryptid')}")
    lines.append(f"Hàm gate vá: {rep.get('patched', 0)} · verify byte khớp: {rep.get('verified', 0)}/{rep.get('patched', 0)}")
    for p in (rep.get("patches") or [])[:20]:
        lines.append(f"  · {p.get('cls')} {p.get('sel')} @file+{p.get('off')} ({p.get('before')} → {p.get('after')})")
    if len(rep.get("patches") or []) > 20:
        lines.append(f"  ... và {len(rep['patches']) - 20} hàm nữa")
    sign = rep.get("sign") or {}
    lines.append(f"Ký: {'OK ' + str(sign.get('tool')) if sign.get('signed') else 'không ký được (' + (sign.get('error') or 'thiếu ldid') + ')'}")
    for w in rep.get("warnings") or []:
        lines.append(f"⚠️ {w}")
    lines.append(f"Output: {rep.get('out_ipa')}")
    return "\n".join(lines)


# ============================================================================
# CLI (tương thích API cũ analyze/strings/crack)
# ============================================================================

@dataclass
class MachO:
    path: Path
    arch: str
    is_64: bool
    endian: str
    cryptid: Optional[int] = None
    segs: List[dict] = field(default_factory=list)


def parse_macho(data: bytes, name: str) -> Optional[MachO]:
    if len(data) < 32:
        return None
    magic = data[:4]
    magics = {
        b"\xcf\xfa\xed\xfe": ("x86_64", True, "<"),
        b"\xfe\xed\xfa\xcf": ("arm64", True, "<"),
        b"\xfe\xed\xfa\xce": ("arm64", True, "<"),
        b"\xce\xfa\xed\xfe": ("arm", False, "<"),
        b"\xbe\xfa\xed\xfe": ("ppc", False, ">"),
        b"\xca\xfe\xba\xbe": ("universal", True, "<"),
    }
    if magic not in magics:
        return None
    arch, is64, endian = magics[magic]
    mo = MachO(Path(name), arch, is64, endian)
    if not is64:
        return mo
    off = 32
    ncmds, _, _, _, _, _ = struct.unpack_from(endian + "IIIIII", data, 4)
    for _ in range(ncmds):
        if off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from(endian + "II", data, off)
        if cmdsize == 0:
            break
        if cmd in (FAIRPLAY_CRYPTID_LOAD, FAIRPLAY_CRYPTID_LOAD_64):
            mo.cryptid = struct.unpack_from(endian + "IIIII", data, off + 8)[3]
        if cmd == 0x19:
            segname = data[off + 8: off + 24].split(b"\x00")[0].decode(errors="replace")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from(endian + "QQQQ", data, off + 24)
            mo.segs.append({"name": segname, "vmaddr": vmaddr, "vmsize": vmsize,
                            "fileoff": fileoff, "filesize": filesize})
        off += cmdsize
    return mo


class IpaEngine:
    def __init__(self, ipa_path: str):
        self.ipa = Path(ipa_path)
        if not self.ipa.exists():
            raise FileNotFoundError(self.ipa)
        self.tmp = Path(tempfile.mkdtemp(prefix="ipa_engine_"))
        self._extracted = False

    def extract(self) -> Path:
        if not self._extracted:
            with zipfile.ZipFile(self.ipa) as z:
                z.extractall(self.tmp)
            self._extracted = True
        return self.tmp

    def cleanup(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def binaries(self) -> Iterable[Path]:
        root = self.extract()
        for app in root.rglob("*.app"):
            exe = _main_binary(app) if _main_binary else None
            if exe:
                yield exe

    def analyze(self) -> str:
        root = self.extract()
        lines = [f"=== IPA: {self.ipa.name} ==="]
        enc = []
        for b in self.binaries():
            data = b.read_bytes()
            mo = parse_macho(data, b.name)
            tag = ""
            if mo and mo.cryptid:
                tag = f" [FAIRPLAY cryptid={mo.cryptid}]"
                enc.append(b.name)
            lines.append(f"  {b.name}  arch={mo.arch if mo else '?'}{tag}")
        if enc:
            lines.append("CẢNH BÁO: FairPlay bật — cần decrypt trước khi patch tĩnh.")
        return "\n".join(lines)

    def all_strings(self, min_len: int = 5) -> List[Tuple[str, str]]:
        root = self.extract()
        out = []
        pat = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
        for p in list(self.binaries()):
            data = p.read_bytes()
            for m in pat.finditer(data):
                out.append((p.name, m.group().decode(errors="replace")))
        return out

    def crack(self, out_ipa: str, symbol: Optional[str] = None,
              mode: str = "force-true", patch_addr: Optional[int] = None) -> str:
        root = self.extract()
        rep = crack(str(self.ipa), str(self.tmp / "wm"),
                    extra_selectors=[symbol] if symbol else None)
        out = Path(out_ipa)
        if rep.get("out_ipa"):
            shutil.copy2(rep["out_ipa"], out)
        lines = [format_report(rep)]
        if patch_addr is not None:
            lines.append(f"(patch địa chỉ {hex(patch_addr)}: dùng module objcmeta trực tiếp nếu cần)")
        return "\n".join(lines)


def main():  # pragma: no cover
    ap = argparse.ArgumentParser(description="IPA MASTER crack pipeline")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("analyze").add_argument("ipa")
    s = sub.add_parser("strings"); s.add_argument("ipa"); s.add_argument("--grep", default="")
    c = sub.add_parser("crack"); c.add_argument("ipa"); c.add_argument("-o", "--out", required=True)
    c.add_argument("--symbol"); c.add_argument("--mode", default="auto")
    c.add_argument("--max", type=int, default=600)
    args = ap.parse_args()
    if args.cmd == "analyze":
        print(IpaEngine(args.ipa).analyze())
    elif args.cmd == "strings":
        for path, s in IpaEngine(args.ipa).all_strings():
            if not args.grep or args.grep.lower() in s.lower():
                print(f"{path}: {s}")
    elif args.cmd == "crack":
        rep = crack(args.ipa, str(Path(args.out).parent / "wm"),
                    mode=args.mode, extra_selectors=[args.symbol] if args.symbol else None,
                    max_patches=args.max)
        print(format_report(rep))


if __name__ == "__main__":  # pragma: no cover
    main()
