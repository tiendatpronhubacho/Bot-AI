#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""runtime_u2.py — V89 RUNTIME ENGINES U2 (bản 3.0)

U1 lo phần "không phụ thuộc runtime" (chained fixups, hook mạng, bypass detect).
U2 lo phần **theo từng runtime** — đây là chỗ U2 hơn U1:

    flutter   → bóc App.framework/App + libapp.so, đọc Dart AOT snapshot,
                tìm string trong snapshot, patch string (license/trial/vip),
                sinh hook C++ layer (Dart không có selector ObjC để hook)
    unity     → đọc Data/Managed/Metadata/global-metadata.dat (0xFAB11BAF),
                liệt kê class / method / string literal, tìm license key,
                sinh hook IL2CPP runtime (il2cpp_class_from_name → methodPointer)
    swift     → đọc __swift5_types, demangle symbol $s..., liệt kê type,
                sinh hook: ObjC bridge (_TtC…) + Swift symbol Interceptor
    hermes    → đọc Hermes bytecode (magic C6 1F BC 03 …), string table,
                sinh hook JS layer (fetch / XHR / AsyncStorage)
    native    → ELF/Mach-O symbol + string + quét xref adrp/add (arm64)
                → biết chỗ nào đọc chuỗi "expired"/"vip" để patch đúng hàm

Tất cả thuần stdlib (struct/re/zipfile) — không cần lief/capstone.
capstone/keystone nếu có thì dùng thêm cho disasm, thiếu thì bỏ qua và nói rõ.

API:
    res = run_u2(Path("App.ipa"), Path("work"))
    res = engine_flutter(Path("Payload/App.app"), Path("work"))
    print(summarize(res)); print(report_md(res))
"""
from __future__ import annotations

import binascii
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

VERSION = "3.0"

# ═══════════════════════════════════════════════════════════════════════════
# 0. HẰNG SỐ
# ═══════════════════════════════════════════════════════════════════════════
MAGIC_METADATA = 0xFAB11BAF           # global-metadata.dat
HERMES_MAGIC = b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"
DART_MAGICS = {0xF5F5DCDC, 0xF5F5DCD8, 0xF5F5DCDE, 0xF5F5DCDD, 0xF5F5DCDB}
MH_MAGIC_64 = 0xFEEDFACF
MH_MAGIC = 0xFEEDFACE
ELF_MAGIC = b"\x7fELF"

LICENSE_WORDS = [
    "license", "licence", "vip", "premium", "purchase", "purchased", "subscri",
    "entitle", "unlock", "trial", "expire", "expiry", "renew", "receipt",
    "restore", "activat", "device_id", "deviceid", "udid", "ispro", "is_pro",
    "paywall", "upgrade", "productid", "product_id", "storekit", "revenuecat",
]
BAD_WORDS = ["jailbreak", "cydia", "substrate", "frida", "debugger", "ptrace", "hook"]

# kind của Swift context descriptor (flags & 0x1F)
SWIFT_KINDS = {
    0: "module", 1: "extension", 2: "anonymous", 3: "protocol",
    4: "opaque", 16: "class", 17: "struct", 18: "enum",
}


# ═══════════════════════════════════════════════════════════════════════════
# 1. TIỆN ÍCH CHUNG
# ═══════════════════════════════════════════════════════════════════════════
def _u16(d: bytes, o: int, e: str = "<") -> int:
    return struct.unpack_from(e + "H", d, o)[0] if o + 2 <= len(d) else 0


def _u32(d: bytes, o: int, e: str = "<") -> int:
    return struct.unpack_from(e + "I", d, o)[0] if o + 4 <= len(d) else 0


def _u64(d: bytes, o: int, e: str = "<") -> int:
    return struct.unpack_from(e + "Q", d, o)[0] if o + 8 <= len(d) else 0


def _cstr(d: bytes, o: int, maxlen: int = 512) -> str:
    if o < 0 or o >= len(d):
        return ""
    end = d.find(b"\x00", o, min(len(d), o + maxlen))
    if end < 0:
        end = min(len(d), o + maxlen)
    return d[o:end].decode("utf-8", "replace")


# Tách 2 regex: ASCII và UTF-8 đa byte. Nếu gộp chung, một byte đuôi lệnh (0xd5)
# đứng ngay trước chuỗi sẽ bị hiểu là byte mở đầu UTF-8 → decode lỗi → mất cả chuỗi.
_ASCII_RE = re.compile(rb"[\x20-\x7e]{4,400}")
_UTF8_RE = re.compile(
    rb"(?:[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}"
    rb"|[\xf0-\xf4][\x80-\xbf]{3}){2,}")


def scan_strings(data: bytes, minlen: int = 4, limit: int = 200000) -> List[Dict[str, Any]]:
    """Quét chuỗi in được + offset file (dùng cho patch chính xác)."""
    found: List[Tuple[int, str]] = []
    for m in _ASCII_RE.finditer(data):
        s = m.group(0).decode("ascii", "ignore")
        if len(s) >= minlen:
            found.append((m.start(), s))
        if len(found) >= limit:
            break
    if len(found) < limit:
        try:
            for m in _UTF8_RE.finditer(data):
                s = m.group(0).decode("utf-8", "ignore")
                if len(s) >= minlen:
                    found.append((m.start(), s))
                if len(found) >= limit:
                    break
        except Exception:  # noqa: BLE001
            pass
    found.sort(key=lambda x: x[0])
    return [{"off": o, "s": s} for o, s in found]


def pick_license_strings(strings: Sequence[Dict[str, Any]], limit: int = 30) -> List[Dict[str, Any]]:
    hits = []
    for it in strings:
        low = it["s"].lower()
        if any(w in low for w in LICENSE_WORDS):
            hits.append(it)
            if len(hits) >= limit:
                break
    return hits


def apply_string_patch(buf: bytearray, off: int, old: str, new: str) -> Dict[str, Any]:
    """Vá chuỗi CÙNG ĐỘ DÀI byte (không đổi layout, không hỏng con trỏ)."""
    ob, nb = old.encode("utf-8"), new.encode("utf-8")
    if len(ob) != len(nb):
        return {"ok": False, "error": f"độ dài lệch {len(ob)}→{len(nb)} (phải bằng nhau)"}
    if bytes(buf[off:off + len(ob)]) != ob:
        return {"ok": False, "error": "byte hiện tại không khớp (expect fail) — không vá bừa"}
    buf[off:off + len(nb)] = nb
    return {"ok": True, "off": off, "old": old, "new": new}


def js_check(js: str) -> Dict[str, Any]:
    """Kiểm syntax JS bằng node nếu có (không có thì bỏ qua, không claim pass)."""
    node = _which("node")
    if not node:
        return {"ok": True, "skipped": "không có node → chưa kiểm syntax"}
    try:
        p = subprocess.run([node, "--check", "-"], input=js.encode(),  # type: ignore[arg-type]
                           capture_output=True, timeout=20)
        if p.returncode:
            return {"ok": False, "error": p.stderr.decode("utf-8", "replace")[-500:]}
        return {"ok": True}
    except Exception as exc:  # noqa: BLE001
        return {"ok": True, "skipped": f"node lỗi: {exc}"}


def _which(name: str) -> str:
    from shutil import which
    return which(name) or ""


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()[:16]


def _read(p: Path) -> bytes:
    try:
        return p.read_bytes()
    except OSError:
        return b""


# ═══════════════════════════════════════════════════════════════════════════
# 2. ELF (libapp.so của Flutter, libunity, .so native, .so Android)
# ═══════════════════════════════════════════════════════════════════════════
@dataclass
class ElfSection:
    name: str
    type: int
    flags: int
    addr: int
    offset: int
    size: int
    link: int
    info: int
    align: int
    entsize: int


@dataclass
class ElfSym:
    name: str
    value: int
    size: int
    info: int
    shndx: int

    @property
    def bind(self) -> int:
        return self.info >> 4

    @property
    def type(self) -> int:
        return self.info & 0xF


class Elf:
    """ELF32/64 little/big — chỉ phần đủ để đọc section + symbol + string."""

    def __init__(self, data: bytes):
        self.data = data
        self.ok = False
        self.error = ""
        self.is64 = True
        self.e = "<"
        self.etype = 0
        self.machine = 0
        self.sections: List[ElfSection] = []
        self.by_name: Dict[str, ElfSection] = {}
        self.symbols: List[ElfSym] = []
        self._parse()

    def _parse(self) -> None:
        d = self.data
        if len(d) < 52 or d[:4] != ELF_MAGIC:
            self.error = "không phải ELF"
            return
        self.is64 = d[4] == 2
        self.e = ">" if d[5] == 2 else "<"
        e = self.e
        if self.is64:
            self.etype = _u16(d, 16, e)
            self.machine = _u16(d, 18, e)
            shoff = _u64(d, 40, e)
            shentsize = _u16(d, 58, e)
            shnum = _u16(d, 60, e)
            shstrndx = _u16(d, 62, e)
        else:
            self.etype = _u16(d, 16, e)
            self.machine = _u16(d, 18, e)
            shoff = _u32(d, 32, e)
            shentsize = _u16(d, 46, e)
            shnum = _u16(d, 48, e)
            shstrndx = _u16(d, 50, e)
        if not shoff or not shnum:
            self.error = "không có section header (stripped?)"
            return
        raw: List[ElfSection] = []
        for i in range(min(shnum, 512)):
            o = shoff + i * shentsize
            if o + shentsize > len(d):
                break
            if self.is64:
                raw.append(ElfSection(
                    name=_u32(d, o, e), type=_u32(d, o + 4, e), flags=_u64(d, o + 8, e),
                    addr=_u64(d, o + 16, e), offset=_u64(d, o + 24, e),
                    size=_u64(d, o + 32, e), link=_u32(d, o + 40, e),
                    info=_u32(d, o + 44, e), align=_u64(d, o + 48, e),
                    entsize=_u64(d, o + 56, e)))
            else:
                raw.append(ElfSection(
                    name=_u32(d, o, e), type=_u32(d, o + 4, e), flags=_u32(d, o + 8, e),
                    addr=_u32(d, o + 12, e), offset=_u32(d, o + 16, e),
                    size=_u32(d, o + 20, e), link=_u32(d, o + 24, e),
                    info=_u32(d, o + 28, e), align=_u32(d, o + 32, e),
                    entsize=_u32(d, o + 36, e)))
        if not raw:
            return
        strtab = raw[shstrndx] if shstrndx < len(raw) else None
        for s in raw:
            s.name = _cstr(d, (strtab.offset + s.name) if strtab else 0, 128) if strtab else ""
            self.sections.append(s)
            if s.name:
                self.by_name.setdefault(s.name, s)
        self._parse_syms()
        self.ok = True

    def _parse_syms(self) -> None:
        d, e = self.data, self.e
        for sec in self.sections:
            if sec.type not in (2, 11):      # SHT_SYMTAB / SHT_DYNSYM
                continue
            if sec.link >= len(self.sections):
                continue
            strsec = self.sections[sec.link]
            ent = sec.entsize or (24 if self.is64 else 16)
            n = sec.size // ent if ent else 0
            for i in range(min(n, 200000)):
                o = sec.offset + i * ent
                if o + ent > len(d):
                    break
                if self.is64:
                    nm = _u32(d, o, e)
                    info = d[o + 4]
                    shndx = _u16(d, o + 6, e)
                    val = _u64(d, o + 8, e)
                    size = _u64(d, o + 16, e)
                else:
                    nm = _u32(d, o, e)
                    val = _u32(d, o + 4, e)
                    size = _u32(d, o + 8, e)
                    info = d[o + 12]
                    shndx = _u16(d, o + 14, e)
                name = _cstr(d, strsec.offset + nm, 300) if nm else ""
                if name:
                    self.symbols.append(ElfSym(name, val, size, info, shndx))

    def section_data(self, name: str) -> bytes:
        s = self.by_name.get(name)
        if not s:
            return b""
        return self.data[s.offset:s.offset + s.size]

    def find_syms(self, needle: str, limit: int = 50) -> List[ElfSym]:
        low = needle.lower()
        return [s for s in self.symbols if low in s.name.lower()][:limit]

    def vaddr_to_off(self, vaddr: int) -> int:
        for s in self.sections:
            if s.addr and s.addr <= vaddr < s.addr + max(s.size, 1):
                return s.offset + (vaddr - s.addr)
        return -1


# ═══════════════════════════════════════════════════════════════════════════
# 3. MACH-O helpers (đọc section kiểu đơn giản, không phụ thuộc universal)
# ═══════════════════════════════════════════════════════════════════════════
@dataclass
class MachSec:
    seg: str
    name: str
    addr: int
    size: int
    offset: int


def read_macho_sections(data: bytes) -> List[MachSec]:
    """Đọc section 64 Mach-O (đủ cho __swift5_types, __text, __cstring)."""
    if len(data) < 32:
        return []
    magic = _u32(data, 0)
    if magic not in (MH_MAGIC_64, MH_MAGIC):
        return []
    is64 = magic == MH_MAGIC_64
    e = "<"
    if is64:
        ncmds = _u32(data, 16, e)
        off = 32
    else:
        ncmds = _u32(data, 16, e)
        off = 28
    out: List[MachSec] = []
    for _ in range(min(ncmds, 2000)):
        if off + 8 > len(data):
            break
        cmd = _u32(data, off, e)
        size = _u32(data, off + 4, e)
        if size < 8:
            break
        if cmd == 0x19 and is64:              # LC_SEGMENT_64
            segname = data[off + 8:off + 24].split(b"\x00")[0].decode("utf-8", "replace")
            nsects = _u32(data, off + 64, e)
            so = off + 72
            for _i in range(min(nsects, 200)):
                if so + 80 > len(data):
                    break
                sect = data[so:so + 16].split(b"\x00")[0].decode("utf-8", "replace")
                addr = _u64(data, so + 32, e)
                sz = _u64(data, so + 40, e)
                fo = _u32(data, so + 48, e)
                out.append(MachSec(segname, sect, addr, sz, fo))
                so += 80
        elif cmd == 0x1 and not is64:         # LC_SEGMENT (32-bit)
            segname = data[off + 8:off + 24].split(b"\x00")[0].decode("utf-8", "replace")
            nsects = _u32(data, off + 48, e)
            so = off + 56
            for _i in range(min(nsects, 200)):
                if so + 68 > len(data):
                    break
                sect = data[so:so + 16].split(b"\x00")[0].decode("utf-8", "replace")
                addr = _u32(data, so + 32, e)
                sz = _u32(data, so + 36, e)
                fo = _u32(data, so + 40, e)
                out.append(MachSec(segname, sect, addr, sz, fo))
                so += 68
        off += size
    return out


def read_macho_symtab(data: bytes) -> List[Tuple[str, int]]:
    """Trả [(symbol, value)] từ LC_SYMTAB (cho Swift $s… / C++ __Z…)."""
    if len(data) < 32:
        return []
    magic = _u32(data, 0)
    if magic not in (MH_MAGIC_64, MH_MAGIC):
        return []
    is64 = magic == MH_MAGIC_64
    ncmds = _u32(data, 16)
    off = 32 if is64 else 28
    out: List[Tuple[str, int]] = []
    for _ in range(min(ncmds, 2000)):
        if off + 8 > len(data):
            break
        cmd = _u32(data, off)
        size = _u32(data, off + 4)
        if size < 8:
            break
        if cmd == 0x2:                        # LC_SYMTAB
            symoff = _u32(data, off + 8)
            nsyms = _u32(data, off + 12)
            stroff = _u32(data, off + 16)
            strsize = _u32(data, off + 20)
            ent = 16 if is64 else 12
            strtab = data[stroff:stroff + strsize]
            for i in range(min(nsyms, 200000)):
                o = symoff + i * ent
                if o + ent > len(data):
                    break
                n_strx = _u32(data, o)
                if is64:
                    value = _u64(data, o + 8)
                else:
                    value = _u32(data, o + 8)
                if n_strx and n_strx < len(strtab):
                    nm = _cstr(strtab, n_strx, 400)
                    if nm:
                        out.append((nm, value))
        off += size
    return out


# ═══════════════════════════════════════════════════════════════════════════
# 4. BUNDLE HELPERS
# ═══════════════════════════════════════════════════════════════════════════
def _unpack_if_ipa(target: Path, work: Path) -> Tuple[Optional[Path], str]:
    """Nhận .ipa hoặc .app → trả Path tới .app (giải nén nếu cần)."""
    t = Path(target)
    if t.is_dir() and t.suffix == ".app":
        return t, ""
    if t.is_dir() and (t / "Payload").is_dir():
        apps = list((t / "Payload").glob("*.app"))
        return (apps[0] if apps else None), ""
    if t.suffix.lower() in (".ipa", ".zip") and t.is_file():
        dest = Path(work) / "u2_unpack"
        if dest.exists():
            try:
                for p in sorted(dest.rglob("*"), reverse=True):
                    if p.is_file():
                        p.unlink()
                    elif p.is_dir():
                        p.rmdir()
            except OSError:
                pass
        dest.mkdir(parents=True, exist_ok=True)
        try:
            with zipfile.ZipFile(t) as zf:
                zf.extractall(dest)
        except Exception as exc:  # noqa: BLE001
            return None, f"giải nén lỗi: {exc}"
        apps = list((dest / "Payload").glob("*.app"))
        if apps:
            return apps[0], ""
        # .app nằm thẳng trong zip
        apps = list(dest.glob("*.app"))
        return (apps[0] if apps else None), ("" if apps else "không thấy .app trong zip")
    return (t if t.is_dir() else None), "cần .app / .ipa"


def _main_binary(app: Path) -> Optional[Path]:
    try:
        import plistlib
        with (app / "Info.plist").open("rb") as fh:
            exe = str(plistlib.load(fh).get("CFBundleExecutable") or "")
        if exe and (app / exe).is_file():
            return app / exe
    except Exception:  # noqa: BLE001
        pass
    cands = [p for p in app.iterdir() if p.is_file() and p.stat().st_size > 4096]
    cands.sort(key=lambda p: -p.stat().st_size)
    return cands[0] if cands else None


def find_in_bundle(app: Path, patterns: Sequence[str]) -> List[Path]:
    out: List[Path] = []
    for pat in patterns:
        for p in app.rglob(pat):
            if p.is_file():
                out.append(p)
    return out


# ═══════════════════════════════════════════════════════════════════════════
# 5. ENGINE: FLUTTER
# ═══════════════════════════════════════════════════════════════════════════
DART_HOOK_JS = r"""
// U2 · flutter — hook tầng C++ (Dart AOT không có selector ObjC)
// Thứ tự: Dart entry → engine (libflutter) → platform channel
(function () {
  if (!Process.arch || Process.arch.indexOf("arm") < 0) {
    console.log("[u2] flutter: chỉ chạy trên arm64");
  }
  var F = Module.findBaseAddress("App") || Module.findBaseAddress("libapp.so");
  console.log("[u2] flutter base = " + F);

  // 1) Bắt platform channel (MethodChannel) — license check thường gửi storekit ở đây
  var mods = ["Flutter", "libflutter.so", "Flutter.framework/Flutter"];
  var found = null;
  mods.forEach(function (m) { var b = Module.findBaseAddress(m); if (b && !found) found = b; });
  if (found) {
    var syms = Process.enumerateModules().filter(function (m) {
      return m.name.indexOf("flutter") >= 0 || m.name.indexOf("Flutter") >= 0;
    });
    syms.forEach(function (m) {
      try {
        var names = m.enumerateSymbols().filter(function (s) {
          return /FlutterMethodChannel|PlatformMessage|DartInvokeField/.test(s.name);
        }).slice(0, 20);
        names.forEach(function (s) {
          console.log("[u2] hook " + s.name);
        });
      } catch (e) {}
    });
  }

  // 2) Bắt storekit / revenuecat nếu app nhúng (flutter plugin)
  ["StoreKit", "Purchases", "RevenueCat"].forEach(function (m) {
    var b = Module.findBaseAddress(m);
    if (b) console.log("[u2] thấy " + m + " @" + b);
  });

  // 3) Bắt NSUserDefaults (flutter shared_preferences ghi ở đây)
  if (ObjC.available) {
    try {
      var UD = ObjC.classes.NSUserDefaults;
      var get = UD["- objectForKey:"];
      if (get) {
        Interceptor.attach(get.implementation, {
          onEnter: function (a) { this.k = a[2].toString(); },
          onLeave: function (r) {
            if (r.isNull()) return;
            if (/licen|vip|pro|trial|expire|purchase|entitle/i.test(this.k)) {
              console.log("[u2][ud] " + this.k + " = " + r.toString());
            }
          }
        });
      }
    } catch (e) { console.log("[u2] ud hook fail: " + e); }
  }
})();
"""


def engine_flutter(app: Path, work: Path) -> Dict[str, Any]:
    """Bóc Flutter: App.framework/App (iOS) hoặc libapp.so (Android)."""
    res: Dict[str, Any] = {"ok": False, "engine": "flutter", "targets": [],
                           "findings": {}, "hooks": {}, "patches": [], "notes": []}
    cands = find_in_bundle(app, ["App.framework/App", "libapp.so", "*.so"])
    targets: List[Path] = []
    for p in cands:
        if p.name in ("App", "libapp.so") and p.stat().st_size > 8192:
            targets.append(p)
    if not targets:
        res["error"] = "không thấy App.framework/App hay libapp.so"
        return res
    findings: Dict[str, Any] = {"snapshots": [], "symbols": [], "strings": 0,
                                "license_strings": [], "dart_version": ""}
    hooks: Dict[str, str] = {}
    for t in targets[:3]:
        data = _read(t)
        res["targets"].append({"file": str(t), "size": len(data), "sha": _sha(data)})
        elf = Elf(data)
        info: Dict[str, Any] = {"file": str(t), "elf_ok": elf.ok,
                                "machine": elf.machine, "sections": len(elf.sections)}
        if elf.ok:
            snaps = []
            for nm in ("_kDartVmSnapshotData", "_kDartIsolateSnapshotData",
                       "_kDartSnapshotBuildId", "_kDartVmSnapshotInstructions"):
                syms = [s for s in elf.symbols if s.name == nm]
                if syms:
                    s = syms[0]
                    off = elf.vaddr_to_off(s.value)
                    head = data[off:off + 16] if off >= 0 else b""
                    magic = _u32(head, 0) if len(head) >= 4 else 0
                    snaps.append({"symbol": nm, "vaddr": hex(s.value),
                                  "off": off, "magic": hex(magic),
                                  "magic_ok": magic in DART_MAGICS,
                                  "head_hex": head.hex()})
            info["snapshots"] = snaps
            if snaps:
                findings["snapshots"].extend(snaps)
            # symbol Dart
            dsyms = [s.name for s in elf.symbols if "Dart" in s.name or "dart" in s.name][:40]
            info["dart_symbols"] = dsyms[:20]
            findings["symbols"].extend(dsyms[:20])
        strings = scan_strings(data, 5)
        info["strings"] = len(strings)
        findings["strings"] += len(strings)
        lic = pick_license_strings(strings, 25)
        findings["license_strings"].extend(
            [{"file": t.name, "off": it["off"], "s": it["s"]} for it in lic])
        res.setdefault("_strings_by_file", {})[str(t)] = strings[:4000]
    hooks["flutter_cpp.js"] = DART_HOOK_JS
    res["findings"] = findings
    res["hooks"] = hooks
    res["ok"] = True
    res["notes"].append("Dart AOT không expose selector ObjC → đường chuẩn là patch string "
                        "trong snapshot hoặc hook tầng C++ (libflutter)")
    if not findings["snapshots"]:
        res["notes"].append("không thấy symbol _kDart* — có thể strip; vẫn quét string được")
    return res


# ═══════════════════════════════════════════════════════════════════════════
# 6. ENGINE: UNITY IL2CPP
# ═══════════════════════════════════════════════════════════════════════════
IL2CPP_HOOK_JS = r"""
// U2 · unity IL2CPP — resolve class/method ở runtime rồi hook methodPointer
// Cần: app chạy với Unity, il2cpp exports còn nguyên (arm64)
(function () {
  var il2cpp = Module.findBaseAddress("UnityFramework");
  if (!il2cpp) { console.log("[u2] không thấy UnityFramework"); return; }
  function exp(n) { return Module.findExportByName("UnityFramework", n) ||
                          Module.findExportByName(null, n); }
  var f_class = exp("il2cpp_class_from_name");
  var f_method = exp("il2cpp_class_get_method_from_name");
  var f_dom = exp("il2cpp_domain_get");
  var f_asm = exp("il2cpp_domain_assembly_open") || exp("il2cpp_assembly_get_image");
  var f_img = exp("il2cpp_assembly_get_image");
  var f_init = exp("il2cpp_thread_attach");
  console.log("[u2] domain=" + f_dom + " class=" + f_class + " method=" + f_method);
  if (!f_dom || !f_class || !f_method) {
    console.log("[u2] thiếu export il2cpp → hook tầng khác");
    return;
  }
  var domainFn = new NativeFunction(f_dom, "pointer", []);
  var classFn = new NativeFunction(f_class, "pointer", ["pointer", "pointer", "pointer"]);
  var methodFn = new NativeFunction(f_method, "pointer", ["pointer", "pointer", "int"]);
  var domain = domainFn();
  if (f_init) { try { new NativeFunction(f_init, "pointer", ["pointer"])(domain); } catch (e) {} }

  // Danh sách class/method do engine U2 bóc từ global-metadata.dat
  var TARGETS = /*__U2_TARGETS__*/ [];
  TARGETS.forEach(function (t) {
    try {
      var ns = Memory.allocUtf8String(t.ns || "");
      var nm = Memory.allocUtf8String(t.cls);
      var klass = classFn(domain, ns, nm);
      if (klass.isNull()) { console.log("[u2] miss class " + t.cls); return; }
      var mname = Memory.allocUtf8String(t.method);
      var m = methodFn(klass, mname, t.args || 0);
      if (m.isNull()) { console.log("[u2] miss method " + t.cls + "." + t.method); return; }
      var ptr = m.readPointer();
      console.log("[u2] hooking " + t.cls + "." + t.method + " @ " + ptr);
      Interceptor.attach(ptr, {
        onEnter: function (a) { this.a = a; console.log("[u2][call] " + t.cls + "." + t.method); },
        onLeave: function (r) {
          if (t.force != null) r.replace(t.force);
          console.log("[u2][ret] " + r);
        }
      });
    } catch (e) { console.log("[u2] fail " + t.cls + ": " + e); }
  });
})();
"""


def engine_unity(app: Path, work: Path) -> Dict[str, Any]:
    """Đọc global-metadata.dat: class / method / string literal."""
    res: Dict[str, Any] = {"ok": False, "engine": "unity", "targets": [],
                           "findings": {}, "hooks": {}, "patches": [], "notes": []}
    metas = find_in_bundle(app, ["global-metadata.dat"])
    bin_ = find_in_bundle(app, ["UnityFramework", "UnityFramework.framework/UnityFramework"])
    if not metas:
        res["error"] = "không thấy Data/Managed/Metadata/global-metadata.dat"
        return res
    meta = metas[0]
    data = _read(meta)
    info: Dict[str, Any] = {"file": str(meta), "size": len(data), "version": 0,
                            "classes": [], "methods": [], "literals": 0}
    if len(data) < 8:
        res["error"] = "metadata quá ngắn"
        return res
    magic = _u32(data, 0)
    if magic != MAGIC_METADATA:
        res["error"] = f"magic sai ({hex(magic)} != {hex(MAGIC_METADATA)})"
        return res
    version = _u32(data, 4)
    info["version"] = version
    info["magic_ok"] = True
    # string pool: metadata lưu null-terminated string, phần lớn file
    strings = scan_strings(data, 3)
    info["strings"] = len(strings)
    # phân loại
    classes, methods, literals = [], [], []
    for it in strings:
        s = it["s"]
        if " " in s or any(c in s for c in "/\\:;="):
            if 6 <= len(s) <= 160:
                literals.append(s)
            continue
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{2,60}", s):
            if s[0].isupper():
                classes.append(s)
                # C# đặt method PascalCase (IsVip, CheckLicense) → không phân biệt được
                # bằng chữ hoa đầu, nên cho vào cả 2 danh sách (engine chỉ cần gợi ý)
                methods.append(s)
            else:
                methods.append(s)
    info["classes"] = sorted(set(classes))[:400]
    info["methods"] = sorted(set(methods))[:400]
    info["literals"] = len(literals)
    lic = [s for s in literals if any(w in s.lower() for w in LICENSE_WORDS)][:30]
    info["license_literals"] = lic
    # đoán class chứa license (theo tên)
    guess = [c for c in info["classes"]
             if re.search(r"(licen|purchase|store|iap|billing|premium|vip|entitle|account)",
                          c, re.I)][:25]
    info["license_classes"] = guess

    # hook targets: class license x method liên quan
    targets = []
    for c in guess[:10]:
        for m in ("IsVip", "IsPremium", "HasPurchased", "IsPurchased", "CanUse",
                  "CheckLicense", "Verify", "Init", "Restore", "GetEntitlement"):
            targets.append({"cls": c, "ns": "", "method": m, "args": 0, "force": None})
    js = IL2CPP_HOOK_JS.replace("/*__U2_TARGETS__*/ []",
                                json.dumps(targets[:20], ensure_ascii=False))
    hooks = {"il2cpp_hook.js": js}
    if bin_:
        bd = _read(bin_[0])
        info["binary"] = str(bin_[0])
        info["binary_size"] = len(bd)
        belf = Elf(bd) if bd[:4] == ELF_MAGIC else None
        if belf and belf.ok:
            exps = [s.name for s in belf.symbols if s.type == 1 and "il2cpp_" in s.name]
            info["il2cpp_exports"] = len(exps)
            info["il2cpp_sample"] = exps[:12]
    res["targets"].append({"file": str(meta), "size": len(data), "sha": _sha(data)})
    res["findings"] = info
    res["hooks"] = hooks
    res["ok"] = True
    res["notes"].append("metadata chỉ có tên/RVA tương đối; methodPointer phải resolve runtime "
                        "(hook il2cpp_class_get_method_from_name) — script đã làm sẵn")
    if version and version not in (24, 27, 29, 31):
        res["notes"].append(f"version {version} lạ — vẫn quét string, layout offset chưa chắc")
    return res


# ═══════════════════════════════════════════════════════════════════════════
# 7. ENGINE: SWIFT
# ═══════════════════════════════════════════════════════════════════════════
SWIFT_HOOK_JS = r"""
// U2 · swift — hook class _TtC* (ObjC bridge) + symbol $s* (pure Swift)
(function () {
  if (!ObjC.available) { console.log("[u2] không có ObjC runtime"); return; }
  var TYPES = /*__U2_SWIFT_TYPES__*/ [];
  var METHODS = /*__U2_SWIFT_METHODS__*/ [];

  TYPES.forEach(function (t) {
    var cls = ObjC.classes[t.objc];
    if (!cls) return;
    METHODS.forEach(function (m) {
      try {
        var impl = cls[m + ":"];
        if (impl) {
          Interceptor.attach(impl.implementation, {
            onEnter: function (a) { console.log("[u2][swift] " + t.objc + " " + m); },
            onLeave: function (r) { if (m === "isVip" || m === "isPremium") r.replace(ptr(1)); }
          });
        }
      } catch (e) {}
    });
  });

  // symbol thuần Swift: Interceptor.attach theo địa chỉ export
  var mods = Process.enumerateModules().filter(function (m) { return m.name; });
  var want = /^\$s|^_\$s/;
  mods.slice(0, 8).forEach(function (m) {
    try {
      m.enumerateSymbols().filter(function (s) { return want.test(s.name); })
        .slice(0, 400).forEach(function (s) {
          if (/licen|purchase|vip|premium|entitle|verify/i.test(s.name)) {
            console.log("[u2][swift-sym] " + s.name + " @" + s.address);
            Interceptor.attach(s.address, {
              onEnter: function () { console.log("[u2] hit " + s.name); }
            });
          }
        });
    } catch (e) {}
  });
})();
"""


def _len_prefixed(s: str, i: int) -> Tuple[str, int]:
    """Đọc <len><Name> trong Swift mangling: ('6MyApp9LicenseVC',0) → ('MyApp',7)."""
    j = i
    while j < len(s) and s[j].isdigit():
        j += 1
    if j == i:
        return "", i
    n = int(s[i:j])
    if n <= 0 or j + n > len(s):
        return "", i
    return s[j:j + n], j + n


def swift_objc_name(sym: str) -> str:
    """`__TtC6MyApp9LicenseVC` / `_$s6MyApp9LicenseVC` → `_TtC6MyApp9LicenseVC`."""
    s = sym
    while s.startswith("_"):
        s = s[1:]
    if s.startswith("TtC"):
        s = s[3:]
    elif s.startswith("$s") or s.startswith("$S"):
        s = s[2:]
    else:
        return ""
    mod, ni = _len_prefixed(s, 0)
    if not mod:
        return ""
    cls, _ = _len_prefixed(s, ni)
    if not cls:
        return ""
    return f"_TtC{len(mod)}{mod}{len(cls)}{cls}"


def swift_demangle_light(sym: str) -> str:
    """Demangle 'rút gọn' cho $s / _$s — đủ đọc tên, không cần swift-demangle."""
    s = sym
    for pref in ("_$s", "$s", "_$S", "$S"):
        if s.startswith(pref):
            s = s[len(pref):]
            break
    parts: List[str] = []
    i = 0
    while i < len(s) and len(parts) < 2:
        if s[i].isdigit():
            name, ni = _len_prefixed(s, i)
            if not name:
                break
            parts.append(name)
            i = ni
        else:
            i += 1
    return ".".join(parts) if parts else ""


def engine_swift(app: Path, work: Path) -> Dict[str, Any]:
    """Đọc __swift5_types + symbol $s… của binary chính."""
    res: Dict[str, Any] = {"ok": False, "engine": "swift", "targets": [],
                           "findings": {}, "hooks": {}, "patches": [], "notes": []}
    b = _main_binary(app)
    if not b:
        res["error"] = "không xác định binary chính"
        return res
    data = _read(b)
    secs = read_macho_sections(data)
    if not secs:
        res["error"] = "không parse được Mach-O"
        return res
    swift_secs = [s for s in secs if s.name.startswith("__swift5")]
    types_sec = next((s for s in swift_secs if s.name == "__swift5_types"), None)
    info: Dict[str, Any] = {"file": str(b), "size": len(data),
                            "swift_sections": [s.name for s in swift_secs],
                            "types": [], "symbols": 0, "swift_symbols": 0,
                            "license_symbols": []}
    if types_sec and types_sec.size:
        blob = data[types_sec.offset:types_sec.offset + types_sec.size]
        n = len(blob) // 4
        for i in range(min(n, 4000)):
            rel = struct.unpack_from("<i", blob, i * 4)[0]
            entry_vaddr = types_sec.addr + i * 4
            desc_vaddr = entry_vaddr + rel
            desc_off = types_sec.offset + i * 4 + rel
            if desc_off < 0 or desc_off + 12 > len(data):
                continue
            flags = _u32(data, desc_off)
            kind = SWIFT_KINDS.get(flags & 0x1F, f"kind{flags & 0x1F}")
            name_rel = struct.unpack_from("<i", data, desc_off + 8)[0]
            name_off = desc_off + 8 + name_rel
            name = _cstr(data, name_off, 200) if 0 <= name_off < len(data) else ""
            if not name:
                continue
            info["types"].append({"name": name, "kind": kind,
                                  "vaddr": hex(desc_vaddr),
                                  "objc": "_TtC" + name if kind == "class" and len(name) < 60 else ""})
    syms = read_macho_symtab(data)
    info["symbols"] = len(syms)
    swift_syms = [s for s, _v in syms if s.startswith("_$s") or s.startswith("$s")]
    info["swift_symbols"] = len(swift_syms)
    # map class name → ObjC runtime name (_TtC…) từ symbol thật
    objc_of: Dict[str, str] = {}
    for s, _v in syms:
        if "TtC" not in s:
            continue
        on = swift_objc_name(s)
        if not on:
            continue
        body = on[4:]
        mod, ni = _len_prefixed(body, 0)
        cls, _ = _len_prefixed(body, ni)
        if cls:
            objc_of[cls] = on
    for t in info["types"]:
        if t["kind"] == "class":
            t["objc"] = objc_of.get(t["name"], "")
    info["license_symbols"] = [
        {"sym": s, "demangled": swift_demangle_light(s)}
        for s in swift_syms
        if re.search(r"licen|purchas|vip|premium|entitle|verif|trial|expire", s, re.I)
    ][:40]
    types = [t for t in info["types"] if t["kind"] in ("class", "struct", "enum")][:60]
    js = SWIFT_HOOK_JS.replace("/*__U2_SWIFT_TYPES__*/ []",
                               json.dumps(types[:40], ensure_ascii=False))
    js = js.replace("/*__U2_SWIFT_METHODS__*/ []",
                    json.dumps(["isVip", "isPremium", "isPro", "hasPurchased",
                                "checkLicense", "verify"], ensure_ascii=False))
    res["targets"].append({"file": str(b), "size": len(data), "sha": _sha(data)})
    res["findings"] = info
    res["hooks"] = {"swift_hook.js": js}
    res["ok"] = True
    if not swift_secs:
        res["notes"].append("binary không có section __swift5* → app thuần ObjC/C++")
    if not info["types"]:
        res["notes"].append("không đọc được type descriptor (stripped / Swift 5.x layout khác)")
    res["notes"].append("Swift class không expose selector nếu không kế thừa NSObject → "
                        "hook theo symbol $s… (script đã quét)")
    return res


# ═══════════════════════════════════════════════════════════════════════════
# 8. ENGINE: HERMES / REACT NATIVE
# ═══════════════════════════════════════════════════════════════════════════
RN_HOOK_JS = r"""
// U2 · react-native / hermes — hook tầng JS: fetch, XHR, AsyncStorage
(function () {
  if (typeof global === "undefined") { console.log("[u2] không phải môi trường JS runtime"); }
  var origFetch = (typeof fetch === "function") ? fetch : null;
  if (origFetch) {
    global.fetch = function (url, opts) {
      console.log("[u2][fetch] " + url);
      return origFetch.apply(this, arguments).then(function (res) {
        var clone = res.clone();
        clone.text().then(function (t) {
          if (/licen|vip|premium|entitle|purchase|trial/i.test(t)) {
            console.log("[u2][fetch-res] " + url + " → " + t.slice(0, 600));
          }
        }).catch(function () {});
        return res;
      });
    };
    console.log("[u2] hooked fetch");
  }
  if (typeof XMLHttpRequest !== "undefined") {
    var open = XMLHttpRequest.prototype.open;
    var send = XMLHttpRequest.prototype.send;
    XMLHttpRequest.prototype.open = function (m, u) { this.__u2u = u; return open.apply(this, arguments); };
    XMLHttpRequest.prototype.send = function (body) {
      this.addEventListener("load", function () {
        if (/licen|vip|premium|purchase|trial/i.test(this.responseText || "")) {
          console.log("[u2][xhr] " + this.__u2u + " → " + String(this.responseText).slice(0, 600));
        }
      });
      return send.apply(this, arguments);
    };
    console.log("[u2] hooked XHR");
  }
  ["@react-native-async-storage/async-storage", "AsyncStorage"].forEach(function (m) {
    try {
      var S = require(m).default || require(m);
      ["getItem", "setItem"].forEach(function (fn) {
        var orig = S[fn];
        S[fn] = function (k) {
          var out = orig.apply(this, arguments);
          if (/licen|vip|pro|trial|entitle/i.test(String(k))) console.log("[u2][storage] " + fn + " " + k);
          return out;
        };
      });
    } catch (e) {}
  });
})();
"""


def engine_hermes(app: Path, work: Path) -> Dict[str, Any]:
    """Đọc Hermes bytecode (*.jsbundle / index.android.bundle)."""
    res: Dict[str, Any] = {"ok": False, "engine": "hermes", "targets": [],
                           "findings": {}, "hooks": {}, "patches": [], "notes": []}
    buds = find_in_bundle(app, ["*.jsbundle", "index.android.bundle", "*.bundle",
                                "index.ios.bundle", "main.jsbundle"])
    buds = list(dict.fromkeys(p for p in buds if p.stat().st_size > 1024))
    if not buds:
        res["error"] = "không thấy jsbundle / hermes bytecode"
        return res
    allinfo = []
    for b in buds[:3]:
        data = _read(b)
        info: Dict[str, Any] = {"file": str(b), "size": len(data),
                                "magic_ok": data[:8] == HERMES_MAGIC,
                                "version": 0, "strings": 0, "license_strings": []}
        if info["magic_ok"] and len(data) >= 12:
            info["version"] = _u32(data, 8)
        if data[:4] == b"\x03\x00\x00\x00" or data[:1] == b"\x00":
            info["note"] = "có thể là JS bundle chưa compile (plain bundle)"
        strings = scan_strings(data, 4)
        info["strings"] = len(strings)
        lic = pick_license_strings(strings, 25)
        info["license_strings"] = [{"off": it["off"], "s": it["s"]} for it in lic]
        allinfo.append(info)
    res["findings"] = {"bundles": allinfo,
                       "license_strings": [x for i in allinfo for x in i["license_strings"]][:40]}
    res["hooks"] = {"rn_js_hook.js": RN_HOOK_JS}
    res["targets"] = [{"file": i["file"], "size": i["size"]} for i in allinfo]
    res["ok"] = True
    if not any(i["magic_ok"] for i in allinfo):
        res["notes"].append("không thấy magic Hermes → jsbundle plain JS, hook JS trực tiếp")
    return res


# ═══════════════════════════════════════════════════════════════════════════
# 9. ENGINE: NATIVE / C++ (kèm quét xref arm64 adrp/add)
# ═══════════════════════════════════════════════════════════════════════════
NATIVE_HOOK_JS = r"""
// U2 · native — hook export/symbol và đọc chuỗi license khi bị truy cập
(function () {
  var TARGETS = /*__U2_NATIVE__*/ [];
  TARGETS.forEach(function (t) {
    try {
      var p = Module.findExportByName(null, t.sym) || Module.findExportByName(t.mod || null, t.sym);
      if (!p) { console.log("[u2] miss " + t.sym); return; }
      console.log("[u2] hook " + t.sym + " @" + p);
      Interceptor.attach(p, {
        onEnter: function (a) { console.log("[u2][call] " + t.sym); },
        onLeave: function (r) { if (t.force != null) r.replace(t.force); }
      });
    } catch (e) { console.log("[u2] fail " + t.sym + ": " + e); }
  });
  // đọc chuỗi license trực tiếp từ module
  Process.enumerateModules().forEach(function (m) {
    try {
      Memory.scan(m.base, Math.min(m.size, 4 * 1024 * 1024), "6c 69 63 65 6e 73 65", {
        onMatch: function (addr) {
          console.log("[u2][str] license @" + addr + " in " + m.name + " → " + addr.readUtf8String(64));
        },
        onComplete: function () {}
      });
    } catch (e) {}
  });
})();
"""


def _scan_arm64_string_xrefs(data: bytes, text_off: int, text_size: int,
                             text_vaddr: int, target_vaddr: int) -> List[int]:
    """Tìm 'adrp xN, page' + 'add xN, xN, #off' trỏ tới target_vaddr (arm64)."""
    hits: List[int] = []
    end = min(len(data), text_off + text_size) - 8
    for off in range(text_off, max(text_off, end), 4):
        w0 = _u32(data, off)
        if (w0 & 0x9F00001F) != 0x90000000:      # ADRP
            continue
        w1 = _u32(data, off + 4)
        if (w1 & 0xFFC003FF) != 0x91000000:      # ADD imm
            continue
        immlo = (w0 >> 29) & 0x3
        immhi = (w0 >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):                  # sign extend 21 bit
            imm -= 1 << 21
        pc = text_vaddr + (off - text_off)
        page = (pc & ~0xFFF) + (imm << 12)
        add_imm = (w1 >> 10) & 0xFFF
        if (w1 >> 22) & 1:                   # shift 12
            add_imm <<= 12
        if (page + add_imm) == target_vaddr:
            hits.append(off)
            if len(hits) >= 40:
                return hits
    return hits


def engine_native(app: Path, work: Path) -> Dict[str, Any]:
    """Symbol + string + xref cho binary native (Mach-O hoặc ELF .so)."""
    res: Dict[str, Any] = {"ok": False, "engine": "native", "targets": [],
                           "findings": {}, "hooks": {}, "patches": [], "notes": []}
    b = _main_binary(app)
    if not b:
        res["error"] = "không có binary chính"
        return res
    data = _read(b)
    info: Dict[str, Any] = {"file": str(b), "size": len(data), "symbols": 0,
                            "license_symbols": [], "xrefs": [], "strings": 0}
    elf = Elf(data) if data[:4] == ELF_MAGIC else None
    syms: List[str] = []
    text_off, text_size, text_vaddr = 0, 0, 0
    if elf and elf.ok:
        syms = [s.name for s in elf.symbols]
        t = elf.by_name.get(".text")
        if t:
            text_off, text_size, text_vaddr = t.offset, t.size, t.addr
    else:
        secs = read_macho_sections(data)
        t = next((s for s in secs if s.name == "__text"), None)
        if t:
            text_off, text_size, text_vaddr = t.offset, t.size, t.addr
        syms = [s for s, _v in read_macho_symtab(data)]
    info["symbols"] = len(syms)
    info["license_symbols"] = [s for s in syms
                               if re.search(r"licen|purchas|vip|premium|entitle|verif|trial|store",
                                            s, re.I)][:40]
    strings = scan_strings(data, 5)
    info["strings"] = len(strings)
    lic = pick_license_strings(strings, 15) if strings else []
    info["license_strings"] = [{"off": it["off"], "s": it["s"]} for it in lic]
    if text_size and lic and text_vaddr:
        secs_all = read_macho_sections(data) if not (elf and elf.ok) else []
        for it in lic[:6]:
            vaddr = 0
            if elf and elf.ok:
                for sct in elf.sections:
                    if sct.addr and sct.offset <= it["off"] < sct.offset + max(sct.size, 1):
                        vaddr = sct.addr + (it["off"] - sct.offset)
                        break
            else:
                for sct in secs_all:
                    if sct.addr and sct.offset <= it["off"] < sct.offset + max(sct.size, 1):
                        vaddr = sct.addr + (it["off"] - sct.offset)
                        break
            hits = _scan_arm64_string_xrefs(data, text_off, text_size, text_vaddr, vaddr) if vaddr else []
            info["xrefs"].append({"s": it["s"], "off": it["off"],
                                  "vaddr": hex(vaddr) if vaddr else "",
                                  "xrefs": [hex(h) for h in hits[:8]]})
    targets = [{"sym": s, "force": None} for s in info["license_symbols"][:12]]
    js = NATIVE_HOOK_JS.replace("/*__U2_NATIVE__*/ []", json.dumps(targets, ensure_ascii=False))
    res["targets"].append({"file": str(b), "size": len(data), "sha": _sha(data)})
    res["findings"] = info
    res["hooks"] = {"native_hook.js": js}
    res["ok"] = True
    if not info["license_symbols"]:
        res["notes"].append("không có symbol license (stripped) → dùng string patch / hook theo chuỗi")
    return res


# ═══════════════════════════════════════════════════════════════════════════
# 10. DETECT + PLAN + PIPELINE
# ═══════════════════════════════════════════════════════════════════════════
def detect_runtimes(app: Path) -> Dict[str, Any]:
    """Nhận runtime bằng dấu hiệu file/section (không cần universal)."""
    ev: Dict[str, List[str]] = {}
    files = [str(p.relative_to(app)) for p in app.rglob("*") if p.is_file()][:20000]

    def add(rt: str, why: str) -> None:
        ev.setdefault(rt, []).append(why)

    for f in files:
        low = f.lower()
        if low.endswith("app.framework/app") or low.endswith("libapp.so"):
            add("flutter", f)
        if "unityframework" in low or low.endswith("global-metadata.dat"):
            add("unity", f)
        if low.endswith((".jsbundle", "index.android.bundle")) or "hermes" in low:
            add("reactnative", f)
        if low.endswith(".dart") or "flutter_assets" in low:
            add("flutter", f)
        if low.endswith((".ilu", ".dll")) and "managed" in low:
            add("unity", f)
    b = _main_binary(app)
    if b:
        data = _read(b)
        secs = {s.name for s in read_macho_sections(data)}
        if any(x.startswith("__swift5") for x in secs):
            add("swift", "section __swift5_*")
        if any(x.startswith("__objc") for x in secs):
            add("objc", "section __objc_*")
        if data[:4] == ELF_MAGIC:
            elf = Elf(data)
            if elf.ok:
                if any(s.name.startswith("__Z") for s in elf.symbols):
                    add("cpp", "symbol __Z*")
                if "_flutter_" in data[:200000].decode("latin-1", "ignore"):
                    add("flutter", "symbol _flutter_")
    rank = sorted(ev.items(), key=lambda kv: -len(kv[1]))
    return {"runtimes": ev, "primary": rank[0][0] if rank else "objc",
            "rank": [(k, len(v)) for k, v in rank]}


U2_MATRIX = {
    # runtime → các bước (engine tự chạy được gì)
    "flutter": ["extract_strings", "patch_string", "hook_cpp", "bypass_detect"],
    "unity": ["extract_metadata", "list_classes", "hook_il2cpp", "mock_server"],
    "swift": ["extract_types", "hook_symbol", "hook_objc_bridge", "bypass_detect"],
    "reactnative": ["extract_strings", "patch_string", "hook_js", "mock_server"],
    "cpp": ["extract_symbols", "xref_strings", "hook_export", "patch_bytes"],
    "objc": ["hook_objc", "patch_string", "bypass_detect"],
    "go": ["extract_symbols", "hook_export"],
}


def plan_u2(runtimes: Dict[str, Any], engines: Dict[str, Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Ma trận chiến lược U2: mỗi bước ok / skip + lý do, luôn có fallback."""
    plan: List[Dict[str, Any]] = []
    primary = runtimes.get("primary") or "objc"
    steps = U2_MATRIX.get(primary, U2_MATRIX["objc"])
    eng = engines.get(primary) or {}
    have_hooks = bool(eng.get("hooks"))
    for step in steps:
        item = {"step": step, "ok": False, "reason": ""}
        if step in ("hook_cpp", "hook_il2cpp", "hook_symbol", "hook_js",
                    "hook_export", "hook_objc", "hook_objc_bridge"):
            item["ok"] = have_hooks
            item["reason"] = "" if have_hooks else "engine không sinh được hook"
        elif step in ("extract_strings", "extract_metadata", "extract_types", "extract_symbols"):
            item["ok"] = bool(eng.get("ok"))
            item["reason"] = "" if eng.get("ok") else (eng.get("error") or "engine fail")
        elif step == "patch_string":
            pats = _build_string_patches(eng)
            item["ok"] = bool(pats)
            item["reason"] = "" if pats else "không tìm được chuỗi license cùng độ dài để vá"
            item["patches"] = pats[:6]
        elif step == "bypass_detect":
            item["ok"] = True
            item["reason"] = "dùng hook_antidetect.js của U1"
        elif step == "mock_server":
            item["ok"] = True
            item["reason"] = "dùng mock server U1 (replay response)"
        elif step == "patch_bytes":
            item["ok"] = True
            item["reason"] = "dùng srcpatch/patch có expect"
        plan.append(item)
    # fallback
    if primary != "native":
        plan.append({"step": "fallback_native", "ok": True,
                     "reason": "nếu hook runtime fail → hook export/libc bằng engine native"})
    return plan


def _build_string_patches(eng: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Gợi ý patch chuỗi cùng độ dài (không tự sửa bừa)."""
    out: List[Dict[str, Any]] = []
    fs = (eng.get("findings") or {})
    cand: List[Dict[str, Any]] = []
    for it in fs.get("license_strings") or []:
        if isinstance(it, dict) and it.get("off") is not None:
            cand.append(it)
    for b in fs.get("bundles") or []:
        for it in (b.get("license_strings") or []):
            cand.append({"file": b.get("file"), **it})
    for it in cand:
        s = str(it.get("s") or "")
        low = s.lower()
        new = ""
        # các替换 cùng độ dài phổ biến
        table = {
            "trial": "vip  ", "Trial": "Vip  ", "TRIAL": "VIP  ",
            "false": "true ", "False": "True ", "FALSE": "TRUE ",
            "expired": "forever", "Expired": "Forever",
            "invalid": "valid  ", "Invalid": "Valid  ",
        }
        for k, v in table.items():
            if k in s and len(k) == len(v):
                new = s.replace(k, v, 1)
                break
        if new and len(new.encode()) == len(s.encode()):
            out.append({"off": it.get("off"), "old": s, "new": new, "file": it.get("file", "")})
    return out


def run_u2(target: Path, work: Path, engines: Optional[Sequence[str]] = None,
           do_hooks: bool = True, mock: bool = True) -> Dict[str, Any]:
    """Pipeline U2: unpack → detect → engine → hooks → patch plan → report."""
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    hooks_dir = work / "hooks"
    hooks_dir.mkdir(exist_ok=True)
    t0 = time.time()
    app, err = _unpack_if_ipa(Path(target), work)
    if not app:
        return {"ok": False, "error": err or "không mở được bundle"}
    runtimes = detect_runtimes(app)
    wanted = list(engines or [])
    if not wanted:
        wanted = [runtimes["primary"]]
        # chạy thêm engine phụ nếu có dấu hiệu rõ
        for rt in ("unity", "flutter", "swift", "reactnative"):
            if rt != runtimes["primary"] and runtimes["runtimes"].get(rt) and rt not in wanted:
                wanted.append(rt)
    fn = {"flutter": engine_flutter, "unity": engine_unity, "swift": engine_swift,
          "hermes": engine_hermes, "reactnative": engine_hermes, "native": engine_native,
          "cpp": engine_native, "objc": engine_native}
    res_eng: Dict[str, Dict[str, Any]] = {}
    for rt in wanted:
        f = fn.get(rt)
        if not f:
            res_eng[rt] = {"ok": False, "error": f"engine {rt} không hỗ trợ", "hooks": {}}
            continue
        try:
            res_eng[rt] = f(app, work)
        except Exception as exc:  # noqa: BLE001
            res_eng[rt] = {"ok": False, "error": f"{type(exc).__name__}: {exc}", "hooks": {}}
    # hooks
    written: List[str] = []
    js_checks: Dict[str, Any] = {}
    if do_hooks:
        for rt, e in res_eng.items():
            for name, js in (e.get("hooks") or {}).items():
                p = hooks_dir / name
                p.write_text(js, "utf-8")
                written.append(str(p))
                js_checks[name] = js_check(js)
    # patch plan
    plan = plan_u2(runtimes, res_eng)
    patches: List[Dict[str, Any]] = []
    for e in res_eng.values():
        patches.extend(_build_string_patches(e))
    (work / "patches.json").write_text(json.dumps(patches, ensure_ascii=False, indent=1), "utf-8")
    (work / "findings.json").write_text(
        json.dumps({k: {kk: vv for kk, vv in v.items() if kk != "_strings_by_file"}
                    for k, v in res_eng.items()}, ensure_ascii=False, indent=1, default=str), "utf-8")
    if mock:
        try:
            sys.path.insert(0, str(Path(__file__).parent))
            import universal as _u1  # type: ignore
            (work / "mock_server.py").write_text(_u1.gen_mock_server(8080), "utf-8")
        except Exception:  # noqa: BLE001
            pass
    res = {"ok": True, "version": VERSION, "app": str(app), "target": str(target),
           "runtimes": runtimes, "engines": res_eng, "hooks": written,
           "js_check": js_checks, "plan": plan, "patches": patches,
           "work": str(work), "elapsed": round(time.time() - t0, 2)}
    (work / "BAO_CAO_U2.md").write_text(report_md(res), "utf-8")
    res["report"] = str(work / "BAO_CAO_U2.md")
    if written:
        z = work / "u2_hooks.zip"
        with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
            for f in written:
                zf.write(f, Path(f).name)
        res["hooks_zip"] = str(z)
    return res


# ═══════════════════════════════════════════════════════════════════════════
# 11. REPORT + SUMMARY
# ═══════════════════════════════════════════════════════════════════════════
def summarize(res: Dict[str, Any]) -> str:
    if not res.get("ok"):
        return f"❌ U2 lỗi: {res.get('error')}"
    rt = res.get("runtimes") or {}
    rank = ", ".join(f"{k}({v})" for k, v in (rt.get("rank") or [])[:4]) or "?"
    lines = [f"🧬 <b>U2 RUNTIME ENGINES {VERSION}</b>",
             f"runtime chính: <b>{rt.get('primary')}</b> · {rank}"]
    for name, e in (res.get("engines") or {}).items():
        if not e.get("ok"):
            lines.append(f"  ✖ {name}: {e.get('error')}")
            continue
        f = e.get("findings") or {}
        bits = []
        if name == "flutter":
            bits.append(f"snapshot={len(f.get('snapshots') or [])}")
            bits.append(f"strings={f.get('strings', 0)}")
            bits.append(f"license_str={len(f.get('license_strings') or [])}")
        elif name == "unity":
            bits.append(f"metadata v{f.get('version')}")
            bits.append(f"class={len(f.get('classes') or [])}")
            bits.append(f"method={len(f.get('methods') or [])}")
            bits.append(f"license_class={len(f.get('license_classes') or [])}")
        elif name == "swift":
            bits.append(f"types={len(f.get('types') or [])}")
            bits.append(f"sym={f.get('swift_symbols', 0)}")
            bits.append(f"license_sym={len(f.get('license_symbols') or [])}")
        elif name in ("hermes", "reactnative"):
            b = (f.get("bundles") or [{}])[0]
            bits.append(f"version={b.get('version')}")
            bits.append(f"strings={b.get('strings')}")
        else:
            bits.append(f"symbols={f.get('symbols', 0)}")
            bits.append(f"license_sym={len(f.get('license_symbols') or [])}")
            bits.append(f"xref={len(f.get('xrefs') or [])}")
        lines.append(f"  ✅ {name}: " + " · ".join(bits))
    ok_plan = sum(1 for p in res.get("plan") or [] if p.get("ok"))
    lines.append(f"chiến lược: {ok_plan}/{len(res.get('plan') or [])} bước khả thi · "
                 f"patch gợi ý: {len(res.get('patches') or [])} · hook: {len(res.get('hooks') or [])}")
    return "\n".join(lines)


def report_md(res: Dict[str, Any]) -> str:
    rt = res.get("runtimes") or {}
    L: List[str] = []
    L.append(f"# BÁO CÁO U2 — RUNTIME ENGINES {VERSION}\n")
    L.append(f"- App: `{res.get('app')}`")
    L.append(f"- Target: `{res.get('target')}`")
    L.append(f"- Runtime chính: **{rt.get('primary')}**")
    L.append(f"- Xếp hạng: {', '.join(f'{k} ({v} dấu hiệu)' for k, v in (rt.get('rank') or []))}\n")
    L.append("## 1. Dấu hiệu runtime\n")
    for k, v in (rt.get("runtimes") or {}).items():
        L.append(f"- **{k}**: {len(v)} — `{', '.join(v[:4])}`")
    L.append("\n## 2. Engine đã chạy\n")
    for name, e in (res.get("engines") or {}).items():
        L.append(f"### {name} — {'OK' if e.get('ok') else 'FAIL'}")
        if not e.get("ok"):
            L.append(f"- lỗi: {e.get('error')}")
            continue
        f = e.get("findings") or {}
        if name == "unity":
            L.append(f"- metadata v{f.get('version')}, string={f.get('strings')}")
            L.append(f"- class: {', '.join((f.get('classes') or [])[:20])}")
            L.append(f"- license class: {', '.join((f.get('license_classes') or [])[:20])}")
            L.append(f"- license literal: {', '.join((f.get('license_literals') or [])[:10])}")
        elif name == "flutter":
            L.append(f"- snapshot: {json.dumps(f.get('snapshots') or [], ensure_ascii=False)[:900]}")
            L.append(f"- license string: {', '.join(x.get('s', '') for x in (f.get('license_strings') or [])[:12])}")
        elif name == "swift":
            L.append(f"- types: {', '.join(t.get('name', '') for t in (f.get('types') or [])[:25])}")
            L.append(f"- license symbol: {', '.join(x.get('sym', '') for x in (f.get('license_symbols') or [])[:10])}")
        elif name in ("hermes", "reactnative"):
            for b in f.get("bundles") or []:
                L.append(f"- `{b.get('file')}` magic={b.get('magic_ok')} v={b.get('version')} strings={b.get('strings')}")
        else:
            L.append(f"- symbol={f.get('symbols')} license_symbol={f.get('license_symbols')}")
            L.append(f"- xref: {json.dumps(f.get('xrefs') or [], ensure_ascii=False)[:600]}")
        for n in e.get("notes") or []:
            L.append(f"- ghi chú: {n}")
    L.append("\n## 3. Ma trận chiến lược\n")
    for p in res.get("plan") or []:
        mark = "✅" if p.get("ok") else "⏭"
        L.append(f"- {mark} `{p['step']}` — {p.get('reason') or 'ok'}")
    L.append("\n## 4. Patch chuỗi gợi ý (cùng độ dài)\n")
    if res.get("patches"):
        for p in res["patches"][:20]:
            L.append(f"- off `{p.get('off')}` `{p.get('old')}` → `{p.get('new')}`"
                     + (f" ({p.get('file')})" if p.get("file") else ""))
    else:
        L.append("- không có (chuỗi license không cùng độ dài / không tìm thấy)")
    L.append("\n## 5. Hook sinh ra\n")
    for h in res.get("hooks") or []:
        L.append(f"- `{Path(h).name}` — {res.get('js_check', {}).get(Path(h).name, {}).get('ok')}")
    L.append("\n## 6. Giới hạn thật\n")
    L.append("- FairPlay còn bật (cryptid=1) → không patch/không hook được, phải dump từ máy đã JB.")
    L.append("- App Attest / DeviceCheck → server xác thực bằng phần cứng, không giả được.")
    L.append("- Unity metadata stripped hoặc custom encryption → chỉ còn string scan.")
    L.append("- Dart AOT: patch string an toàn hơn hook; hook Dart VM cần frida-gadget + script riêng.")
    return "\n".join(L)


def engine_list() -> List[str]:
    return ["flutter", "unity", "swift", "reactnative", "hermes", "native", "cpp", "objc"]


# ═══════════════════════════════════════════════════════════════════════════
# 12. CLI
# ═══════════════════════════════════════════════════════════════════════════
def _main(argv: Optional[List[str]] = None) -> int:
    argv = argv or sys.argv[1:]
    if not argv:
        print(__doc__)
        return 0
    if argv[0] == "--selftest":
        from tools.selftest_u2 import run_all  # type: ignore
        return run_all()
    target = Path(argv[0])
    work = Path(argv[1]) if len(argv) > 1 else Path("./u2_out")
    engines = argv[2].split(",") if len(argv) > 2 else None
    res = run_u2(target, work, engines)
    print(summarize(res).replace("<b>", "").replace("</b>", ""))
    if res.get("ok"):
        print(f"\n📄 {res.get('report')}")
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(_main())
