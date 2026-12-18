#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
real_ipa_patch.py — Phân tích + vá THẬT một file .ipa (Mach-O arm64).

Khác với các pipeline trước: script này KHÔNG báo "OK" khống.
Mỗi bước đều trả về bằng chứng (địa chỉ, byte trước/sau, verify đọc lại).

Điểm vá: SecKeyVerifySignature (import #280, GOT __got, stub __stubs).
  → thay stub bằng `mov w0,#1 ; ret ; nop`
  → mọi lệnh gọi hàm verify chữ ký ECDSA (license / lease) trả về true.
Sau khi vá: đọc lại file, parse lại Mach-O, so sánh byte, mới báo thành công.

Dùng:
    python3 tools/real_ipa_patch.py <input.ipa> [--out out.ipa] [--work dir]
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import struct
import sys
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

# ── Mach-O hằng số ──────────────────────────────────────────────────────
MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x02
LC_DYSYMTAB = 0x0B
LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_DYLD_CHAINED_FIXUPS = 0x80000034
LC_DYLD_INFO = 0x22
LC_DYLD_INFO_ONLY = 0x80000022
LC_CODE_SIGNATURE = 0x1D
LC_ENCRYPTION_INFO_64 = 0x2C
LC_FUNCTION_STARTS = 0x26
LC_MAIN = 0x80000028

PTR_64_OFFSET = 6
REBASE_FORMATS = {2, 6}
ARM64E_FORMATS = {9, 10, 12}

# Kiến trúc arm64 opcode
OP_MOV_W0_1 = 0x52800020      # mov w0, #1
OP_RET = 0xD65F03C0           # ret
OP_NOP = 0xD503201F           # nop


# ── đọc/ghi cơ bản ──────────────────────────────────────────────────────
def u16(d: bytes, o: int, e: str = "<") -> int:
    return struct.unpack_from(e + "H", d, o)[0]


def u32(d: bytes, o: int, e: str = "<") -> int:
    return struct.unpack_from(e + "I", d, o)[0]


def u64(d: bytes, o: int, e: str = "<") -> int:
    return struct.unpack_from(e + "Q", d, o)[0]


def i32(d: bytes, o: int, e: str = "<") -> int:
    return struct.unpack_from(e + "i", d, o)[0]


def align(v: int, n: int) -> int:
    return (v + n - 1) // n * n


class Segment:
    __slots__ = ("name", "vmaddr", "vmsize", "fileoff", "filesize", "nsects")

    def __init__(self, name, vmaddr, vmsize, fileoff, filesize, nsects):
        self.name, self.vmaddr, self.vmsize = name, vmaddr, vmsize
        self.fileoff, self.filesize, self.nsects = fileoff, filesize, nsects


class Section:
    __slots__ = ("sectname", "segname", "addr", "size", "offset")

    def __init__(self, sectname, segname, addr, size, offset):
        self.sectname, self.segname = sectname, segname
        self.addr, self.size, self.offset = addr, size, offset


class MachO:
    """Parser Mach-O 64 tối thiểu, đủ để đọc chained fixups + section."""

    def __init__(self, data: bytes, base: int = 0):
        self.data = data
        self.base = base
        self.e = "<"
        self.segments: List[Segment] = []
        self.sections: List[Section] = []
        self.imports: List[str] = []
        self.chain_map: Dict[int, int] = {}   # file_off -> target VA
        self.bind_map: Dict[int, int] = {}    # file_off -> import ordinal
        self.encryption: Optional[Dict[str, int]] = None
        self.code_signature = False
        self.ok = False
        self.error = ""
        self._parse()

    # ── parse ───────────────────────────────────────────────────────────
    def _parse(self) -> None:
        d, b = self.data, self.base
        if b + 32 > len(d):
            self.error = "file quá ngắn"
            return
        magic = u32(d, b)
        if magic == MH_MAGIC_64:
            self.e = "<"
        elif magic == 0xCFFAEDFE:
            self.e = ">"
        else:
            self.error = f"không phải Mach-O 64 (magic {magic:#x})"
            return
        e = self.e
        ncmds = u32(d, b + 16)
        off = b + 32
        chained: Optional[Tuple[int, int]] = None
        for _ in range(ncmds):
            if off + 8 > len(d):
                self.error = "load command vượt biên"
                return
            cmd = u32(d, off)
            cs = u32(d, off + 4)
            if cs < 8 or off + cs > len(d):
                self.error = f"cmdsize lỗi cmd={cmd:#x}"
                return
            if cmd == LC_SEGMENT_64:
                nm = d[off + 8:off + 24].split(b"\0")[0].decode("utf-8", "replace")
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from(e + "QQQQ", d, off + 24)
                nsects = u32(d, off + 64)
                self.segments.append(Segment(nm, vmaddr, vmsize, fileoff, filesize, nsects))
                for j in range(nsects):
                    so = off + 72 + j * 80
                    if so + 80 > len(d):
                        break
                    sn = d[so:so + 16].split(b"\0")[0].decode("utf-8", "replace")
                    sgn = d[so + 16:so + 32].split(b"\0")[0].decode("utf-8", "replace")
                    addr, size = struct.unpack_from(e + "QQ", d, so + 32)
                    soff = u32(d, so + 48)
                    self.sections.append(Section(sn, sgn, addr, size, soff))
            elif cmd == LC_DYLD_CHAINED_FIXUPS:
                chained = (u32(d, off + 8), u32(d, off + 12))
            elif cmd == LC_ENCRYPTION_INFO_64:
                self.encryption = {
                    "cryptoff": u32(d, off + 8),
                    "cryptsize": u32(d, off + 12),
                    "cryptid": u32(d, off + 16),
                }
            elif cmd == LC_CODE_SIGNATURE:
                self.code_signature = True
            off += cs
        if chained:
            self._parse_chained(*chained)
        self.ok = True

    def _parse_chained(self, dataoff: int, datasize: int) -> None:
        d, e = self.data, self.e
        hdr = self.base + dataoff
        if hdr + 28 > len(d):
            return
        starts_off = u32(d, hdr + 4, e)
        imports_off = u32(d, hdr + 8, e)
        symbols_off = u32(d, hdr + 12, e)
        imports_count = u32(d, hdr + 16, e)
        imports_format = u32(d, hdr + 20, e)

        # bảng import (tên symbol)
        names: List[str] = []
        sym_base = hdr + symbols_off
        for i in range(imports_count):
            if imports_format == 1:
                o = hdr + imports_off + i * 4
            elif imports_format == 2:
                o = hdr + imports_off + i * 8
            elif imports_format == 3:
                o = hdr + imports_off + i * 16
            else:
                break
            if o + 4 > len(d):
                break
            v = u32(d, o, e)
            name_off = (v >> 9) if imports_format in (1, 2) else ((u64(d, o, e) >> 32) & 0xFFFFFFFF)
            p = sym_base + name_off
            if p >= len(d):
                names.append("")
                continue
            end = d.find(b"\0", p)
            names.append(d[p:end].decode("utf-8", "replace") if end > 0 else "")
        self.imports = names

        # starts_in_image
        starts = hdr + starts_off
        if starts + 4 > len(d):
            return
        seg_count = u32(d, starts, e)
        segs = [s for s in self.segments]
        for i in range(min(seg_count, len(segs))):
            p = starts + 4 + i * 4
            if p + 4 > len(d):
                break
            seg_info = u32(d, p, e)
            if not seg_info:
                continue
            s = starts + seg_info
            if s + 22 > len(d):
                continue
            page_size = u16(d, s + 4, e) or 0x4000
            pfmt = u16(d, s + 6, e)
            segment_offset = u64(d, s + 8, e)
            page_count = u16(d, s + 20, e)
            for pi in range(page_count):
                pp = s + 22 + pi * 2
                if pp + 2 > len(d):
                    break
                start = u16(d, pp, e)
                if start == 0xFFFF:
                    continue
                if start & 0x8000:      # MULTI — bỏ qua (không gặp trong binary này)
                    continue
                o = segment_offset + pi * page_size + start
                while o + 8 <= len(d):
                    raw = u64(d, o, e)
                    nxt = (raw >> 51) & 0x7FF
                    is_bind = raw >> 63
                    if is_bind:
                        self.bind_map[o] = raw & 0xFFFFFF
                    else:
                        if pfmt in REBASE_FORMATS:
                            tgt = raw & 0x7FFFFFFFFFF
                        elif pfmt in ARM64E_FORMATS:
                            tgt = raw & 0x7FFFFFFFFFF
                        else:
                            tgt = raw & 0xFFFFFFFFF
                        self.chain_map[o] = tgt
                    if nxt == 0:
                        break
                    o += nxt * 4

    # ── tiện ích ────────────────────────────────────────────────────────
    def fileoff(self, va: int) -> Optional[int]:
        for s in self.segments:
            if s.filesize and s.vmaddr <= va < s.vmaddr + s.vmsize:
                o = s.fileoff + (va - s.vmaddr)
                if 0 <= o < len(self.data):
                    return o
        return None

    def ptr(self, va: int) -> int:
        """Đọc con trỏ đã giải mã (chained fixup) tại VA."""
        o = self.fileoff(va)
        if o is None:
            raise IndexError(f"VA {va:#x} ngoài file")
        if o in self.chain_map:
            return self.image_base + self.chain_map[o]
        return u64(self.data, o, self.e)

    @property
    def image_base(self) -> int:
        for s in self.segments:
            if s.name == "__TEXT":
                return s.vmaddr
        return 0

    def section(self, name: str) -> Optional[Section]:
        for s in self.sections:
            if s.sectname == name:
                return s
        return None

    def segments_named(self, name: str) -> List[Segment]:
        return [s for s in self.segments if s.name == name]


# ── phân tích ───────────────────────────────────────────────────────────
def find_stub_for_got(m: "MachO", got_va: int) -> Optional[int]:
    """Tìm entry __stubs trỏ tới GOT entry cho trước."""
    stubs = m.section("__stubs")
    if not stubs:
        return None
    e = m.e
    for i in range(stubs.size // 12):
        va = stubs.addr + i * 12
        o = m.fileoff(va)
        if o is None or o + 12 > len(m.data):
            continue
        ins0, ins1 = u32(m.data, o, e), u32(m.data, o + 4, e)
        if (ins0 & 0x9F000000) != 0x90000000:
            continue
        immlo = (ins0 >> 29) & 0x3
        immhi = (ins0 >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= 1 << 21
        page = (va & ~0xFFF) + (imm << 12)
        if (ins1 & 0xFFC00000) != 0xF9400000:
            continue
        imm12 = ((ins1 >> 10) & 0xFFF) * 8
        if page + imm12 == got_va:
            return va
    return None


def find_callers(m: "MachO", target: int) -> List[int]:
    """Tìm mọi lệnh `bl target` trong __text."""
    text = m.section("__text")
    if not text:
        return []
    e = m.e
    out: List[int] = []
    base = m.fileoff(text.addr)
    if base is None:
        return []
    n = text.size // 4
    for i in range(n):
        o = base + i * 4
        if o + 4 > len(m.data):
            break
        ins = u32(m.data, o, e)
        if (ins & 0xFC000000) != 0x94000000:
            continue
        imm = ins & 0x3FFFFFF
        if imm & (1 << 25):
            imm -= 1 << 26
        pc = text.addr + i * 4
        if pc + imm * 4 == target:
            out.append(pc)
    return out


def scan_strings(data: bytes, minlen: int = 6, limit: int = 400_000) -> List[Tuple[int, str]]:
    out: List[Tuple[int, str]] = []
    i = 0
    n = len(data)
    while i < n and len(out) < limit:
        c = data[i]
        if 32 <= c < 127 or c >= 0xC0:
            j = i
            while j < n and (32 <= data[j] < 127):
                j += 1
            if j - i >= minlen:
                out.append((i, data[i:j].decode("ascii", "replace")))
            i = max(j, i + 1)
        else:
            i += 1
    return out


# ── vá ──────────────────────────────────────────────────────────────────
def patch_stub_to_true(data: bytearray, m: "MachO", stub_va: int) -> Dict[str, Any]:
    """Ghi đè stub: mov w0,#1 ; ret ; nop"""
    o = m.fileoff(stub_va)
    if o is None:
        return {"ok": False, "reason": "không tìm ra file offset của stub"}
    before = bytes(data[o:o + 12])
    new = struct.pack(m.e + "III", OP_MOV_W0_1, OP_RET, OP_NOP)
    data[o:o + 12] = new
    return {
        "ok": True,
        "stub_va": stub_va,
        "file_offset": o,
        "before_hex": before.hex(),
        "after_hex": bytes(data[o:o + 12]).hex(),
        "before_asm": "adrp x16, ... ; ldr x16,[x16,...] ; br x16",
        "after_asm": "mov w0, #1 ; ret ; nop",
    }


def verify_patch(path: Path, stub_va: int, expect_hex: str) -> Dict[str, Any]:
    """Đọc LẠI file từ đĩa, parse lại, xác nhận byte."""
    raw = path.read_bytes()
    m = MachO(raw)
    res: Dict[str, Any] = {"ok": False, "checks": []}
    if not m.ok:
        res["checks"].append(f"FAIL: parse lại lỗi — {m.error}")
        return res
    res["checks"].append("OK: parse lại Mach-O thành công")
    o = m.fileoff(stub_va)
    if o is None:
        res["checks"].append("FAIL: không map được stub VA")
        return res
    got = raw[o:o + 12].hex()
    if got == expect_hex:
        res["checks"].append(f"OK: byte tại {stub_va:#x} = {got}")
        res["ok"] = True
    else:
        res["checks"].append(f"FAIL: byte lệch — mong {expect_hex}, thực {got}")
    # kiểm tra toàn vẹn cấu trúc
    bad = []
    for s in m.sections:
        if s.offset and s.size and s.offset + s.size > len(raw):
            bad.append(f"{s.segname},{s.sectname}")
    res["checks"].append("OK: mọi section nằm trong file" if not bad else "FAIL: section vượt biên " + str(bad))
    if bad:
        res["ok"] = False
    return res


# ── đóng gói ────────────────────────────────────────────────────────────
def unzip_ipa(ipa: Path, dest: Path) -> Path:
    with zipfile.ZipFile(ipa) as z:
        z.extractall(dest)
    for p in dest.iterdir():
        if p.name == "Payload":
            return p
    raise RuntimeError("IPA không có thư mục Payload")


def zip_ipa(payload: Path, out: Path) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for root, dirs, files in os.walk(payload):
            for f in files:
                full = Path(root) / f
                z.write(full, full.relative_to(payload.parent))


def pick_app(payload: Path) -> Path:
    apps = [p for p in payload.iterdir() if p.suffix == ".app"]
    if not apps:
        raise RuntimeError("không có .app trong Payload")
    return apps[0]


# ── main ────────────────────────────────────────────────────────────────
def run(ipa: Path, out_ipa: Path, work: Path) -> Dict[str, Any]:
    work.mkdir(parents=True, exist_ok=True)
    report: Dict[str, Any] = {"input": str(ipa), "steps": []}

    def step(name: str, ok: bool, detail: str = "", **kw) -> None:
        report["steps"].append({"step": name, "ok": ok, "detail": detail, **kw})

    # 1. giải nén
    payload = unzip_ipa(ipa, work / "extract")
    app = pick_app(payload)
    exe_name = app.name[: -len(".app")]
    binpath = app / exe_name
    if not binpath.exists():
        exes = [p for p in app.iterdir() if p.is_file() and p.stat().st_mode & 0o111]
        if not exes:
            raise RuntimeError("không tìm ra binary chính")
        binpath = exes[0]
    step("Giải nén IPA", True, f"{app.name} / binary {binpath.name} ({binpath.stat().st_size} bytes)")

    raw = binpath.read_bytes()
    m = MachO(raw)
    if not m.ok:
        step("Parse Mach-O", False, m.error)
        return report
    step("Parse Mach-O", True, f"{len(m.segments)} segment · {len(m.sections)} section · {len(m.imports)} import")

    # 2. FairPlay
    cryptid = (m.encryption or {}).get("cryptid", 0)
    step("Kiểm tra FairPlay", True,
         f"cryptid={cryptid}" + (" → ĐÃ GIẢI MÃ, vá tĩnh được" if not cryptid
                                 else " → CÒN MÃ HOÁ, KHÔNG vá tĩnh được (phải dump từ máy JB)"))
    if cryptid:
        report["verdict"] = "FAIRPLAY_ENCRYPTED"
        return report

    # 3. tìm import SecKeyVerifySignature
    if "_SecKeyVerifySignature" not in m.imports:
        step("Tìm SecKeyVerifySignature", False, "binary không import hàm này")
        report["verdict"] = "NO_IMPORT"
        return report
    ordinal = m.imports.index("_SecKeyVerifySignature")
    step("Tìm SecKeyVerifySignature", True, f"import #{ordinal}")

    got_va = None
    for off, ordn in m.bind_map.items():
        if ordn == ordinal:
            for s in m.sections:
                if s.sectname == "__got" and s.offset <= off < s.offset + s.size:
                    got_va = s.addr + (off - s.offset)
                    break
        if got_va:
            break
    if not got_va:
        step("Tìm GOT entry", False, "không thấy bind trong __got")
        report["verdict"] = "NO_GOT"
        return report
    step("Tìm GOT entry", True, f"__got @ {got_va:#x}")

    stub_va = find_stub_for_got(m, got_va)
    if not stub_va:
        step("Tìm stub", False, "không thấy __stubs trỏ tới GOT")
        report["verdict"] = "NO_STUB"
        return report
    step("Tìm stub", True, f"__stubs @ {stub_va:#x}")

    callers = find_callers(m, stub_va)
    step("Tìm call site", bool(callers), f"{len(callers)} chỗ gọi: " + ", ".join(hex(c) for c in callers))

    # 4. vá
    buf = bytearray(raw)
    pres = patch_stub_to_true(buf, m, stub_va)
    if not pres.get("ok"):
        step("Vá stub", False, pres.get("reason", ""))
        report["verdict"] = "PATCH_FAIL"
        return report
    step("Vá stub", True,
         f"{pres['before_asm']} → {pres['after_asm']}",
         file_offset=pres["file_offset"],
         before=pres["before_hex"], after=pres["after_hex"])
    binpath.write_bytes(bytes(buf))

    # 5. verify đọc lại
    ver = verify_patch(binpath, stub_va, pres["after_hex"])
    for c in ver["checks"]:
        step("Verify", c.startswith("OK"), c)
    report["verify_ok"] = ver["ok"]
    if not ver["ok"]:
        report["verdict"] = "VERIFY_FAIL"
        return report

    # 6. đóng gói
    zip_ipa(payload, out_ipa)
    step("Đóng gói IPA", out_ipa.exists(), f"{out_ipa.name} ({out_ipa.stat().st_size} bytes)")

    report["verdict"] = "PATCHED"
    report["patched_binary"] = str(binpath)
    report["stub_va"] = stub_va
    report["got_va"] = got_va
    report["callers"] = callers
    return report


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("ipa")
    ap.add_argument("--out", default="")
    ap.add_argument("--work", default="")
    ap.add_argument("--json", default="")
    a = ap.parse_args(argv)
    ipa = Path(a.ipa).expanduser().resolve()
    out = Path(a.out).expanduser() if a.out else ipa.with_name(ipa.stem + "_PATCHED.ipa")
    work = Path(a.work).expanduser() if a.work else Path("/tmp/realpatch")
    if work.exists():
        shutil.rmtree(work, ignore_errors=True)
    res = run(ipa, out, work)
    print(json.dumps(res, ensure_ascii=False, indent=2))
    if a.json:
        Path(a.json).write_text(json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8")
    return 0 if res.get("verify_ok") else 1


if __name__ == "__main__":
    sys.exit(main())
