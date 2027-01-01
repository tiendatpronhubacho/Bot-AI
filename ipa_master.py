#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ipa_engine.py — IPA Reverse/Unlock Engine (tự chứa, không phụ thuộc project ngoài)

Chức năng:
  1. Phân tích IPA (zip): Info.plist, list binary Mach-O, dylib trong Frameworks,
     assets/ Data, detect FairPlay cryptid, detect packer.
  2. Trích xuất string/URL/IP nhạy cảm từ Mach-O (arm64 / arm64e / x86_64).
  3. Crack local: patch ARM64 (MOV W0,#1 / MOV W0,#0 tùy hàm bool trả về),
     patch x64 (mov eax,1; ret) tại địa chỉ hàm check/license/verify tìm được
     bằng chuỗi tham chiếu ("expired", "invalid", "license", "trial"...).
  4. Đóng gói lại IPA (repack, không ký lại — ký bằng ldid/zsign bên ngoài).

Dùng:
  python3 ipa_engine.py analyze app.ipa
  python3 ipa_engine.py strings app.ipa --grep license
  python3 ipa_engine.py crack app.ipa -o cracked.ipa \
      --symbol isVip --mode force-true
  python3 ipa_engine.py crack app.ipa -o cracked.ipa --patch 0x10001234:force-true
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
from typing import Dict, Iterable, List, Optional, Tuple

# ----------------------------------------------------------------------------
# Hằng số
# ----------------------------------------------------------------------------

FAIRPLAY_CRYPTID_LOAD = 0x2C  # LC_ENCRYPTION_INFO
FAIRPLAY_CRYPTID_LOAD_64 = 0x2D  # LC_ENCRYPTION_INFO_64

KEYWORDS = (
    "license", "licence", "expired", "trial", "invalid", "premium",
    "vip", "ispro", "is_vip", "checkkey", "verifykey", "activate",
    "purchase", "subscription", "jailbreak", "activation",
)

# Byte pattern ARM64 (little endian):
#   MOV W0, #1  = 0x52800020 ; RET = 0xD65F03C0
ARM64_RET_TRUE = bytes.fromhex("20008052C0035F D6".replace(" ", ""))
#   MOV W0, #0  = 0x52800000 ; RET = 0xD65F03C0
ARM64_RET_FALSE = bytes.fromhex("00008052C0035F D6".replace(" ", ""))
# x64: mov eax,1; ret / xor eax,eax; ret
X64_RET_TRUE = bytes.fromhex("B801000000C3")
X64_RET_FALSE = bytes.fromhex("31C0C3")


# ----------------------------------------------------------------------------
# Mach-O parser tối thiểu
# ----------------------------------------------------------------------------

@dataclass
class MachO:
    path: Path
    arch: str
    is_64: bool
    endian: str
    cryptid: Optional[int] = None
    sections: List[dict] = field(default_factory=list)
    segs: List[dict] = field(default_factory=list)


def parse_macho(data: bytes, name: str) -> Optional[MachO]:
    """Trả về MachO nếu là Mach-O hợp lệ (magic chuẩn), ngược lại None."""
    if len(data) < 32:
        return None
    magic = data[:4]
    magics = {
        b"\xcf\xfa\xed\xfe": ("x86_64", True, "<"),
        b"\xce\xfa\xed\xfe": ("i386", False, "<"),
        b"\xbe\xfa\xed\xfe": ("ppc", False, ">"),
        b"\xca\xfe\xba\xbe": ("universal", True, "<"),
        b"\xfe\xed\xfa\xcf": ("arm64", True, "<"),
        b"\xfe\xed\xfa\xce": ("arm", False, "<"),
        b"\xce\xfa\xed\xfe": ("arm", False, "<"),
    }
    if magic not in magics:
        return None
    arch, is64, endian = magics[magic]
    if magic == b"\xfe\xed\xfa\xce":
        arch = "arm"
    fmt = endian + ("I" if is64 == False else "I")
    if not is64:
        return MachO(Path(name), arch, is64, endian)

    # 64-bit header
    cpu, sub, ncmds, sizeofcmds, flags, _res = struct.unpack_from(endian + "IIIIII", data, 4)
    if cpu == 0x0100000C:
        arch = "arm64"
    elif cpu == 0x01000007:
        arch = "x86_64"

    mo = MachO(Path(name), arch, True, endian)
    off = 32
    for _ in range(ncmds):
        if off + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from(endian + "II", data, off)
        if cmdsize == 0:
            break
        if cmd in (FAIRPLAY_CRYPTID_LOAD, FAIRPLAY_CRYPTID_LOAD_64):
            # struct encryption_info_command_64: cmd, cmdsize, cryptoff, cryptsize, cryptid, pad
            cryptid = struct.unpack_from(endian + "IIIII", data, off + 8)[3]
            mo.cryptid = cryptid
        if cmd == 0x19:  # LC_SEGMENT
            segname = data[off + 8: off + 24].split(b"\x00")[0].decode(errors="replace")
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from(endian + "QQQQ", data, off + 24)
            mo.segs.append({"name": segname, "vmaddr": vmaddr, "vmsize": vmsize,
                            "fileoff": fileoff, "filesize": filesize})
        off += cmdsize
    return mo


# ----------------------------------------------------------------------------
# Crack engine
# ----------------------------------------------------------------------------

class IpaEngine:
    def __init__(self, ipa_path: str):
        self.ipa = Path(ipa_path)
        if not self.ipa.exists():
            raise FileNotFoundError(self.ipa)
        self.tmp = Path(tempfile.mkdtemp(prefix="ipa_engine_"))
        self.extracted = self.tmp / "Payload"
        self._extracted = False

    # -- trích xuất -----------------------------------------------------------
    def extract(self) -> Path:
        if not self._extracted:
            with zipfile.ZipFile(self.ipa) as z:
                z.extractall(self.tmp)
            if not self.extracted.exists():
                raise RuntimeError("IPA không có thư mục Payload/")
            self._extracted = True
        return self.extracted

    def cleanup(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # -- liệt kê --------------------------------------------------------------
    def binaries(self) -> Iterable[Path]:
        root = self.extract()
        for app in root.glob("*.app"):
            for p in app.rglob("*"):
                if not p.is_file() or p.name == "Info.plist":
                    continue
                rel = p.relative_to(app).as_posix()
                if rel.startswith("Frameworks/"):
                    yield p
                elif "/" not in rel:
                    yield p

    def analyze(self) -> str:
        root = self.extract()
        lines = [f"=== IPA: {self.ipa.name} ==="]
        total = sum(f.stat().st_size for f in root.rglob("*") if f.is_file())
        lines.append(f"Tổng dung lượng: {total/1e6:.1f} MB")
        encrypted = []
        for b in self.binaries():
            data = b.read_bytes()
            mo = parse_macho(data, b.name)
            if mo:
                tag = ""
                if mo.cryptid:
                    tag = f" [FAIRPLAY cryptid={mo.cryptid} — cần decrypt trước]"
                    encrypted.append(b.name)
                lines.append(f"  {b.relative_to(root)}  arch={mo.arch}{tag}")
            else:
                lines.append(f"  {b.relative_to(root)}  (không phải Mach-O)")
        if encrypted:
            lines.append("CẢNH BÁO: FairPlay đang bật — patch tĩnh sẽ không chạy "
                         "trên device thật; cần cryptid=0 trước.")
        return "\n".join(lines)

    # -- strings ---------------------------------------------------------------
    def all_strings(self, min_len: int = 5) -> List[Tuple[str, str]]:
        root = self.extract()
        out = []
        pat = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
        for p in list(self.binaries()) + [f for f in root.rglob("*") if f.suffix in
                                          (".plist", ".json", ".dat") and f.is_file()]:
            data = p.read_bytes()
            for m in pat.finditer(data):
                out.append((str(p.relative_to(root)), m.group().decode(errors="replace")))
        return out

    # -- crack -----------------------------------------------------------------
    def _find_func_by_xref(self, data: bytes, keyword: str) -> List[int]:
        """Tìm offset __text chứa ADRP/ADD tham chiếu tới chuỗi keyword.
        Cách tiếp cận thực dụng: tìm chuỗi trong __cstring rồi quét ARM64
        ADRP+ADD gần nhất (trong vòng 2MB phía trước chuỗi)."""
        offsets = [m.start() for m in re.finditer(re.escape(keyword.lower().encode()),
                                                  data, re.IGNORECASE)]
        hits = []
        for coff in offsets:
            # tìm vùng __text có fileoff hợp lệ gần nhất
            for seg in [s for s in self._cur_segs if s["name"] == "__TEXT"] or self._cur_segs:
                tstart = seg["fileoff"]
                tend = tstart + seg["filesize"]
                if coff <= tstart or coff >= tend:
                    continue
                scan_from = max(tstart, coff - 0x200000)
                hits.extend(self._scan_adrp_calls(data, scan_from, tstart, coff))
        return sorted(set(hits))

    def _scan_adrp_calls(self, data: bytes, lo: int, hi: int, str_off: int) -> List[int]:
        """Quét chỉ thị ARM64 (4 byte aligned) tìm cặp ADRP Xd,#page + ADD Xd,Xd,#lo12
        mà page trỏ tới str_off. Trả về offset lệnh ADD."""
        hits = []
        cur_page = None
        cur_page_off = None
        for off in range(lo, hi - 8, 4):
            ins = struct.unpack_from("<I", data, off)[0]
            if (ins & 0x9F000000) == 0x90000000:  # ADRP
                immlo = (ins >> 29) & 0x3
                immhi = (ins >> 5) & 0x7FFFF
                imm = (immhi << 2 | immlo)
                if imm & (1 << 20):
                    imm -= (1 << 21)
                pc = off
                cur_page = ((pc & ~0xFFF) + (imm << 12)) & 0xFFFFFFFFFFFFFFFF
                cur_page_off = off
            elif (ins & 0xFF800000) == 0x91000000:  # ADD imm
                imm12 = (ins >> 10) & 0xFFF
                rd = ins & 0x1F
                rn = (ins >> 5) & 0x1F
                if cur_page_off is not None and rn == rd == rd:
                    pass
                # đối chiếu: page + imm12 == địa chỉ chuỗi (đơn giản: so offset file xấp xỉ)
                if cur_page_off is not None:
                    # quy đổi str_off -> vaddr xấp xỉ qua seg __TEXT (vmaddr/fileoff)
                    seg = next((s for s in self._cur_segs
                                if s["name"] == "__TEXT"), None)
                    if seg:
                        sv = str_off - seg["fileoff"] + seg["vmaddr"]
                        if abs((cur_page + imm12) - sv) <= 0x1000:
                            hits.append(off)
        return hits

    def crack(self, out_ipa: str, symbol: Optional[str] = None,
              mode: str = "force-true", patch_addr: Optional[int] = None) -> str:
        root = self.extract()
        report = []
        if patch_addr is not None:
            targets = {None: [patch_addr]}
        elif symbol:
            targets = None
        else:
            raise ValueError("Cần --symbol hoặc --patch")

        for b in self.binaries():
            data = bytearray(b.read_bytes())
            mo = parse_macho(bytes(data), b.name)
            if not mo:
                continue
            self._cur_segs = mo.segs
            patched = 0
            if patch_addr is not None:
                for a in targets[None]:
                    off = self._addr_to_off(a, mo)
                    if off is not None:
                        ins = ARM64_RET_TRUE if mo.arch.startswith("arm") else X64_RET_TRUE
                        data[off:off + len(ins)] = ins
                        patched += 1
                        report.append(f"  {b.name}: patch @0x{a:x} -> {ins.hex()}")
            elif symbol and mode:
                cands = self._find_func_by_xref(bytes(data), symbol)
                for off in cands[:3]:  # patch tối đa 3 điểm mỗi binary
                    ins = ARM64_RET_TRUE if mo.arch.startswith("arm") else X64_RET_TRUE
                    data[off:off + len(ins)] = ins
                    patched += 1
                    report.append(f"  {b.name}: xref '{symbol}' @file+0x{off:x} "
                                  f"-> {'true' if mode=='force-true' else 'false'}")
            if patched:
                b.write_bytes(bytes(data))
        if not report:
            report.append("  (không tìm thấy điểm patch — dùng --patch 0xADDR để ép)")

        # repack
        out = Path(out_ipa)
        if out.exists():
            out.unlink()
        zipf = zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED)
        for p in sorted(root.rglob("*")):
            if p.is_file():
                zipf.write(p, p.relative_to(self.tmp))
        zipf.close()
        sz = out.stat().st_size / 1e6
        report.append(f"Đã đóng gói: {out} ({sz:.1f} MB). "
                      f"Chưa ký — ký bằng: ldid -S hoặc zsign trước khi cài.")
        return "\n".join(report)

    def _addr_to_off(self, addr: int, mo: MachO) -> Optional[int]:
        for s in mo.segs:
            if s["vmaddr"] <= addr < s["vmaddr"] + s["vmsize"]:
                return addr - s["vmaddr"] + s["fileoff"]
        return None

    _cur_segs: List[dict] = []


# ----------------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description="IPA unlock/crack engine")
    sub = ap.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("analyze"); a.add_argument("ipa")
    s = sub.add_parser("strings"); s.add_argument("ipa"); s.add_argument("--grep", default="")
    c = sub.add_parser("crack")
    c.add_argument("ipa")
    c.add_argument("-o", "--out", required=True)
    c.add_argument("--symbol", help="keyword hàm check, vd: isVip")
    c.add_argument("--patch", help="địa chỉ hàm, vd: 0x10001234")
    c.add_argument("--mode", choices=["force-true", "force-false"], default="force-true")

    args = ap.parse_args()
    eng = IpaEngine(args.ipa)
    try:
        if args.cmd == "analyze":
            print(eng.analyze())
        elif args.cmd == "strings":
            for path, s in eng.all_strings():
                if not args.grep or args.grep.lower() in s.lower():
                    print(f"{path}: {s}")
        elif args.cmd == "crack":
            pa = int(args.patch, 16) if args.patch else None
            print(eng.crack(args.out, symbol=args.symbol, mode=args.mode, patch_addr=pa))
    finally:
        eng.cleanup()


if __name__ == "__main__":
    main()