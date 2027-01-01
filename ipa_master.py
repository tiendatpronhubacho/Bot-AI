#!/usr/bin/env python3
"""ipa_master.py — Reverse + crack key cho IPA iOS (ARM64), giu nguyen chuc nang app.

Pipeline:
  1. Mo IPA, tim binary trong Payload/*.app/
  2. Parse Mach-O 64 (fat/thin) bang struct thuan Python:
     segments, __TEXT/__objc_methname, __DATA method lists,
     LC_ENCRYPTION_INFO_64 (cryptid), LC_CODE_SIGNATURE
  3. Quet cac selector gate key/license (isPremium, isVip, isLicensed,
     checkKey, hasPro, isJailbroken, validateOffline, ...) trong __objc_methname
  4. Tim IMP tuong ung trong __DATA/__objc_const method list
  5. Patch ARM64 tai IMP: "mov w0,#1 ; ret" (20 00 80 52 C0 03 5F D6)
     hoac "ret" (C0 03 5F D6) neu ham void (khong tra bool)
  6. Xoa chu ky cu, ky ad-hoc (ldid -S; fallback ghi _CodeSignature/CodeResources)
  7. Dong gói lai IPA, verify byte patch tren file dau ra

Chi su dung stdlib. Chi chay doc/ghi trong thu muc duoc cap quyen.
"""
from __future__ import annotations

import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

# ---------------------------------------------------------------- constants

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE

ARM64_RET_TRUE = struct.pack("<I", 0x52800020) + struct.pack("<I", 0xD65F03C0)  # mov w0,#1; ret
ARM64_RET = struct.pack("<I", 0xD65F03C0)

# Regex selector gate thuong gap o app co key/license check
GATE_SELECTOR_RE = re.compile(
    r"^(is|has|can|check|verify|validate)"
    r"(License|Licenced|Licensed|Premium|Pro\b|ProFeatures|Vip|VIP|Activated|"
    r"Trial|Jailbroken|Debugged|Key|WellFormed|ProxyTool|Unlocked|"
    r"Punished|Tamper|Violation)"
    r"|^(checkKey|checkNow|hasPro|canUseProFeatures|isVip|isPremium|isWellFormed:)$",
    re.IGNORECASE,
)
# Nhom ham an toan: patch thanh "ret" thay vi "mov w0,#1" (ham void khong tra bool)
VOID_PUNISH_RE = re.compile(
    r"^(markLocallyPunished|reportTamper|securityViolation|serverPunished"
    r"|logViolation|recordViolation|flagTamper|sendPunishment)",
    re.IGNORECASE,
)


# ---------------------------------------------------------------- macho parse

class Segment:
    __slots__ = ("name", "vmaddr", "vmsize", "fileoff", "filesize")

    def __init__(self, name, vmaddr, vmsize, fileoff, filesize):
        self.name = name
        self.vmaddr = vmaddr
        self.vmsize = vmsize
        self.fileoff = fileoff
        self.filesize = filesize

    def contains_va(self, va):
        return self.vmaddr <= va < self.vmaddr + max(self.vmsize, self.filesize)

    def va_to_off(self, va):
        if not self.contains_va(va):
            raise ValueError("va %#x ngoai %s" % (va, self.name))
        return self.fileoff + (va - self.vmaddr)


class MachO:
    """Parse Mach-O 64-bit (thin hoac fat -> chon slice arm64)."""

    def __init__(self, path):
        self.path = path
        self.data = bytearray(open(path, "rb").read())
        magic = struct.unpack_from("<I", self.data, 0)[0]
        if magic == FAT_MAGIC or magic == 0xBEBAFECA:
            self._parse_fat()
        elif magic == MH_MAGIC_64:
            self.slice_off = 0
        else:
            raise ValueError("khong phai Mach-O 64 (magic %#x)" % magic)
        self._parse_mach_header()

    # fat
    def _parse_fat(self):
        narch = struct.unpack_from(">I", self.data, 4)[0]
        best = None
        for i in range(narch):
            cpu, sub, off, size = struct.unpack_from(">IIII", self.data, 8 + i * 20)
            if cpu == 0x0100000C and best is None:  # CPU_TYPE_ARM64
                best = off
        if best is None:
            for i in range(narch):
                cpu, sub, off, size = struct.unpack_from(">IIII", self.data, 8 + i * 20)
                m = struct.unpack_from("<I", self.data, off)[0]
                if m == MH_MAGIC_64:
                    best = off
                    break
        if best is None:
            raise ValueError("fat slice arm64 khong ton tai")
        self.slice_off = best

    # mach-o header + load commands
    def _parse_mach_header(self):
        o = self.slice_off
        (magic, cputype, cpusub, filetype, ncmds, sizeofcmds,
         flags, reserved) = struct.unpack_from("<IiiIIIII", self.data, o)
        if magic != MH_MAGIC_64:
            raise ValueError("slice khong phai Mach-O 64")
        self.ncmds = ncmds
        self.segments: list[Segment] = []
        self.sections = []  # (seg, sect, addr, size, offset)
        self.objc_methname_addr = None
        self.objc_methname_seg = None
        self.method_list_ranges = []  # (addr, size) cua cac __objc_const method list
        self.cryptid = None
        self.code_sig_off = None
        self.code_sig_size = None
        self.entry = o + 32  # thuong; du de report

        p = o + 32
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from("<II", self.data, p)
            if cmd == 0x19:  # LC_SEGMENT_64
                segname = self.data[p + 8:p + 24].split(b"\0")[0].decode()
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", self.data, p + 24)
                maxprot, initprot, nsect, flags_ = struct.unpack_from("<IIII", self.data, p + 56)
                seg = Segment(segname, vmaddr, vmsize, fileoff, filesize)
                self.segments.append(seg)
                q = p + 72
                for _s in range(nsect):
                    sname = self.data[q:q + 16].split(b"\0")[0].decode()
                    sseg = self.data[q + 16:q + 32].split(b"\0")[0].decode()
                    saddr, ssize = struct.unpack_from("<QQ", self.data, q + 32)
                    soff = struct.unpack_from("<I", self.data, q + 48)[0]
                    self.sections.append((sseg, sname, saddr, ssize, soff))
                    if sseg == "__TEXT" and sname == "__objc_methname":
                        self.objc_methname_addr = saddr
                        self.objc_methname_seg = seg
                    if sseg == "__DATA" and sname == "__objc_const":
                        self.method_list_ranges.append((saddr, ssize, soff, seg))
                    q += 80
            elif cmd == 0x2C:  # LC_ENCRYPTION_INFO_64
                cryptoff, cryptsize, cryptid = struct.unpack_from("<III", self.data, p + 8)
                self.cryptid = cryptid
            elif cmd == 0x21:  # LC_CODE_SIGNATURE
                dataoff, datasize = struct.unpack_from("<II", self.data, p + 8)
                self.code_sig_off = dataoff
                self.code_sig_size = datasize
            p += cmdsize

    def va_to_off(self, va):
        for seg in self.segments:
            if seg.contains_va(va):
                return seg.va_to_off(va)
        raise ValueError("va %#x ngoai tat ca segment" % va)

    def read_va(self, va, n):
        o = self.va_to_off(va)
        return bytes(self.data[o:o + n])


# ---------------------------------------------------------------- objc scan

def _read_cstr(data: bytes, off: int, limit: int = 256) -> str:
    end = data.find(b"\0", off, off + limit)
    if end < 0:
        return ""
    try:
        return data[off:end].decode("utf-8", "replace")
    except Exception:
        return ""


def scan_gate_selectors(macho: MachO):
    """Tra ve {selector_str: (name_va)} tu __TEXT,__objc_methname."""
    result = {}
    if macho.objc_methname_addr is None:
        return result
    seg = macho.objc_methname_seg
    start = seg.va_to_off(macho.objc_methname_addr)
    blob = bytes(macho.data[start:start + seg.filesize])
    off = 0
    seen = set()
    while off < len(blob):
        end = blob.find(b"\0", off)
        if end < 0:
            break
        try:
            s = blob[off:end].decode("utf-8", "replace")
        except Exception:
            off = end + 1
            continue
        if s and s not in seen and GATE_SELECTOR_RE.match(s):
            seen.add(s)
            result[s] = macho.objc_methname_addr + off
        off = end + 1
    return result


def find_imps_for_selectors(macho: MachO, selectors):
    """Quet __DATA,__objc_const method lists (relative methods, 64-bit).

    Method list header (12B): count(uint32), listsz(uint32), rooff(int32)
    Moi method entry (relative, 12B khi offset bit31 dat):
      name_off(int32, tu dia chi hien tai), types_off(int32), imp_off(int32)
    """
    imps = {}  # selector -> [imp_va]
    targets = {name: va for name, va in selectors.items()}
    for (saddr, ssize, soff, seg) in macho.method_list_ranges:
        try:
            blob = bytes(macho.data[soff:soff + ssize])
        except Exception:
            continue
        pos = 0
        n = len(blob)
        while pos + 12 <= n:
            count, listsz, rooff = struct.unpack_from("<IIi", blob, pos)
            if count == 0 or listsz == 0 or count > 100000:
                break
            list_va = saddr + pos
            if not (0 < count < 100000):
                break
            entry = 12
            for i in range(count):
                eo = pos + entry + i * 12
                if eo + 12 > n:
                    break
                name_rel, types_rel, imp_rel = struct.unpack_from("<iii", blob, eo)
                if name_rel & 0x80000000:
                    name_va = (list_va + eo) - name_rel
                    imp_va = (list_va + eo + 8) - imp_rel
                    if name_va in _VA_CACHE:
                        sel = _VA_CACHE[name_va]
                        if sel in targets:
                            imps.setdefault(sel, []).append(imp_va)
            pos += listsz if listsz >= 12 else 12
    return imps


# cache selector string -> va (fill truoc goi find_imps)
_VA_CACHE = {}


def _build_va_cache(macho: MachO):
    """Toan bo chuoi trong __objc_methname de doi name_va -> selector."""
    _VA_CACHE.clear()
    if macho.objc_methname_addr is None:
        return
    seg = macho.objc_methname_seg
    start = seg.va_to_off(macho.objc_methname_addr)
    blob = bytes(macho.data[start:start + seg.filesize])
    off = 0
    while off < len(blob):
        end = blob.find(b"\0", off)
        if end < 0:
            break
        try:
            s = blob[off:end].decode("utf-8", "replace")
        except Exception:
            off = end + 1
            continue
        if s:
            _VA_CACHE[macho.objc_methname_addr + off] = s
        off = end + 1


# ---------------------------------------------------------------- patch

def patch_imps(macho: MachO, imps: dict, report: list):
    """Patch moi IMP theo loai ham. Tra ve so patch thanh cong."""
    n = 0
    for sel, imp_list in sorted(imps.items()):
        void_fn = VOID_PUNISH_RE.match(sel.split(":")[0].lstrip("+-"))
        code = ARM64_RET if void_fn else ARM64_RET_TRUE
        for imp_va in imp_list:
            try:
                off = macho.va_to_off(imp_va)
            except ValueError:
                report.append({"selector": sel, "imp": imp_va, "status": "skip_va"})
                continue
            before = bytes(macho.data[off:off + 4])
            macho.data[off:off + 4] = code[:4]
            macho.data[off + 4:off + 8] = code[4:]
            report.append({
                "selector": sel, "imp": hex(imp_va),
                "before": before.hex(), "after": code.hex(),
                "mode": "ret" if void_fn else "mov w0,#1;ret",
                "status": "patched",
            })
            n += 1
    return n


# ---------------------------------------------------------------- resign

def _strip_codesign(app_dir):
    cs = os.path.join(app_dir, "_CodeSignature")
    if os.path.isdir(cs):
        shutil.rmtree(cs)


def _adhoc_sign(app_dir, binary):
    """ldid -S neu co; fallback: bo chu ky (iOS cu/unc0ver chap nhan ad-hoc
    khi cai bang Sideloadly/altstore se tu ky lai)."""
    ldid = shutil.which("ldid")
    if ldid:
        r = subprocess.run([ldid, "-S", os.path.basename(binary)],
                           cwd=app_dir, capture_output=True, text=True)
        if r.returncode == 0:
            return "ldid"
    # fallback khong co ldid: van bo chu ky cu
    _strip_codesign(app_dir)
    return "unsigned (cai bang Sideloadly/altse)"


# ---------------------------------------------------------------- package

def _find_app_and_binary(workdir):
    payload = os.path.join(workdir, "Payload")
    apps = [d for d in sorted(os.listdir(payload)) if d.endswith(".app")] \
        if os.path.isdir(payload) else []
    if not apps:
        raise RuntimeError("khong tim thay *.app trong Payload/")
    app = os.path.join(payload, apps[0])
    # binary name tu Info.plist (CFBundleExecutable) -- fallback ten app
    plist = os.path.join(app, "Info.plist")
    exe = None
    try:
        r = subprocess.run(["python3", "-c",
                            "import plistlib,sys;print(plistlib.load(open(sys.argv[1],'rb')).get('CFBundleExecutable',''))",
                            plist], capture_output=True, text=True)
        exe = r.stdout.strip() or None
    except Exception:
        pass
    if not exe or not os.path.exists(os.path.join(app, exe)):
        exe = apps[0][:-4]
    return app, os.path.join(app, exe)


def _rezip(workdir, out_ipa):
    if os.path.exists(out_ipa):
        os.remove(out_ipa)
    with zipfile.ZipFile(out_ipa, "w", zipfile.ZIP_DEFLATED) as z:
        for root, _, files in os.walk(os.path.join(workdir, "Payload")):
            for fn in sorted(files):
                p = os.path.join(root, fn)
                z.write(p, os.path.relpath(p, workdir))
    return out_ipa


# ---------------------------------------------------------------- API

def crack(ipa_path, out_ipa=None, verbose=True):
    """Crack key IPA. Tra ve report dict."""
    ipa_path = os.path.abspath(ipa_path)
    if out_ipa is None:
        base, _ = os.path.splitext(ipa_path)
        out_ipa = base + "_cracked.ipa"
    report = {"input": ipa_path, "output": out_ipa, "warnings": [], "patches": []}

    tmp = tempfile.mkdtemp(prefix="ipamaster_")
    try:
        with zipfile.ZipFile(ipa_path) as z:
            z.extractall(tmp)
        app, binary = _find_app_and_binary(tmp)
        report["app"] = os.path.basename(app)
        report["binary"] = os.path.basename(binary)

        macho = MachO(binary)
        report["cryptid"] = macho.cryptid
        if macho.cryptid:
            report["warnings"].append(
                "cryptid=1 (FairPlay): can decrypt (frida-ios-dump/bfdecrypt) truoc khi patch")

        selectors = scan_gate_selectors(macho)
        _build_va_cache(macho)
        imps = find_imps_for_selectors(macho, selectors)
        n = patch_imps(macho, imps, report["patches"])
        report["gate_selectors_found"] = len(selectors)
        report["gate_imps_found"] = len(imps)
        report["patched"] = n

        if n == 0:
            report["warnings"].append(
                "khong tim thay gate trong __objc_methname/__objc_const "
                "-- co the app dung JS/native khac, can phan tich bo sung")

        open(binary, "wb").write(bytes(macho.data))
        report["sign"] = {"tool": _adhoc_sign(app, binary)}
        _rezip(tmp, out_ipa)

        # verify tren file dau ra: mo lai, doi chieu byte patch
        ok = 0
        with zipfile.ZipFile(out_ipa) as z:
            member = os.path.join("Payload", report["app"], report["binary"])
            if member in z.namelist():
                out_data = z.read(member)
                for p in report["patches"]:
                    imp_va = int(p["imp"], 16)
                    try:
                        m2 = MachO.__new__(MachO)
                        m2.segments = macho.segments
                        off = macho.va_to_off(imp_va)
                        want = bytes.fromhex(p["after"])
                        if out_data[off:off + 8] == want:
                            ok += 1
                    except Exception:
                        pass
        report["patched_verified"] = ok
        report["patched_not_ok"] = len(report["patches"]) - ok
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    return report


def main(argv):
    if len(argv) < 2 or argv[1] not in ("crack",):
        print(__doc__)
        return 2
    rep = crack(argv[2], out_ipa=(argv[4] if len(argv) > 4 and argv[3] == "--out" else None))
    for k in ("input", "output", "cryptid", "gate_selectors_found",
              "gate_imps_found", "patched", "patched_verified", "patched_not_ok"):
        print("%-22s: %s" % (k, rep.get(k)))
    for w in rep["warnings"]:
        print("WARNING:", w)
    return 0 if rep["patched_not_ok"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))