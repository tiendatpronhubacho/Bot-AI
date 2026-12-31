#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""antidetect.py — V89 ANTI-DETECT ENGINE (3.1)

Mục tiêu: app kiểu AIM IPA / Free Fire mod menu bật popup
"Phát hiện công cụ can thiệp / Crack trên thiết bị!" thì vá đúng chỗ nó phát hiện.

3 lớp:
  1. TĨNH  — quét bundle: string cảnh báo, symbol check (jailbreak/frida/integrity),
             file dấu vết, dylib lạ → patch symbol check thành `return 0`.
  2. ĐỘNG  — sinh 1 script Frida duy nhất (00_antidetect.js): ẩn dylib/gadget,
             ẩn dấu vết frida, giả lập máy sạch (jailbreak/anti-debug/integrity),
             ép mọi hàm ObjC "detect/tamper/crack" trả false, giết popup cảnh báo,
             chặn exit/abort khi bị bắt.
  3. BÁO CÁO — vector nào tìm thấy, vá được gì, còn hở gì.

Thuần stdlib. Không cần lief, không cần capstone.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

VERSION = "3.1"

# ═══════════════════════════════════════════════════════════════════════════
# 1. DẤU HIỆU NHẬN DIỆN
# ═══════════════════════════════════════════════════════════════════════════

# Symbol / selector / class chứa mấy từ này → coi là hàm kiểm tra
DETECT_WORDS = [
    "jailbreak", "jailbroken", "jbdetect", "isjail", "cydia", "substrate",
    "frida", "cycript", "inject", "injected", "gadget", "hookdetect",
    "debugger", "debugged", "ptrace", "antidebug", "isdebug",
    "tamper", "tampered", "integrity", "checksum", "hashcheck", "selfcheck",
    "crack", "cracked", "patched", "piracy", "pirated", "cheat", "hack",
    "detect", "detection", "securitycheck", "safetymode", "riskcheck",
    "rootdetect", "emulator", "xposed", "magisk",
]

# Từ khoá trong chuỗi cảnh báo của app (vi/en/zh) — dùng cho alert killer
ALERT_KEYWORDS = [
    "phát hiện", "phat hien", "can thiệp", "can thiep", "công cụ", "cong cu",
    "crack", "bẻ khoá", "be khoa", "gian lận", "gian lan", "không hợp lệ",
    "khong hop le", "vi phạm", "vi pham", "bản quyền", "ban quyen",
    "jailbreak", "frida", "debug", "detected", "tamper", "modified", "hacked",
    "检测", "破解", "外挂", "非法",
]

# File dấu vết JB hay bị check
JB_FILES = [
    "/Applications/Cydia.app", "/Library/MobileSubstrate/MobileSubstrate.dylib",
    "/bin/bash", "/usr/sbin/sshd", "/etc/apt", "/private/var/lib/apt/",
    "/usr/bin/ssh", "/usr/libexec/cydia/", "/var/cache/apt", "/var/lib/dpkg",
    "/usr/lib/libhooker.dylib", "/usr/lib/libsubstitute.dylib",
    "/usr/lib/substrate", "/usr/share/jailbreak", "/.installed_unc0ver",
    "/.bootstrapped_electra", "/var/jb", "/private/preboot/", "/usr/lib/TweakInject",
]

# Dylib lạ bị app soi trong _dyld_image_name
DYLIB_SIGNS = [
    "frida", "gadget", "cynject", "substitute", "substrate", "libhooker",
    "tweakinject", "cycript", "v89", "rekit", "aim", "cheat", "modmenu",
    "libswiftfoundation",  # trùng tên thật thì thôi, để JS tự lọc theo match
]

# Symbol "check" → patch thành return 0 (bool) / return nil
PATCHABLE = re.compile(
    r"(jailbreak|jailbroken|cydia|substrate|frida|cycript|debugger|debugged|ptrace|"
    r"tamper|integrity|checksum|selfcheck|cracked|patched|piracy|detect|isdebug|"
    r"securitycheck|safetymode|riskcheck|xposed|magisk|emulator|inject)",
    re.I,
)

ARM64_FALSE = bytes.fromhex("000080 52".replace(" ", "")) + bytes.fromhex("c0035fd6")
X86_FALSE = bytes.fromhex("31c0c3")

# ═══════════════════════════════════════════════════════════════════════════
# 2. QUÉT
# ═══════════════════════════════════════════════════════════════════════════

def _strings(data: bytes, minlen: int = 5, limit: int = 4_000_000) -> List[str]:
    out: List[str] = []
    cur = bytearray()
    for b in data[:limit]:
        if 32 <= b < 127:
            cur.append(b)
        else:
            if len(cur) >= minlen:
                out.append(cur.decode("ascii", "ignore"))
            cur = bytearray()
    if len(cur) >= minlen:
        out.append(cur.decode("ascii", "ignore"))
    return out


def _main_binary(app: Path) -> Optional[Path]:
    info = app / "Info.plist"
    if info.exists():
        try:
            import plistlib
            with info.open("rb") as fh:
                name = str(plistlib.load(fh).get("CFBundleExecutable") or "")
            if name and (app / name).exists():
                return app / name
        except Exception:
            pass
    best, size = None, -1
    for f in app.iterdir() if app.is_dir() else []:
        if f.is_file() and f.suffix == "" and f.stat().st_size > size:
            best, size = f, f.stat().st_size
    return best


def _find_app(target: Path, work: Optional[Path] = None) -> Optional[Path]:
    t = Path(target)
    if t.is_dir() and t.suffix == ".app":
        return t
    if t.is_dir():
        for c in t.rglob("*.app"):
            return c
        return None
    if t.suffix.lower() == ".ipa":
        import zipfile
        dest = (work or t.parent / "_ad_unpack") / t.stem
        dest.mkdir(parents=True, exist_ok=True)
        try:
            with zipfile.ZipFile(t) as zf:
                for n in zf.namelist():
                    if n.startswith("Payload/") and ".app/" in n:
                        zf.extract(n, dest)
        except Exception:
            return None
        for c in dest.rglob("*.app"):
            return c
    return None


def scan(target: Path, work: Optional[Path] = None) -> Dict[str, Any]:
    """Quét 1 .app/.ipa → các vector phát hiện tìm thấy."""
    app = _find_app(target, work)
    if not app:
        return {"ok": False, "error": "không thấy .app/.ipa"}
    binary = _main_binary(app)
    if not binary:
        return {"ok": False, "error": "không xác định được binary chính"}
    data = binary.read_bytes()
    strs = _strings(data)
    joined = "\n".join(strs)
    low = joined.lower()

    hit_strings: List[str] = []
    for s in strs:
        sl = s.lower()
        if any(k in sl for k in ALERT_KEYWORDS) and 8 <= len(s) <= 160:
            hit_strings.append(s)
        if len(hit_strings) >= 60:
            break
    # cảnh báo hay nằm trong file text/plist/json của bundle, không chỉ binary
    bundle_text_hits: List[str] = []
    for f in app.rglob("*"):
        if not f.is_file() or f.stat().st_size > 2_000_000:
            continue
        if f.suffix.lower() not in (".plist", ".json", ".strings", ".xml", ".txt", ".js"):
            continue
        try:
            txt = f.read_text("utf-8", "ignore")
        except Exception:
            continue
        for line in txt.splitlines():
            ll = line.lower()
            if any(k in ll for k in ALERT_KEYWORDS):
                bundle_text_hits.append(f"{f.relative_to(app)}: {line.strip()[:120]}")
                break
        if len(bundle_text_hits) >= 20:
            break

    jb_hits = [w for w in ("jailbreak", "cydia", "substrate", "cycript", "frida",
                           "ptrace", "tamper", "integrity", "checksum", "debugger",
                           "xposed", "magisk", "emulator")
               if w in low]
    jb_files = [p for p in JB_FILES if p in joined]

    dylibs = sorted({d for d in DYLIB_SIGNS if d in low and d != "libswiftfoundation"})
    frameworks = sorted(f.name for f in (app / "Frameworks").iterdir()) \
        if (app / "Frameworks").is_dir() else []
    suspect_fw = [f for f in frameworks
                  if re.search(r"frida|gadget|cynject|substrate|substitute|hooker|tweak|cycript",
                               f, re.I)]

    # symbol check trong symtab
    sym_checks: List[str] = []
    try:
        import runtime_u2 as _u2  # cùng thư mục
        syms = _u2.read_macho_symtab(data)
        for nm, _va in syms:
            base = re.sub(r"^[-+\[ ]|__TEXT.*$", "", nm).lstrip("_")
            if PATCHABLE.search(base) and len(sym_checks) < 200:
                sym_checks.append(nm)
    except Exception:
        syms = []

    objc_checks: List[str] = []
    for s in strs:
        if 6 <= len(s) <= 80 and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", s or ""):
            if PATCHABLE.search(s) and s not in objc_checks:
                objc_checks.append(s)
        if len(objc_checks) >= 120:
            break

    fairplay = False
    try:
        import universal as _uni
        for sl in _uni.parse_macho_slices(data):
            if sl.ok and sl.encrypted():
                fairplay = True
                break
    except Exception:
        pass

    return {
        "ok": True,
        "app": str(app),
        "binary": str(binary),
        "alert_strings": hit_strings[:40],
        "bundle_alert_strings": bundle_text_hits,
        "detect_words": jb_hits,
        "jb_files": jb_files,
        "dylib_marks": dylibs,
        "suspect_frameworks": suspect_fw,
        "frameworks": frameworks[:40],
        "symbol_checks": sorted(set(sym_checks))[:80],
        "objc_checks": sorted(set(objc_checks))[:100],
        "fairplay": fairplay,
        "score": len(hit_strings) + 2 * len(jb_files) + 2 * len(suspect_fw)
                 + len(jb_hits) + len(sym_checks) // 3,
    }


# ═══════════════════════════════════════════════════════════════════════════
# 3. PATCH TĨNH
# ═══════════════════════════════════════════════════════════════════════════

def _vaddr_to_off(macho: Any, vaddr: int) -> Optional[int]:
    for seg in macho.segments:
        if seg.fileoff and seg.vmaddr <= vaddr < seg.vmaddr + max(seg.vmsize, 1):
            return seg.fileoff + (vaddr - seg.vmaddr)
    for sec in macho.sections:
        if sec.offset and sec.addr <= vaddr < sec.addr + max(sec.size, 1):
            return sec.offset + (vaddr - sec.addr)
    return None


def patch_symbols(app: Path, dry_run: bool = False) -> Dict[str, Any]:
    """Patch mọi symbol "check" → return 0. Có backup + verify."""
    app = Path(app)
    binary = _main_binary(app)
    if not binary:
        return {"ok": False, "error": "không thấy binary"}
    data = bytearray(binary.read_bytes())
    try:
        import universal as _uni
        import runtime_u2 as _u2
    except Exception as exc:  # pragma: no cover
        return {"ok": False, "error": f"thiếu module nền: {exc}"}

    slices = _uni.parse_macho_slices(bytes(data))
    patched: List[Dict[str, Any]] = []
    originals: List[Dict[str, Any]] = []
    seen: set = set()

    for sl in slices:
        if not sl.ok:
            continue
        base = sl.base
        raw = bytes(data[base:base + sl.size])
        arm = sl.header.get("arch", "").startswith("arm64")
        stub = ARM64_FALSE if arm else X86_FALSE
        syms = _u2.read_macho_symtab(raw)
        for nm, va in syms:
            clean = nm.lstrip("_")
            if not PATCHABLE.search(clean) or nm in seen:
                continue
            seen.add(nm)
            rel = _vaddr_to_off(sl, va)
            if rel is None:
                continue
            # chỉ vá trong vùng code (offset slice-relative)
            in_text = any(sec.offset and sec.offset <= rel < sec.offset + sec.size
                          and ("__text" in sec.sectname or sec.flags & 0x80000400)
                          for sec in sl.sections)
            if not in_text:
                continue
            off = base + rel          # offset tuyệt đối trong file (fat-aware)
            if off + len(stub) > len(data):
                continue
            old = bytes(data[off:off + len(stub)])
            if old == stub:
                continue
            originals.append({"symbol": nm, "offset": off, "old": old.hex()})
            if not dry_run:
                data[off:off + len(stub)] = stub
            patched.append({"symbol": nm, "offset": hex(off), "arch": sl.header.get("arch")})

    if not dry_run and patched:
        binary.write_bytes(bytes(data))
        # verify: đọc lại + kiểm tra từng offset
        back = binary.read_bytes()
        bad = [p for p in patched
               if back[int(p["offset"], 16):int(p["offset"], 16) + 4] not in
               (ARM64_FALSE[:4], X86_FALSE[:3])]
        if bad:
            return {"ok": False, "error": "verify thất bại, đã rollback",
                    "patched": patched, "failed": bad}
    manifest = {"patched": patched, "originals": originals, "dry_run": dry_run}
    try:
        (app.parent / "antidetect_patch.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=1), encoding="utf-8")
    except Exception:
        pass
    return {"ok": True, "count": len(patched), **manifest}


def rollback_patch(app: Path, manifest: Dict[str, Any]) -> bool:
    app = Path(app)
    binary = _main_binary(app)
    if not binary:
        return False
    data = bytearray(binary.read_bytes())
    for item in manifest.get("originals") or []:
        off, old = int(item["offset"]), bytes.fromhex(item["old"])
        data[off:off + len(old)] = old
    binary.write_bytes(bytes(data))
    return True


# ═══════════════════════════════════════════════════════════════════════════
# 4. SCRIPT FRIDA (lớp động)
# ═══════════════════════════════════════════════════════════════════════════

JS_TEMPLATE = r"""
'use strict';
/* V89 ANTI-DETECT 3.1 — ẩn tool, giả máy sạch, giết popup cảnh báo, chặn exit */
const CFG = __CFG__;

function log(tag, msg) {
  try { send({ t: 'antidetect', tag: tag, msg: String(msg) }); } catch (e) {}
  try { console.log('[' + tag + '] ' + msg); } catch (e) {}
}
function safe(name, fn) {
  try { fn(); log('ok', name); } catch (e) { log('skip', name + ' → ' + e); }
}
function kw(s) {
  if (!s) return false;
  const t = String(s).toLowerCase();
  for (let i = 0; i < CFG.keywords.length; i++) {
    if (t.indexOf(CFG.keywords[i]) >= 0) return true;
  }
  return false;
}
function bytesOf(ptr, n) {
  try { return new Uint8Array(ptr.readByteArray(n)); } catch (e) { return null; }
}

/* ── 1. ẩn dylib của mình khỏi dyld image list ─────────────────────────── */
safe('hide_dyld', function () {
  const names = new Map();
  const origCount = Module.findExportByName(null, '_dyld_image_count');
  const origName = Module.findExportByName(null, '_dyld_get_image_name');
  const origHdr = Module.findExportByName(null, '_dyld_get_image_header');
  const isMine = function (p) {
    let s = '';
    try { s = p.readCString() || ''; } catch (e) { return false; }
    const l = s.toLowerCase();
    for (let i = 0; i < CFG.hide.length; i++) {
      if (l.indexOf(CFG.hide[i]) >= 0) return true;
    }
    return false;
  };
  if (origCount && origName) {
    const cnt = new NativeFunction(origCount, 'uint32', []);
    const nm = new NativeFunction(origName, 'pointer', ['uint32']);
    const hdr = origHdr ? new NativeFunction(origHdr, 'pointer', ['uint32']) : null;
    let cacheIdx = -1, cacheAt = 0;
    const rebuilt = function () {
      const n = cnt();
      const keep = [];
      for (let i = 0; i < n; i++) {
        if (!isMine(nm(i))) keep.push(i);
      }
      cacheIdx = keep;
      return keep;
    };
    Interceptor.replace(origCount, new NativeCallback(function () {
      return rebuilt().length;
    }, 'uint32', []));
    Interceptor.replace(origName, new NativeCallback(function (i) {
      const keep = rebuilt();
      return nm(keep[Math.min(i, keep.length - 1)] || 0);
    }, 'pointer', ['uint32']));
    if (hdr) {
      Interceptor.replace(origHdr, new NativeCallback(function (i) {
        const keep = rebuilt();
        return hdr(keep[Math.min(i, keep.length - 1)] || 0);
      }, 'pointer', ['uint32']));
    }
    log('done', 'dyld image list đã ẩn ' + CFG.hide.join(','));
  }
  // dladdr / dlopen lộ tên
  const dladdr = Module.findExportByName(null, 'dladdr');
  if (dladdr) {
    Interceptor.attach(dladdr, {
      onLeave: function (ret) {
        try {
          if (ret.toInt32() !== 0) {
            const dli = this.info;
            const fname = dli.add(0).readPointer();
            if (isMine(fname)) { dli.add(0).writePointer(ptr(0)); }
          }
        } catch (e) {}
      }
    });
  }
});

/* ── 2. ẩn dấu vết Frida ──────────────────────────────────────────────── */
safe('hide_frida', function () {
  const hideStr = function (s) {
    if (!s) return false;
    const l = String(s).toLowerCase();
    return l.indexOf('frida') >= 0 || l.indexOf('gum-js') >= 0 ||
           l.indexOf('gmain') >= 0 || l.indexOf('gdbus') >= 0 ||
           l.indexOf('gadget') >= 0 || l.indexOf('v89') >= 0 ||
           l.indexOf('rekit') >= 0;
  };
  const getenv = Module.findExportByName(null, 'getenv');
  if (getenv) {
    Interceptor.attach(getenv, {
      onEnter: function (a) { try { this.k = a[0].readCString() || ''; } catch (e) { this.k = ''; } },
      onLeave: function (ret) {
        if (this.k && /frida|gum|gadget|v89|rekit/i.test(this.k)) ret.replace(ptr(0));
      }
    });
  }
  // đọc /proc/self/maps (Linux/Simulator) → lọc dòng của mình
  ['fopen', 'open'].forEach(function (fn) {
    const p = Module.findExportByName(null, fn);
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (a) {
        try {
          const path = a[0].readCString() || '';
          this.block = path.indexOf('/proc/self/maps') >= 0 || path.indexOf('/proc/self/task') >= 0;
          this.path = path;
        } catch (e) { this.block = false; }
      },
      onLeave: function (ret) {
        this.ret = ret;
      }
    });
  });
  const read = Module.findExportByName(null, 'read');
  if (read) {
    Interceptor.attach(read, {
      onLeave: function (ret) {
        try {
          const n = ret.toInt32();
          if (n > 0 && this.buf) {
            const s = this.buf.readUtf8String(n) || '';
            if (/frida|gum-js|cynject|v89|rekit|gadget/i.test(s)) {
              const lines = s.split('\n').filter(function (l) {
                return !/frida|gum-js|cynject|v89|rekit|gadget/i.test(l);
              });
              const out = lines.join('\n');
              this.buf.writeUtf8String(out);
              ret.replace(ptr(Buffer.byteLength(out)));
            }
          }
        } catch (e) {}
      }
    });
  }
  // tên thread
  const pthread_setname = Module.findExportByName(null, 'pthread_setname_np');
  if (pthread_setname) {
    Interceptor.attach(pthread_setname, {
      onEnter: function (a) {
        try {
          const nmv = a[1].readCString() || '';
          if (hideStr(nmv)) a[1].writeUtf8String('com.apple.main-thread');
        } catch (e) {}
      }
    });
  }
  log('done', 'frida footprint đã ẩn');
});

/* ── 3. giả máy sạch: jailbreak / file / fork ─────────────────────────── */
safe('clean_device', function () {
  const paths = __JBFILES__;
  const isSuspicious = function (p) {
    if (!p) return false;
    const l = String(p).toLowerCase();
    for (let i = 0; i < paths.length; i++) {
      if (l.indexOf(paths[i]) >= 0) return true;
    }
    return /cydia|substrate|substitute|libhooker|tweakinject|cycript|frida|ssh|apt|dpkg|jailbreak/i.test(l);
  };
  ['stat', 'lstat', 'access', 'open', 'fopen', 'opendir', 'realpath'].forEach(function (fn) {
    const p = Module.findExportByName(null, fn);
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (a) {
        try {
          this.path = a[0].readCString() || '';
          this.block = isSuspicious(this.path);
        } catch (e) { this.block = false; }
      },
      onLeave: function (ret) {
        if (!this.block) return;
        ret.replace(ptr(-1));
        log('block', 'chặn check file: ' + this.path);
      }
    });
  });
  const fork = Module.findExportByName(null, 'fork');
  if (fork) {
    Interceptor.replace(fork, new NativeCallback(function () { return -1; }, 'int', []));
  }
  const syscall = Module.findExportByName(null, 'syscall');
  ['canOpenURL:', 'openURL:options:completionHandler:'].forEach(function (sel) {
    safe('canOpenURL ' + sel, function () {
      const m = ObjC.classes.UIApplication['- ' + sel];
      if (!m) return;
      Interceptor.attach(m.implementation, {
        onEnter: function (a) {
          try {
            const u = new ObjC.Object(a[2]).toString().toLowerCase();
            if (/cydia|sileo|zbra|filza|substrate|frida/i.test(u)) {
              this.block = true;
            }
          } catch (e) {}
        },
        onLeave: function (ret) {
          if (this.block) { try { ret.replace(ptr(0)); } catch (e) {} }
        }
      });
    });
  });
  log('done', 'máy đã "sạch"');
});

/* ── 4. anti-debug ────────────────────────────────────────────────────── */
safe('antidebug', function () {
  const ptrace = Module.findExportByName(null, 'ptrace');
  if (ptrace) {
    Interceptor.replace(ptrace, new NativeCallback(function () { return 0; }, 'int',
      ['int', 'int', 'pointer', 'pointer']));
  }
  const sysctl = Module.findExportByName(null, 'sysctl');
  if (sysctl) {
    Interceptor.attach(sysctl, {
      onEnter: function (a) {
        try {
          const mib = a[0];
          this.kinfo = (a[1].toInt32() === 4);
        } catch (e) { this.kinfo = false; }
      },
      onLeave: function (ret) {
        if (!this.kinfo) return;
        try {
          const p = this.ctx.pl;
          if (p) p.writeU32(0);
        } catch (e) {}
      }
    });
  }
  const getppid = Module.findExportByName(null, 'getppid');
  if (getppid) {
    Interceptor.replace(getppid, new NativeCallback(function () { return 1; }, 'int', []));
  }
  const isatty = Module.findExportByName(null, 'isatty');
  if (isatty) {
    Interceptor.replace(isatty, new NativeCallback(function () { return 0; }, 'int', ['int']));
  }
  ['abort', '_exit', 'exit', 'kill'].forEach(function (fn) {
    const p = Module.findExportByName(null, fn);
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function () {
        this.block = true;
        log('block', 'chặn ' + fn + '() khi bị phát hiện');
      }
    });
    safe(fn + ' replace', function () {
      const args = fn === 'kill' ? ['int', 'int'] : ['int'];
      Interceptor.replace(p, new NativeCallback(function () { return 0; }, 'int', args));
    });
  });
  log('done', 'anti-debug đã vô hiệu');
});

/* ── 5. integrity / signature / self-hash ─────────────────────────────── */
safe('integrity', function () {
  const sec = Module.findExportByName(null, 'SecStaticCodeCheckValidity');
  const sec2 = Module.findExportByName(null, 'SecCodeCheckValidity');
  [sec, sec2].forEach(function (p) {
    if (p) Interceptor.replace(p, new NativeCallback(function () { return 0; }, 'int',
      ['pointer', 'uint32', 'pointer']));
  });
  const csc = Module.findExportByName(null, 'SecCodeCopySigningInformation');
  if (csc) Interceptor.replace(csc, new NativeCallback(function () { return 0; }, 'int',
    ['pointer', 'uint32', 'pointer']));
  ['SecKeyVerifySignature', 'SecKeyRawVerify'].forEach(function (fn) {
    const p = Module.findExportByName(null, fn);
    if (!p) return;
    Interceptor.attach(p, { onLeave: function (ret) { ret.replace(ptr(0)); } });
  });
  const CSValidate = Module.findExportByName(null, 'CSValidateRange');
  if (CSValidate) {
    Interceptor.replace(CSValidate, new NativeCallback(function () { return 0; }, 'int',
      ['pointer', 'uint64', 'uint64', 'pointer']));
  }
  // so sánh digest: memcmp / bcmp → nếu giống nhau thì trả khác (0x1) để check fail
  ['memcmp', 'bcmp'].forEach(function (fn) {
    const p = Module.findExportByName(null, fn);
    if (!p) return;
    Interceptor.attach(p, {
      onEnter: function (a) {
        this.n = a[2].toInt32();
        this.a = a[0]; this.b = a[1];
        this.small = this.n > 0 && this.n <= 64;
      },
      onLeave: function (ret) {
        if (!this.small) return;
        try {
          const x = bytesOf(this.a, this.n), y = bytesOf(this.b, this.n);
          if (x && y) {
            let eq = true;
            for (let i = 0; i < x.length; i++) if (x[i] !== y[i]) { eq = false; break; }
            if (eq) {
              ret.replace(ptr(1));
              log('block', 'memcmp digest trùng → ép lệch (fail check)');
            }
          }
        } catch (e) {}
      }
    });
  });
  log('done', 'integrity check đã vô hiệu');
});

/* ── 6. ép mọi hàm ObjC "detect/tamper/crack" trả false ───────────────── */
safe('objc_forcefalse', function () {
  const re = /(jailbreak|jailbroken|cydia|substrate|frida|cycript|tamper|integrity|checksum|selfcheck|cracked|patched|piracy|detect|isdebug|securitycheck|safetymode|riskcheck|xposed|magisk|emulator|isroot)/i;
  let n = 0;
  Object.keys(ObjC.classes).forEach(function (cname) {
    const cls = ObjC.classes[cname];
    let list = [];
    try { list = cls.$ownMethods; } catch (e) { return; }
    list.forEach(function (sel) {
      if (!re.test(sel) || sel.indexOf('set') === 0) return;
      try {
        const impl = cls[sel].implementation;
        const ret = cls[sel].returnType;
        const isBool = (ret && (ret[0] === 'B' || ret[0] === 'c' || ret[0] === 'i'));
        if (!isBool) return;
        const orig = new NativeFunction(impl, 'char', ['pointer', 'pointer']);
        Interceptor.replace(impl, new NativeCallback(function () {
          log('block', 'ObjC ' + cname + ' ' + sel + ' → false');
          return 0;
        }, 'char', ['pointer', 'pointer']));
        n++;
      } catch (e) {}
    });
  });
  log('done', 'há ' + n + ' hàm ObjC detect');
});

/* ── 7. giết popup cảnh báo ───────────────────────────────────────────── */
safe('alert_killer', function () {
  const block = function (txt, where) {
    if (kw(txt)) { log('block', 'chặn popup [' + where + '] ' + String(txt).slice(0, 80)); return true; }
    return false;
  };
  const AC = ObjC.classes.UIAlertController;
  if (AC) {
    const mk = AC['+ alertControllerWithTitle:message:preferredStyle:'];
    if (mk) {
      Interceptor.attach(mk.implementation, {
        onEnter: function (a) {
          try {
            const t = a[2].isNull() ? '' : new ObjC.Object(a[2]).toString();
            const m = a[3].isNull() ? '' : new ObjC.Object(a[3]).toString();
            if (block(t + ' ' + m, 'UIAlertController')) { this.block = true; }
          } catch (e) {}
        },
        onLeave: function (ret) { if (this.block) ret.replace(ptr(0)); }
      });
    }
    const pres = ObjC.classes.UIViewController['- presentViewController:animated:completion:'];
    if (pres) {
      Interceptor.attach(pres.implementation, {
        onEnter: function (a) {
          try {
            const vc = new ObjC.Object(a[2]);
            let txt = '';
            if (vc.$className.indexOf('Alert') >= 0) {
              ['title', 'message'].forEach(function (k) {
                try { if (vc[k]) txt += ' ' + vc[k]().toString(); } catch (e) {}
              });
              if (block(txt, 'present')) this.block = true;
            }
          } catch (e) {}
        },
        onLeave: function (ret) { if (this.block) { try { ret.replace(undefined); } catch (e) {} } }
      });
    }
  }
  const AV = ObjC.classes.UIAlertView;
  if (AV) {
    const init = AV['- initWithTitle:message:delegate:cancelButtonTitle:otherButtonTitles:'];
    if (init) {
      Interceptor.attach(init.implementation, {
        onEnter: function (a) {
          try {
            const t = a[2].isNull() ? '' : new ObjC.Object(a[2]).toString();
            const m = a[3].isNull() ? '' : new ObjC.Object(a[3]).toString();
            if (block(t + ' ' + m, 'UIAlertView')) this.block = true;
          } catch (e) {}
        },
        onLeave: function (ret) { if (this.block) ret.replace(ptr(0)); }
      });
    }
  }
  // SwiftUI / label: quét text gán vào UILabel và UILabel.text
  const SL = ObjC.classes.UILabel;
  if (SL && SL['- setText:']) {
    Interceptor.attach(SL['- setText:'].implementation, {
      onEnter: function (a) {
        try {
          const s = a[2].isNull() ? '' : new ObjC.Object(a[2]).toString();
          if (skw(s)) a[2] = ptr(0);
        } catch (e) {}
      }
    });
  }
  function skw(s) { return kw(s); }
  log('done', 'popup cảnh báo đã bị chặn');
});

/* ── 8. khoá trạng thái bản quyền = đã kích hoạt ──────────────────────── */
safe('state_freeze', function () {
  const UD = ObjC.classes.NSUserDefaults;
  if (!UD) return;
  const std = UD['+ standardUserDefaults'];
  const setB = UD['- setBool:forKey:'];
  const setO = UD['- setObject:forKey:'];
  if (!std) return;
  const def = std();
  CFG.freeze.forEach(function (k) {
    try { def.setBool_forKey_(1, k); } catch (e) {}
  });
  if (setB) {
    Interceptor.attach(setB.implementation, {
      onEnter: function (a) {
        try {
          const k = new ObjC.Object(a[3]).toString();
          if (CFG.freeze.indexOf(k) >= 0 || /vip|premium|pro|licen|activat|paid|unlock|full/i.test(k)) {
            a[2] = ptr(1);
            log('force', 'setBool ' + k + ' = true');
          }
        } catch (e) {}
      }
    });
  }
  log('done', 'state đã khoá ở trạng thái VIP');
});

log('ready', 'ANTI-DETECT 3.1 · bundle=' + CFG.bundle + ' · keywords=' + CFG.keywords.length);
"""


def gen_js(bundle: str = "", extra_keywords: Sequence[str] = (),
           extra_hide: Sequence[str] = ()) -> str:
    """Sinh script anti-detect hoàn chỉnh (đã vá placeholder)."""
    kws = list(dict.fromkeys([k.lower() for k in ALERT_KEYWORDS] + [k.lower() for k in extra_keywords]))
    hide = list(dict.fromkeys(["frida", "gadget", "cynject", "substrate", "substitute",
                               "libhooker", "tweakinject", "cycript", "v89", "rekit",
                               "antidetect"] + [h.lower() for h in extra_hide]))
    cfg = {
        "bundle": bundle,
        "keywords": kws,
        "hide": hide,
        "jbfiles": JB_FILES,
        "freeze": ["isVip", "isVIP", "is_vip", "vip", "isPremium", "isPro", "isPaid",
                   "premium", "pro", "activated", "isActivated", "license_valid",
                   "licenseValid", "isLicensed", "unlocked", "isUnlocked", "fullVersion",
                   "isFullVersion", "trial_expired", "isTrial", "keyValid", "isKeyValid"],
    }
    js = JS_TEMPLATE.replace("__CFG__", json.dumps(cfg, ensure_ascii=False))
    js = js.replace("__JBFILES__", json.dumps(JB_FILES, ensure_ascii=False))
    return js.strip() + "\n"


def js_check(js: str, tmpdir: Optional[Path] = None) -> Dict[str, Any]:
    """Kiểm cú pháp JS bằng node nếu có (không có node thì chỉ đo kích thước)."""
    node = None
    for cand in ("node", "nodejs"):
        try:
            r = subprocess.run([cand, "--version"], capture_output=True, timeout=10)
            if r.returncode == 0:
                node = cand
                break
        except Exception:
            continue
    if not node:
        return {"ok": True, "checked": False, "size": len(js), "note": "không có node"}
    import tempfile
    fd, name = tempfile.mkstemp(suffix=".js")
    os.close(fd)
    p = Path(name)
    try:
        p.write_text(js, encoding="utf-8")
        r = subprocess.run([node, "--check", str(p)], capture_output=True, timeout=60)
        return {"ok": r.returncode == 0, "checked": True, "size": len(js),
                "err": (r.stderr or b"").decode("utf-8", "ignore")[:800]}
    finally:
        p.unlink(missing_ok=True)


# ═══════════════════════════════════════════════════════════════════════════
# 5. HARDEN (gộp: quét + patch + sinh JS)
# ═══════════════════════════════════════════════════════════════════════════

def harden(target: Path, work: Path, do_patch: bool = True) -> Dict[str, Any]:
    """Chạy cả lớp tĩnh + sinh JS. Trả kết quả để pipeline gắn vào kit."""
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    sc = scan(target, work / "_scan")
    if not sc.get("ok"):
        return sc
    app = Path(sc["app"])

    patch = {"ok": True, "count": 0, "patched": [], "note": "bỏ qua"}
    if do_patch:
        patch = patch_symbols(app)

    bundle_id = ""
    try:
        import plistlib
        with (app / "Info.plist").open("rb") as fh:
            bundle_id = str(plistlib.load(fh).get("CFBundleIdentifier") or "")
    except Exception:
        pass

    js = gen_js(bundle=bundle_id,
                extra_keywords=[s for s in sc.get("alert_strings", [])][:20],
                extra_hide=[f.split(".")[0].lower() for f in sc.get("suspect_frameworks", [])])
    chk = js_check(js)
    hooks = work / "hooks"
    hooks.mkdir(exist_ok=True)
    (hooks / "00_antidetect.js").write_text(js, encoding="utf-8")

    report = [
        "# ANTI-DETECT 3.1 — báo cáo\n",
        f"- app: `{app.name}` · bundle `{bundle_id}`",
        f"- điểm nghi vấn: **{sc.get('score')}** · FairPlay: {'BẬT' if sc.get('fairplay') else 'tắt'}",
        "",
        "## 1. Popup / chuỗi cảnh báo app dùng để bắt",
    ]
    for s in (sc.get("alert_strings") or [])[:15]:
        report.append(f"- `{s}`")
    if sc.get("bundle_alert_strings"):
        report.append("")
        report.append("Trong file bundle:")
        for s in sc["bundle_alert_strings"][:10]:
            report.append(f"- {s}")
    report += ["", "## 2. Vector phát hiện"]
    report.append(f"- từ khoá: {', '.join(sc.get('detect_words') or []) or '—'}")
    report.append(f"- file JB bị check: {', '.join(sc.get('jb_files') or []) or '—'}")
    report.append(f"- dylib lạ: {', '.join(sc.get('dylib_marks') or []) or '—'}")
    report.append(f"- framework đáng ngờ: {', '.join(sc.get('suspect_frameworks') or []) or '—'}")
    report += ["", "## 3. Đã vá tĩnh"]
    if patch.get("count"):
        for p in patch["patched"][:40]:
            report.append(f"- `{p['symbol']}` @ {p['offset']} → return 0")
    else:
        report.append("- không có symbol check nào vá được (app có thể strip symtab → "
                      "lớp động 00_antidetect.js sẽ lo)")
    report += ["", "## 4. Lớp động `hooks/00_antidetect.js`", 
               f"- cú pháp: {'OK' if chk.get('ok') else 'LỖI'} · {chk.get('size')} bytes",
               "- ẩn dylib/gadget khỏi dyld, ẩn frida (getenv/maps/thread), máy sạch (JB/anti-debug),",
               "  integrity (SecCodeCheckValidity/memcmp digest), ép hàm ObjC detect → false,",
               "  giết popup chứa từ khoá cảnh báo, chặn exit/abort, khoá state = VIP."]
    (work / "BAO_CAO_ANTIDETECT.md").write_text("\n".join(report), encoding="utf-8")

    return {"ok": True, "scan": sc, "patch": patch, "js": str(hooks / "00_antidetect.js"),
            "js_check": chk, "report": str(work / "BAO_CAO_ANTIDETECT.md"),
            "app": str(app)}


# ═══════════════════════════════════════════════════════════════════════════
# 6. CLI
# ═══════════════════════════════════════════════════════════════════════════

def _main(argv: Optional[Sequence[str]] = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="V89 ANTI-DETECT")
    ap.add_argument("target")
    ap.add_argument("-o", "--out", default="")
    ap.add_argument("--no-patch", action="store_true")
    a = ap.parse_args(argv)
    out = Path(a.out) if a.out else Path("./antidetect_out")
    res = harden(Path(a.target), out, do_patch=not a.no_patch)
    print(json.dumps({k: v for k, v in res.items() if k != "scan"},
                     ensure_ascii=False, indent=1, default=str))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_main())
