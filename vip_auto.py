#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""vip_auto.py — VIP AUTO (mục 4): crack IPA theo phân tích thật, không mẫu chung.

2.6 sinh hook/patch theo mẫu cố định (mọi app một bộ hook như nhau, patch mọi chỗ
`mov w0,#0;ret` trong __text). Bản này đọc app trước rồi mới quyết:

  1. scan()        — bung IPA, parse Mach-O, lấy ObjC class/method/IMP, symbol,
                     string, endpoint, JWT, framework, trạng thái FairPlay.
  2. rank_targets()— chấm điểm những chỗ thật sự là "cổng bản quyền".
  3. gen_hooks()   — sinh hook Frida trỏ ĐÚNG class + selector + IMP tìm được.
  4. plan_patches()— tìm đúng IMP của từng target rồi vá return-false → true.
  5. auto_crack()  — một đường chạy: scan → rank → hook → patch → mock → ký
                     (ipasign: ký thật, không cần macOS) → báo cáo + zip kit.

Giữ nguyên nguyên tắc an toàn 2.3–2.6: FairPlay còn bật thì KHÔNG patch mù,
offset lệch thì từ chối, mỗi lần ghi đều backup + verify + rollback.
"""
from __future__ import annotations

import json
import re
import shutil
import sys
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    import deeppy as _dp
except Exception:  # noqa: BLE001
    _dp = None
try:
    import rekit as _rk
except Exception:  # noqa: BLE001
    _rk = None
try:
    import rekit_vip as _vip
except Exception:  # noqa: BLE001
    _vip = None
try:
    import ipasign as _sign
except Exception:  # noqa: BLE001
    _sign = None

VERSION = "2.8"

CLASS_HINTS = [
    ("licen", 22), ("receipt", 20), ("paywall", 20), ("purchas", 18),
    ("subscription", 18), ("subscri", 16), ("entitle", 16), ("activat", 16),
    ("premium", 18), ("vip", 14), ("trial", 16), ("unlock", 14),
    ("billing", 14), ("storekit", 16), ("signature", 14), ("udid", 12),
    ("deviceid", 10), ("keychain", 8), ("auth", 8),
]
SEL_HINTS = [
    ("islicensed", 40), ("islicense", 36), ("isvalid", 30), ("ispro", 30),
    ("isvip", 34), ("ispremium", 34), ("istrial", 26), ("ispurchased", 34),
    ("isunlocked", 28), ("isactivated", 30), ("ispaid", 28), ("haspurchas", 32),
    ("license", 26), ("receipt", 24), ("validatereceipt", 34),
    ("verifyreceipt", 32), ("verifylicense", 34), ("validatelicense", 32),
    ("checklicense", 28), ("checkreceipt", 26), ("activate", 22),
    ("unlock", 20), ("premium", 22), ("vip", 20), ("trial", 20),
    ("validate", 20), ("verify", 18), ("signature", 16), ("subscri", 18),
    ("expire", 12), ("purchase", 20), ("paywall", 22), ("entitle", 18),
]
SYM_HINTS = [
    ("license", 26), ("receipt", 24), ("verify_license", 34),
    ("validate_license", 34), ("check_license", 30), ("is_cracked", 24),
    ("is_jailbreak", 16), ("verify_signature", 24), ("check_signature", 22),
    ("premium", 20), ("purchase", 18), ("activation", 20), ("udid", 16),
]
BOOL_PREFIX = ("is", "has", "should", "can", "does", "will", "allow")
STATUS_WORDS = ("verify", "validate", "check", "signature", "activate", "register", "receipt")

KEYWORD_STRINGS = re.compile(
    r"(licen[cs]e|activat|receipt|purchase|subscri|premium|trial|entitle|"
    r"api[_-]?key|secret|udid|device[_-]?id|jwt|bearer|expire)", re.I)
URL_RE = re.compile(rb"https?://[\x21-\x7e]{4,180}")
JWT_RE = re.compile(rb"eyJ[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{0,}")


def _now() -> int:
    return int(time.time())


def _mkdir(p: Path) -> Path:
    Path(p).mkdir(parents=True, exist_ok=True)
    return Path(p)


def _hex(v: Any) -> str:
    try:
        return f"0x{int(v):x}"
    except Exception:  # noqa: BLE001
        return str(v)


def _find_app(root: Path) -> Optional[Path]:
    payload = Path(root) / "Payload"
    if payload.is_dir():
        apps = sorted(p for p in payload.iterdir() if p.is_dir() and p.suffix == ".app")
        if apps:
            return apps[0]
    apps = sorted(p for p in Path(root).glob("**/*.app") if p.is_dir())
    return apps[0] if apps else None


def _main_binary(app: Path) -> Optional[Path]:
    import plistlib
    exe = ""
    try:
        with open(app / "Info.plist", "rb") as fh:
            exe = str((plistlib.load(fh) or {}).get("CFBundleExecutable") or "")
    except Exception:  # noqa: BLE001
        exe = ""
    if exe and (app / exe).exists():
        return app / exe
    files = [f for f in app.iterdir() if f.is_file() and f.suffix not in (
        ".plist", ".png", ".jpg", ".car", ".nib", ".json", ".strings")]
    return max(files, key=lambda f: f.stat().st_size) if files else None


def _read_strings(data: bytes, limit: int = 40000) -> List[str]:
    out: List[str] = []
    seen = set()
    for m in re.finditer(rb"[\x20-\x7e]{6,120}", data):
        s = m.group().decode("ascii", "ignore")
        if s and s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= limit:
                break
    return out


def scan(ipa: Path, work: Optional[Path] = None) -> Dict[str, Any]:
    """Bung IPA + phân tích. Trả class/method, symbol, string, endpoint, FairPlay."""
    if _dp is None or _rk is None:
        return {"ok": False, "error": "thiếu module nền (deeppy.py / rekit.py)"}
    ipa = Path(ipa)
    work = _mkdir(Path(work) if work else Path("./vip_auto_out"))
    tmp = None
    try:
        if ipa.is_dir():
            app = _find_app(ipa)
        else:
            if not ipa.exists():
                return {"ok": False, "error": f"không thấy file: {ipa}"}
            if not zipfile.is_zipfile(ipa):
                return {"ok": False, "error": "không phải IPA/zip hợp lệ"}
            tmp = work / f"scan_{_now()}"
            res = _rk.unpack_ipa(ipa, tmp)
            if not res.get("ok"):
                return {"ok": False, "error": res.get("error")}
            app = res.get("app") or _find_app(tmp)
        if app is None:
            return {"ok": False, "error": "không thấy .app trong IPA"}
        binary = _main_binary(app)
        if binary is None:
            return {"ok": False, "error": "không thấy binary chính"}
        data = binary.read_bytes()
        parsed = _dp.parse(data)
        if not parsed.get("ok"):
            return {"ok": False, "error": parsed.get("error") or "parse Mach-O lỗi"}
        slices = parsed.get("slices") or []
        if not slices:
            return {"ok": False, "error": "Mach-O không có slice nào"}
        sl = max(slices, key=lambda s: s.size)
        classes = _dp.objc_classes(parsed)
        symbols = list(getattr(sl, "symbols", []) or [])
        strings = _read_strings(data)
        urls: List[str] = []
        for m in URL_RE.finditer(data):
            u = m.group().decode("ascii", "ignore")
            if u not in urls:
                urls.append(u)
        jwts: List[str] = []
        for m in JWT_RE.finditer(data):
            t = m.group().decode("ascii", "ignore")
            if t not in jwts:
                jwts.append(t)
        info: Dict[str, Any] = {}
        try:
            import plistlib
            with open(app / "Info.plist", "rb") as fh:
                info = plistlib.load(fh) or {}
        except Exception:  # noqa: BLE001
            info = {}
        frameworks = []
        fw = app / "Frameworks"
        if fw.is_dir():
            frameworks = sorted(p.name for p in fw.iterdir() if p.is_dir())
        image_base = int(getattr(sl, "base", 0) or 0)
        return {
            "ok": True, "ipa": str(ipa), "app": str(app), "binary": str(binary),
            "size": len(data), "root": str(tmp or ipa),
            "bundle_id": str(info.get("CFBundleIdentifier") or ""),
            "version": str(info.get("CFBundleShortVersionString") or ""),
            "executable": str(info.get("CFBundleExecutable") or binary.name),
            "encrypted": bool(parsed.get("encrypted") or getattr(sl, "cryptid", 0)),
            "arch": getattr(sl, "arch", ""),
            "image_base": image_base,
            "classes": classes, "symbols": symbols,
            "strings": strings, "urls": urls[:120], "jwts": jwts[:10],
            "frameworks": frameworks,
            "swift_symbols": sum(1 for s in symbols if str(s.get("name", "")).startswith("_$s")),
            "objc_methods": sum(len(c.get("methods") or []) for c in classes),
            "keywords": [s for s in strings if KEYWORD_STRINGS.search(s)][:80],
            "_tmp": str(tmp) if tmp else "",
        }
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"scan lỗi: {exc}"}


def _hits(text: str, table: Sequence[Tuple[str, int]]) -> Tuple[int, List[str]]:
    low = (text or "").lower()
    score = 0
    why: List[str] = []
    for word, weight in table:
        if word in low:
            score += weight
            why.append(word)
    return score, why


def _method_kind(sel: str) -> Tuple[str, int]:
    low = (sel or "").lower()
    if any(low.startswith(p) for p in BOOL_PREFIX):
        return "bool", 1
    if any(w in low for w in STATUS_WORDS):
        return "status", 0
    if any(w in low for w in ("licen", "vip", "premium", "unlock", "paid", "entitle")):
        return "bool", 1
    return "status", 0


def rank_targets(scan_res: Dict[str, Any], max_targets: int = 24,
                 min_score: int = 18) -> List[Dict[str, Any]]:
    """Chấm điểm chỗ kiểm tra bản quyền thật trong app, xếp hạng giảm dần."""
    if not scan_res.get("ok"):
        return []
    out: List[Dict[str, Any]] = []
    seen = set()

    for cls in scan_res.get("classes") or []:
        cname = str(cls.get("name") or "")
        cscore, cwhy = _hits(cname, CLASS_HINTS)
        for m in cls.get("methods") or []:
            sel = str(m.get("name") or "")
            sscore, swhy = _hits(sel, SEL_HINTS)
            score = sscore + (min(cscore, 24) if sscore else 0)
            if score < min_score:
                continue
            try:
                addr = int(str(m.get("imp") or "0"), 0)
            except Exception:  # noqa: BLE001
                addr = 0
            if not addr:
                continue
            key = ("objc", cname, sel)
            if key in seen:
                continue
            seen.add(key)
            kind, ret = _method_kind(sel)
            out.append({
                "type": "objc", "class": cname, "selector": f"- {sel}",
                "sel_name": sel, "addr": addr, "score": score, "kind": kind, "ret": ret,
                "why": (swhy or []) + (["class:" + w for w in cwhy] if sscore else []),
            })

    objc_addrs = {int(t["addr"]) for t in out if t.get("type") == "objc"}
    for sym in scan_res.get("symbols") or []:
        name = str(sym.get("name") or "")
        if not name or sym.get("type") != "sect":
            continue
        score, why = _hits(name, SYM_HINTS)
        if score < min_score:
            continue
        try:
            addr = int(sym.get("value") or 0)
        except Exception:  # noqa: BLE001
            addr = 0
        if not addr:
            continue
        if addr in objc_addrs:
            continue  # cùng IMP với method ObjC đã có → không hook 2 lần
        key = ("cfunc", name)
        if key in seen:
            continue
        seen.add(key)
        kind, ret = _method_kind(name)
        out.append({"type": "cfunc", "name": name, "addr": addr, "score": score,
                    "kind": kind, "ret": ret, "why": why})

    out.sort(key=lambda x: -x["score"])
    # Dedupe theo IMP: nhiều selector dùng chung 1 IMP thì chỉ hook/vá 1 lần.
    uniq: List[Dict[str, Any]] = []
    seen_addr = set()
    merged: List[Dict[str, Any]] = []
    for t in out:
        if t["addr"] in seen_addr:
            merged.append({"target": (f"{t.get('class')} {t.get('selector')}"
                                      if t["type"] == "objc" else t.get("name")),
                           "reason": f"cùng IMP {_hex(t['addr'])} với target điểm cao hơn"})
            continue
        seen_addr.add(t["addr"])
        uniq.append(t)
    for t in uniq:
        t["merged"] = [m for m in merged if _hex(t["addr"]) in m["reason"]]
    return uniq[:max_targets]


HOOK_BASE = r"""/*
 * auto_hook.js — V89 VIP AUTO (v__VERSION__)
 * Sinh từ phân tích app: mỗi hook trỏ đúng class/selector/IMP đã tìm thấy.
 * Chạy: frida -U -f __BUNDLE__ -l auto_hook.js --no-pause
 */
var CFG = {
  bundle: "__BUNDLE__",
  udid: "__UDID__",
  mockHost: "__MOCK__",
  imageBase: __IMAGE_BASE__
};

var TARGETS = __TARGETS__;

function v89emit(tag, data) {
  try { send({tag: tag, data: data || {}}); } catch (e) {}
}
function v89safe(fn, label) {
  try { fn(); } catch (e) { v89emit('hook_fail', {label: label, err: String(e)}); }
}

/* ── 1. Hook ObjC method đã tìm thấy ── */
function v89hookObjc(t) {
  var cls = ObjC.classes[t.cls];
  if (!cls) { v89emit('skip', {reason: 'class missing at runtime', cls: t.cls}); return; }
  var method = cls[t.sel];
  if (!method) { v89emit('skip', {reason: 'selector missing', cls: t.cls, sel: t.sel}); return; }
  Interceptor.attach(method.implementation, {
    onEnter: function (args) {
      this._t = t;
      v89emit('hit_objc', {cls: t.cls, sel: t.sel, score: t.score});
    },
    onLeave: function (retval) {
      try {
        var before = retval.toInt32();
        retval.replace(ptr(this._t.ret));
        v89emit('force_objc', {cls: this._t.cls, sel: this._t.sel,
                               before: before, after: this._t.ret});
      } catch (e) {
        v89emit('force_fail', {cls: this._t.cls, sel: this._t.sel, err: String(e)});
      }
    }
  });
  v89emit('hooked_objc', {cls: t.cls, sel: t.sel, score: t.score});
}

/* ── 2. Hook hàm C theo address (symbol nội bộ, không export) ── */
function v89hookC(t) {
  var mod = Process.enumerateModules()[0];
  var addr = mod.base.add(t.addr - CFG.imageBase);
  Interceptor.attach(addr, {
    onEnter: function (args) {
      this._t = t;
      try {
        v89emit('hit_c', {name: t.name, x0: args[0].toInt32(), x1: args[1].toInt32()});
      } catch (e) {}
    },
    onLeave: function (retval) {
      try {
        var before = retval.toInt32();
        retval.replace(ptr(this._t.ret));
        v89emit('force_c', {name: this._t.name, before: before, after: this._t.ret});
      } catch (e) {}
    }
  });
  v89emit('hooked_c', {name: t.name, addr: t.addr, score: t.score});
}

/* ── 3. Chặn crash do UDID nil / force-unwrap ── */
function v89udidGuard() {
  try {
    var ID = ObjC.classes.UIDevice['- identifierForVendor'];
    if (ID) {
      Interceptor.attach(ID.implementation, {
        onLeave: function (rv) {
          if (rv.isNull()) {
            rv.replace(ObjC.classes.NSUUID.UUIDWithString_(
              ObjC.classes.NSString.stringWithString_(CFG.udid)));
            v89emit('udid_null_fixed', {});
          }
        }
      });
    }
  } catch (e) {}
  try {
    var SC = ObjC.classes.NSProcessInfo['- systemUptime'];
    if (SC) v89emit('uptime_hook_ready', {});
  } catch (e) {}
}

/* ── 4. Bỏ SSL pinning (để mock server nhận được request) ── */
function v89unpin() {
  try {
    var T = Module.findExportByName('Security', 'SecTrustEvaluate');
    if (T) Interceptor.replace(T, new NativeCallback(function () { return 0; }, 'int',
                                                     ['pointer', 'pointer']));
    var T2 = Module.findExportByName('Security', 'SecTrustEvaluateWithError');
    if (T2) Interceptor.replace(T2, new NativeCallback(function () { return 1; }, 'bool',
                                                        ['pointer', 'pointer']));
  } catch (e) {}
  try {
    var M = ObjC.classes.NSURLSession;
    var d = M['- URLSession:didReceiveChallenge:completionHandler:'];
    if (d) {
      Interceptor.attach(d.implementation, {
        onEnter: function (a) {
          try {
            var ch = new ObjC.Object(a[3]);
            var cred = ObjC.classes.NSURLCredential.credentialForTrust_(
              ch.protectionSpace().serverTrust());
            var blk = new ObjC.Block(a[4]);
            var orig = blk.implementation;
            blk.implementation = function () { return orig(0, cred); };
          } catch (e) {}
        }
      });
    }
  } catch (e) {}
  v89emit('unpin', {});
}

/* ── 5. Đẩy request license về mock server ── */
function v89redirect() {
  if (!CFG.mockHost) return;
  try {
    var U = ObjC.classes.NSURL['+ URLWithString:'];
    if (!U) return;
    Interceptor.attach(U.implementation, {
      onEnter: function (a) {
        try {
          var s = new ObjC.Object(a[2]).toString();
          if (/^https?:\/\//i.test(s) && s.indexOf(CFG.mockHost) !== 0 &&
              /(licen|verify|activ|valid|receipt|purchas|subscri|auth|device)/i.test(s)) {
            var repl = s.replace(/^https?:\/\/[^\/]+/i, CFG.mockHost);
            a[2] = ObjC.classes.NSString.stringWithString_(repl);
            v89emit('redirect', {from: s, to: repl});
          }
        } catch (e) {}
      }
    });
  } catch (e) {}
  v89emit('redirect_active', {mock: CFG.mockHost});
}

/* ── 6. Log body response để biết server trả gì ── */
function v89logNet() {
  try {
    var m = ObjC.classes.NSURLSession['- URLSession:dataTask:didReceiveData:'];
    if (m) {
      Interceptor.attach(m.implementation, {
        onEnter: function (a) {
          try {
            var d = new ObjC.Object(a[3]);
            var s = d.bytes().readUtf8String(d.length());
            if (s) v89emit('resp_body', {body: s.slice(0, 800)});
          } catch (e) {}
        }
      });
    }
  } catch (e) {}
}

/* ── chạy ── */
setTimeout(function () {
  TARGETS.forEach(function (t) {
    if (t.type === 'objc') v89safe(function () { v89hookObjc(t); }, t.cls + t.sel);
    else v89safe(function () { v89hookC(t); }, t.name);
  });
  v89safe(v89udidGuard, 'udid');
  v89safe(v89unpin, 'unpin');
  v89safe(v89redirect, 'redirect');
  v89safe(v89logNet, 'lognet');
  v89emit('ready', {targets: TARGETS.length, bundle: CFG.bundle});
}, 1200);
"""


def gen_hooks(targets: Sequence[Dict[str, Any]], bundle_id: str = "", udid: str = "",
              mock_host: str = "", image_base: int = 0x100000000) -> str:
    """Sinh hook Frida trỏ đúng target (class+selector / address)."""
    u = udid or ""
    if _vip is not None:
        try:
            u = _vip.normalize_udid(udid)
        except Exception:  # noqa: BLE001
            u = udid or ""
    items = []
    for t in targets:
        if t.get("type") == "objc":
            items.append({"type": "objc", "cls": t["class"], "sel": t["selector"],
                          "score": t["score"], "kind": t["kind"], "ret": t["ret"]})
        else:
            items.append({"type": "cfunc", "name": t["name"], "addr": t["addr"],
                          "score": t["score"], "kind": t["kind"], "ret": t["ret"]})
    return (HOOK_BASE
            .replace("__VERSION__", VERSION)
            .replace("__BUNDLE__", (bundle_id or "").replace('"', ""))
            .replace("__UDID__", u)
            .replace("__MOCK__", (mock_host or "").replace('"', ""))
            .replace("__IMAGE_BASE__", str(int(image_base or 0x100000000)))
            .replace("__TARGETS__", json.dumps(items, ensure_ascii=False, indent=2)))


def _patterns() -> List[Tuple[bytes, bytes, str]]:
    if _vip is not None and getattr(_vip, "ARM64_FALSE_TRUE", None):
        return list(_vip.ARM64_FALSE_TRUE)
    return [(bytes.fromhex("00008052c0035fd6"), bytes.fromhex("20008052c0035fd6"),
             "mov w0,#0;ret → #1")]


def plan_patches(scan_res: Dict[str, Any], targets: Sequence[Dict[str, Any]],
                 fallback_limit: int = 25) -> Dict[str, Any]:
    """Với mỗi target đọc đúng IMP rồi tạo patch; không khớp thì dò ±0x100."""
    if not scan_res.get("ok"):
        return {"ok": False, "error": "scan chưa ok", "patches": []}
    binary = Path(scan_res["binary"])
    data = binary.read_bytes()
    parsed = _dp.parse(data)
    if not parsed.get("ok"):
        return {"ok": False, "error": "parse Mach-O lỗi", "patches": []}
    sl = max(parsed["slices"], key=lambda s: s.size)
    sections = list(sl.sections())
    pats = _patterns()
    patches: List[Dict[str, Any]] = []
    used: set = set()
    misses: List[Dict[str, Any]] = []
    from_target = 0

    def offsets_for(vaddr: int) -> List[int]:
        """Ứng viên offset cho 1 vaddr: theo segment, theo section, theo rekit.

        Có app khai __TEXT fileoff lệch (hoặc section addr không suy ra từ segment),
        nên phải thử nhiều cách rồi chọn cách khớp byte thật — không đoán.
        """
        cands: List[int] = []
        try:
            off = sl.vaddr_to_offset(vaddr)
            if off is not None:
                cands.append(int(off))
        except Exception:  # noqa: BLE001
            pass
        for sec in sections:
            try:
                addr, size, off = int(sec.addr), int(sec.size), int(sec.offset)
            except Exception:  # noqa: BLE001
                continue
            if size and addr <= vaddr < addr + size:
                cands.append(off + (vaddr - addr))
        if _rk is not None:
            try:
                off = _rk.vaddr_to_offset(data, vaddr)
                if off is not None:
                    cands.append(int(off))
            except Exception:  # noqa: BLE001
                pass
        seen_o: set = set()
        out: List[int] = []
        for c in cands:
            if 0 <= c <= len(data) - 8 and c not in seen_o:
                seen_o.add(c)
                out.append(c)
        return out

    def in_text(off: int) -> bool:
        for s in sections:
            if getattr(s, "sectname", "") in ("__text", "__stubs"):
                if int(s.offset) <= off < int(s.offset) + int(s.size):
                    return True
        return False

    for t in targets:
        label = (f"{t['class']} {t['selector']}" if t.get("type") == "objc"
                 else str(t.get("name")))
        offsets = offsets_for(int(t["addr"]))
        if not offsets:
            misses.append({"target": label, "reason": "không map được vaddr → offset"})
            continue
        hit = None
        for off in offsets:
            for old, new, plabel in pats:
                if data[off:off + len(old)] == old:
                    hit = (off, old, new, plabel)
                    break
            if hit:
                break
        if hit is None:
            found = []
            for off in offsets:
                for delta in range(-0x100, 0x100 + 1, 4):
                    probe = off + delta
                    if probe < 0 or probe + 8 > len(data) or not in_text(probe):
                        continue
                    for old, new, plabel in pats:
                        if data[probe:probe + len(old)] == old:
                            found.append((probe, old, new, plabel))
            # dedupe theo offset (nhiều ứng viên có thể trỏ cùng chỗ)
            uniq = {}
            for f in found:
                uniq.setdefault(f[0], f)
            found = list(uniq.values())
            if len(found) == 1:
                hit = found[0]
            elif len(found) > 1:
                misses.append({"target": label,
                               "reason": f"quanh IMP có {len(found)} chỗ khớp — không vá mù",
                               "candidates": [_hex(f[0]) for f in found[:6]]})
                continue
        if hit is None:
            misses.append({"target": label, "reason": "IMP không phải mẫu return-false"})
            continue
        poff, old, new, plabel = hit
        if poff in used:
            misses.append({"target": label, "reason": f"dùng chung IMP {_hex(poff)}"})
            continue
        if not in_text(poff):
            misses.append({"target": label, "reason": "offset ngoài __text/__stubs"})
            continue
        used.add(poff)
        from_target += 1
        patches.append({"offset": poff, "expect": old.hex(), "bytes": new.hex(),
                        "label": f"{label} @{_hex(t['addr'])} ({plabel})"})

    fallback: List[Dict[str, Any]] = []
    if not patches:
        for s in sections:
            if getattr(s, "sectname", "") != "__text":
                continue
            start, size = int(s.offset), int(s.size)
            chunk = data[start:start + size]
            for old, new, plabel in pats:
                pos = chunk.find(old)
                while pos >= 0 and len(fallback) < fallback_limit:
                    off = start + pos
                    if off not in used:
                        used.add(off)
                        fallback.append({"offset": off, "expect": old.hex(),
                                         "bytes": new.hex(),
                                         "label": f"fallback {plabel} @{_hex(off)}"})
                    pos = chunk.find(old, pos + 1)
                if len(fallback) >= fallback_limit:
                    break
        patches.extend(fallback)

    return {"ok": bool(patches), "patches": patches, "misses": misses,
            "fallback_used": bool(fallback), "from_target": from_target}


SUCCESS_MAP: Dict[str, Any] = {
    "status": "success", "result": "success", "message": "OK", "msg": "OK",
    "success": True, "valid": True, "isvalid": True, "is_vip": True, "isvip": True,
    "isvipuser": True, "is_premium": True, "ispremium": True, "premium": True,
    "vip": True, "pro": True, "ispro": True, "paid": True, "ispurchased": True,
    "is_purchased": True, "unlocked": True, "isunlocked": True, "active": True,
    "activated": True, "isactivated": True, "licensed": True, "islicensed": True,
    "trial": False, "istrial": False, "trial_expired": False, "expired": False,
    "expire": "2099-12-31T23:59:59Z", "expiry": "2099-12-31T23:59:59Z",
    "expires_at": "2099-12-31T23:59:59Z", "expire_at": "2099-12-31T23:59:59Z",
    "expire_date": "2099-12-31T23:59:59Z", "end_date": "2099-12-31T23:59:59Z",
    "code": 0, "error": None, "err": None, "errors": None,
    "balance": 999999, "credits": 999999, "remaining": 999999, "days_left": 3650,
    "max_devices": 999, "device_limit": 999, "plan": "lifetime", "tier": "pro",
}


def derive_success(obj: Any, depth: int = 0) -> Any:
    """Biến response bắt được thành response 'hợp lệ' (giữ field, đổi giá trị)."""
    if depth > 8:
        return obj
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            low = str(k).lower()
            if low in SUCCESS_MAP:
                out[k] = SUCCESS_MAP[low]
            elif isinstance(v, (dict, list)):
                out[k] = derive_success(v, depth + 1)
            elif isinstance(v, bool):
                out[k] = True
            elif isinstance(v, int) and not isinstance(v, bool):
                out[k] = max(v, 0)
            else:
                out[k] = v
        return out
    if isinstance(obj, list):
        return [derive_success(v, depth + 1) for v in obj[:20]]
    return obj


def mock_from_capture(capture: Path) -> Dict[str, Any]:
    """Đọc capture.jsonl → map endpoint → payload 'hợp lệ' để mock trả về."""
    capture = Path(capture)
    if not capture.exists():
        return {"ok": False, "error": f"không thấy capture: {capture}"}
    events: List[Dict[str, Any]] = []
    for line in capture.read_text("utf-8", "ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except Exception:  # noqa: BLE001
            continue
    mapping: Dict[str, Any] = {}
    for ev in events:
        url = str(ev.get("url") or ev.get("endpoint") or "")
        body = ev.get("response") if "response" in ev else ev.get("resp")
        if isinstance(body, str):
            try:
                body = json.loads(body)
            except Exception:  # noqa: BLE001
                continue
        if not isinstance(body, (dict, list)):
            continue
        path = re.sub(r"^https?://[^/]+", "", url) or "/"
        mapping[path] = {"original": body, "success": derive_success(body)}
    return {"ok": bool(mapping), "endpoints": mapping, "count": len(mapping),
            "error": None if mapping else "capture không có response JSON nào đọc được"}


def _apply_patches(ipa: Path, patches: Sequence[Dict[str, Any]], work: Path) -> Dict[str, Any]:
    """Bung IPA sạch → vá → đóng gói lại (giữ nguyên phần còn lại của app)."""
    if _rk is None or _vip is None:
        return {"ok": False, "error": "thiếu module nền"}
    tmp = _mkdir(Path(work) / f"patch_{_now()}")
    res = _rk.unpack_ipa(Path(ipa), tmp)
    if not res.get("ok"):
        shutil.rmtree(tmp, ignore_errors=True)
        return {"ok": False, "error": res.get("error")}
    binary: Path = res["binary"]
    out = _vip.patch_vip(binary, patches, Path(work))
    artifact = ""
    if out.get("ok"):
        artifact = str(Path(work) / f"{Path(ipa).stem}-patched-{_now()}.ipa")
        _rk.rezip_ip_unchecked(tmp, Path(artifact))
    shutil.rmtree(tmp, ignore_errors=True)
    out["artifact"] = artifact
    return out


def auto_crack(ipa: Path, work: Path, udid: str = "", mock_host: str = "", port: int = 8080,
               capture: Optional[Path] = None, do_patch: bool = True, do_sign: bool = True,
               do_hooks: bool = True, max_targets: int = 24,
               make_zip: bool = True, do_inject: bool = True,
               gadget_version: str = "") -> Dict[str, Any]:
    """Một đường chạy đầy đủ. Trả report + kit + zip + artifact."""
    ipa = Path(ipa)
    work = _mkdir(Path(work))
    started = _now()
    steps: List[Dict[str, Any]] = []
    res: Dict[str, Any] = {"ok": False, "version": VERSION, "ipa": str(ipa), "steps": steps}

    sc = scan(ipa, work)
    if not sc.get("ok"):
        res["error"] = sc.get("error")
        return res
    steps.append({"step": "scan", "ok": True,
                  "detail": f"{len(sc['classes'])} class · {sc['objc_methods']} method · "
                            f"{len(sc['symbols'])} symbol · {len(sc['urls'])} url"})

    cls: Dict[str, Any] = {}
    if _vip is not None:
        try:
            cls = _vip.classify_ipa(ipa, work)
        except Exception as exc:  # noqa: BLE001
            cls = {"ok": False, "error": str(exc)}
    steps.append({"step": "classify", "ok": bool(cls.get("ok")),
                  "detail": f"kind={cls.get('kind')} ({cls.get('confidence')})"})

    targets = rank_targets(sc, max_targets=max_targets)
    steps.append({"step": "rank", "ok": bool(targets),
                  "detail": f"{len(targets)} target bản quyền"})

    kit = _mkdir(work / f"vip_auto_{started}")
    hooks_dir = _mkdir(kit / "hooks")
    tools_dir = _mkdir(kit / "tools")
    mh = mock_host or f"http://127.0.0.1:{port}"

    js_info: Dict[str, Any] = {}
    js_text = ""
    if do_hooks:
        _m28 = _load_v28()
        kb = _m28.get("keybypass")
        if kb is not None:
            # 4 tầng: RESPONSE + STATE + UI + TARGET — chạy được cả khi không
            # tìm thấy target nào (app Swift/Flutter/Unity không có selector ObjC).
            b = kb.build_bypass_js(sc, targets, sc.get("bundle_id", ""), udid, mh,
                                   sc.get("image_base", 0))
            js_text = b["js"]
            check = kb.js_sanity(js_text)
            for nm in ("keybypass.js", "auto_hook.js"):
                (hooks_dir / nm).write_text(js_text, "utf-8")
            js_info = {"file": str(hooks_dir / "auto_hook.js"),
                       "alias": str(hooks_dir / "keybypass.js"),
                       "check": check, "bytes": len(js_text),
                       "layers": b["stats"],
                       "learned": {"state_keys": b["state_keys"][:12],
                                   "resp_fields": b["resp_fields"][:12],
                                   "urls": b["urls"][:6]}}
            steps.append({"step": "hooks", "ok": bool(check.get("ok")),
                          "detail": (f"keybypass 4 tầng · RESPONSE({b['stats']['resp_fields']}) "
                                     f"· STATE({b['stats']['state_keys']}) · UI · "
                                     f"TARGET({len(targets)}) · {check.get('lines', 0)} dòng")})
        elif _vip is not None:
            js_text = gen_hooks(targets, sc.get("bundle_id", ""), udid, mh,
                                sc.get("image_base", 0))
            path = hooks_dir / "auto_hook.js"
            path.write_text(js_text, "utf-8")
            check = _vip.js_sanity(js_text)
            js_info = {"file": str(path), "check": check, "bytes": len(js_text),
                       "fallback": "keybypass.py thiếu — dùng hook 2.7 (chỉ target)"}
            steps.append({"step": "hooks", "ok": bool(check.get("ok")),
                          "detail": f"auto_hook.js (2.7 fallback, {len(targets)} target)"})
        else:
            steps.append({"step": "hooks", "ok": False, "detail": "thiếu module hook"})

    patch_res: Dict[str, Any] = {}
    patched_ipa = ""
    if sc.get("encrypted") and (do_patch or do_inject):
        patch_res = {"ok": False, "skipped": True,
                     "error": "binary còn FairPlay (crypt_id ≠ 0) — không vá, không chèn",
                     "hint": ("app tải từ App Store còn mã hoá: phải dump bộ nhớ trên máy "
                              "đã jailbreak trước, rồi đưa bản đã giải mã vào lại")}
        steps.append({"step": "patch", "ok": False,
                      "detail": "bỏ qua: FairPlay còn bật (cần dump trước)"})
    elif do_patch or do_inject:
        plan = plan_patches(sc, targets) if do_patch else {"ok": True, "patches": []}
        use_patches = plan.get("patches") or [] if do_patch else []
        merged = apply_patch_and_gadget(
            ipa, work, use_patches, hook_js=js_text,
            inject=do_inject, gadget_version=gadget_version)
        patch_res = merged
        patch_res["plan_misses"] = plan.get("misses")
        patch_res["fallback_used"] = plan.get("fallback_used")
        patch_res["patches"] = use_patches
        for st in merged.get("steps") or []:
            if st.get("step") in ("patch", "inject", "repack"):
                steps.append(st)
        if merged.get("ok"):
            patched_ipa = merged.get("artifact") or ""
        if merged.get("warning"):
            steps.append({"step": "inject", "ok": False, "detail": merged["warning"]})
    else:
        steps.append({"step": "patch", "ok": True, "detail": "bỏ qua theo yêu cầu"})

    sign_res: Dict[str, Any] = {}
    target_ipa = Path(patched_ipa) if patched_ipa else ipa
    if do_sign and _sign is not None:
        sign_res = _sign.sign_ipa(target_ipa, work, bundle_id=sc.get("bundle_id", ""))
        if sign_res.get("ok"):
            target_ipa = Path(sign_res["artifact"])
        steps.append({"step": "sign", "ok": bool(sign_res.get("ok")),
                      "detail": _sign.summarize(sign_res)})
    elif do_sign:
        steps.append({"step": "sign", "ok": False, "detail": "thiếu ipasign.py"})

    mock_info: Dict[str, Any] = {}
    if _vip is not None:
        try:
            mock_code = _vip.gen_mock_server(port, sc.get("urls"), udid or "",
                                             sc.get("bundle_id", ""),
                                             (cls.get("kind") or "unknown"), ipa.name)
            (tools_dir / "mock_server.py").write_text(mock_code, "utf-8")
            mock_info = {"file": str(tools_dir / "mock_server.py"), "port": port}
        except Exception as exc:  # noqa: BLE001
            mock_info = {"error": str(exc)}
    derived: Dict[str, Any] = {}
    if capture:
        derived = mock_from_capture(Path(capture))
        if derived.get("ok"):
            (tools_dir / "mock_payloads.json").write_text(
                json.dumps(derived["endpoints"], ensure_ascii=False, indent=2), "utf-8")
            mock_info["derived"] = str(tools_dir / "mock_payloads.json")
            mock_info["derived_count"] = derived.get("count")
    steps.append({"step": "mock", "ok": bool(mock_info and not mock_info.get("error")),
                  "detail": "mock_server.py" + (" + mock_payloads.json" if derived.get("ok") else "")})

    res.update({
        "ok": True, "bundle_id": sc.get("bundle_id"), "version_app": sc.get("version"),
        "encrypted": sc.get("encrypted"), "arch": sc.get("arch"),
        "kind": cls.get("kind"), "confidence": cls.get("confidence"),
        "targets": targets, "hooks": js_info, "patch": patch_res,
        "inject": patch_res.get("inject") or {},
        "hook_ready": bool(js_text) and bool((patch_res.get("inject") or {}).get("ok")),
        "sign": sign_res, "mock": mock_info, "derived": derived,
        "steps_n": len(steps), "elapsed": _now() - started,
        "artifact": str(target_ipa) if target_ipa and Path(target_ipa).exists() else "",
        "kit": str(kit),
    })
    res["report"] = report_md(res, sc)
    (kit / "BAO_CAO_VIP_AUTO.md").write_text(res["report"], "utf-8")
    (kit / "targets.json").write_text(
        json.dumps({"targets": targets, "patch": patch_res.get("patches"),
                    "misses": patch_res.get("plan_misses")},
                   ensure_ascii=False, indent=2), "utf-8")

    if make_zip:
        z = work / f"V89-VIP-AUTO_{started}.zip"
        with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
            for f in sorted(kit.rglob("*")):
                if f.is_file():
                    zf.write(f, f.relative_to(kit.parent).as_posix())
            if res["artifact"] and Path(res["artifact"]).exists():
                zf.write(res["artifact"], Path(res["artifact"]).name)
        res["zip"] = str(z)
    if sc.get("_tmp"):
        shutil.rmtree(sc["_tmp"], ignore_errors=True)
    return res


def report_md(res: Dict[str, Any], sc: Dict[str, Any]) -> str:
    L: List[str] = []
    L.append(f"# V89 VIP AUTO — báo cáo crack (v{VERSION})\n")
    if not res.get("ok"):
        L.append(f"❌ lỗi: `{res.get('error')}`\n")
        return "\n".join(L)
    L.append(f"- IPA: `{Path(res['ipa']).name}` · bundle `{res.get('bundle_id')}` "
             f"v{res.get('version_app')} · {res.get('arch')}")
    L.append(f"- Key: **{res.get('kind')}** ({res.get('confidence')}) · "
             f"FairPlay: **{'BẬT' if res.get('encrypted') else 'tắt'}**")
    L.append(f"- Thời gian: {res.get('elapsed')}s · {res.get('steps_n')} bước\n")

    L.append("## 1. Đã soi được gì\n")
    L.append(f"- ObjC: {len(sc.get('classes') or [])} class / {sc.get('objc_methods')} method · "
             f"Swift symbol: {sc.get('swift_symbols')} · symbol tổng: {len(sc.get('symbols') or [])}")
    L.append(f"- Endpoint: {len(sc.get('urls') or [])} · JWT: {len(sc.get('jwts') or [])} · "
             f"framework: {', '.join(sc.get('frameworks') or []) or '—'}")
    if sc.get("keywords"):
        L.append("- Chuỗi khoá nghi vấn: " + ", ".join(f"`{s}`" for s in sc["keywords"][:8]))
    L.append("")

    L.append("## 2. Target bản quyền xếp hạng\n")
    if not res.get("targets"):
        L.append("_Không tìm thấy class/selector/hàm nào khớp từ khoá bản quyền._\n\n"
                 "App này check license kiểu khác (server thuần, obfuscate, Flutter/Unity…) "
                 "→ dùng hook mạng + mock server, hoặc soi tay bằng `/deep`.\n")
    else:
        L.append("| # | loại | đích | điểm | trả về | lý do |")
        L.append("|---|------|------|------|--------|-------|")
        for i, t in enumerate(res["targets"][:20], 1):
            dest = (f"`{t['class']} {t['selector']}`" if t["type"] == "objc"
                    else f"`{t['name']}` @{_hex(t['addr'])}")
            L.append(f"| {i} | {t['type']} | {dest} | {t['score']} | {t['ret']} | "
                     f"{', '.join(t['why'][:4])} |")
        L.append("")

    inj = res.get("inject") or {}
    L.append("## 2.8 · Gadget đã vào app chưa? (quan trọng nhất)\n")
    if inj.get("ok"):
        L.append("- ✅ `Frameworks/FridaGadget.dylib` đã chèn + `LC_LOAD_DYLIB` "
                 f"`{inj.get('lc_path')}`")
        L.append(f"- ✅ `Frameworks/FridaGadget.config` → tự nạp `auto_hook.js` "
                 f"(mode {((inj.get('config') or {}).get('mode'))})")
        if inj.get("thin"):
            L.append(f"- ✅ thin arm64: {inj.get('gadget_size', 0) // 1024 // 1024}MB "
                     "(bản universal 39MB → 1 kiến trúc)")
        L.append("- → **mở app là hook tự chạy, không cần cắm máy tính, không cần jailbreak**")
    elif inj:
        L.append(f"- ❌ {inj.get('error')}")
        if inj.get("hint"):
            L.append(f"- 👉 {inj.get('hint')}")
        L.append("- → hook **KHÔNG chạy**; app vẫn mở được nhưng key sẽ vẫn chặn")
    else:
        L.append("- (không chèn — chạy với --noinject)")
    L.append("")
    L.append("## 3. Hook Frida (2.8 — 4 tầng, không cần biết tên hàm app)\n")
    if res.get("hooks"):
        chk = res["hooks"].get("check") or {}
        lay = res["hooks"].get("layers") or {}
        lrn = res["hooks"].get("learned") or {}
        L.append(f"- `hooks/auto_hook.js` — {res['hooks'].get('bytes')} byte, "
                 f"JS syntax: {'OK' if chk.get('ok') else 'LỖI'}")
        L.append(f"- **RESPONSE** ({lay.get('resp_fields')} field): server trả invalid → ép thành "
                 "hợp lệ ngay trên máy (quyết định thật nằm ở đây với app có ô nhập key)")
        L.append(f"- **STATE** ({lay.get('state_keys')} khoá): NSUserDefaults/Keychain "
                 "ép 'đã kích hoạt'")
        L.append(f"- **UI** (FORMAT {lay.get('key_templates', 0)} mẫu): tự sinh key đúng định dạng "
                 "→ tự điền → tự bấm nút kích hoạt")
        L.append(f"- **TARGET** ({lay.get('targets')}): hook hàm ObjC tìm được trả true")
        L.append("- Kèm: UDID nil guard (chặn crash force-unwrap), SSL unpin, redirect request "
                 "license về mock, log `[RESP]`/`[STATE]`/`[UI]`/`[FMT]`/`[TGT]` để soi.")
        if lrn.get("state_keys"):
            L.append("- Khoá state học từ app: " +
                     ", ".join(f"`{k}`" for k in lrn["state_keys"][:8]))
        if lrn.get("resp_fields"):
            L.append("- Field response học từ app: " +
                     ", ".join(f"`{k}`" for k in lrn["resp_fields"][:8]))
    else:
        L.append("- Không sinh hook.")
    L.append("")

    L.append("## 4. Patch binary\n")
    p = res.get("patch") or {}
    if p.get("skipped"):
        L.append(f"- ⛔ bỏ qua: {p.get('error')}")
        L.append(f"- 👉 {p.get('hint')}")
    elif p.get("ok"):
        L.append(f"- ✅ vá **{p.get('count', len(p.get('patches') or []))}** chỗ, "
                 f"backup: `{p.get('backup')}`")
        for row in (p.get("patches") or [])[:20]:
            L.append(f"  - `{row.get('label')}` @{_hex(row.get('offset'))}: "
                     f"`{row.get('expect')}` → `{row.get('bytes')}`")
        if p.get("fallback_used"):
            L.append("- ⚠️ dùng fallback (quét __text) vì không khớp IMP của target nào — "
                     "kiểm tra lại bằng `/deep` trước khi cài.")
        for m in (p.get("plan_misses") or [])[:8]:
            L.append(f"  - ↷ bỏ `{m.get('target')}`: {m.get('reason')}")
    elif p:
        L.append(f"- ❌ {p.get('error')}")
    else:
        L.append("- (không chạy)")
    L.append("")

    L.append("## 5. Ký lại\n")
    s = res.get("sign") or {}
    if s.get("ok"):
        v = s.get("verify") or {}
        L.append(f"- ✅ ký bằng **{s.get('tool')}** · {len(s.get('signed') or [])} binary · "
                 f"{v.get('n_code')} page hash OK · ident `{v.get('ident')}`")
        L.append(f"- artifact: `{Path(s.get('artifact', '')).name}`")
    elif s:
        L.append(f"- ⚠️ {s.get('error')}")
        for sk in (s.get("skipped") or [])[:4]:
            L.append(f"  - `{sk.get('file')}`: {sk.get('error')}")
    else:
        L.append("- (không chạy)")
    L.append("")

    L.append("## 6. Mock license server\n")
    if res.get("mock"):
        L.append(f"- `tools/mock_server.py` — port {res['mock'].get('port')}")
        if res["mock"].get("derived"):
            L.append(f"- `tools/mock_payloads.json` — {res['mock'].get('derived_count')} endpoint "
                     f"lấy từ capture thật, đã đổi sang trạng thái hợp lệ")
    L.append("")

    L.append("## 7. Chạy thực tế\n```bash")
    L.append("# 1) máy jailbreak có frida-server:")
    L.append(f"frida -U -f {res.get('bundle_id')} -l hooks/auto_hook.js --no-pause")
    L.append("# 2) mock license server:")
    L.append("python3 tools/mock_server.py --port 8080")
    L.append("---\n")
    L.append("## Còn hiện ô nhập key thì soi ở đâu\n")
    L.append("Mở app, nhập key bất kỳ, xem log Frida (`frida -U -n <app> ` hoặc "
             "`idevicesyslog` nếu gadget ghi log):\n")
    L.append("| Thấy gì trong log | Nghĩa là | Xử lý |")
    L.append("|---|---|---|")
    L.append("| `[RESP]` | server quyết định — đã sửa response thành hợp lệ | nếu vẫn chặn: "
             "capture request (`--capture`), xem field thật rồi thêm vào `RESP_FIELDS` |")
    L.append("| `[STATE]` | app đọc trạng thái cục bộ | khoá lạ chưa học được → thêm tên khoá "
             "vào `STATE_KEYS` |")
    L.append("| `[UI] điền key` + `[UI] bấm nút` | đã tự điền + tự bấm | nếu key sai định dạng: "
             "đổi `CFG.autoFillKey` |")
    L.append("| `[TGT]` | hàm ObjC đã tìm được bị ép trả true | — |")
    L.append("| **không có dòng nào** | hook không chạy | gadget chưa vào / app chưa mở lại / "
             "dùng bản IPA cũ |")
    L.append("")
    L.append("3 điều kiện để hook chạy: ① IPA này (bản có gadget) ② đã cài lại app "
             "③ app build arm64 (không phải app cũ 32-bit).\n")
    L.append("---\n")
    L.append("# 3) binary còn FairPlay → dump trước rồi mới patch:")
    L.append("python3 tools/dump_host.py <bundle_id> decrypted.bin")
    L.append("```\n")

    L.append("## 8. Giới hạn (nói thật)\n")
    L.append("- Binary tải từ App Store còn FairPlay → không giải mã được chỉ từ file IPA, "
             "phải dump từ máy đã jailbreak.")
    L.append("- App attestation (App Attest/DeviceCheck) hoặc pinning cứng trong C++ "
             "→ có thể cần thêm bước tay.")
    L.append("- Ký ad-hoc không có CMS của Apple → sideload được, không lên App Store.")
    return "\n".join(L)


def summarize(res: Dict[str, Any]) -> str:
    if not res.get("ok"):
        return f"❌ {res.get('error')}"
    p = res.get("patch") or {}
    s = res.get("sign") or {}
    bits = [f"{len(res.get('targets') or [])} target"]
    if p.get("skipped"):
        bits.append("patch: bỏ qua (FairPlay)")
    elif p.get("ok"):
        bits.append(f"vá {p.get('count', 0)} chỗ")
    else:
        bits.append("patch: không khớp")
    bits.append("ký OK" if s.get("ok") else "ký: chưa")
    return " · ".join(bits)


def _main(argv: Optional[List[str]] = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="V89 VIP AUTO — crack IPA theo phân tích")
    ap.add_argument("ipa")
    ap.add_argument("--out", default="./vip_auto_out")
    ap.add_argument("--udid", default="")
    ap.add_argument("--mock-host", default="")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--capture", default="")
    ap.add_argument("--scan-only", action="store_true")
    ap.add_argument("--no-patch", action="store_true")
    ap.add_argument("--no-sign", action="store_true")
    a = ap.parse_args(argv)
    work = _mkdir(Path(a.out))
    if a.scan_only:
        sc = scan(Path(a.ipa), work)
        if not sc.get("ok"):
            print("❌", sc.get("error"))
            return 1
        print(f"bundle={sc['bundle_id']} v{sc['version']} arch={sc['arch']} "
              f"encrypted={sc['encrypted']}")
        print(f"class={len(sc['classes'])} method={sc['objc_methods']} "
              f"symbol={len(sc['symbols'])} url={len(sc['urls'])}")
        for t in rank_targets(sc):
            print(f"  [{t['score']}] {t['type']}: "
                  f"{t.get('class', '')} {t.get('selector', t.get('name', ''))} "
                  f"→ ret {t['ret']}  ({', '.join(t['why'][:4])})")
        return 0
    res = auto_crack(Path(a.ipa), work, a.udid, a.mock_host, a.port,
                     Path(a.capture) if a.capture else None,
                     not a.no_patch, not a.no_sign)
    print(res.get("report") or res.get("error"))
    print("\n" + summarize(res))
    if res.get("zip"):
        print("ZIP:", res["zip"])
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(_main())


# ═══════════════════════════════════════════════════════════════════
#  2.8 — patch + gadget + hook trong MỘT lần bung IPA
#  Vì sao phải gộp: 2.7 chỉ sinh auto_hook.js ra file rời. Trên máy chưa
#  jailbreak file đó không bao giờ được nạp → hook vô nghĩa. Muốn hook chạy
#  thật phải: chèn FridaGadget.dylib + LC_LOAD_DYLIB + config + ký lại.
# ═══════════════════════════════════════════════════════════════════

def _load_v28():
    """Nạp 2 module mới, không làm chết bot nếu thiếu."""
    mods = {}
    for name in ("keybypass", "dylibinject"):
        try:
            mods[name] = __import__(name)
        except Exception as exc:  # noqa: BLE001
            mods[name] = None
            print(f"[vip_auto] thiếu {name}: {exc}", file=sys.stderr)
    return mods


def apply_patch_and_gadget(ipa: Path, work: Path, patches: Sequence[Dict[str, Any]],
                           hook_js: str = "", inject: bool = True,
                           gadget_cache: Optional[Path] = None,
                           gadget_version: str = "",
                           hook_name: str = "auto_hook.js") -> Dict[str, Any]:
    """Bung IPA 1 lần: vá byte → thả hook js → chèn gadget → đóng gói lại.

    KHÔNG ký ở đây (ipasign lo sau), vì sau khi chèn load command là signature chết.
    """
    if _rk is None:
        return {"ok": False, "error": "thiếu rekit.py"}
    m = _load_v28()
    kb = m.get("keybypass")
    di = m.get("dylibinject")

    tmp = _mkdir(Path(work) / f"v28_{_now()}")
    res = _rk.unpack_ipa(Path(ipa), tmp)
    if not res.get("ok"):
        shutil.rmtree(tmp, ignore_errors=True)
        return {"ok": False, "error": res.get("error")}
    binary: Path = res["binary"]
    app_dir = Path(binary).parent
    report: Dict[str, Any] = {"ok": False, "steps": []}

    # 1) patch byte
    if patches:
        pr = _vip.patch_vip(binary, patches, Path(work)) if _vip is not None else {"ok": False}
        report["patch"] = pr
        report["steps"].append({"step": "patch", "ok": bool(pr.get("ok")),
                                "detail": f"{pr.get('count', 0)} chỗ"})
    else:
        report["steps"].append({"step": "patch", "ok": True, "detail": "không có patch"})

    # 2) thả hook js vào Frameworks
    hook_path = ""
    if hook_js:
        fw = app_dir / "Frameworks"
        fw.mkdir(parents=True, exist_ok=True)
        hp = fw / hook_name
        hp.write_text(hook_js, "utf-8")
        hook_path = str(hp)
        report["steps"].append({"step": "hook_js", "ok": True, "detail": hp.name})

    # 3) chèn gadget
    if inject and di is not None:
        cache = Path(gadget_cache or (Path(work) / "gadget_cache"))
        got = di.ensure_gadget(cache, gadget_version)
        if not got.get("ok"):
            report["inject"] = got
            report["steps"].append({"step": "inject", "ok": False,
                                    "detail": str(got.get("error"))[:100]})
            report["warning"] = ("không chèn được gadget → hook sẽ KHÔNG chạy "
                                 "trên máy chưa jailbreak; vẫn vá tĩnh được")
        else:
            inj = di.install_gadget(app_dir, Path(got["path"]), hook_name,
                                    cache_dir=cache)
            report["inject"] = inj
            report["steps"].append({"step": "inject", "ok": bool(inj.get("ok")),
                                    "detail": di.summarize(inj)})
    elif inject:
        report["steps"].append({"step": "inject", "ok": False,
                                "detail": "thiếu dylibinject.py"})

    # 4) đóng gói lại
    artifact = str(Path(work) / f"{Path(ipa).stem}-v28-{_now()}.ipa")
    rz = _rk.rezip_ip_unchecked(tmp, Path(artifact))
    shutil.rmtree(tmp, ignore_errors=True)
    if not (isinstance(rz, dict) and rz.get("ok") is False):
        size = Path(artifact).stat().st_size if Path(artifact).exists() else 0
        report["ok"] = bool(size > 0)
        report["artifact"] = artifact if size else ""
        report["size"] = size
        report["steps"].append({"step": "repack", "ok": bool(size),
                                "detail": f"{size // 1024}KB"})
    else:
        report["error"] = str(rz)
    report["hook_path"] = hook_path
    return report
