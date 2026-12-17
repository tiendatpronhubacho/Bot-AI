#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mega.py - MEGA CRACK ALL v4 (V89 CODE FACTORY)

Mot cau chay het: unpack -> fingerprint -> objc -> strings -> antidetect ->
patch tinh (byte that, co verify) -> hook Frida (theo class/selector THAT) ->
mock license server (test that) -> verify hook -> resign -> repack (doc lai zip
de xac nhan byte da doi) -> bao cao.

Nguyen tac: khong bao "da crack" neu chi sinh file JS. Moi lop co status
ok / skip / fail va ly do that. Crack tinh chi tinh khi byte trong __text
da bi doi va doc lai tu file .ipa da dong goi van thay byte moi.
"""
from __future__ import annotations

import json
import os
import plistlib
import random
import re
import shutil
import socket
import string
import struct
import subprocess
import sys
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

try:  # cho phep chay truc tiep
    sys.path.insert(0, str(Path(__file__).resolve().parent))
except Exception:
    pass

import objcmeta  # noqa: E402
import universal as U  # noqa: E402

VERSION = "4.1"

# ─────────────────────────────────────────────────────────────────────────────
# Regex nhan dien cua gate / key / endpoint
# ─────────────────────────────────────────────────────────────────────────────
KEY_FORMAT_RE = [
    r"[A-Z]{2,6}-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}",
    r"\^\[A-Z0-9\]\{4\}",
    r"key.{0,20}format",
    r"invalid.{0,20}key",
    r"license.{0,20}key",
    r"ma.{0,6}kich.{0,6}hoat",
    r"nhap.{0,10}key",
]
ENDPOINT_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,160}")
ALERT_KW = ["license", "key", "ban quyen", "bản quyền", "activated", "activation",
            "vip", "premium", "subscri", "trial", "purchase", "restore", "expired"]


# ─────────────────────────────────────────────────────────────────────────────
# Stage
# ─────────────────────────────────────────────────────────────────────────────
@dataclass
class Stage:
    no: int
    key: str
    title: str
    ok: bool = False
    status: str = "pending"          # ok | skip | fail
    error: str = ""
    ms: int = 0
    result: Any = None
    note: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return {"no": self.no, "key": self.key, "title": self.title,
                "ok": self.ok, "status": self.status, "error": self.error,
                "note": self.note, "ms": self.ms,
                "result": _safe(self.result)}


def _safe(obj: Any, depth: int = 0) -> Any:
    """Cat gon result de serialize JSON khong no."""
    if depth > 3:
        return "..."
    if isinstance(obj, dict):
        return {str(k): _safe(v, depth + 1) for k, v in list(obj.items())[:40]}
    if isinstance(obj, (list, tuple)):
        return [_safe(v, depth + 1) for v in list(obj)[:40]]
    if isinstance(obj, (str, int, float, bool)) or obj is None:
        return obj
    return str(obj)[:200]


# ─────────────────────────────────────────────────────────────────────────────
# Helpers Mach-O
# ─────────────────────────────────────────────────────────────────────────────
def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _which(name: str) -> Optional[str]:
    return shutil.which(name)


def _cryptid(data: bytes) -> int:
    """Doc LC_ENCRYPTION_INFO(_64).cryptid. 0 = khong ma hoa FairPlay."""
    try:
        slices = U.parse_macho_slices(data)
    except Exception:
        return -1
    if not slices:
        return -1
    enc = getattr(slices[0], "encryption", None)
    if isinstance(enc, dict):
        try:
            return int(enc.get("cryptid") or 0)
        except Exception:
            pass
    if enc is not None and hasattr(enc, "cryptid"):
        return int(getattr(enc, "cryptid") or 0)
    # fallback: quet load command
    try:
        ncmds = struct.unpack_from("<I", data, 16)[0]
        off = 32
        for _ in range(ncmds):
            cmd, size = struct.unpack_from("<II", data, off)
            if cmd in (0x21, 0x2C):
                return struct.unpack_from("<I", data, off + 16)[0]
            if size <= 0:
                break
            off += size
    except Exception:
        return -1
    return 0


def _printable_strings(data: bytes, minlen: int = 4, limit: int = 200_000) -> List[str]:
    out: List[str] = []
    cur = bytearray()
    for b in data:
        if 32 <= b < 127:
            cur.append(b)
            continue
        if len(cur) >= minlen:
            out.append(cur.decode("ascii", "ignore"))
            if len(out) >= limit:
                return out
        cur.clear()
    if len(cur) >= minlen:
        out.append(cur.decode("ascii", "ignore"))
    return out


def _free_port(start: int = 18080) -> int:
    for p in range(start, start + 200):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", p))
                return p
            except OSError:
                continue
    return start


# ─────────────────────────────────────────────────────────────────────────────
# Hook JS generators (dung class/selector THAT tu binary)
# ─────────────────────────────────────────────────────────────────────────────
JS_LICENSE = r"""// 10_license_bypass.js - V89 MEGA CRACK ALL v4
// Hook theo OFFSET trong __text (khong can class da dang ky) + Int3 de nhin.
// Binary: __BINARY__   bundle: __BUNDLE__
(function () {
  var CFG = __CFG__;
  var TAG = "[V89]";
  function log(m) { try { console.log(TAG + " " + m); send({type: "v89_license", msg: String(m)}); } catch (e) {} }
  log("nap hook license: " + CFG.targets.length + " ham");

  var base = null;
  try { base = Module.findBaseAddress(CFG.binary); } catch (e) { log("findBaseAddress loi: " + e); }
  if (base === null) { log("KHONG thay base cua " + CFG.binary + " -> thu lai sau khi app load"); }

  var hit = 0;
  CFG.targets.forEach(function (t) {
    if (base === null) { return; }
    var addr = base.add(t.off);
    try {
      Interceptor.attach(addr, {
        onEnter: function () { this._t = Date.now(); },
        onLeave: function (retval) {
          hit++;
          var val = (t.kind === "bool") ? 1 : 1;
          log("GOI " + t.cls + " " + t.sign + t.sel + " -> ep " + (t.kind === "bool" ? "TRUE" : "1")
              + " (goi thu " + hit + ")");
          try { retval.replace(ptr(val)); } catch (e) { log("replace loi: " + e); }
        }
      });
    } catch (e) {
      log("attach loi " + t.cls + " " + t.sign + t.sel + ": " + e);
    }
  });

  // Duong 2: swizzle theo class (neu class da dang ky)
  if (typeof ObjC !== "undefined") {
    CFG.targets.forEach(function (t) {
      try {
        var K = (t.sign === "+") ? ObjC.classes[t.cls] : ObjC.classes[t.cls];
        if (!K) { return; }
        var proto = (t.sign === "+") ? K : K.prototype;
        var impl = (t.sign === "+") ? proto[t.sel] : proto[t.sel];
        if (!impl) { return; }
        Interceptor.attach(impl.implementation, {
          onLeave: function (rv) { try { rv.replace(ptr(1)); } catch (e) {} }
        });
      } catch (e) {}
    });
  }

  // Chay lai sau 2s phong khi class load tre
  setTimeout(function () {
    if (typeof ObjC === "undefined") { return; }
    var n = 0;
    CFG.targets.forEach(function (t) {
      try {
        var K = ObjC.classes[t.cls];
        if (!K) { return; }
        var proto = (t.sign === "+") ? K : K.prototype;
        if (!proto[t.sel]) { return; }
        Interceptor.attach(proto[t.sel].implementation, {
          onLeave: function (rv) { try { rv.replace(ptr(1)); n++; } catch (e) {} }
        });
        log("swizzle tre OK " + t.cls + " " + t.sign + t.sel);
      } catch (e) {}
    });
    log("swizzle tre xong, hook duoc " + n);
  }, 2000);
})();
"""

JS_UI_GATE = r"""// 11_ui_gate.js - chan alert/trang license + log chuoi gate
(function () {
  var CFG = __CFG__;
  var KW = CFG.keywords;
  function log(m) { try { console.log("[V89-gate] " + m); send({type: "v89_gate", msg: String(m)}); } catch (e) {} }

  function hit(txt) {
    if (!txt) { return false; }
    var s = String(txt).toLowerCase();
    for (var i = 0; i < KW.length; i++) { if (s.indexOf(KW[i]) >= 0) { return true; } }
    return false;
  }

  if (typeof ObjC === "undefined") { log("khong co ObjC runtime"); return; }

  // 1. Log + chan UIAlertController co noi dung license
  try {
    var AC = ObjC.classes.UIAlertController;
    Interceptor.attach(AC["+ alertControllerWithTitle:message:preferredStyle:"].implementation, {
      onEnter: function (args) {
        var t = new ObjC.Object(args[2]).toString();
        var m = new ObjC.Object(args[3]).toString();
        log("ALERT title=" + t + " | message=" + m);
        this._block = hit(t) || hit(m);
      }
    });
    var PRESENT = ObjC.classes.UIViewController["- presentViewController:animated:completion:"];
    Interceptor.attach(PRESENT.implementation, {
      onEnter: function (args) {
        try {
          var vc = new ObjC.Object(args[2]);
          var cls = vc.$className;
          if (cls.indexOf("UIAlertController") >= 0) {
            var t = vc.title() ? vc.title().toString() : "";
            var m = vc.message() ? vc.message().toString() : "";
            if (hit(t) || hit(m)) {
              log("CHAN alert gate: " + t + " | " + m);
              args[2] = ptr(0);
            }
          }
        } catch (e) {}
      }
    });
    log("da hook UI gate");
  } catch (e) { log("hook UI gate loi: " + e); }
})();
"""

JS_KEYFMT = r"""// 12_key_format.js - log regex/format key + bat ham check key tra bool
(function () {
  var CFG = __CFG__;
  function log(m) { try { console.log("[V89-key] " + m); send({type: "v89_key", msg: String(m)}); } catch (e) {} }
  if (typeof ObjC === "undefined") { log("khong co ObjC"); return; }

  try {
    var RE = ObjC.classes.NSRegularExpression;
    Interceptor.attach(RE["+ regularExpressionWithPattern:options:error:"].implementation, {
      onEnter: function (args) {
        try { log("pattern: " + new ObjC.Object(args[2]).toString()); } catch (e) {}
      }
    });
  } catch (e) { log("hook NSRegularExpression loi: " + e); }

  try {
    var S = ObjC.classes.NSString;
    Interceptor.attach(S["- isEqualToString:"].implementation, {
      onEnter: function (args) {
        try {
          var a = new ObjC.Object(args[0]).toString();
          var b = new ObjC.Object(args[2]).toString();
          if (a && a.length && a.length < 80) { log("so sanh: '" + a + "' == '" + b + "'"); }
        } catch (e) {}
      }
    });
  } catch (e) { log("hook isEqualToString loi: " + e); }

  (CFG.key_formats || []).forEach(function (f) { log("format key tim thay trong binary: " + f); });
  log("key mau (thu dan vao o nhap): " + (CFG.sample_keys || []).join(" , "));
})();
"""

JS_NET = r"""// 13_net_capture.js - log request/response + doi host sang mock server
(function () {
  var CFG = __CFG__;
  function log(m) { try { console.log("[V89-net] " + m); send({type: "v89_net", msg: String(m)}); } catch (e) {} }
  if (typeof ObjC === "undefined") { log("khong co ObjC"); return; }

  try {
    var NSURLRequest = ObjC.classes.NSURLRequest;
    Interceptor.attach(NSURLRequest["- URL"].implementation, {
      onLeave: function (rv) {
        try {
          var u = new ObjC.Object(rv);
          if (u.isNull()) { return; }
          var s = u.absoluteString().toString();
          if (CFG.mock_host && s.indexOf(CFG.mock_host) < 0) { log("request: " + s); }
          else { log("request(mock): " + s); }
        } catch (e) {}
      }
    });
  } catch (e) { log("hook NSURLRequest loi: " + e); }

  try {
    var SESS = ObjC.classes.NSURLSession;
    ["- dataTaskWithRequest:completionHandler:", "- dataTaskWithURL:completionHandler:"]
      .forEach(function (sel) {
        try {
          var m = SESS[sel];
          if (!m) { return; }
          Interceptor.attach(m.implementation, {
            onEnter: function (args) {
              try {
                var req = new ObjC.Object(args[2]);
                var url = req.URL ? req.URL().absoluteString().toString() : String(req);
                log("dataTask " + url);
              } catch (e) {}
            },
            onLeave: function (rv) {
              try {
                var task = new ObjC.Object(rv);
                Interceptor.attach(task.resume.implementation, {
                  onEnter: function () { log("resume task"); }
                });
              } catch (e) {}
            }
          });
        } catch (e) {}
      });
  } catch (e) { log("hook NSURLSession loi: " + e); }

  if (CFG.mock_host) {
    log("mock host cau hinh: " + CFG.mock_host + " -> dung script nay + hosts/Charles de ep traffic");
  }
})();
"""


def _js_fill(tpl: str, cfg: Dict[str, Any]) -> str:
    return tpl.replace("__CFG__", json.dumps(cfg, ensure_ascii=False, indent=1)) \
              .replace("__BINARY__", str(cfg.get("binary") or "app")) \
              .replace("__BUNDLE__", str(cfg.get("bundle") or ""))


def _sample_keys(formats: Sequence[str], n: int = 6) -> List[str]:
    """Sinh key mau tu regex/format tim thay (chi de thu gate, khong phai key that)."""
    out: List[str] = []
    for f in formats:
        m = re.search(r"([A-Z]{2,6})-\[A-Z0-9\]\{(\d+)\}-?", f)
        if m:
            head = m.group(1)
            ln = int(m.group(2))
            body = "".join(random.choice(string.ascii_uppercase + string.digits) for _ in range(ln))
            out.append(f"{head}-{body[:4]}-{body[4:8]}-{body[8:12]}" if ln >= 12 else f"{head}-{body}")
        m2 = re.search(r"([A-Z]{2,6})-\[A-Z0-9\]\{(\d)\}\[A-Z0-9\]\{(\d)\}", f)
        if m2:
            head, a, b = m2.group(1), int(m2.group(2)), int(m2.group(3))
            out.append(head + "-" + "".join(random.choice(string.ascii_uppercase + string.digits)
                                            for _ in range(a + b)))
    # key kieu AIM-XXXX-XXXX-XXXX-XXXX
    for _ in range(3):
        out.append("AIM-" + "-".join("".join(random.choice(string.ascii_uppercase + string.digits)
                                              for _ in range(4)) for _ in range(4)))
    seen, uniq = set(), []
    for k in out:
        if k not in seen:
            seen.add(k)
            uniq.append(k)
    return uniq[:n]


# ─────────────────────────────────────────────────────────────────────────────
# PIPELINE
# ─────────────────────────────────────────────────────────────────────────────
def run(ipa: Path, work: Path, *, udid: str = "", key_old: str = "",
        key_new: str = "", mock_host: str = "", port: int = 8080,
        do_sign: bool = True, zip_kit: bool = True,
        progress: Optional[Callable[[int, str], None]] = None) -> Dict[str, Any]:
    """Chay MEGA CRACK ALL. Tra report day du (moi stage co status that)."""
    ipa = Path(ipa).expanduser()
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    started = time.time()
    stages: List[Stage] = []
    ctx: Dict[str, Any] = {"ipa": str(ipa), "work": str(work), "version": VERSION,
                           "started": _now(), "udid": udid}

    def say(pct: int, msg: str) -> None:
        if progress:
            try:
                progress(pct, msg)
            except Exception:
                pass

    def step(no: int, key: str, title: str, fn: Callable[[], Any]) -> Any:
        st = Stage(no, key, title)
        stages.append(st)
        say(4 + int(no * 92 / 12), f"[{no}/12] {title}")
        t0 = time.time()
        try:
            res = fn()
            if isinstance(res, dict) and res.get("skip"):
                st.status = "skip"
                st.ok = False
                st.note = str(res.get("why") or "không áp dụng")
            else:
                st.status = "ok"
                st.ok = True
            st.result = res
        except Exception as exc:  # buoc nao chet thi di tiep, khong bia ket qua
            st.status = "fail"
            st.ok = False
            st.error = f"{type(exc).__name__}: {exc}"
            st.result = {"error": st.error}
        st.ms = int((time.time() - t0) * 1000)
        return st.result

    # ── 1. UNPACK ───────────────────────────────────────────────────────────
    state: Dict[str, Any] = {}

    def _unpack() -> Dict[str, Any]:
        dest = work / "unpack"
        if dest.exists():
            shutil.rmtree(dest, ignore_errors=True)
        app = U.unpack_ipa(ipa, dest)
        if not app:
            raise RuntimeError("không bung được .app từ IPA (zip hỏng hoặc không có Payload/*.app)")
        binary = U.main_binary(app)
        if not binary or not binary.exists():
            raise RuntimeError(f"không thấy binary chính trong {app}")
        state.update(app=app, binary=binary, dest=dest)
        ctx["app"] = str(app)
        files = sum(1 for f in app.rglob("*") if f.is_file())
        return {"app": app.name, "binary": binary.name,
                "binary_kb": round(binary.stat().st_size / 1024, 1), "files": files}

    step(1, "unpack", "Bung IPA + chon .app chính", _unpack)
    app: Optional[Path] = state.get("app")
    binary: Optional[Path] = state.get("binary")
    if not app or not binary:
        say(100, "DỪNG: không bung được IPA")
        return _finish(ctx, stages, work, False, started,
                       fatal="không bung được IPA — kiểm tra lại file tải lên")

    # ── 2. FINGERPRINT ──────────────────────────────────────────────────────
    def _fingerprint() -> Dict[str, Any]:
        info = {}
        pl_path = app / "Info.plist"
        if pl_path.exists():
            try:
                with pl_path.open("rb") as fh:
                    info = plistlib.load(fh)
            except Exception:
                info = {}
        data = binary.read_bytes()
        slices = U.parse_macho_slices(data) or []
        archs = []
        for sl in slices:
            a = getattr(sl, "arch", None)
            archs.append(str(a) if a else f"cpu:{getattr(sl, 'header', {}).get('cputype', '?')}"
                                    if isinstance(getattr(sl, "header", None), dict) else "?")
        cryptid = _cryptid(data)
        bundle = str(info.get("CFBundleIdentifier") or "") or str(U._bundle_id(app) or "")
        ctx.update(bundle_id=bundle, cryptid=cryptid,
                   name=str(info.get("CFBundleShortVersionString") or ""))
        runtimes = []
        try:
            low = data.lower()
            if b"swift5_proto" in low or b"__swift5_" in low:
                runtimes.append("Swift")
            if b"flutter" in low:
                runtimes.append("Flutter")
            if b"unityframework" in low or b"unity" in low:
                runtimes.append("Unity")
            if b"hermes" in low or b"reactnative" in low or b"react-native" in low:
                runtimes.append("ReactNative/Hermes")
            if b"mono" in low and b"xamarin" in low:
                runtimes.append("Xamarin")
        except Exception:
            pass
        chained = bool(getattr((slices[0] if slices else None), "chained", None))
        state.update(data=data, slices=slices, chained=chained, cryptid=cryptid)
        return {"bundle_id": bundle, "app": app.name,
                "version": str(info.get("CFBundleShortVersionString") or ""),
                "bundle_version": str(info.get("CFBundleVersion") or ""),
                "min_ios": str(info.get("MinimumOSVersion") or ""),
                "archs": archs, "slices": len(slices),
                "chained_fixups": chained, "cryptid": cryptid,
                "encrypted": cryptid != 0, "runtimes": runtimes,
                "binary_mb": round(len(state["data"]) / 1e6, 2)}

    step(2, "fingerprint", "Đọc Info.plist + kiến trúc + FairPlay", _fingerprint)

    # ── 3. OBJC MAP ─────────────────────────────────────────────────────────
    def _objc() -> Dict[str, Any]:
        img = objcmeta.ObjCImage.from_path(binary)
        state["img"] = img
        summ = objcmeta.summarize(img)
        if not summ.get("ok"):
            return {"skip": True, "why": summ.get("error") or "không có metadata ObjC"}
        cands = img.candidates()
        state["cands"] = cands
        top = []
        for m in cands[:30]:
            off = None
            try:
                off = img.macho.vaddr_to_off(m.imp)
            except Exception:
                off = None
            top.append({"cls": m.cls, "sel": m.sel, "ret": m.ret,
                        "sign": "+" if m.is_class_method else "-",
                        "imp": hex(m.imp), "off": off,
                        "category": m.category})
        return {**summ, "candidates": len(cands), "top": top}

    step(3, "objc", "Đọc danh sách class/method ObjC", _objc)

    # ── 4. STRINGS / ENDPOINTS / KEY FORMAT ────────────────────────────────
    def _strings() -> Dict[str, Any]:
        data = state["data"]
        strs = _printable_strings(data)
        urls = []
        seen = set()
        for s in strs:
            for m in ENDPOINT_RE.finditer(s):
                u = m.group(0)
                if u not in seen:
                    seen.add(u)
                    urls.append(u)
        img = state.get("img")
        keyfmt: List[str] = []
        if img is not None and getattr(img, "ok", False):
            try:
                keyfmt = img.strings_matching(KEY_FORMAT_RE, limit=60)
            except Exception:
                keyfmt = []
        if not keyfmt:
            pats = [re.compile(p) for p in KEY_FORMAT_RE]
            for s in strs:
                if any(p.search(s) for p in pats):
                    keyfmt.append(s)
                if len(keyfmt) >= 60:
                    break
        alerts = [s for s in strs
                  if any(k in s.lower() for k in ALERT_KW) and 4 <= len(s) <= 120][:40]
        state.update(urls=urls, keyfmt=keyfmt)
        ctx["urls"] = urls
        return {"strings": len(strs), "endpoints": len(urls), "endpoints_top": urls[:12],
                "key_formats": keyfmt[:10], "alert_strings": alerts[:10],
                "sample_keys": _sample_keys(keyfmt)}

    step(4, "strings", "Quét endpoint + format key + chuỗi gate", _strings)
    samples = (stages[-1].result or {}).get("sample_keys") or []

    # ── 5. ANTIDETECT (scan + patch symbol) ────────────────────────────────
    def _detect() -> Dict[str, Any]:
        import antidetect as AD
        sc = AD.scan(app)
        patched = AD.patch_symbols(app)
        state["ad"] = sc
        state["ad_patch"] = patched
        hits = sc.get("symbol_checks") or sc.get("hits") or []
        return {"score": sc.get("score"), "jb_files": sc.get("jb_files"),
                "symbol_checks": len(hits), "symbols_patched": patched.get("patched")
                if isinstance(patched, dict) else None,
                "patch_ok": bool(patched.get("ok")) if isinstance(patched, dict) else None,
                "alerts": (sc.get("alert_strings") or [])[:6]}

    step(5, "detect", "Quét dấu anti-tamper + vá symbol check", _detect)

    # ── 6. PATCH TĨNH (byte thật, verify) ──────────────────────────────────
    def _patch_static() -> Dict[str, Any]:
        cryptid = state.get("cryptid", 0)
        if cryptid not in (0, -1):
            return {"skip": True, "why": f"binary còn mã hoá FairPlay (cryptid={cryptid}) — "
                                         "phải decrypt trước khi vá __text"}
        img = state.get("img")
        if img is None or not getattr(img, "ok", False):
            return {"skip": True, "why": "không có metadata ObjC → không xác định được hàm license để vá"}
        cands = state.get("cands") or []
        if not cands:
            return {"skip": True, "why": "không tìm được method ứng viên"}
        data = bytearray(binary.read_bytes())
        patches: List[Dict[str, Any]] = []
        skipped: List[Dict[str, Any]] = []
        for m in cands:
            if m.ret == objcmeta.RET_OBJ:
                skipped.append({"sel": m.sel, "why": "trả object → để hook"})
                continue
            r = objcmeta.patch_method(data, img.macho, m, dry_run=False)
            if r.get("ok"):
                patches.append(r)
            else:
                skipped.append({"sel": m.sel, "why": r.get("error")})
            if len(patches) >= 40:
                break
        if not patches:
            return {"skip": True, "why": "không hàm nào vá được trong __text"}
        binary.write_bytes(bytes(data))
        # verify doc lai tu file
        back = binary.read_bytes()
        bad = [p for p in patches
               if not objcmeta.verify_patch(back, p["off"], bytes.fromhex(p["after"]))]
        (work / "patches.json").write_text(json.dumps(patches, indent=2, ensure_ascii=False))
        state["patches"] = patches
        state["patch_bad"] = bad
        return {"patched": len(patches), "verified": len(patches) - len(bad),
                "failed_verify": len(bad), "skipped": len(skipped),
                "detail": [{"cls": p.get("cls"), "sel": p.get("sel"),
                            "off": hex(p["off"]), "before": p["before"], "after": p["after"]}
                           for p in patches[:15]]}

    step(6, "patch", "Vá hàm license/VIP trong __text (có verify)", _patch_static)

    # ── 7. HOOKS ───────────────────────────────────────────────────────────
    hooks_dir = work / "hooks"
    hooks_dir.mkdir(exist_ok=True)

    def _hooks() -> Dict[str, Any]:
        import antidetect as AD
        img = state.get("img")
        bundle = str(state.get("bundle") and ctx.get("bundle_id") or ctx.get("bundle_id") or "")
        targets: List[Dict[str, Any]] = []
        if img is not None and getattr(img, "ok", False):
            for m in (state.get("cands") or [])[:40]:
                off = None
                try:
                    off = img.macho.vaddr_to_off(m.imp)
                except Exception:
                    off = None
                if off is None:
                    continue
                targets.append({"cls": m.cls, "sel": m.sel, "sign": "+" if m.is_class_method else "-",
                                "kind": "bool" if m.ret == objcmeta.RET_BOOL else "long",
                                "off": off, "imp": hex(m.imp)})
        files: Dict[str, int] = {}

        cfg = {"binary": binary.name, "bundle": bundle,
               "mock_host": mock_host, "targets": targets}
        p = hooks_dir / "10_license_bypass.js"
        p.write_text(_js_fill(JS_LICENSE, cfg), encoding="utf-8")
        files[p.name] = len(p.read_text())

        gate_cfg = {"keywords": ALERT_KW + ([str(state.get("bundle"))] if state.get("bundle") else [])}
        p = hooks_dir / "11_ui_gate.js"
        p.write_text(_js_fill(JS_UI_GATE, gate_cfg), encoding="utf-8")
        files[p.name] = len(p.read_text())

        key_cfg = {"key_formats": state.get("keyfmt") or [], "sample_keys": samples}
        p = hooks_dir / "12_key_format.js"
        p.write_text(_js_fill(JS_KEYFMT, key_cfg), encoding="utf-8")
        files[p.name] = len(p.read_text())

        p = hooks_dir / "13_net_capture.js"
        p.write_text(_js_fill(JS_NET, {"mock_host": mock_host or ""}), encoding="utf-8")
        files[p.name] = len(p.read_text())

        p = hooks_dir / "00_antidetect.js"
        p.write_text(AD.gen_js(bundle=str(bundle or ""), extra_keywords=ALERT_KW), encoding="utf-8")
        files[p.name] = len(p.read_text())

        (hooks_dir / "keys.txt").write_text(
            "# key mau sinh tu format tim thay (KHONG phai key that)\n" +
            "\n".join(samples) + "\n", encoding="utf-8")
        if not targets:
            return {"skip": True, "why": "không có hàm ObjC để hook (Swift/Flutter thuần?) — "
                                         "đã sinh hook anti-detect + UI gate + net",
                    "files": files}
        return {"files": files, "targets": len(targets),
                "first": [f"{t['cls']} {t['sign']}{t['sel']}" for t in targets[:10]]}

    step(7, "hooks", "Sinh hook Frida theo class/selector thật", _hooks)

    # ── 8. MOCK LICENSE SERVER (chay + test that) ──────────────────────────
    def _mock() -> Dict[str, Any]:
        routes = []
        for u in (state.get("urls") or []):
            try:
                path = re.sub(r"^https?://[^/]+", "", u)
                path = path.split("?")[0]
                if path and path.startswith("/") and path not in routes:
                    routes.append(path)
            except Exception:
                continue
        routes = (routes or [])[:20] or ["/verify", "/license", "/v1/entitlements", "/receipt"]
        src = U.gen_mock_server(port=int(port), routes=routes)
        f = work / "mock_server.py"
        f.write_text(src, encoding="utf-8")
        p = _free_port(int(port) or 8080)
        proc = subprocess.Popen([sys.executable, str(f), "--port", str(p)],
                                cwd=str(work), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        ok_test, body = False, ""
        try:
            import urllib.request
            time.sleep(0.8)
            for r in routes[:5]:
                try:
                    with urllib.request.urlopen(f"http://127.0.0.1:{p}{r}", timeout=5) as resp:
                        body = resp.read().decode("utf-8", "ignore")[:300]
                        ok_test = resp.status == 200 and '"valid": true' in body.replace("True", "true")
                        if ok_test:
                            break
                except Exception as exc:
                    body = f"{type(exc).__name__}: {exc}"
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
        return {"server": f.name, "port": p, "routes": routes,
                "tested": ok_test, "resp": body}

    step(8, "mock", "Dựng mock license server + test thật", _mock)

    # ── 9. VERIFY HOOK ─────────────────────────────────────────────────────
    def _verify() -> Dict[str, Any]:
        import antidetect as AD
        results = {}
        for js in sorted(hooks_dir.glob("*.js")):
            r = AD.js_check(js.read_text(encoding="utf-8"))
            results[js.name] = {"syntax_ok": bool(r.get("ok")), "node": bool(r.get("checked")),
                                "err": (r.get("err") or "")[:200]}
        targets = (stages[6].result or {}).get("first") or []
        lic = (hooks_dir / "10_license_bypass.js")
        txt = lic.read_text(encoding="utf-8") if lic.exists() else ""
        missing = []
        for t in targets:
            sel = t.split(" ")[-1][1:]
            if sel and sel not in txt:
                missing.append(sel)
        bad = [k for k, v in results.items() if not v["syntax_ok"]]
        if bad:
            raise RuntimeError(f"hook lỗi cú pháp: {', '.join(bad)}")
        if missing:
            return {"skip": True, "why": f"hook thiếu selector: {missing[:5]}", "files": results}
        return {"files": results, "generated": len(results), "node_checked":
                sum(1 for v in results.values() if v["node"])}

    step(9, "verify", "Kiểm cú pháp JS + đối chiếu selector", _verify)

    # ── 10. RESIGN ─────────────────────────────────────────────────────────
    def _sign() -> Dict[str, Any]:
        if not do_sign:
            return {"skip": True, "why": "tắt resign theo yêu cầu"}
        ldid = _which("ldid")
        if not ldid:
            return {"skip": True,
                    "why": "không có ldid trên máy này → ký lại khi sideload "
                           "(Sideloadly/TrollStore tự ký)"}
        ents = work / "ents.plist"
        ents.write_text('<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0">'
                        '<dict><key>get-task-allow</key><true/></dict></plist>', encoding="utf-8")
        r = subprocess.run([ldid, "-S" + str(ents), str(binary)],
                           capture_output=True, timeout=180)
        if r.returncode != 0:
            raise RuntimeError((r.stderr or b"").decode("utf-8", "ignore")[:200])
        return {"ldid": ldid, "signed": True}

    step(10, "sign", "Ký lại binary (ldid)", _sign)

    # ── 11. REPACK + verify byte trong zip ─────────────────────────────────
    def _repack() -> Dict[str, Any]:
        dest = state["dest"]
        out = work / f"{ipa.stem}_MEGA.ipa"
        if out.exists():
            out.unlink()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
            for f in sorted(Path(dest).rglob("*")):
                if f.is_file():
                    zf.write(f, f.relative_to(dest))
        ctx["ipa_out"] = str(out)
        # verify: doc lai binary tu zip, so byte
        patches = state.get("patches") or []
        rel = binary.relative_to(Path(dest)).as_posix()
        verified = 0
        with zipfile.ZipFile(out) as zf:
            shipped = zf.read(rel)
        for p in patches:
            if objcmeta.verify_patch(shipped, p["off"], bytes.fromhex(p["after"])):
                verified += 1
        img2 = objcmeta.ObjCImage.from_path(out) if False else None  # noqa: F841
        if patches and verified != len(patches):
            raise RuntimeError(f"byte trong IPA đóng gói không khớp: {verified}/{len(patches)}")
        return {"ipa": out.name, "mb": round(out.stat().st_size / 1e6, 2),
                "entries": len(zipfile.ZipFile(out).namelist()),
                "patches_in_ipa": verified, "patches_expected": len(patches)}

    step(11, "repack", "Đóng gói IPA + đọc lại xác nhận byte", _repack)

    # ── 12. REPORT ─────────────────────────────────────────────────────────
    def _report() -> Dict[str, Any]:
        path = work / "BAO_CAO_MEGA.md"
        st12 = Stage(12, "report", "Viết báo cáo")
        st12.status, st12.ok = "ok", True
        path.write_text(_report_md(ctx, list(stages) + [st12], state, work),
                        encoding="utf-8")
        return {"report": path.name}

    st_report = step(12, "report", "Viết báo cáo", _report)
    stages[-1].status, stages[-1].ok = "ok", True
    stages[-1].result = st_report
    say(100, "XONG")
    return _finish(ctx, stages, work, zip_kit, started)


# ─────────────────────────────────────────────────────────────────────────────
# BÁO CÁO
# ─────────────────────────────────────────────────────────────────────────────
def _verdict(stages: Sequence[Stage], state: Dict[str, Any]) -> List[str]:
    by = {s.key: s for s in stages}
    lines: List[str] = []
    patch = by.get("patch")
    hooks = by.get("hooks")
    mock = by.get("mock")
    ui = []  # gate matrix
    if patch and patch.status == "ok":
        res = patch.result or {}
        lines.append(f"- **Crack tĩnh**: OK — vá {res.get('patched')} hàm, verify "
                     f"{res.get('verified')}/{res.get('patched')} byte trong __text, "
                     f"và byte mới có mặt trong IPA đóng gói.")
        ui.append("| Static patch | ✅ | đã vá hàm bool/license, byte verify trong IPA |")
    elif patch and patch.status == "skip":
        lines.append(f"- **Crack tĩnh**: KHÔNG áp dụng — {patch.note}")
        ui.append(f"| Static patch | ⚪ | {patch.note} |")
    else:
        lines.append(f"- **Crack tĩnh**: FAIL — {(patch.error if patch else '?')}")
        ui.append(f"| Static patch | ❌ | {(patch.error if patch else '?')} |")

    if hooks and hooks.status == "ok":
        res = hooks.result or {}
        n = res.get("targets")
        if n:
            lines.append(f"- **Hook Frida**: OK — {n} hàm thật (class/selector lấy từ binary), "
                         f"hook theo IMP offset nên không cần class load xong.")
            ui.append(f"| Frida hook | ✅ | {n} hàm, attach theo IMP offset + swizzle dự phòng |")
        else:
            lines.append("- **Hook Frida**: chỉ sinh anti-detect/UI/net (không có hàm ObjC để ép true).")
            ui.append("| Frida hook | ⚪ | không có hàm ObjC |")
    elif hooks and hooks.status == "skip":
        lines.append(f"- **Hook Frida**: một phần — {hooks.note}")
        ui.append(f"| Frida hook | ⚪ | {hooks.note} |")
    else:
        lines.append(f"- **Hook Frida**: FAIL — {(hooks.error if hooks else '?')}")
        ui.append(f"| Frida hook | ❌ | {(hooks.error if hooks else '?')} |")

    if mock and mock.status == "ok":
        res = mock.result or {}
        if res.get("tested"):
            lines.append(f"- **Mock server**: OK — chạy thật ở cổng {res.get('port')}, "
                         f"GET {res.get('routes')[0]} → 200 + JSON valid:true.")
            ui.append("| Mock license | ✅ | server chạy thật, request thử trả valid:true |")
        else:
            lines.append(f"- **Mock server**: sinh xong nhưng test thất bại — {res.get('resp')}")
            ui.append("| Mock license | ⚠️ | sinh được file nhưng test thất bại |")
    else:
        lines.append(f"- **Mock server**: FAIL — {(mock.error if mock else '?')}")
        ui.append("| Mock license | ❌ | lỗi |")
    lines.append("")
    lines.append("| Lớp | Trạng thái | Ghi chú |")
    lines.append("|---|---|---|")
    lines.extend(ui)
    return lines


def _report_md(ctx: Dict[str, Any], stages: Sequence[Stage], state: Dict[str, Any],
               work: Path) -> str:
    fp = (next((s.result for s in stages if s.key == "fingerprint"), None) or {})
    objc = (next((s.result for s in stages if s.key == "objc"), None) or {})
    strs = (next((s.result for s in stages if s.key == "strings"), None) or {})
    det = (next((s.result for s in stages if s.key == "detect"), None) or {})
    patch = (next((s.result for s in stages if s.key == "patch"), None) or {})
    hooks = (next((s.result for s in stages if s.key == "hooks"), None) or {})
    mock = (next((s.result for s in stages if s.key == "mock"), None) or {})
    verify = (next((s.result for s in stages if s.key == "verify"), None) or {})
    repack = (next((s.result for s in stages if s.key == "repack"), None) or {})
    out: List[str] = []
    out.append("# BÁO CÁO MEGA CRACK ALL v4")
    out.append("")
    out.append(f"- Thời gian: {_now()}")
    out.append(f"- IPA: `{Path(ctx.get('ipa', '')).name}`")
    out.append(f"- bundle: `{fp.get('bundle_id', '')}`  ·  app: `{fp.get('app', '')}`")
    out.append(f"- phiên bản app: {fp.get('version', '')} ({fp.get('bundle_version', '')})  ·  "
               f"iOS tối thiểu: {fp.get('min_ios', '')}")
    out.append(f"- kiến trúc: {fp.get('archs')}  ·  chained fixups: {fp.get('chained_fixups')}  ·  "
               f"FairPlay cryptid: {fp.get('cryptid')}")
    out.append(f"- runtime: {', '.join(fp.get('runtimes') or []) or 'ObjC thuần (không thấy Swift/Flutter/RN)'}")
    out.append("")
    out.append("## 1. Bản đồ ObjC")
    out.append(f"- class: {objc.get('classes')}  ·  category: {objc.get('categories')}  ·  "
               f"method: {objc.get('methods')}  ·  hàm bool: {objc.get('bool_methods')}  ·  "
               f"ứng viên gate: {objc.get('candidates')}")
    if objc.get("top"):
        out.append("")
        out.append("| class | method | kiểu trả | IMP | offset |")
        out.append("|---|---|---|---|---|")
        for t in objc["top"][:20]:
            out.append(f"| {t['cls']} | {t['sign']}{t['sel']} | {t['ret']} | {t['imp']} | "
                       f"{hex(t['off']) if t['off'] is not None else '?'} |")
    out.append("")
    out.append("## 2. Chuỗi / endpoint / format key")
    out.append(f"- endpoint tìm thấy: {strs.get('endpoints')}")
    for u in (strs.get("endpoints_top") or [])[:10]:
        out.append(f"  - `{u}`")
    out.append(f"- format key / chuỗi gate:")
    for k in (strs.get("key_formats") or [])[:8]:
        out.append(f"  - `{k[:100]}`")
    out.append("")
    out.append("## 3. Anti-tamper")
    out.append(f"- điểm nghi vấn: {det.get('score')}  ·  file jailbreak: {det.get('jb_files')}  ·  "
               f"symbol check: {det.get('symbol_checks')}  ·  symbol đã vá: {det.get('symbols_patched')}")
    for a in (det.get("alerts") or [])[:6]:
        out.append(f"  - `{a[:100]}`")
    out.append("")
    out.append("## 4. Kết luận (đọc kỹ)")
    out.extend(_verdict(stages, state))
    out.append("")
    out.append("## 5. Cách dùng kit")
    out.append("1. `AimIPA_MEGA.ipa` — bản đã vá static. Cài bằng Sideloadly / TrollStore / "
               "AltStore (chưa ký thì tool sideload sẽ ký hộ).")
    out.append("2. Muốn lấy thêm lớp runtime: chạy mock server "
               f"`python3 mock_server.py --port {mock.get('port') or 8080}`, "
               "trỏ hosts/Charles về máy bạn, rồi `frida -U -f <bundle> -l hooks/10_license_bypass.js` "
               "(thêm 00_antidetect.js trước nếu app có check Frida).")
    out.append("3. `hooks/keys.txt` là key sinh từ format tìm thấy — thử trước khi hook, nhiều app "
               "gate chỉ so format + server nên mock + key là qua.")
    out.append("")
    out.append("## 6. Giới hạn thật")
    out.append("- Nếu logic license nằm ở server: patch tĩnh chỉ ép hàm bool local, server vẫn có thể "
               "trả `valid:false` sau khi hết hạn → cần mock host (đã kèm) + ép host trong app.")
    out.append("- Hook theo IMP offset dùng base của binary chính; app có framework riêng chứa logic "
               "license thì phải thêm `Module.findBaseAddress('<Framework>')` khi chạy.")
    out.append("- Crack tĩnh chỉ tính là thành công khi mục 4 ghi OK; mọi mục ⚪/❌ là chưa làm được, "
               "không phải 'đã xong'.")
    out.append("")
    out.append("## 7. Bước chạy")
    for s in stages:
        icon = {"ok": "✅", "skip": "⚪", "fail": "❌"}.get(s.status, "⏳")
        extra = f" — {s.note}" if s.note else (f" — {s.error[:120]}" if s.error else "")
        out.append(f"{s.no:>2}. {icon} {s.title}{extra}")
    return "\n".join(out) + "\n"


# ─────────────────────────────────────────────────────────────────────────────
# FINISH
# ─────────────────────────────────────────────────────────────────────────────
def _finish(ctx: Dict[str, Any], stages: Sequence[Stage], work: Path,
            zip_kit: bool, started: float, fatal: str = "") -> Dict[str, Any]:
    ok = [s for s in stages if s.status == "ok"]
    skip = [s for s in stages if s.status == "skip"]
    fail = [s for s in stages if s.status == "fail"]
    by = {s.key: s for s in stages}
    repack_ok = bool(by.get("repack") and by["repack"].status == "ok")
    # "thành công" chỉ khi có vá thật HOẶC hook thật — đóng gói lại IPA chưa vá không tính
    crack_ok = bool((by.get("patch") and by["patch"].status == "ok")
                    or (by.get("hooks") and by["hooks"].status == "ok"
                        and (by["hooks"].result or {}).get("targets")))
    encrypted = int(ctx.get("cryptid") or 0) not in (0, -1)
    res: Dict[str, Any] = {
        "ok": not fatal and repack_ok and crack_ok,
        "cracked": crack_ok,
        "encrypted_fairplay": encrypted,
        "version": VERSION,
        "app": ctx.get("app"),
        "bundle_id": ctx.get("bundle_id"),
        "ipa": ctx.get("ipa_out"),
        "hooks": [str(p) for p in sorted((work / "hooks").glob("*.js"))]
        if (work / "hooks").exists() else [],
        "report": str(work / "BAO_CAO_MEGA.md"),
        "steps": [s.as_dict() for s in stages],
        "ok_count": len(ok), "skip_count": len(skip), "fail_count": len(fail),
        "total": len(stages),
        "elapsed_s": round(time.time() - started, 1),
    }
    if fatal:
        res["error"] = fatal
        return res
    if zip_kit:
        try:
            kit = work / "V89_MEGA_KIT.zip"
            if kit.exists():
                kit.unlink()
            with zipfile.ZipFile(kit, "w", zipfile.ZIP_DEFLATED) as zf:
                for f in work.rglob("*"):
                    if not f.is_file() or f.name == kit.name:
                        continue
                    if "unpack" in f.parts:
                        continue
                    if f.stat().st_size > 400 * 1024 * 1024:
                        continue
                    zf.write(f, f.relative_to(work))
            res["kit"] = str(kit)
            res["kit_mb"] = round(kit.stat().st_size / 1e6, 2)
        except Exception as exc:
            res["kit_error"] = str(exc)
    return res


# ─────────────────────────────────────────────────────────────────────────────
# TÓM TẮT CHO TELEGRAM
# ─────────────────────────────────────────────────────────────────────────────
def summarize(res: Dict[str, Any]) -> str:
    if not res:
        return "MEGA CRACK: không có kết quả"
    if res.get("error") and not res.get("app"):
        return f"MEGA CRACK lỗi: {res['error']}"
    lines = [f"MEGA CRACK ALL {res.get('version')} — {res.get('ok_count')} OK / "
             f"{res.get('skip_count')} bỏ qua / {res.get('fail_count')} lỗi "
             f"trên {res.get('total')} bước ({res.get('elapsed_s')}s)"]
    if res.get("bundle_id"):
        lines.append(f"bundle: {res['bundle_id']}")
    if res.get("encrypted_fairplay"):
        lines.append("⚠ App còn mã hoá FairPlay (cryptid≠0) → KHÔNG vá tĩnh được. "
                     "Phải dump binary từ máy đã jailbreak (frida-ios-dump) rồi đưa lại IPA sạch.")
    elif not res.get("cracked"):
        lines.append("⚠ Kết quả: KHÔNG có hàm nào vá được và không sinh được hook → coi như CHƯA crack. "
                     "Xem BAO_CAO_MEGA.md mục 7 để biết kẹt ở bước nào.")
    for s in res.get("steps") or []:
        mark = {"ok": "OK  ", "skip": "BOQUA", "fail": "LOI "}.get(s["status"], "?   ")
        extra = ""
        if s["status"] == "skip" and s.get("note"):
            extra = f" — {s['note'][:60]}"
        elif s["status"] == "fail" and s.get("error"):
            extra = f" — {s['error'][:60]}"
        lines.append(f" {mark} {s['no']:>2}. {s['title']}{extra}")
    if res.get("ipa"):
        lines.append(f"IPA: {Path(res['ipa']).name}")
    if res.get("kit"):
        lines.append(f"KIT: {Path(res['kit']).name} ({res.get('kit_mb')} MB)")
    return "\n".join(lines)


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────
def _main(argv: Optional[Sequence[str]] = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="MEGA CRACK ALL v4")
    ap.add_argument("ipa")
    ap.add_argument("--work", default="")
    ap.add_argument("--mock-host", default="")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--no-sign", action="store_true")
    ap.add_argument("--no-kit", action="store_true")
    a = ap.parse_args(argv)
    work = Path(a.work) if a.work else Path("mega_out") / Path(a.ipa).stem
    res = run(Path(a.ipa), work, mock_host=a.mock_host, port=a.port,
              do_sign=not a.no_sign, zip_kit=not a.no_kit,
              progress=lambda p, m: print(f"[{p:>3}%] {m}"))
    print(summarize(res))
    if res.get("report"):
        print(f"\nreport: {res['report']}")
    return 0 if res.get("ok") else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_main())
