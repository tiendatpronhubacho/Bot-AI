"""keybypass.py — V89 CodeFactory 2.8.2

Sinh hook "vượt key" thật, không phụ thuộc tên hàm.

Vì sao 2.7 trượt: app có ô nhập key thường không quyết định bằng 1 hàm bool
trong app. Chuỗi thật là:
    mở app → hiện ô key (UI luôn hiện, không hỏi ai)
    → user nhập key → POST lên server → server trả valid/invalid
    → app đọc response, đổi trạng thái

Nên phải đánh 4 tầng cùng lúc:
  0. DETECT    — ẩn FridaGadget / JB path / entitlement / signing authority
                 (app có check "Phát hiện công cụ can thiệp" trước khi gửi)
  1. RESPONSE  — server nói invalid thì sửa thành valid (quyết định thật nằm ở đây)
  2. STATE     — NSUserDefaults / Keychain: ép trạng thái "đã mua / đã kích hoạt"
  3. UI        — tự điền key + tự bấm nút kích hoạt / tự đóng ô key
  4. TARGET    — hook class/selector ObjC tìm được từ scan (như 2.7)

Điểm quan trọng: các tầng 0-3 KHÔNG cần biết tên class/method của app, nên
app Swift / Flutter / Unity / C++ cũng ăn — đây là chỗ 2.7 chết.

Mọi thứ đọc từ cấu hình sinh ra từ scan thật (field name, key storage, url),
không hardcode một app cụ thể.

Lịch sử fix:

2.8.1
  * wrapCompletionBlock: nhận NativePointer, gọi block gốc qua closure
    (không dùng this.callback — Frida không có), guard bằng .handle.isNull()
  * args[3] = nb.handle (ObjC.Block → NativePointer) — trước đây gán object
    vào slot pointer
  * dataToString(): đọc NSData qua NSString initWithData:encoding:4 thay vì
    NSData.toString() (hex dump — không phải text, JSON.parse fail)
  * hookTargets: tự thêm "- " nếu selector thiếu dấu (builder strip mất)

2.8.2
  * installDetectionBypass(): ẩn FridaGadget khỏi dyld, JB path, entitlement
    (get-task-allow), SecStaticCodeCheckValidity (force 0),
    SecCodeCopySigningInformation (fake authority). Chạy TRƯỚC mọi hook khác.
  * fixValue(): flip cả field kiểu "detection" (crack_detected, tampered,
    jailbroken, frida, patched, modified, suspicious, blocked, banned, risk)
    từ true/1/yes → false/0/no. Trước chỉ flip false→true, nên app server
    trả `crack_detected:true` thì app vẫn thấy detect.
  * fillPasteboard(): đặt key vào UIPasteboard → SwiftUI TextField user bấm
    "Dán" là xong (scanView chỉ bắt được UITextField, SwiftUI là UIView khác).
  * emit(): ghi log vào UIPasteboard (giới hạn 12KB) → iPhone-only debug,
    không cần Mac/PC. Mở Notes → Paste → đọc log.
  * logNS(): optional NSLog cho user có idevicesyslog từ PC.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence

VERSION = "2.8.2"

# Từ khoá nhận diện "khoá lưu trạng thái bản quyền" trong binary strings.
STATE_KEY_HINTS = [
    "license", "licence", "activated", "activation", "purchased", "ispro", "is_pro",
    "isvip", "is_vip", "premium", "subscribed", "subscription", "entitlement",
    "unlocked", "trial", "expire", "expiry", "expires", "valid_until", "plan",
    "membership", "vip", "pro", "paid", "receipt", "device_license", "regcode",
    "serial", "cardkey", "card_key", "invite_code", "code_valid", "authorized",
]

# Tên field trong response mà server hay dùng để nói "hợp lệ / không hợp lệ".
RESP_FIELD_HINTS = [
    "valid", "isvalid", "is_valid", "ok", "success", "status", "code", "result",
    "errno", "error", "err", "msg", "message", "activated", "is_activated",
    "licensed", "is_licensed", "premium", "vip", "pro", "paid", "expire",
    "expires", "expiry", "expired", "expire_at", "expire_time", "end_time",
    "endtime", "deadline", "level", "type", "role", "permission", "auth",
    "authorized", "grant", "granted", "allow", "allowed", "active", "enabled",
    "trial", "count", "times", "limit", "day", "days", "days_left", "remain",
    "remaining", "quota", "balance", "score", "data",
]

# Giá trị "coi như hợp lệ" cho các kiểu field hay gặp.
TRUE_VALUES = ["1", "true", "yes", "ok", "success", "vip", "pro", "premium",
               "active", "activated", "licensed", "valid", "granted", "unlimited",
               "lifetime", "forever", "9999"]
FALSE_VALUES = ["0", "false", "no", "fail", "failed", "error", "invalid", "expired",
                "none", "null", "denied", "banned", "blocked", "trial"]
MAX_NUMERIC = "999999999"

# ─── 2.8.2 · detection bypass ────────────────────────────────────────────
JB_PATH_HINTS = [
    "/Applications/Cydia.app", "/Applications/Sileo.app", "/Applications/Zebra.app",
    "/Applications/RockApp.app", "/Applications/Icy.app", "/Applications/blackra1n.app",
    "/Applications/SBSettings.app", "/Applications/FakeCarrier.app",
    "/Applications/WinterBoard.app",
    "/Library/MobileSubstrate/MobileSubstrate.dylib",
    "/Library/MobileSubstrate/CydiaSubstrate.dylib",
    "/Library/MobileSubstrate/DynamicLibraries",
    "/Library/Themes",
    "/System/Library/LaunchDaemons/com.saurik.Cydia.Startup.plist",
    "/System/Library/LaunchDaemons/com.ikey.bbot.plist",
    "/private/var/lib/apt", "/private/var/lib/cydia", "/private/var/stash",
    "/private/var/tmp/cydia.log",
    "/private/var/mobile/Library/Frida", "/private/var/mobile/Library/FridaGadget",
    "/private/preboot", "/var/jb",
    "/usr/bin/ssh", "/usr/bin/sshd", "/usr/bin/cycript", "/usr/bin/frida",
    "/usr/sbin/sshd", "/usr/sbin/frida-server",
    "/usr/lib/frida", "/usr/lib/libcycript.dylib",
    "/usr/libexec/sftp-server", "/usr/libexec/cydia",
    "/etc/apt", "/etc/ssh/sshd_config",
    "/var/cache/apt", "/var/lib/dpkg/status", "/var/lib/cydia", "/var/tmp/cydia.log",
    "/bin/bash",
]

JB_STRING_HINTS = [
    "frida", "substrate", "gadget", "cycript", "libhooker",
    "sslkillswitch", "ssl_killswitch", "flex", "liberty", "substitute",
    "cydia", "sileo", "zebra", "rockapp",
    "checkra1n", "unc0ver", "taurine", "palera1n", "dopamine",
    "rootless", "/var/jb", "/private/preboot",
    "frida-server", "frida-gadget",
]


def learn_state_keys(scan_res: Dict[str, Any], extra: Optional[Sequence[str]] = None) -> List[str]:
    """Lấy từ strings trong app những tên khoá có khả năng là trạng thái bản quyền."""
    out: List[str] = []
    seen = set()
    strings: Iterable[str] = scan_res.get("strings") or []
    for s in strings:
        low = s.lower()
        if not low or len(s) > 64:
            continue
        # chuỗi dạng identifier: license_status / isPro / VIPFlag
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.\-]{2,63}", s):
            for h in STATE_KEY_HINTS:
                if h.replace("_", "") in low.replace("_", ""):
                    if s not in seen:
                        seen.add(s)
                        out.append(s)
                    break
    for e in (extra or []):
        if e and e not in seen:
            seen.add(e)
            out.append(e)
    if not out:
        out = ["isVip", "isVIP", "isPro", "isProUser", "isPremium", "isLicensed",
               "isActivated", "isPurchased", "isSubscribed", "license_status",
               "licenseStatus", "activationStatus", "vipStatus", "userType",
               "expireTime", "expireDate", "expiryDate", "trialExpired"]
    return out[:240]


def learn_resp_fields(scan_res: Dict[str, Any], extra: Optional[Sequence[str]] = None) -> List[str]:
    """Lấy tên field JSON/plist mà app đọc từ server (từ strings + url + capture)."""
    out: List[str] = []
    seen = set()
    for s in (scan_res.get("strings") or []):
        low = s.lower().strip()
        if not low or len(low) > 40:
            continue
        if re.fullmatch(r"[a-z_][a-z0-9_]{1,39}", low):
            if low in RESP_FIELD_HINTS and low not in seen:
                seen.add(low)
                out.append(low)
        elif re.fullmatch(r'"([a-z_][a-z0-9_]{1,39})"\s*:', low):
            m = re.match(r'"([a-z_][a-z0-9_]{1,39})"', low)
            if m and m.group(1) not in seen:
                seen.add(m.group(1))
                out.append(m.group(1))
    for e in (extra or []):
        if e and e not in seen:
            seen.add(e)
            out.append(e)
    # luôn bổ sung bộ field hay gặp (app có thể viết hoa/dấu khác, phủ rộng vẫn hơn)
    base = ["valid", "isValid", "is_valid", "success", "status", "code", "result",
            "activated", "isActivated", "licensed", "isLicensed", "premium", "vip",
            "pro", "paid", "expire", "expires", "expire_at", "end_time", "days",
            "days_left", "remain", "level", "type", "role", "auth", "authorized",
            "granted", "allowed", "active", "enabled", "trial", "limit", "quota"]
    for b in base:
        if b not in seen:
            seen.add(b)
            out.append(b)
    return out[:200]


def learn_urls(scan_res: Dict[str, Any]) -> List[str]:
    urls = [u for u in (scan_res.get("urls") or []) if u.startswith("http")]
    out = []
    for u in urls:
        if any(k in u.lower() for k in ("licen", "key", "activ", "verify", "valid",
                                        "auth", "vip", "pro", "pay", "order", "card",
                                        "user", "member", "check", "device", "udid")):
            out.append(u)
    return (out or urls)[:30]


def _js_list(items: Sequence[str]) -> str:
    return json.dumps(list(items), ensure_ascii=False)


BYPASS_TEMPLATE = r"""/*
 * keybypass.js — V89 CodeFactory (v__VERSION__)
 * Sinh tự động từ scan app: __NLIVE__ class ObjC, __NRESP__ field response,
 * __NSTATE__ khoá trạng thái, __NURL__ endpoint nghi vấn.
 *
 * Nạp: FridaGadget (config type=script) HOẶC
 *      frida -U -f __BUNDLE__ -l keybypass.js --no-pause
 *
 * 4 tầng đánh cùng lúc:
 *   0. DETECT  — ẩn FridaGadget / JB path / entitlement / signing authority
 *   1. RESPONSE — server nói invalid thì sửa thành valid
 *   2. STATE   — NSUserDefaults / Keychain → ép "đã kích hoạt"
 *   3. UI      — tự điền key + tự bấm nút kích hoạt
 *   4. TARGET  — hook class/selector ObjC tìm được từ scan
 *
 * Mỗi tầng bọc try/catch riêng: 1 tầng lỗi không kéo sập tầng khác.
 *
 * iPhone-only debug: log tự copy vào UIPasteboard → mở Notes → Paste để đọc.
 */
'use strict';

var CFG = {
  bundle: "__BUNDLE__",
  udid: "__UDID__",
  mockHost: "__MOCK__",
  imageBase: __IMAGE_BASE__,
  verbose: true,
  autoFillKey: "__AUTOKEY__",
  autoTapActivate: true,
  dismissKeyDialog: false
};

var RESP_FIELDS = __RESP_FIELDS__;
var STATE_KEYS  = __STATE_KEYS__;
var LIC_URLS    = __URLS__;
var TARGETS     = __TARGETS__;

var TRUEV = __TRUEV__;
var FALSEV = __FALSEV__;
var MAXN = "__MAXN__";

var JB_PATHS   = __JB_PATHS__;
var JB_STRINGS = __JB_STRINGS__;

/* ═══════════════════════════════════════════════════════════
   Logging — emit + pasteboard + optional NSLog
   ═══════════════════════════════════════════════════════════ */
var LOG_BUFFER = '';
var _NSLOG = null;

function logNS(msg) {
  try {
    if (!_NSLOG) {
      var fn = Module.findExportByName(null, 'NSLog');
      if (fn) _NSLOG = new NativeFunction(fn, 'void', ['pointer']);
    }
    if (_NSLOG) {
      var str = ObjC.classes.NSString.stringWithString_('[V89] ' + msg);
      _NSLOG(str.handle);
    }
  } catch (e) {}
}

function emit(tag, data) {
  try { send({ tag: tag, data: data || {} }); } catch (e) {}
  var line;
  if (tag === 'log' && data && data.m) {
    line = data.m;
  } else {
    line = '[' + tag + '] ' + (typeof data === 'object' ? JSON.stringify(data) : String(data || ''));
  }
  LOG_BUFFER += line + '\n';
  if (LOG_BUFFER.length > 12000) LOG_BUFFER = LOG_BUFFER.slice(-12000);
  /* iPhone-only debug: log vào pasteboard → mở Notes → Paste → đọc */
  try {
    ObjC.classes.UIPasteboard.generalPasteboard().setString_(
      ObjC.classes.NSString.stringWithString_(LOG_BUFFER)
    );
  } catch (e) {}
}

function log() {
  if (!CFG.verbose) return;
  var a = [];
  for (var i = 0; i < arguments.length; i++) {
    var v = arguments[i];
    a.push(typeof v === 'object' ? JSON.stringify(v) : String(v));
  }
  var joined = a.join(' ');
  emit('log', { m: joined });
  logNS(joined);
}

function safe(fn, label) {
  try { return fn(); } catch (e) { emit('hook_fail', { label: label, err: String(e) }); }
}

function lower(s) { return String(s == null ? '' : s).toLowerCase(); }

/* ═══════════════════════════════════════════════════════════
   0.1 NSData <-> string (fix: NSData.toString() là hex dump,
       không phải UTF-8 content → JSON.parse fail → response
       không bao giờ sửa được)
   ═══════════════════════════════════════════════════════════ */

function dataToString(nsdata) {
  try {
    if (!nsdata) return '';
    var obj = (typeof nsdata === 'object' && nsdata.handle) ? nsdata : new ObjC.Object(nsdata);
    if (!obj || (obj.handle && obj.handle.isNull())) return '';
    var str = ObjC.classes.NSString.alloc().initWithData_encoding_(obj, 4); /* NSUTF8StringEncoding = 4 */
    return str ? str.toString() : '';
  } catch (e) {
    emit('hook_fail', { label: 'dataToString', err: String(e) });
    return '';
  }
}

/* ═══════════════════════════════════════════════════════════
   0.2 DETECTION BYPASS — ẩn FridaGadget / JB / entitlement
   Phải chạy TRƯỚC mọi hook khác (trước khi app kịp hỏi)
   ═══════════════════════════════════════════════════════════ */

function isJBPath(p) {
  var s = String(p || '').toLowerCase();
  if (!s) return false;
  for (var i = 0; i < JB_PATHS.length; i++) {
    if (s.indexOf(JB_PATHS[i].toLowerCase()) >= 0) return true;
  }
  return /cydia|substrate|frida|cycript|gadget|rockapp|sileo|zebra|checkra1n|unc0ver|taurine|palera1n|dopamine|\/var\/jb|\/private\/preboot/.test(s);
}

function isJBString(n) {
  var s = String(n || '').toLowerCase();
  if (!s) return false;
  for (var i = 0; i < JB_STRINGS.length; i++) {
    if (s.indexOf(JB_STRINGS[i].toLowerCase()) >= 0) return true;
  }
  return false;
}

function installDetectionBypass() {

  /* ── 1. NSFileManager fileExistsAtPath ─────────────────── */
  safe(function () {
    var FM = ObjC.classes.NSFileManager;
    if (!FM || !FM['- fileExistsAtPath:']) return;
    Interceptor.attach(FM['- fileExistsAtPath:'].implementation, {
      onEnter: function (args) {
        try { this.p = new ObjC.Object(args[2]).toString(); this.b = isJBPath(this.p); }
        catch (e) { this.b = false; }
      },
      onLeave: function (ret) {
        if (this.b) { ret.replace(ptr(0)); log('[DETECT] ẩn fileExistsAtPath: ' + this.p); }
      }
    });
    log('[DETECT] hook NSFileManager fileExistsAtPath:');
  }, 'detect.fm1');

  /* ── 2. NSFileManager fileExistsAtPath:isDirectory: ────── */
  safe(function () {
    var FM = ObjC.classes.NSFileManager;
    if (!FM || !FM['- fileExistsAtPath:isDirectory:']) return;
    Interceptor.attach(FM['- fileExistsAtPath:isDirectory:'].implementation, {
      onEnter: function (args) {
        try { this.p = new ObjC.Object(args[2]).toString(); this.b = isJBPath(this.p); }
        catch (e) { this.b = false; }
      },
      onLeave: function (ret) {
        if (this.b) { ret.replace(ptr(0)); log('[DETECT] ẩn exists:isDir ' + this.p); }
      }
    });
  }, 'detect.fm2');

  /* ── 3. NSFileManager contentsOfDirectoryAtPath:error: ─── */
  safe(function () {
    var FM = ObjC.classes.NSFileManager;
    if (!FM || !FM['- contentsOfDirectoryAtPath:error:']) return;
    Interceptor.attach(FM['- contentsOfDirectoryAtPath:error:'].implementation, {
      onEnter: function (args) {
        try { this.p = new ObjC.Object(args[2]).toString(); this.chk = true; }
        catch (e) { this.chk = false; }
      },
      onLeave: function (ret) {
        if (!this.chk || ret.isNull()) return;
        try {
          var arr = new ObjC.Object(ret);
          var n = arr.count();
          if (n === 0) return;
          var keep = ObjC.classes.NSMutableArray.array();
          for (var i = 0; i < n; i++) {
            var it = arr.objectAtIndex_(i);
            var s = String(it);
            if (!isJBString(s) && !isJBPath(s)) keep.addObject_(it);
          }
          if (keep.count() < n) {
            ret.replace(keep.handle);
            log('[DETECT] lọc ' + (n - keep.count()) + ' mục trong ' + this.p);
          }
        } catch (e) {}
      }
    });
    log('[DETECT] hook contentsOfDirectoryAtPath:error:');
  }, 'detect.fm3');

  /* ── 4. _dyld_get_image_name ───────────────────────────── */
  safe(function () {
    var fn = Module.findExportByName(null, '_dyld_get_image_name');
    if (!fn) return;
    Interceptor.attach(fn, {
      onLeave: function (ret) {
        try {
          if (ret.isNull()) return;
          var nm = ret.readCString() || '';
          if (isJBString(nm)) {
            log('[DETECT] ẩn dyld image: ' + nm);
            ret.replace(Memory.allocUtf8String('/usr/lib/system/libsystem_c.dylib'));
          }
        } catch (e) {}
      }
    });
    log('[DETECT] hook _dyld_get_image_name');
  }, 'detect.dyld1');

  /* ── 5. dladdr — ẩn symbol frida ───────────────────────── */
  safe(function () {
    var fn = Module.findExportByName(null, 'dladdr');
    if (!fn) return;
    Interceptor.attach(fn, {
      onEnter: function (args) { this.info = args[1]; },
      onLeave: function (ret) {
        try {
          if (ret.toInt32() === 0 || !this.info || this.info.isNull()) return;
          var fp = this.info.readPointer();
          if (fp.isNull()) return;
          var fname = fp.readCString() || '';
          if (isJBString(fname)) {
            log('[DETECT] ẩn dladdr: ' + fname);
            this.info.writePointer(ptr(0));
            ret.replace(ptr(0));
          }
        } catch (e) {}
      }
    });
    log('[DETECT] hook dladdr');
  }, 'detect.dladdr');

  /* ── 6. getenv DYLD_* ──────────────────────────────────── */
  safe(function () {
    var fn = Module.findExportByName(null, 'getenv');
    if (!fn) return;
    Interceptor.attach(fn, {
      onEnter: function (args) {
        try { this.nm = args[0].readCString() || ''; this.b = /DYLD_INSERT|DYLD_FORCE|FRIDA|SUBSTRATE|LIBERTY|INJECT/i.test(this.nm); }
        catch (e) { this.b = false; }
      },
      onLeave: function (ret) {
        if (this.b) { ret.replace(ptr(0)); log('[DETECT] ẩn getenv ' + this.nm); }
      }
    });
    log('[DETECT] hook getenv');
  }, 'detect.getenv');

  /* ── 7. canOpenURL cydia:// ───────────────────────────── */
  safe(function () {
    var UI = ObjC.classes.UIApplication;
    if (!UI || !UI['- canOpenURL:']) return;
    Interceptor.attach(UI['- canOpenURL:'].implementation, {
      onEnter: function (args) {
        try { this.u = new ObjC.Object(args[2]).absoluteString().toString(); this.b = /cydia|sileo|zebra|undecimus|filza|activator|checkra1n/.test(this.u.toLowerCase()); }
        catch (e) { this.b = false; }
      },
      onLeave: function (ret) {
        if (this.b) { ret.replace(ptr(0)); log('[DETECT] ẩn canOpenURL JB scheme'); }
      }
    });
    log('[DETECT] hook canOpenURL');
  }, 'detect.canopenurl');

  /* ── 8. stat / lstat / access (C API) ─────────────────── */
  ['stat', 'lstat', 'access'].forEach(function (nm) {
    safe(function () {
      var fn = Module.findExportByName(null, nm);
      if (!fn) return;
      Interceptor.attach(fn, {
        onEnter: function (args) {
          try { var p = args[0].readCString() || ''; this.b = isJBPath(p); }
          catch (e) { this.b = false; }
        },
        onLeave: function (ret) {
          if (this.b) { ret.replace(ptr(-1)); log('[DETECT] ẩn ' + nm + ' JB'); }
        }
      });
    }, 'detect.' + nm);
  });

  /* ── 9. fopen JB path ─────────────────────────────────── */
  safe(function () {
    var fn = Module.findExportByName(null, 'fopen');
    if (!fn) return;
    Interceptor.attach(fn, {
      onEnter: function (args) {
        try { var p = args[0].readCString() || ''; this.b = isJBPath(p); }
        catch (e) { this.b = false; }
      },
      onLeave: function (ret) {
        if (this.b) { ret.replace(ptr(0)); log('[DETECT] ẩn fopen JB'); }
      }
    });
  }, 'detect.fopen');

  /* ── 10. fork() → return -1 (chặn spawn check) ────────── */
  safe(function () {
    var fn = Module.findExportByName(null, 'fork');
    if (!fn) return;
    Interceptor.replace(fn, new NativeCallback(function () {
      log('[DETECT] chặn fork()');
      return -1;
    }, 'int', []));
  }, 'detect.fork');

  /* ── 11. SecTaskCopyValueForEntitlement — ẩn get-task-allow */
  safe(function () {
    var fn = Module.findExportByName('Security', 'SecTaskCopyValueForEntitlement');
    if (!fn) return;
    Interceptor.attach(fn, {
      onEnter: function (args) {
        try { this.ent = args[1].readCString() || ''; this.b = /get-task-allow|task_for_pid-allow|run-unsigned-code|disable-library-validation/i.test(this.ent); }
        catch (e) { this.b = false; }
      },
      onLeave: function (ret) {
        if (this.b) { ret.replace(ptr(0)); log('[DETECT] ẩn entitlement ' + this.ent); }
      }
    });
    log('[DETECT] hook SecTaskCopyValueForEntitlement');
  }, 'detect.secTask');

  /* ── 12. SecStaticCodeCheckValidity → force success ────── */
  safe(function () {
    ['SecStaticCodeCheckValidity', 'SecStaticCodeCheckValidityWithErrors'].forEach(function (nm) {
      var fn = Module.findExportByName('Security', nm);
      if (!fn) return;
      Interceptor.attach(fn, {
        onLeave: function (ret) {
          if (ret.toInt32() !== 0) {
            log('[DETECT] force ' + nm + ' → 0');
            ret.replace(ptr(0));
          }
        }
      });
    });
    log('[DETECT] hook SecStaticCodeCheckValidity');
  }, 'detect.secValid');

  /* ── 13. SecCodeCopySigningInformation — fake authority ── */
  safe(function () {
    var fn = Module.findExportByName('Security', 'SecCodeCopySigningInformation');
    if (!fn) return;
    Interceptor.attach(fn, {
      onEnter: function (args) { this.outPtr = args[2]; },
      onLeave: function (ret) {
        try {
          if (ret.toInt32() !== 0 || !this.outPtr) return;
          var dict = new ObjC.Object(this.outPtr.readPointer());
          if (!dict) return;
          var cn = dict.$className || '';
          if (cn !== '__NSDictionaryI' && cn !== 'NSDictionary' && cn !== '__NSDictionaryM') return;
          var key = ObjC.classes.NSString.stringWithString_('authorities');
          var auths = dict.objectForKey_(key);
          if (!auths || auths.isNull()) return;
          var newAuths = ObjC.classes.NSArray.arrayWithObject_(
            ObjC.classes.NSString.stringWithString_('iPhone Distribution: Apple Inc.')
          );
          dict.setObject_forKey_(newAuths, key);
          log('[DETECT] fake signing authority → iPhone Distribution');
        } catch (e) {}
      }
    });
    log('[DETECT] hook SecCodeCopySigningInformation');
  }, 'detect.secInfo');
}

/* ═══════════════════════════════════════════════════════════
   0.3 PASTEBOARD AUTO-FILL — cho SwiftUI TextField
   ═══════════════════════════════════════════════════════════ */
var KEY_PATTERNS = __KEYPATTERNS__;

function fillPasteboard() {
  safe(function () {
    var key = CFG.autoFillKey || (KEY_PATTERNS && KEY_PATTERNS[0]) || '';
    if (!key) return;
    var pb = ObjC.classes.UIPasteboard.generalPasteboard();
    pb.setString_(ObjC.classes.NSString.stringWithString_(key));
    log('[UI] đặt key vào pasteboard: ' + key + ' — bấm "Dán" để điền');
  }, 'pasteboard');
}

/* ═══════════════════════════════════════════════════════════
   1. RESPONSE REWRITE — tầng quyết định thật
   Server trả {"valid":false} → sửa thành {"valid":true}
   ═══════════════════════════════════════════════════════════ */

var REWRITE_STATS = { json: 0, text: 0, lastUrl: '' };

function looksLikeLicenseUrl(u) {
  var s = lower(u);
  if (!s) return false;
  for (var i = 0; i < LIC_URLS.length; i++) {
    if (s.indexOf(lower(LIC_URLS[i])) >= 0) return true;
  }
  return /licen|activ|verify|valid|\bkey\b|vip|premium|member|auth|pay|order|card|device|udid|check/.test(s);
}

/* Sửa giá trị 1 field theo tên */
function fixValue(key, val) {
  var k = lower(key);
  /* 2.8.2 — field "detection" (crack_detected, tampered, hacked, jailbroken…):
     true/1/"yes" = BỊ phát hiện → phải flip thành false/0/"no" */
  var isBadFlag = /(detected|hacked|tamper|cracked|crack_?detected|jailb|jailbroken|frida|root|rooted|modded|injected|patched|debugger|modified|cheat|cheated|suspicious|blocked|banned|risk)/.test(k);
  if (isBadFlag) {
    if (typeof val === 'boolean') return false;
    if (typeof val === 'number') return 0;
    if (typeof val === 'string') {
      var sl = lower(val);
      if (/^(true|1|yes|ok|detected|found|active|hit)$/.test(sl)) return 'false';
    }
    return false;
  }

  var isFlag = /^(is)?(valid|ok|success|activated|licensed|premium|vip|pro|paid|active|enabled|granted|allowed|authorized|unlocked)$/.test(k);
  var isBad = /(err|error|fail|msg|message|reason|desc)/.test(k);
  var isNum = typeof val === 'number';
  var isBool = typeof val === 'boolean';
  var isStr = typeof val === 'string';

  if (isBad && !isFlag) {
    if (isNum) return 0;
    if (isBool) return false;
    if (isStr) return '';
    return val;
  }
  if (isFlag) {
    if (isBool) return true;
    if (isNum) return 1;
    if (isStr) return '1';
    return true;
  }
  if (/^(expire|expiry|expired|expire_at|expire_time|end_time|endtime|valid_until|deadline|until|over)$/.test(k)) {
    if (isNum) return 4102444800;          /* 2100-01-01 */
    if (isStr) return '2099-12-31 23:59:59';
    return val;
  }
  if (/^(days|days_left|remain|remaining|day|count|times|limit|quota|balance|score|level|type|role|num|quantity)$/.test(k)) {
    if (isNum) return (k === 'type' || k === 'role' || k === 'level') ? 9 : 99999;
    if (isStr) return (k === 'type' || k === 'role' || k === 'level') ? '9' : '99999';
    return val;
  }
  if (/^(status|code|result|errno)$/.test(k)) {
    if (isNum) return 1;
    if (isStr) return '1';
    return val;
  }
  /* field lạ: nếu là false/0/'false' mà tên không phải lỗi → bật lên */
  if (isBool && val === false) return true;
  if (isNum && val === 0) return 1;
  if (isStr && /^(false|0|no|fail|invalid|expired|none)$/.test(lower(val))) return '1';
  return val;
}

function rewriteObject(o, depth, path) {
  if (depth > 8 || o === null || typeof o !== 'object') return o;
  if (Array.isArray(o)) {
    for (var i = 0; i < o.length; i++) o[i] = rewriteObject(o[i], depth + 1, path + '[' + i + ']');
    return o;
  }
  var keys = Object.keys(o);
  for (var j = 0; j < keys.length; j++) {
    var k = keys[j];
    var v = o[k];
    if (v !== null && typeof v === 'object') {
      o[k] = rewriteObject(v, depth + 1, path + '.' + k);
    } else {
      var nv = fixValue(k, v);
      if (nv !== v) {
        o[k] = nv;
        log('[RESP] sửa ' + path + '.' + k + ': ' + JSON.stringify(v) + ' → ' + JSON.stringify(nv));
      }
    }
  }
  return o;
}

function rewriteJsonText(txt) {
  if (!txt || typeof txt !== 'string') return txt;
  var s = txt.trim();
  if (!s || (s[0] !== '{' && s[0] !== '[')) return txt;
  try {
    var obj = JSON.parse(s);
    var before = JSON.stringify(obj);
    obj = rewriteObject(obj, 0, '$');
    var after = JSON.stringify(obj);
    if (after !== before) {
      REWRITE_STATS.json++;
      log('[RESP] JSON đã sửa (' + REWRITE_STATS.json + ') ' + (REWRITE_STATS.lastUrl || ''));
      return after;
    }
  } catch (e) { /* không phải JSON hợp lệ → thử text */ }
  return txt;
}

/* thay mọi cặp key:value nghi vấn trong text thường (không phải JSON) */
function rewritePlainText(txt) {
  if (!txt || typeof txt !== 'string' || txt.length > 20000) return txt;
  var out = txt;
  var changed = false;
  for (var i = 0; i < RESP_FIELDS.length; i++) {
    var f = RESP_FIELDS[i];
    var re = new RegExp('("?' + f + '"?\\s*[:=]\\s*)("?(?:false|0|no|fail|invalid|expired|none)"?)', 'gi');
    out = out.replace(re, function (m, p1) { changed = true; return p1 + 'true'; });
  }
  if (changed) {
    REWRITE_STATS.text++;
    log('[RESP] text đã sửa (' + REWRITE_STATS.text + ')');
  }
  return out;
}

function utf8Data(t) {
  /* đổi chuỗi JS sang NSData UTF-8 đúng số byte (length của JS là số ký tự) */
  var ns = ObjC.classes.NSString.stringWithString_(t);
  return ns.dataUsingEncoding_(4); /* NSUTF8StringEncoding = 4 */
}

function rewriteData(nsdata) {
  if (!nsdata) return nsdata;
  try {
    var raw = (nsdata.handle) ? nsdata : new ObjC.Object(nsdata);
    if (!raw || (raw.handle && raw.handle.isNull())) return nsdata;
    var s = dataToString(raw);
    if (!s) return nsdata;
    var t = rewriteJsonText(s);
    t = rewritePlainText(t);
    if (t === s) return nsdata;
    return utf8Data(t);
  } catch (e) {
    emit('hook_fail', { label: 'rewriteData', err: String(e) });
    return nsdata;
  }
}

/* FIX 2.8.1: nhận NativePointer (args[3] thô), wrap ObjC.Block gốc qua closure
   để gọi lại. `this.callback` KHÔNG tồn tại trong Frida — trước đây throw
   ngay khi response fire → completion của app không được gọi → UI treo. */
function wrapCompletionBlock(origPtr, url) {
  try {
    var origBlk = new ObjC.Block(origPtr);
    return new ObjC.Block({
      retType: 'void',
      argTypes: ['object', 'object', 'object'],
      implementation: function (data, resp, err) {
        var nd = data;
        var nerr = err;
        try {
          if (data && data.handle && !data.handle.isNull()) {
            var s = dataToString(data);
            if (s) {
              var t = rewritePlainText(rewriteJsonText(s));
              if (t !== s) nd = utf8Data(t);
            }
          }
          /* server trả lỗi mạng cho đúng endpoint license → coi như thành công */
          if (err && err.handle && !err.handle.isNull() && looksLikeLicenseUrl(url)) {
            log('[RESP] bỏ lỗi mạng cho ' + url);
            nerr = null;
          }
        } catch (e) {
          emit('hook_fail', { label: 'wrapBlock', err: String(e) });
        }
        try { origBlk(nd, resp, nerr); }
        catch (e) { emit('hook_fail', { label: 'call_orig', err: String(e) }); }
      }
    });
  } catch (e) {
    emit('hook_fail', { label: 'wrapCompletionBlock', err: String(e) });
    return null;
  }
}

function installResponseRewrite() {
  /* ---- NSURLSession: thay block completionHandler ---- */
  safe(function () {
    var S = ObjC.classes.NSURLSession;
    if (!S) return;
    var sel = '- dataTaskWithRequest:completionHandler:';
    if (!S[sel]) return;
    Interceptor.attach(S[sel].implementation, {
      onEnter: function (args) {
        safe(function () {
          var url = '';
          try {
            url = new ObjC.Object(args[2]).URL().absoluteString().toString();
          } catch (e) { return; }
          if (!looksLikeLicenseUrl(url)) return;
          REWRITE_STATS.lastUrl = url;
          var oldBlk = args[3];
          if (!oldBlk || oldBlk.isNull()) return;
          var nb = wrapCompletionBlock(oldBlk, url);
          if (nb) {
            /* FIX 2.8.1: gán .handle (NativePointer) — slot arg là pointer */
            args[3] = nb.handle;
            log('[RESP] bọc completionHandler: ' + url);
          }
        }.bind(this), 'session.enter');
      }
    });
    log('[RESP] hook dataTaskWithRequest:completionHandler:');
  }, 'NSURLSession');

  /* ---- NSURLSession: delegate didReceiveData (gom data rồi sửa) ---- */
  safe(function () {
    var S = ObjC.classes.NSURLSession;
    if (!S) return;
    var sel = '- URLSession:dataTask:didReceiveData:';
    if (!S[sel]) return;
    Interceptor.attach(S[sel].implementation, {
      onEnter: function (args) {
        safe(function () {
          var d = new ObjC.Object(args[3]);
          var s = dataToString(d);
          if (!s) return;
          var t = rewritePlainText(rewriteJsonText(s));
          if (t !== s) {
            log('[RESP] didReceiveData sửa (delegate)');
            args[3] = utf8Data(t).handle;
          }
        }, 'session.delegate');
      }
    });
    log('[RESP] hook URLSession:dataTask:didReceiveData:');
  }, 'NSURLSession.delegate');

  /* ---- NSURLConnection: didReceiveData ---- */
  safe(function () {
    var C = ObjC.classes.NSURLConnection;
    if (!C) return;
    var sel = '- connection:didReceiveData:';
    if (!C[sel]) return;
    Interceptor.attach(C[sel].implementation, {
      onEnter: function (args) {
        safe(function () {
          var s = dataToString(new ObjC.Object(args[3]));
          if (!s) return;
          var t = rewritePlainText(rewriteJsonText(s));
          if (t !== s) {
            log('[RESP] NSURLConnection data sửa');
            args[3] = utf8Data(t).handle;
          }
        }, 'conn.data');
      }
    });
    log('[RESP] hook NSURLConnection:didReceiveData:');
  }, 'NSURLConnection');

  /* ---- AFNetworking responseSerializer ---- */
  safe(function () {
    var names = Object.keys(ObjC.classes).filter(function (n) {
      return /^AF(HTTP|JSON|URL|Compound)/.test(n);
    });
    names.forEach(function (n) {
      var cls = ObjC.classes[n];
      ['- responseObject'].forEach(function (sel) {
        if (!cls[sel]) return;
        Interceptor.attach(cls[sel].implementation, {
          onLeave: function (ret) {
            safe(function () {
              if (!ret || ret.isNull()) return;
              var o = new ObjC.Object(ret);
              var cn = o.$className || '';
              if (cn === 'NSDictionary') {
                /* sửa dict tại chỗ nếu có field bản quyền sai */
                var keys = o.allKeys();
                var kc = keys.count();
                var changed = 0;
                for (var i = 0; i < kc; i++) {
                  var k = keys.objectAtIndex_(i).toString();
                  var v = o.objectForKey_(keys.objectAtIndex_(i));
                  var nv = null;
                  try { nv = v.isKindOfClass_(ObjC.classes.NSNumber) ? v.boolValue() : v.toString(); } catch (e) { nv = null; }
                  var fixed = fixValue(k, nv);
                  if (fixed !== nv) changed++;
                }
                if (changed) log('[RESP] AF response có ' + changed + ' field cần sửa (xem log server)');
              }
            }, 'af.leave');
          }
        });
        log('[RESP] hook ' + n + ' ' + sel);
      });
    });
  }, 'AFNetworking');
}

/* ═══════════════════════════════════════════════════════════
   2. STATE FORCE — ép trạng thái "đã kích hoạt" ở máy
   ═══════════════════════════════════════════════════════════ */

function isStateKey(k) {
  var s = lower(k);
  if (!s) return false;
  for (var i = 0; i < STATE_KEYS.length; i++) {
    var n = lower(STATE_KEYS[i]);
    if (s === n || s.indexOf(n) >= 0) return true;
  }
  return /licen|activat|purchas|ispro|is_pro|isvip|is_vip|premium|subscri|entitle|unlock|trial|expire|member|vip|paid|regcode|serial|cardkey/.test(s);
}

function forceState() {
  safe(function () {
    var UD = ObjC.classes.NSUserDefaults;
    if (!UD) return;

    ['- objectForKey:', '- stringForKey:', '- integerForKey:',
     '- arrayForKey:', '- dictionaryForKey:', '- dataForKey:'].forEach(function (sel) {
      if (!UD[sel]) return;
      var orig = UD[sel].implementation;
      var isBool = sel.indexOf('boolForKey') >= 0;
      Interceptor.attach(orig, {
        onEnter: function (args) {
          this.key = '';
          safe(function () {
            var k = new ObjC.Object(args[2]);
            this.key = k.toString();
          }.bind(this), 'ud.key');
        },
        onLeave: function (ret) {
          safe(function () {
            if (!isStateKey(this.key)) return;
            var cur = ret.isNull() ? null : new ObjC.Object(ret);
            var v = cur === null ? null : (typeof cur === 'object' ? cur.toString() : cur);
            var bad = cur === null ||
                      /^(0|false|no|none|null|nil|expired|trial|free|)$/i.test(String(v == null ? '' : v)) ||
                      /(expire|until|end)/i.test(lower(this.key)) && /(19|20)\d\d/.test(String(v));
            if (bad) {
              var good = null;
              if (sel.indexOf('integerForKey') >= 0) good = 1;
              else if (sel.indexOf('boolForKey') >= 0) good = 1;
              else if (sel.indexOf('floatForKey') >= 0 || sel.indexOf('doubleForKey') >= 0) good = 1.0;
              else if (sel.indexOf('arrayForKey') >= 0) good = ObjC.classes.NSArray.array();
              else if (sel.indexOf('dictionaryForKey') >= 0) good = ObjC.classes.NSDictionary.dictionary();
              else good = ObjC.classes.NSString.stringWithString_('1');
              /* giá trị số/ngày: trả "vĩnh viễn" */
              if (/(expire|until|end|deadline)/.test(lower(this.key))) {
                if (sel.indexOf('integerForKey') >= 0) good = 4102444800;
                else good = ObjC.classes.NSString.stringWithString_('2099-12-31 23:59:59');
              }
              log('[STATE] ' + this.key + ' = ' + String(v) + ' → ' + String(good));
              var hv = (good !== null && typeof good === 'object' && good.handle) ? good.handle : ptr(good);
              ret.replace(hv);
            }
          }.bind(this), 'ud.leave');
        }
      });
    });
    log('[STATE] hook NSUserDefaults (' + STATE_KEYS.length + ' khoá học được)');
  }, 'NSUserDefaults');

  safe(function () {
    var UD = ObjC.classes.NSUserDefaults;
    if (!UD || !UD['- boolForKey:']) return;
    var orig = UD['- boolForKey:'].implementation;
    Interceptor.replace(orig, new NativeCallback(function (self, key) {
      var r = orig(self, key);
      return safe(function () {
        var k = '';
        try { k = new ObjC.Object(key).toString(); } catch (e) {}
        if (isStateKey(k) && r === 0) {
          log('[STATE] boolForKey(' + k + ') 0 → 1');
          return 1;
        }
        return r;
      }, 'boolForKey');
    }, 'bool', ['pointer', 'pointer']));
  }, 'boolForKey');

  /* Keychain: ghi đè trạng thái "đã có license" (chỉ log key được hỏi) */
  safe(function () {
    var mod = Process.findModuleByName('Security');
    if (!mod) return;
    var addr = mod.findExportByName('SecItemCopyMatching');
    if (!addr) return;
    Interceptor.attach(addr, {
      onEnter: function (args) {
        safe(function () {
          var q = new ObjC.Object(args[0]);
          if (q && q.$className === 'NSDictionary') {
            var acc = q.objectForKey_(ObjC.classes.NSString.stringWithString_('acct'));
            if (acc && !acc.isNull()) {
              var a = acc.toString();
              if (isStateKey(a)) log('[STATE] Keychain đọc acct=' + a);
            }
          }
        }, 'keychain.enter');
      }
    });
    log('[STATE] hook SecItemCopyMatching (theo dõi)');
  }, 'SecItemCopyMatching');
}

/* ═══════════════════════════════════════════════════════════
   3. UI — tự điền key + tự bấm "kích hoạt" + tự đóng ô key
   ═══════════════════════════════════════════════════════════ */

/* ═══════════════════════════════════════════════════════════
   2.5 FORMAT — bỏ chặn "định dạng key không hợp lệ" (chặn cục bộ)
   App tự kiểm regex/predicate TRƯỚC khi gửi server. Ô nhập của
   SwiftUI cũng ăn tầng này (không cần tìm UITextField).
   ═══════════════════════════════════════════════════════════ */
function looksLikeKeyCheck(pat, s) {
  var p = lower(pat), t = lower(s || '');
  if (!p) return false;
  if (t.length > 64) return false;
  if (/key|serial|licen|activat|code|card|ma[-_ ]?kich|định dạng|dinh dang/.test(p)) return true;
  if (t.length >= 6 && /[\-_.]/.test(p) && /[a-z0-9]/.test(t)) return true;
  return false;
}

/* ═══════════════════════════════════════════════════════════
   2.2 DEV — chặn crash khi UDID / identifierForVendor = nil
   App hay force-unwrap chuỗi này lúc gửi license → crash ngay.
   Trả 1 NSUUID ổn định thay vì nil (không đổi mỗi lần chạy).
   ═══════════════════════════════════════════════════════════ */
var KEEP_REFS = [];
function keepAlive(o) { if (o && KEEP_REFS.length < 64) KEEP_REFS.push(o); return o; }

function installDeviceGuard() {
  safe(function () {
    var UD = ObjC.classes.UIDevice;
    if (!UD || !UD['- identifierForVendor']) return;
    Interceptor.attach(UD['- identifierForVendor'].implementation, {
      onLeave: function (ret) {
        try {
          if (ret.isNull()) {
            var u = keepAlive(ObjC.classes.NSUUID.alloc()
                        .initWithUUIDString_("00000000-0000-4000-8000-000000000001"));
            ret.replace(u.handle);
            log('[DEV] identifierForVendor nil → cấp UUID giả (chặn crash)');
          }
        } catch (e) {}
      }
    });
    log('[DEV] hook identifierForVendor (chặn crash nil)');
  }, 'dev.vendor');

  /* app tự lấy UDID qua NSUUID.UUID (iOS 6+) — giữ ổn định, không rỗng */
  safe(function () {
    var NU = ObjC.classes.NSUUID;
    if (!NU || !NU['- UUIDString']) return;
    Interceptor.attach(NU['- UUIDString'].implementation, {
      onLeave: function (ret) {
        try {
          if (ret.isNull()) {
            var s = keepAlive(ObjC.classes.NSString.stringWithString_(
              "00000000-0000-4000-8000-000000000001"));
            ret.replace(s.handle);
            log('[DEV] UUIDString nil → cấp chuỗi giả');
          }
        } catch (e) {}
      }
    });
  }, 'dev.uuidstring');
}

function installFormatBypass() {
  safe(function () {
    var RE = ObjC.classes.NSRegularExpression;
    if (RE && RE['- numberOfMatchesInString:options:range:']) {
      Interceptor.attach(RE['- numberOfMatchesInString:options:range:'].implementation, {
        onEnter: function (args) {
          this.self = new ObjC.Object(args[0]);
          try { this.str = String(new ObjC.Object(args[2])); } catch (e) { this.str = ''; }
        },
        onLeave: function (ret) {
          safe(function () {
            var pat = '';
            try { pat = String(this.self.pattern()); } catch (e) {}
            if (looksLikeKeyCheck(pat, this.str) && ret.toInt32() === 0) {
              ret.replace(ptr(1));
              log('[FMT] regex "' + pat.substring(0, 40) + '" → ép khớp 1');
            }
          }.bind(this), 'fmt.re');
        }
      });
      log('[FMT] hook NSRegularExpression numberOfMatches');
    }
  }, 'format.regex');

  safe(function () {
    var NP = ObjC.classes.NSPredicate;
    if (!NP || !NP['- evaluateWithObject:']) return;
    Interceptor.attach(NP['- evaluateWithObject:'].implementation, {
      onEnter: function (args) {
        this.pred = new ObjC.Object(args[0]);
        try { this.obj = String(new ObjC.Object(args[2])); } catch (e) { this.obj = ''; }
      },
      onLeave: function (ret) {
        safe(function () {
          var pd = '';
          try { pd = String(this.pred.predicateFormat()); } catch (e) {}
          if (this.obj.length <= 64 && ret.toInt32() === 0 && looksLikeKeyCheck(pd, this.obj)) {
            ret.replace(ptr(1));
            log('[FMT] NSPredicate → ép true');
          }
        }.bind(this), 'fmt.pred');
      }
    });
    log('[FMT] hook NSPredicate evaluateWithObject');
  }, 'format.predicate');
}

function scanView(view, depth) {
  if (!view || depth > 12) return null;
  var found = null;
  safe(function () {
    var v = new ObjC.Object(view);
    var cls = v.$className || '';
    if (/UITextField|UITextView|UISearchBar/.test(cls)) {
      found = v;
      return;
    }
    var subs = v.subviews();
    if (!subs) return;
    var n = subs.count();
    for (var i = 0; i < n; i++) {
      var r = scanView(subs.objectAtIndex_(i), depth + 1);
      if (r) { found = r; return; }
    }
  }, 'scanView');
  return found;
}

function findButtonByText(root, words) {
  var hit = null;
  safe(function () {
    var v = new ObjC.Object(root);
    var subs = v.subviews();
    if (!subs) return;
    var n = subs.count();
    for (var i = 0; i < n; i++) {
      var c = subs.objectAtIndex_(i);
      var cn = c.$className || '';
      if (/UIButton|UIControl/.test(cn)) {
        var t = '';
        try { t = lower(c.titleLabel().text().toString()); } catch (e) {}
        if (!t) { try { t = lower(c.currentTitle().toString()); } catch (e) {} }
        for (var j = 0; j < words.length; j++) {
          if (t.indexOf(words[j]) >= 0) { hit = c; return; }
        }
      }
      var r = findButtonByText(c, words);
      if (r) { hit = r; return; }
    }
  }, 'findButton');
  return hit;
}

function forceUI() {
  safe(function () {
    var VC = ObjC.classes.ViewController || ObjC.classes.UIViewController;
    if (!ObjC.classes.UIViewController) return;
    var sel = '- viewDidAppear:';
    var impl = ObjC.classes.UIViewController[sel];
    if (!impl) return;
    Interceptor.attach(impl.implementation, {
      onEnter: function (args) {
        safe(function () {
          var self = new ObjC.Object(args[0]);
          var clsName = self.$className || '';
          var v = self.view();
          if (!v || v.isNull()) return;
          var tf = scanView(v.handle, 0);
          if (!tf) return;
          log('[UI] thấy ô nhập ở ' + clsName);

          /* điền key thử */
          safe(function () {
            var key = CFG.autoFillKey || KEY_PATTERNS[0];
            tf.setText_(ObjC.classes.NSString.stringWithString_(key));
            log('[UI] điền key "' + key + '"');
          }, 'ui.fill');

          /* bấm nút kích hoạt */
          safe(function () {
            if (!CFG.autoTapActivate) return;
            var btn = findButtonByText(v.handle, ['激活', '啟用', 'activate', 'active',
                                                  'verify', '验证', '驗證', 'confirm',
                                                  '确定', '確定', 'ok', 'submit', '登录',
                                                  'kích hoạt', 'xác nhận', 'đăng nhập']);
            if (!btn) { log('[UI] không thấy nút kích hoạt'); return; }
            var b = new ObjC.Object(btn);
            log('[UI] bấm nút "' + String(b.currentTitle()) + '"');
            b.sendActionsForControlEvents_(1 << 6); /* touchUpInside */
          }, 'ui.tap');
        }.bind(this), 'ui.vda');
      }
    });
    log('[UI] hook viewDidAppear (tự điền + tự bấm)');
  }, 'UIViewController');

  /* Tự đóng alert / ô key nếu vẫn hiện sau khi đã hack */
  safe(function () {
    var AC = ObjC.classes.UIAlertController;
    if (!AC) return;
    var sel = '- viewDidAppear:';
    if (!AC[sel]) return;
    Interceptor.attach(AC[sel].implementation, {
      onEnter: function (args) {
        safe(function () {
          var a = new ObjC.Object(args[0]);
          var title = '';
          try { title = lower(a.title().toString()); } catch (e) {}
          var msg = '';
          try { msg = lower(a.message().toString()); } catch (e) {}
          var blob = title + ' ' + msg;
          if (/key|licen|activat|vip|pro|premium|valid|expire|kích hoạt|bản quyền|激活|授权|密钥/.test(blob)) {
            log('[UI] alert bản quyền: ' + blob.substring(0, 80));
            if (CFG.dismissKeyDialog) {
              a.dismissViewControllerAnimated_completion_(true, null);
            }
          }
        }, 'ui.alert');
      }
    });
  }, 'UIAlertController');
}

/* ═══════════════════════════════════════════════════════════
   4. TARGET ObjC/C tìm được từ scan (như 2.7, giữ lại)
   ═══════════════════════════════════════════════════════════ */

function hookTargets() {
  TARGETS.forEach(function (t) {
    safe(function () {
      if (t.type === 'objc') {
        var cls = ObjC.classes[t.cls];
        if (!cls) { emit('skip', { cls: t.cls, reason: 'no_cls' }); return; }
        /* FIX 2.8.1: builder strip "- " → selector trần. Frida yêu cầu prefix
           dấu cho instance method ('- ') hoặc class method ('+ '). */
        var sel = String(t.sel || '');
        if (sel.length && sel[0] !== '-' && sel[0] !== '+') sel = '- ' + sel;
        if (!cls[sel]) { emit('skip', { cls: t.cls, sel: sel, reason: 'no_sel' }); return; }
        Interceptor.attach(cls[sel].implementation, {
          onLeave: function (ret) {
            safe(function () {
              if (t.ret === 'bool' || t.kind === 'bool') { ret.replace(ptr(1)); log('[TGT] ' + t.cls + ' ' + sel + ' → true'); }
              else if (t.ret === 'int' || t.kind === 'int') { ret.replace(ptr(1)); }
            });
          }
        });
        log('[TGT] hook ' + t.cls + ' ' + sel);
      } else if (t.addr) {
        Interceptor.attach(ptr(t.addr), {
          onLeave: function (ret) {
            safe(function () {
              if (t.ret === 'bool' || t.kind === 'bool') ret.replace(ptr(1));
              else ret.replace(ptr(1));
            });
          }
        });
        log('[TGT] hook C ' + (t.name || t.addr));
      }
    }, 'target');
  });
}

/* ═══════════════════════════════════════════════════════════
   boot
   ═══════════════════════════════════════════════════════════ */
function boot() {
  log('=== V89 keybypass v__VERSION__ start ===');
  log(bundle_or_app());
  /* 2.8.2 — thứ tự ưu tiên: DETECTION trước, rồi mới tới hook khác */
  installDetectionBypass();
  fillPasteboard();
  installResponseRewrite();
  installDeviceGuard();
  installFormatBypass();
  forceState();
  forceUI();
  hookTargets();
  log('=== tầng đã bật: DETECT + RESPONSE + STATE + UI + TARGET(' + TARGETS.length + ') ===');
  log('Mẹo: mở app → nhập key bất kỳ → bấm Kích hoạt → Notes → Paste xem log. ' +
      'Nếu thấy [RESP] thì server là nguồn chặn; nếu chỉ [UI]/[STATE] thì app dùng state cục bộ.');
}
function bundle_or_app() {
  try {
    var b = ObjC.classes.NSBundle.mainBundle();
    return 'app: ' + b.bundleIdentifier().toString();
  } catch (e) { return 'app: (?)'; }
}

setTimeout(function () {
  /* chờ app dựng xong UI */
  boot();
}, 0);

/* hook thêm khi view controller mới xuất hiện (Swift/Storyboard) */
try {
  var orig_viewDidLoad = ObjC.classes.UIViewController['- viewDidLoad'];
} catch (e) {}
"""


# ──────────────────────────────────────────────────────── key format

KEY_HINT_WORDS = ["ví dụ", "vi du", "example", "e.g", "định dạng", "dinh dang",
                  "format", "pattern", "nhập key", "nhap key", "mã kích hoạt",
                  "ma kich hoat", "activation code", "serial", "license key"]

# Mẫu kiểu "AIM-1D-XXXXXX-XXXXXXX" hoặc "XXXX-XXXX-XXXX-XXXX"
MASK_RE = re.compile(r"^[A-Za-z0-9]{1,12}(?:[-_][A-Za-z0-9]{1,14}){1,6}$")


def _is_mask_like(t: str) -> bool:
    if not (8 <= len(t) <= 48):
        return False
    if not MASK_RE.match(t):
        return False
    if re.search(r"\.(com|net|org|io|vn|xyz)$", t, re.I):
        return False
    if t.isalpha() or t.isdigit():
        return False
    segs = [s for s in re.split(r"[-_]", t) if s]
    # kiểu tên biến snake_case toàn chữ thường (license_status, expire_at) — không phải mẫu key
    if segs and all(s.isalpha() and s.islower() for s in segs):
        return False
    has_mask = bool(re.search(r"[Xx*]{2,}", t)) or bool(re.search(r"(?<![A-Za-z0-9])9{2,}", t))
    has_upper = bool(re.search(r"[A-Z]", t))
    has_digit = bool(re.search(r"\d", t))
    if has_mask:
        return True
    # không có mặt nạ thì phải là key kiểu chữ IN HOA + số, có phân cách
    return has_upper and has_digit


def _build_key_from_template(t: str, rnd) -> str:
    """Sinh 1 key cụ thể khớp mẫu: X→ký tự bất kỳ, 9→số, giữ nguyên chữ literal."""
    # mẫu không có mặt nạ (vd 'K7F9-2A4B-9C8D' app in sẵn) → giữ nguyên, không đổi chữ
    if not re.search(r"[Xx*]{2,}", t):
        return t
    out = []
    for ch in t:
        if ch in "Xx*":
            out.append(rnd.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789"))
        elif ch == "9":
            out.append(rnd.choice("0123456789"))
        else:
            out.append(ch)
    return "".join(out)


def learn_key_templates(scan_res: Dict[str, Any], limit: int = 6) -> Dict[str, Any]:
    """Tìm mẫu key mà app bắt người dùng nhập (từ strings của chính app).

    Trả {'templates': [...], 'keys': [...], 'regex': '...'}.
    Không đoán bừa: chỉ nhận chuỗi có dấu phân cách + chữ lẫn số / mặt nạ X.
    """
    import random
    strings = [str(x).strip() for x in (scan_res.get("strings") or []) if x]
    scored: List[tuple] = []
    for i, s0 in enumerate(strings):
        ctx = " ".join(strings[max(0, i - 2):i + 3]).lower()
        hint = any(h in ctx for h in KEY_HINT_WORDS)
        cands = []
        if _is_mask_like(s0):
            cands.append(s0)
        # "Ví dụ: AIM-1D-XXXXXX-XXXXXXX" nằm trong 1 chuỗi dài
        for m in re.finditer(r"[A-Za-z0-9]{1,12}(?:[-_][A-Za-z0-9]{1,14}){1,6}", s0):
            if _is_mask_like(m.group(0)):
                cands.append(m.group(0))
        for t in cands:
            score = 0
            if re.search(r"[Xx*]{3,}", t):
                score += 5
            if hint:
                score += 4
            if re.search(r"[A-Za-z]", t) and re.search(r"[0-9]", t):
                score += 2
            if "-" in t:
                score += 1
            if 10 <= len(t) <= 32:
                score += 1
            scored.append((score, t))
    scored.sort(key=lambda x: (-x[0], -len(x[1])))
    templates: List[str] = []
    for _, t in scored:
        if t not in templates:
            templates.append(t)
        if len(templates) >= limit:
            break
    rnd = random.Random(0xC0DE)
    keys = [_build_key_from_template(t, rnd) for t in templates]
    pattern = ""
    if templates:
        t0 = templates[0]
        pattern = "^" + "".join(
            "[A-Z0-9]" if c in "Xx*" else "\\d" if c == "9" else re.escape(c)
            for c in t0) + "$"
    return {"templates": templates, "keys": keys, "regex": pattern}


def build_bypass_js(scan_res: Dict[str, Any], targets: Sequence[Dict[str, Any]],
                    bundle_id: str = "", udid: str = "", mock_host: str = "",
                    image_base: int = 0x100000000,
                    extra_state_keys: Optional[Sequence[str]] = None,
                    extra_resp_fields: Optional[Sequence[str]] = None,
                    auto_key: str = "",
                    key_templates: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    """Trả {'js', 'stats'} — JS đánh 5 tầng (DETECT + RESPONSE + STATE + UI + TARGET)."""
    state_keys = learn_state_keys(scan_res, extra_state_keys)
    resp_fields = learn_resp_fields(scan_res, extra_resp_fields)
    urls = learn_urls(scan_res)
    if key_templates is None:
        kf = learn_key_templates(scan_res)
    else:
        kf = learn_key_templates({"strings": list(key_templates)})
    templates = list(kf.get("templates") or [])
    gen_keys = list(kf.get("keys") or [])
    fallback_keys = ["VIP-9999-9999-9999", "XXXX-XXXX-XXXX-XXXX", "9999999999999999"]
    all_keys = (gen_keys + fallback_keys)[:8]
    fill_key = auto_key or (all_keys[0] if all_keys else "")

    items = []
    for t in targets:
        if t.get("type") == "objc":
            items.append({"type": "objc", "cls": t.get("class", ""),
                          "sel": (t.get("selector") or "").replace("- ", "").strip(),
                          "ret": t.get("ret", ""), "kind": t.get("kind", "")})
        else:
            items.append({"type": "cfunc", "name": t.get("name", ""),
                          "addr": int(t.get("addr") or 0),
                          "ret": t.get("ret", ""), "kind": t.get("kind", "")})

    js = (BYPASS_TEMPLATE
          .replace("__VERSION__", VERSION)
          .replace("__BUNDLE__", (bundle_id or "").replace('"', ""))
          .replace("__UDID__", (udid or "").replace('"', ""))
          .replace("__MOCK__", (mock_host or "").replace('"', ""))
          .replace("__IMAGE_BASE__", str(int(image_base or 0x100000000)))
          .replace("__AUTOKEY__", fill_key.replace('"', ""))
          .replace("__KEYPATTERNS__", json.dumps(all_keys, ensure_ascii=False))
          .replace("__RESP_FIELDS__", _js_list(resp_fields))
          .replace("__STATE_KEYS__", _js_list(state_keys))
          .replace("__URLS__", _js_list(urls))
          .replace("__TARGETS__", json.dumps(items, ensure_ascii=False, indent=2))
          .replace("__TRUEV__", _js_list(TRUE_VALUES))
          .replace("__FALSEV__", _js_list(FALSE_VALUES))
          .replace("__MAXN__", MAX_NUMERIC)
          .replace("__JB_PATHS__", _js_list(JB_PATH_HINTS))
          .replace("__JB_STRINGS__", _js_list(JB_STRING_HINTS)))
    return {
        "js": js,
        "stats": {"state_keys": len(state_keys), "resp_fields": len(resp_fields),
                  "urls": len(urls), "targets": len(items),
                  "key_templates": len(templates), "bytes": len(js)},
        "key_templates": templates[:6], "keys": all_keys[:4],
        "key_regex": kf.get("regex", ""),
        "state_keys": state_keys[:30], "resp_fields": resp_fields[:30],
        "urls": urls[:10],
    }


def js_sanity(js: str) -> Dict[str, Any]:
    """Kiểm tra cấu trúc JS (không chạy Frida, chỉ bắt lỗi sinh code)."""
    issues = []
    # chỉ soi placeholder ngoài comment (comment hay nhắc tên biến)
    code_only = re.sub(r"/\*.*?\*/", "", js, flags=re.S)
    code_only = re.sub(r"//[^\n]*", "", code_only)
    bad = sorted(set(re.findall(r"__[A-Z_]{3,}__", code_only)))
    if bad:
        issues.append(f"placeholder chưa thay: {bad[:5]}")
    # đếm ngoặc thô (bỏ chuỗi đơn giản)
    stripped = re.sub(r"'(?:\\.|[^'\\])*'", "''", js)
    stripped = re.sub(r'"(?:\\.|[^"\\])*"', '""', stripped)
    stripped = re.sub(r"/\*.*?\*/", "", stripped, flags=re.S)
    stripped = re.sub(r"//[^\n]*", "", stripped)
    for o, c in [("{", "}"), ("[", "]"), ("(", ")")]:
        if stripped.count(o) != stripped.count(c):
            issues.append(f"lệch ngoặc {o}{c}: {stripped.count(o)} vs {stripped.count(c)}")
    for need in ["installDetectionBypass", "installResponseRewrite",
                 "forceState", "forceUI", "hookTargets"]:
        if need not in js:
            issues.append(f"thiếu tầng {need}")
    return {"ok": not issues, "issues": issues, "lines": js.count("\n") + 1,
            "bytes": len(js)}


def summary(cfg: Dict[str, Any]) -> str:
    s = cfg.get("stats") or {}
    return (f"keybypass.js: DETECT + RESPONSE({s.get('resp_fields')} field) · "
            f"STATE({s.get('state_keys')} khoá) · UI(auto) · TARGET({s.get('targets')}) "
            f"· {s.get('bytes')}B")


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description=f"V89 keybypass v{VERSION}")
    ap.add_argument("--bundle", default="com.example.app")
    ap.add_argument("--out", default="keybypass.js")
    a = ap.parse_args()
    r = build_bypass_js({}, [], a.bundle)
    open(a.out, "w", encoding="utf-8").write(r["js"])
    print(summary(r), js_sanity(r["js"]))