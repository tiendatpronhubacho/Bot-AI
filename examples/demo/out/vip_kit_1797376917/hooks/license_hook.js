/* V89 VIP — license_hook.js
 * chạy: frida -U -f com.example.vipapp -l license_hook.js --no-pause
 * (hoặc frida -U -n <AppName> -l license_hook.js)
 * Mọi hook đều bọc try/catch: app không chết nếu 1 hook fail.
 */
'use strict';
var CFG = {"bundle": "com.example.vipapp", "udid": "ABCD1234-1111-2222-3333-444455556666", "mockHost": "", "forceVerify": true, "forceCompare": true, "forceDefaults": true, "swift": true, "freezeTime": false, "blockAbort": true, "maxClasses": 4000, "maxSwift": 400, "cryptoff": 0, "cryptsize": 0};
function v89emit(tag, obj) {
  try { obj = obj || {}; obj.tag = tag; obj.ts = Date.now(); send(obj); } catch (e) {}
}
function v89hex(buf) {
  try {
    if (!buf) return "";
    var arr = new Uint8Array(buf);
    var out = [];
    for (var i = 0; i < arr.length; i++) out.push(("0" + arr[i].toString(16)).slice(-2));
    return out.join("");
  } catch (e) { return ""; }
}
function v89safe(fn, label) {
  try { fn(); v89emit('hook_ok', {label: label}); }
  catch (e) { v89emit('hook_fail', {label: label, err: String(e)}); }
}

/* ---------- 4. PHÁ LICENSE CHECK (ObjC + Swift + Keychain + Defaults + Time) ---------- */
var V89_RE = /(vip|pro|premium|licen[cs]e|activat|unlock|subscri|purchas|entitle|isvalid|isAllowed|hasAccess|isPaid|trial|receipt)/i;
var V89_SKIP = /(Set|set|WillChange|didChange|Notification|Observer|dealloc|init|description)/;

function v89boolHook(cls, sel) {
  try {
    var m = cls['- ' + sel] || cls['+ ' + sel];
    if (!m) return 0;
    var orig = m.implementation;
    Interceptor.replace(orig, new NativeCallback(function (h, s) {
      v89emit('license_hit', {cls: cls.$className, sel: sel});
      return 1;
    }, 'bool', ['pointer', 'pointer']));
    return 1;
  } catch (e) { return 0; }
}
function v89hookClasses() {
  var hooked = 0;
  var names = ObjC.classes;
  var count = 0;
  for (var name in names) {
    if (count++ > CFG.maxClasses) break;
    if (!V89_RE.test(name)) continue;
    var cls = names[name];
    var methods = [];
    try { methods = cls.$ownMethods || []; } catch (e) { continue; }
    methods.forEach(function (sig) {
      try {
        if (sig.charAt(0) !== '-') return;
        var sel = sig.slice(2);
        if (!V89_RE.test(sel) || V89_SKIP.test(sel)) return;
        var m = cls['- ' + sel];
        if (!m) return;
        var ret = m.returnType;
        if (ret !== 'bool' && ret !== 'c' && ret !== 'i') return;
        hooked += v89boolHook(cls, sel);
      } catch (e) {}
    });
  }
  v89emit('license_scan', {hooked: hooked});
}
function v89hookSwift() {
  if (!CFG.swift) return;
  var mods = Process.enumerateModules();
  var done = 0;
  mods.forEach(function (mod) {
    if (!/^(Frameworks\/|.*\/)?[A-Za-z0-9_]+$/.test(mod.name)) return;
    try {
      mod.enumerateSymbols().forEach(function (sym) {
        if (!V89_RE.test(sym.name) || done > CFG.maxSwift) return;
        if (!/is[A-Z]|has[A-Z]|valid|licen|premium|vip/i.test(sym.name)) return;
        try {
          var cb = new NativeCallback(function () { return ptr(1); }, 'pointer', []);
          Interceptor.replace(sym.address, cb);
          done++;
        } catch (e) {}
      });
    } catch (e) {}
  });
  v89emit('swift_hooked', {n: done});
}
function v89hookDefaultsKeychain() {
  try {
    var UD = ObjC.classes.NSUserDefaults;
    var b = UD['- boolForKey:'];
    if (b) Interceptor.attach(b.implementation, {
      onLeave: function (ret) {
        if (!CFG.forceDefaults) return;
        try { if (ret.toInt32() === 0) ret.replace(ptr(1)); } catch (e) {}
      }
    });
    var obj = UD['- objectForKey:'];
    if (obj) Interceptor.attach(obj.implementation, {
      onEnter: function (a) { try { this.k = new ObjC.Object(a[2]).toString(); } catch (e) { this.k = ''; } },
      onLeave: function (ret) {
        try {
          if (this.k && V89_RE.test(this.k)) v89emit('defaults_get', {key: this.k, val: ret.isNull() ? 'nil' : String(new ObjC.Object(ret))});
        } catch (e) {}
      }
    });
  } catch (e) {}
  try {
    var SI = Module.findExportByName('Security', 'SecItemCopyMatching');
    if (SI) Interceptor.attach(SI, {
      onEnter: function (a) { try { v89emit('keychain_query', {q: String(new ObjC.Object(a[0]))}); } catch (e) {} }
    });
  } catch (e) {}
}
function v89freezeTime() {
  if (!CFG.freezeTime) return;
  try {
    var t = Date.now();
    Date.now = function () { return t; };
    var d = Date;
    d.prototype.getTime = function () { return t; };
    v89emit('time_frozen', {at: t});
  } catch (e) {}
}
function v89antiCrash() {
  try {
    var raise = Module.findExportByName(null, 'objc_exception_throw');
    if (raise) Interceptor.attach(raise, {
      onEnter: function (a) {
        try { v89emit('objc_exception', {msg: String(new ObjC.Object(a[0]))}); } catch (e) {}
      }
    });
  } catch (e) {}
  try {
    var abort = Module.findExportByName(null, 'abort');
    if (abort && CFG.blockAbort) Interceptor.replace(abort, new NativeCallback(function () {
      v89emit('abort_blocked', {});
    }, 'void', []));
  } catch (e) {}
}
v89safe(v89hookClasses, 'ObjC license classes');
v89safe(v89hookSwift, 'Swift license funcs');
v89safe(v89hookDefaultsKeychain, 'defaults/keychain');
v89safe(v89freezeTime, 'freeze time');
v89safe(v89antiCrash, 'anti-crash');
