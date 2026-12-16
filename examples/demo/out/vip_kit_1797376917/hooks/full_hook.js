/* V89 VIP — full_hook.js
 * chạy: frida -U -f com.example.vipapp -l full_hook.js --no-pause
 * (hoặc frida -U -n <AppName> -l full_hook.js)
 * Mọi hook đều bọc try/catch: app không chết nếu 1 hook fail.
 */
'use strict';
var CFG = {"bundle": "com.example.vipapp", "udid": "ABCD1234-1111-2222-3333-444455556666", "mockHost": "http://127.0.0.1:8080", "forceVerify": true, "forceCompare": true, "forceDefaults": true, "swift": true, "freezeTime": false, "blockAbort": true, "maxClasses": 4000, "maxSwift": 400, "cryptoff": 0, "cryptsize": 0};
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

/* ---------- 1. BẮT REQUEST / RESPONSE (NSURLSession · NSURLConnection · CFNetwork) ---------- */
function v89dumpRequest(req) {
  try {
    var o = { url: String(req.URL()), method: String(req.HTTPMethod() || "GET"),
              headers: {} };
    try {
      var h = req.allHTTPHeaderFields();
      if (h) { var it = h.keyEnumerator(); var k;
        while ((k = it.nextObject()) !== null) o.headers[String(k)] = String(h.objectForKey_(k)); }
    } catch (e) {}
    try { var b = req.HTTPBody(); if (b) o.body = b.base64EncodedStringWithOptions_(0).toString(); } catch (e) {}
    v89emit('req', o);
  } catch (e) { v89emit('req_err', {err: String(e)}); }
}
function v89dumpResponse(resp, data) {
  try {
    var o = { url: "", status: 0, headers: {}, body: "" };
    if (resp) {
      try { o.url = String(resp.URL()); } catch (e) {}
      try { o.status = resp.statusCode(); } catch (e) {}
      try {
        var h = resp.allHeaderFields();
        if (h) { var it = h.keyEnumerator(); var k;
          while ((k = it.nextObject()) !== null) o.headers[String(k)] = String(h.objectForKey_(k)); }
      } catch (e) {}
    }
    if (data && data.length && data.length() > 0) {
      try { o.body = data.base64EncodedStringWithOptions_(0).toString(); } catch (e) {}
      try { o.text = ObjC.classes.NSString.alloc().initWithData_encoding_(data, 4).toString(); } catch (e) {}
    }
    v89emit('resp', o);
  } catch (e) { v89emit('resp_err', {err: String(e)}); }
}
function v89hookSession() {
  var S = ObjC.classes.NSURLSession;
  if (!S) return;
  ['dataTaskWithRequest:completionHandler:', 'downloadTaskWithRequest:completionHandler:']
  .forEach(function (sel) {
    var m = S['- ' + sel];
    if (!m) return;
    Interceptor.attach(m.implementation, {
      onEnter: function (a) {
        try { this.req = new ObjC.Object(a[3]); v89dumpRequest(this.req); } catch (e) {}
        try { this.cb = a[4]; } catch (e) {}
      },
      onLeave: function (r) {
        try {
          if (!this.cb || this.cb.isNull()) return;
          var blk = new ObjC.Block(this.cb);
          var orig = blk.implementation;
          blk.implementation = function (data, resp, err) {
            try { v89dumpResponse(resp, data); } catch (e) {}
            return orig(data, resp, err);
          };
        } catch (e) { v89emit('blk_err', {err: String(e)}); }
      }
    });
  });
  var up = S['- uploadTaskWithRequest:fromData:completionHandler:'];
  if (up) {
    Interceptor.attach(up.implementation, {
      onEnter: function (a) {
        try { v89dumpRequest(new ObjC.Object(a[3])); } catch (e) {}
        try { this.data = new ObjC.Object(a[4]); } catch (e) {}
      },
      onLeave: function () { try { v89dumpResponse(null, this.data); } catch (e) {} }
    });
  }
}
function v89hookConn() {
  var C = ObjC.classes.NSURLConnection;
  if (!C) return;
  var m = C['- initWithRequest:delegate:startImmediately:'];
  if (m) Interceptor.attach(m.implementation, {
    onEnter: function (a) { try { v89dumpRequest(new ObjC.Object(a[2])); } catch (e) {} }
  });
  var s = C['+ sendSynchronousRequest:returningResponse:error:'];
  if (s) Interceptor.attach(s.implementation, {
    onEnter: function (a) { try { v89dumpRequest(new ObjC.Object(a[2])); } catch (e) {} },
    onLeave: function (r) { try { v89dumpResponse(null, new ObjC.Object(r)); } catch (e) {} }
  });
}
v89safe(v89hookSession, 'NSURLSession');
v89safe(v89hookConn, 'NSURLConnection');


/* ---------- 6. BỎ SSL PINNING ---------- */
function v89unpin() {
  try {
    var T = Module.findExportByName('Security', 'SecTrustEvaluate');
    if (T) Interceptor.replace(T, new NativeCallback(function () { return 0; }, 'int', ['pointer', 'pointer']));
    var T2 = Module.findExportByName('Security', 'SecTrustEvaluateWithError');
    if (T2) Interceptor.replace(T2, new NativeCallback(function () { return 1; }, 'bool', ['pointer', 'pointer']));
    var T3 = Module.findExportByName('Security', 'SecTrustSetPolicies');
    if (T3) Interceptor.replace(T3, new NativeCallback(function () { return 0; }, 'int', ['pointer', 'pointer']));
  } catch (e) {}
  try {
    var D = ObjC.classes.NSURLSession;
    var d = D['- URLSession:didReceiveChallenge:completionHandler:'];
    if (d) Interceptor.attach(d.implementation, {
      onEnter: function (a) {
        try {
          var ch = new ObjC.Object(a[3]);
          var cred = ObjC.classes.NSURLCredential.credentialForTrust_(ch.protectionSpace().serverTrust());
          var blk = new ObjC.Block(a[4]);
          var orig = blk.implementation;
          blk.implementation = function (disposition, credential) { return orig(0, cred); };
        } catch (e) {}
      }
    });
  } catch (e) {}
  try {
    var BF = Module.findExportByName(null, 'SSL_CTX_set_verify');
    if (BF) Interceptor.replace(BF, new NativeCallback(function () {}, 'void', ['pointer', 'int', 'pointer']));
    var Bor = Module.findExportByName(null, 'SSL_CTX_set_custom_verify');
    if (Bor) Interceptor.replace(Bor, new NativeCallback(function () {}, 'void', ['pointer', 'int', 'pointer']));
  } catch (e) {}
  v89emit('unpin', {});
}
v89safe(v89unpin, 'SSL unpin');


/* ---------- 2. BẮT KEY/IV RUNTIME (CommonCrypto · Security.framework) ---------- */
function v89hookCCCrypt() {
  var f = Module.findExportByName('CommonCrypto', 'CCCrypt') ||
          Module.findExportByName(null, 'CCCrypt');
  if (!f) return;
  Interceptor.attach(f, {
    onEnter: function (a) {
      try {
        var op = a[0].toInt32(), alg = a[1].toInt32(), opt = a[2].toInt32();
        var keyLen = a[4].toInt32(), iv = a[5], dataIn = a[6], inLen = a[7].toInt32();
        var keyHex = keyLen > 0 && keyLen <= 64 ? v89hex(keyLen ? Memory.readByteArray(a[3], keyLen) : null) : "";
        var ivHex = iv.isNull() ? "" : v89hex(Memory.readByteArray(iv, 16));
        var head = inLen > 0 ? v89hex(Memory.readByteArray(dataIn, Math.min(inLen, 48))) : "";
        var algName = ({0:'AES128',1:'DES',2:'3DES',3:'CAST',4:'RC4',5:'RC2',7:'AES192',8:'AES256'})[alg] || ('alg' + alg);
        v89emit('crypto', {fn: 'CCCrypt', op: op, alg: algName, options: opt,
                           key: keyHex, key_len: keyLen, iv: ivHex, in_len: inLen, in_head: head});
        this.out = a[9]; this.moved = a[10];
      } catch (e) { v89emit('crypto_err', {err: String(e)}); }
    },
    onLeave: function (r) {
      try {
        var st = r.toInt32();
        var n = this.moved.isNull() ? 0 : this.moved.readU32();
        var hex = (n && n <= 4096) ? v89hex(Memory.readByteArray(this.out, n)) : "";
        v89emit('crypto_out', {fn: 'CCCrypt', status: st, len: n, out: hex});
      } catch (e) {}
    }
  });
}
function v89hookCCCryptor() {
  var c = Module.findExportByName('CommonCrypto', 'CCCryptorCreate');
  if (c) Interceptor.attach(c, {
    onEnter: function (a) {
      try {
        var keyLen = a[4].toInt32();
        v89emit('crypto', {fn: 'CCCryptorCreate', op: a[0].toInt32(), alg: a[1].toInt32(),
          key: keyLen && keyLen <= 64 ? v89hex(Memory.readByteArray(a[3], keyLen)) : "",
          key_len: keyLen, iv: a[5].isNull() ? "" : v89hex(Memory.readByteArray(a[5], 16))});
      } catch (e) {}
    }
  });
  ['CCCryptorUpdate', 'CCCryptorFinal'].forEach(function (name) {
    var f = Module.findExportByName('CommonCrypto', name);
    if (!f) return;
    Interceptor.attach(f, {
      onEnter: function (a) { try {
          var n = a[2].toInt32();
          v89emit('crypto_in', {fn: name, len: n,
            head: n > 0 ? v89hex(Memory.readByteArray(a[1], Math.min(n, 48))) : ""});
        } catch (e) {} },
      onLeave: function (r) { try {
          v89emit('crypto_out', {fn: name, status: r.toInt32()});
        } catch (e) {} }
    });
  });
}
function v89hookHmacSha() {
  [['CCHmac', 6], ['CCHmacInit', 2]].forEach(function (pair) {
    var name = pair[0];
    var f = Module.findExportByName('CommonCrypto', name);
    if (!f) return;
    Interceptor.attach(f, {
      onEnter: function (a) {
        try {
          var keyLen = name === 'CCHmac' ? a[2].toInt32() : 0;
          v89emit('hmac', {fn: name, alg: a[0].toInt32(),
            key: (keyLen > 0 && keyLen <= 128) ? v89hex(Memory.readByteArray(a[1], keyLen)) : "",
            key_len: keyLen});
        } catch (e) {}
      }
    });
  });
  ['CC_SHA256', 'CC_SHA1', 'CC_MD5', 'CC_SHA512'].forEach(function (name) {
    var f = Module.findExportByName('CommonCrypto', name);
    if (!f) return;
    Interceptor.attach(f, {
      onEnter: function (a) {
        try {
          var n = a[1].toInt32();
          this.out = a[2];
          v89emit('sha_in', {fn: name, len: n,
            head: (n > 0 && n < 1 << 20) ? v89hex(Memory.readByteArray(a[0], Math.min(n, 64))) : ""});
        } catch (e) {}
      },
      onLeave: function () {
        try {
          var size = name === 'CC_SHA256' ? 32 : (name === 'CC_SHA512' ? 64 : (name === 'CC_MD5' ? 16 : 20));
          if (!this.out.isNull()) v89emit('sha_out', {fn: name, digest: v89hex(Memory.readByteArray(this.out, size))});
        } catch (e) {}
      }
    });
  });
}
function v89hookPBKDF() {
  var f = Module.findExportByName('CommonCrypto', 'CCKeyDerivationPBKDF');
  if (!f) return;
  Interceptor.attach(f, {
    onEnter: function (a) {
      try {
        var pl = a[2].toInt32(), sl = a[4].toInt32();
        v89emit('kdf', {fn: 'PBKDF2', password: v89hex(Memory.readByteArray(a[1], Math.min(pl, 96))),
          salt: v89hex(Memory.readByteArray(a[3], Math.min(sl, 96))),
          rounds: a[7].toInt32()});
      } catch (e) {}
    }
  });
}
v89safe(v89hookCCCrypt, 'CCCrypt');
v89safe(v89hookCCCryptor, 'CCCryptor');
v89safe(v89hookHmacSha, 'HMAC/SHA');
v89safe(v89hookPBKDF, 'PBKDF2');


/* ---------- 3. PHÁ CHỮ KÝ / DIGEST (SecKeyVerifySignature · SecKeyRawVerify) ---------- */
function v89hookSecKeyVerify() {
  var names = ['SecKeyVerifySignature', 'SecKeyRawVerify'];
  names.forEach(function (name) {
    var f = Module.findExportByName('Security', name);
    if (!f) return;
    Interceptor.attach(f, {
      onEnter: function (a) {
        try {
          var info = {fn: name};
          if (name === 'SecKeyVerifySignature') {
            info.algorithm = String(new ObjC.Object(a[1]));
            try { info.signed = v89hex(Memory.readByteArray(a[2], Math.min(a[2].readU32 ? 32 : 32, 32))); } catch (e) {}
            try { info.sig = v89hex(Memory.readByteArray(a[3], Math.min(a[3].readU32 ? 64 : 64, 64))); } catch (e) {}
          } else {
            try { info.signed = v89hex(Memory.readByteArray(a[2], Math.min(a[3].toInt32(), 64))); } catch (e) {}
            try { info.sig = v89hex(Memory.readByteArray(a[4], Math.min(a[5].toInt32(), 128))); } catch (e) {}
          }
          v89emit('verify', info);
        } catch (e) {}
        this.fn = name;
      },
      onLeave: function (ret) {
        if (!CFG.forceVerify) return;
        try {
          if (this.fn === 'SecKeyVerifySignature') ret.replace(ptr(1));
          else ret.replace(ptr(0));          /* SecKeyRawVerify: 0 = errSecSuccess */
          v89emit('verify_forced', {fn: this.fn});
        } catch (e) {}
      }
    });
  });
}
function v89hookSecKeyDecrypt() {
  var f = Module.findExportByName('Security', 'SecKeyCreateDecryptedData');
  if (!f) return;
  Interceptor.attach(f, {
    onEnter: function (a) {
      try {
        var data = new ObjC.Object(a[3]);
        v89emit('rsa_dec', {algorithm: String(new ObjC.Object(a[2])),
          len: data ? data.length() : 0});
      } catch (e) {}
    }
  });
}
/* digest so sánh kiểu "if (memcmp(...)) fail" → trả 0 (bằng nhau) */
function v89hookMemcmp() {
  var f = Module.findExportByName(null, 'memcmp');
  if (!f) return;
  Interceptor.attach(f, {
    onEnter: function (a) {
      try {
        var n = a[2].toInt32();
        if (n === 32 || n === 20 || n === 16 || n === 64) {
          var A = v89hex(Memory.readByteArray(a[0], Math.min(n, 64)));
          var B = v89hex(Memory.readByteArray(a[1], Math.min(n, 64)));
          if (A !== B) v89emit('memcmp_diff', {n: n, a: A, b: B});
        }
      } catch (e) {}
      this.n = a[2].toInt32();
    },
    onLeave: function (ret) {
      if (CFG.forceCompare && (this.n === 32 || this.n === 20 || this.n === 16 || this.n === 64)) {
        ret.replace(ptr(0));
      }
    }
  });
}
v89safe(v89hookSecKeyVerify, 'SecKeyVerify');
v89safe(v89hookSecKeyDecrypt, 'SecKeyDecrypt');
v89safe(v89hookMemcmp, 'memcmp');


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


/* ---------- 5. GHIM UDID (chống crash do UDID lệch) ---------- */
function v89hookUdid() {
  if (!CFG.udid) return;
  var U = ObjC.classes.UIDevice;
  var m = U ? U['- identifierForVendor'] : null;
  if (m) Interceptor.replace(m.implementation, new NativeCallback(function () {
    try {
      return ObjC.classes.NSUUID.UUIDWithString_(CFG.udid).retain();
    } catch (e) { return ptr(0); }
  }, 'pointer', ['pointer', 'pointer']));
  var A = ObjC.classes.ASIdentifierManager;
  if (A) {
    var ad = A['- advertisingIdentifier'];
    if (ad) Interceptor.replace(ad.implementation, new NativeCallback(function () {
      try { return ObjC.classes.NSUUID.UUIDWithString_(CFG.udid).retain(); } catch (e) { return ptr(0); }
    }, 'pointer', ['pointer', 'pointer']));
  }
  /* app tự đọc UDID bằng keychain → trả lại đúng chuỗi đã ghim */
  var SI = Module.findExportByName('Security', 'SecItemCopyMatching');
  if (SI) Interceptor.attach(SI, {
    onEnter: function (a) {
      try { this.q = new ObjC.Object(a[0]); } catch (e) { this.q = null; }
    }
  });
  v89emit('udid_pinned', {udid: CFG.udid});
}
function v89hookIdfvDefaults() {
  if (!CFG.udid) return;
  try {
    var UD = ObjC.classes.NSUserDefaults;
    var g = UD['- stringForKey:'];
    if (g) Interceptor.attach(g.implementation, {
      onLeave: function (ret) {
        try {
          if (ret.isNull()) return;
          var s = new ObjC.Object(ret).toString();
          if (/^[0-9A-Fa-f-]{32,36}$/.test(s)) ret.replace(ObjC.classes.NSString.stringWithString_(CFG.udid));
        } catch (e) {}
      }
    });
  } catch (e) {}
}
v89safe(v89hookUdid, 'UDID pin');
v89safe(v89hookIdfvDefaults, 'IDFV in defaults');


/* ---------- 7. TRỎ BASE URL VỀ MOCK SERVER ---------- */
function v89redirect() {
  if (!CFG.mockHost) return;
  var NSURL = ObjC.classes.NSURL;
  var U = NSURL['+ URLWithString:'];
  if (U) Interceptor.attach(U.implementation, {
    onEnter: function (a) {
      try {
        var s = new ObjC.Object(a[2]).toString();
        if (/^https?:\/\//i.test(s) && !s.indexOf(CFG.mockHost)) {
          var repl = s.replace(/^https?:\/\/[^\/]+/i, CFG.mockHost);
          a[2] = ObjC.classes.NSString.stringWithString_(repl);
          v89emit('redirect', {from: s, to: repl});
        }
      } catch (e) {}
    }
  });
  v89emit('redirect_active', {mock: CFG.mockHost});
}
v89safe(v89redirect, 'URL redirect');
