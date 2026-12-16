/* V89 VIP — sig_hook.js
 * chạy: frida -U -f com.example.vipapp -l sig_hook.js --no-pause
 * (hoặc frida -U -n <AppName> -l sig_hook.js)
 * Mọi hook đều bọc try/catch: app không chết nếu 1 hook fail.
 */
'use strict';
var CFG = {"bundle": "com.example.vipapp", "udid": "", "mockHost": "", "forceVerify": true, "forceCompare": true, "forceDefaults": true, "swift": true, "freezeTime": false, "blockAbort": true, "maxClasses": 4000, "maxSwift": 400, "cryptoff": 0, "cryptsize": 0};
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
