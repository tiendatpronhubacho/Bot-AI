/* V89 VIP — crypto_hook.js
 * chạy: frida -U -f com.example.vipapp -l crypto_hook.js --no-pause
 * (hoặc frida -U -n <AppName> -l crypto_hook.js)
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
