/* V89 VIP — redirect_hook.js
 * chạy: frida -U -f com.example.vipapp -l redirect_hook.js --no-pause
 * (hoặc frida -U -n <AppName> -l redirect_hook.js)
 * Mọi hook đều bọc try/catch: app không chết nếu 1 hook fail.
 */
'use strict';
var CFG = {"bundle": "com.example.vipapp", "udid": "", "mockHost": "http://127.0.0.1:8080", "forceVerify": true, "forceCompare": true, "forceDefaults": true, "swift": true, "freezeTime": false, "blockAbort": true, "maxClasses": 4000, "maxSwift": 400, "cryptoff": 0, "cryptsize": 0};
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
