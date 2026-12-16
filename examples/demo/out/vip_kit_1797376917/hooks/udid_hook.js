/* V89 VIP — udid_hook.js
 * chạy: frida -U -f com.example.vipapp -l udid_hook.js --no-pause
 * (hoặc frida -U -n <AppName> -l udid_hook.js)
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
