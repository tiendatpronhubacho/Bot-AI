/* V89 VIP — net_hook.js
 * chạy: frida -U -f com.example.vipapp -l net_hook.js --no-pause
 * (hoặc frida -U -n <AppName> -l net_hook.js)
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
