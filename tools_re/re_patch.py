# -*- coding: utf-8 -*-
"""[AGENT-MODE] tools_re/re_patch.py — 7 đường patch (FRESH, lief/capstone; KHÔNG gọi lệnh crack cũ)."""

from __future__ import annotations

import asyncio
import json
import re
import shutil
import struct
import zipfile
from pathlib import Path
from typing import Any, Dict, List

from ._macho import MachOImage

PATCH_RET1 = bytes.fromhex("20008052c0035fd6")   # mov w0,#1 ; ret


# ── helpers ──────────────────────────────────────────────────────────────────
def _read_report(cwd: Path, path: Path) -> Dict[str, Any]:
    rp = cwd / f"iparev_{path.stem}.json"
    if not rp.exists():
        return {}
    try:
        return json.loads(rp.read_text("utf-8"))
    except Exception:  # noqa: BLE001
        return {}


def _app_binary_from_ipa(ipa: Path, cwd: Path) -> tuple:
    extract_dir = cwd / "_extracted_ipa"
    payload = extract_dir / "Payload"
    if not payload.exists():
        extract_dir.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(ipa) as z:
            for n in z.namelist():
                if n.startswith("Payload/"):
                    z.extract(n, extract_dir)
    apps = sorted(payload.glob("*.app"))
    if not apps:
        return None, None
    app = apps[0]
    exe = None
    try:
        exe = json.loads(json.dumps((Path(app) / "Info.plist").exists()))
    except Exception:  # noqa: BLE001
        pass
    exe_name = None
    try:
        import plistlib
        pl = plistlib.loads((Path(app) / "Info.plist").read_bytes())
        exe_name = pl.get("CFBundleExecutable")
    except Exception:  # noqa: BLE001
        exe_name = None
    binp = Path(app) / (exe_name or Path(app).stem)
    return (str(binp), str(app)) if binp.exists() else (None, str(app))


def _patch_vm_all_slices(bin_path: Path, vm: int, data: bytes) -> int:
    """Ghi bytes tại vm_addr cho mọi slice chứa địa chỉ đó. Trả số slice đã vá."""
    n = 0
    try:
        import lief  # type: ignore
        fat = lief.MachO.parse(str(bin_path))
    except Exception:  # noqa: BLE001
        fat = None
    raw = bytearray(bin_path.read_bytes())
    count = len(fat) if fat is not None else 1
    for i in range(count):
        try:
            img = MachOImage(str(bin_path), slice_index=i)
        except Exception:  # noqa: BLE001
            continue
        off = img.vm2off(vm)
        if off is None:
            continue
        raw[off:off + len(data)] = data
        n += 1
    if n:
        bin_path.write_bytes(bytes(raw))
    return n


def _find_method(report: Dict[str, Any], target: str) -> Dict[str, Any]:
    ext = report.get("objc_extended") or {}
    classes = ext.get("classes") if isinstance(ext, dict) else None
    if not classes:
        return {}
    m = re.match(r"[-+]\[(\S+)\s+(\S+)\]", target or "")
    if not m:
        return {}
    cname, sname = m.group(1), m.group(2)
    for c in classes:
        if c.get("class") != cname:
            continue
        for meth in c.get("methods") or []:
            if str(meth.get("name", "")).rstrip(":") == sname.rstrip(":"):
                return {"class": cname, "selector": meth.get("name"),
                        "imp": meth.get("imp"), "types": meth.get("types")}
    return {}


def _pick_target(report: Dict[str, Any], args: Dict[str, Any]) -> str:
    if args.get("target_method"):
        return str(args["target_method"])
    cands = ((report.get("candidates") or {}).get("methods") or [])
    for c in cands:
        if c.get("method"):
            return str(c["method"])
    return ""



def gate_bypass_script(gate_cls: str) -> str:
    """[AGENT-MODE] Script Frida gỡ cổng license ObjC bằng unlockHandler."""
    return f"""// Fl0rkFF — bypass login (ObjC gate)
// chạy: frida -U -f <bundle_id> -l hook.js
var GATE = "{gate_cls}";
var done = false;

function callVoidBlock(blockPtr) {{
    try {{
        var invoke = blockPtr.add(0x10).readPointer();
        var fn = new NativeFunction(invoke, 'void', ['pointer']);
        fn(blockPtr);
        return true;
    }} catch (e) {{
        console.log('[flork] block call err: ' + e);
        return false;
    }}
}}

function unlock(self) {{
    if (done) return;
    done = true;
    try {{
        var h = self.unlockHandler();
        var hp = null;
        try {{ hp = (h && h.handle) ? h.handle : h; }} catch (e) {{ hp = h; }}
        if (hp && !hp.isNull()) {{
            callVoidBlock(hp);
            console.log('[flork] unlockHandler() called');
        }} else {{
            console.log('[flork] unlockHandler rỗng');
        }}
    }} catch (e) {{ console.log('[flork] unlock err: ' + e); }}
    try {{
        self.dismissViewControllerAnimated_completion_(true, null);
    }} catch (e) {{}}
}}

function install() {{
    if (!ObjC.available) return;
    var cls = ObjC.classes[GATE];
    if (!cls) {{
        console.log('[flork] class ' + GATE + ' not found');
        return;
    }}
    var guards = ['- beginInitialValidation', '- viewDidAppear:',
                  '- loginButtonPressed:', '- validateSavedKey'];
    guards.forEach(function (sel) {{
        try {{
            var m = cls[sel];
            if (m) {{
                Interceptor.attach(m.implementation, {{
                    onEnter: function (args) {{
                        console.log('[flork] hit ' + sel);
                        unlock(new ObjC.Object(args[0]));
                    }}
                }});
                console.log('[flork] hooked ' + sel);
            }}
        }} catch (e) {{ console.log('[flork] hook ' + sel + ' err: ' + e); }}
    }});
}}

setTimeout(install, 800);
"""


# ── 7 approaches (FRESH) ─────────────────────────────────────────────────────
async def _patch_on_device(report: Dict[str, Any], ipa_path: Path, cwd: Path,
                           args: Dict[str, Any]) -> Dict[str, Any]:
    target = _pick_target(report, args)
    if not target:
        return {"ok": False, "summary": "không có candidate nào để patch", "artifacts": []}
    info = _find_method(report, target)
    if not info:
        return {"ok": False, "summary": f"không tìm thấy method {target} trong metadata",
                "artifacts": []}
    bin_path = None
    if ipa_path.suffix.lower() == ".ipa":
        bin_path, _app = _app_binary_from_ipa(ipa_path, cwd)
    else:
        bin_path = str(ipa_path)
    if not bin_path or not Path(bin_path).exists():
        return {"ok": False, "summary": "không tìm thấy binary", "artifacts": []}

    vm = int(str(info.get("imp")), 16)
    n = _patch_vm_all_slices(Path(bin_path), vm, PATCH_RET1)
    if not n:
        return {"ok": False, "summary": f"không map được địa chỉ {hex(vm)}", "artifacts": []}

    artifacts: List[str] = []
    if ipa_path.suffix.lower() == ".ipa":
        patched = cwd / f"{ipa_path.stem}_patched.ipa"
        extract_dir = cwd / "_extracted_ipa"
        with zipfile.ZipFile(patched, "w", zipfile.ZIP_DEFLATED) as z:
            for f in extract_dir.rglob("*"):
                if f.is_file():
                    z.write(f, f.relative_to(extract_dir))
        artifacts.append(patched.name)
    return {"ok": True, "artifacts": artifacts, "patches": [{
        "method": target, "addr": hex(vm), "bytes": PATCH_RET1.hex(), "slices": n,
    }], "summary": f"Đã patch {target} @ {hex(vm)} → mov w0,#1; ret. Cần re-sign trước khi cài."}


async def _patch_frida_hook(report: Dict[str, Any], ipa_path: Path, cwd: Path,
                            args: Dict[str, Any]) -> Dict[str, Any]:
    target = _pick_target(report, args)
    m = re.match(r"[-+]\[(\S+)\s+(\S+)\]", target or "")
    if not m:
        return {"ok": False, "summary": f"target không hợp lệ: {target}", "artifacts": []}
    cls_name, sel_name = m.group(1), m.group(2)

    # [AGENT-MODE] phát hiện gate ObjC (unlockHandler) → sinh script bypass login
    gate_cls = ""
    for c in ((report.get("objc_extended") or {}).get("classes") or []):
        mnames = [str(x.get("name")) for x in (c.get("methods") or [])]
        if "unlockHandler" in mnames and "beginInitialValidation" in mnames:
            gate_cls = str(c.get("class") or "")
            break

    if gate_cls:
        script = gate_bypass_script(gate_cls)
        p = cwd / "hook.js"
        p.write_text(script, "utf-8")
        return {"ok": True, "artifacts": [p.name],
                "summary": (f"Đã tạo hook.js bypass login cho {gate_cls} "
                            f"(gọi unlockHandler khi gate validate). "
                            f"Chạy: frida -U -f "
                            f"{report.get('bundle_id') or '<bundle>'} -l hook.js")}

    script = f"""// Fl0rkFF — Frida hook {target}
// chạy: frida -U -f <bundle_id> -l hook.js
if (ObjC.available) {{
    try {{
        var cls = ObjC.classes.{cls_name};
        if (!cls) {{
            console.log('[-] class {cls_name} not found');
        }} else {{
            var meth = cls['{sel_name}'];
            if (meth) {{
                Interceptor.attach(meth.implementation, {{
                    onEnter: function (args) {{ console.log('[+] {target} called'); }},
                    onLeave: function (retval) {{
                        console.log('[+] retval before:', retval);
                        retval.replace(ptr(1));
                        console.log('[+] forced to 1');
                    }}
                }});
                console.log('[+] hook installed: {target}');
            }} else {{
                console.log('[-] method {sel_name} not found');
            }}
        }}
    }} catch (e) {{
        console.log('[-] hook error: ' + e);
    }}
}}
"""
    p = cwd / "hook.js"
    p.write_text(script, "utf-8")
    return {"ok": True, "artifacts": [p.name],
            "summary": f"Đã tạo hook.js cho {target}. Chạy: frida -U -f "
                       f"{report.get('bundle_id') or '<bundle>'} -l hook.js"}


async def _patch_bypass_remote(report: Dict[str, Any], ipa_path: Path, cwd: Path,
                               args: Dict[str, Any]) -> Dict[str, Any]:
    endpoints = []
    ep = report.get("endpoints")
    if isinstance(ep, dict):
        endpoints = ep.get("urls") or []
    elif isinstance(ep, list):
        endpoints = ep
    target_url = str(args.get("target_url") or (endpoints[0] if endpoints else ""))
    script = f"""// Fl0rkFF — bypass remote license server
var TARGET_URL = "{target_url}";
if (ObjC.available) {{
    try {{
        var NSURLSession = ObjC.classes.NSURLSession;
        if (NSURLSession) {{
            var m = NSURLSession['- dataTaskWithRequest:completionHandler:'];
            if (m) {{
                Interceptor.attach(m.implementation, {{
                    onEnter: function (args) {{
                        this.completion = args[3];
                    }},
                    onLeave: function (retval) {{
                        // KHÔNG dùng bản hook này khi chưa có schema response
                        console.log('[+] dataTask request seen');
                    }}
                }});
            }}
        }}
        // Gỡ gate trực tiếp nếu app có AuthGateViewController
        var Gate = ObjC.classes.AuthGateViewController;
        if (Gate && Gate['- beginInitialValidation']) {{
            Interceptor.attach(Gate['- beginInitialValidation'].implementation, {{
                onEnter: function (args) {{
                    var self = new ObjC.Object(args[0]);
                    console.log('[+] gate validation → unlock');
                    try {{
                        var h = self.unlockHandler();
                        if (h) {{
                            var invoke = h.add(0x10).readPointer();
                            var fn = new NativeFunction(invoke, 'void', ['pointer']);
                            fn(h);
                            console.log('[+] unlockHandler() called');
                        }}
                    }} catch (e) {{ console.log('unlock err ' + e); }}
                }}
            }});
        }}
    }} catch (e) {{
        console.log('[-] bypass error: ' + e);
    }}
}}
"""
    p = cwd / "bypass_remote.js"
    p.write_text(script, "utf-8")
    return {"ok": True, "artifacts": [p.name],
            "summary": f"Đã tạo bypass_remote.js (url={target_url or 'n/a'}). "
                       f"Chạy: frida -U -f <bundle> -l bypass_remote.js"}


async def _patch_fake_receipt(report: Dict[str, Any], ipa_path: Path, cwd: Path,
                              args: Dict[str, Any]) -> Dict[str, Any]:
    addon = '''# mitmproxy addon — fake license/receipt response
import json

MOCK_BODY = {"ok": True, "success": True, "status": "active", "valid": True,
             "expires_at": 9999999999}


def response(flow):
    if "/_new_iOSAuth/api" in flow.request.pretty_url:
        flow.response.status_code = 200
        flow.response.headers["Content-Type"] = "application/json"
        flow.response.content = json.dumps(MOCK_BODY).encode()
        print(f"[mock] {flow.request.url} -> fake success")
'''
    p = cwd / "mock_addon.py"
    p.write_text(addon, "utf-8")
    return {"ok": True, "artifacts": [p.name],
            "summary": "Đã tạo mock_addon.py. Chạy: mitmproxy -s mock_addon.py (sau khi cài cert)"}


async def _patch_jwt_none(report: Dict[str, Any], ipa_path: Path, cwd: Path,
                          args: Dict[str, Any]) -> Dict[str, Any]:
    script = """// Fl0rkFF — JWT alg=none / JSON response tamper
if (ObjC.available) {
    try {
        var S = ObjC.classes.NSJSONSerialization;
        if (S) {
            var m = S['+ JSONObjectWithData:options:error:'];
            if (m) Interceptor.attach(m.implementation, {
                onLeave: function (retval) {
                    try {
                        var d = new ObjC.Object(retval);
                        d.setObject_forKey_(ptr(1), 'ok');
                        d.setObject_forKey_('active', 'status');
                    } catch (e) {}
                }
            });
        }
    } catch (e) { console.log('[-] ' + e); }
}
console.log('[+] jwt_none installed');
"""
    p = cwd / "jwt_none.js"
    p.write_text(script, "utf-8")
    return {"ok": True, "artifacts": [p.name],
            "summary": "Đã tạo jwt_none.js — tamper JSON response (ok/status)"}


async def _patch_keychain_mock(report: Dict[str, Any], ipa_path: Path, cwd: Path,
                               args: Dict[str, Any]) -> Dict[str, Any]:
    script = """// Fl0rkFF — mock Keychain
var SecItemCopyMatching = Module.findExportByName('Security', 'SecItemCopyMatching');
if (SecItemCopyMatching) {
    Interceptor.attach(SecItemCopyMatching, {
        onLeave: function (retval) {
            console.log('[+] SecItemCopyMatching ret:', retval);
            if (!retval.equals(ptr(0))) retval.replace(ptr(0));
        }
    });
}
console.log('[+] keychain_mock installed');
"""
    p = cwd / "keychain_mock.js"
    p.write_text(script, "utf-8")
    return {"ok": True, "artifacts": [p.name],
            "summary": "Đã tạo keychain_mock.js — SecItemCopyMatching → errSecSuccess"}


async def _patch_udid_spoof(report: Dict[str, Any], ipa_path: Path, cwd: Path,
                            args: Dict[str, Any]) -> Dict[str, Any]:
    script = """// Fl0rkFF — spoof UDID / identifierForVendor
if (ObjC.available) {
    try {
        var UIDevice = ObjC.classes.UIDevice;
        if (UIDevice && UIDevice['- identifierForVendor']) {
            Interceptor.attach(UIDevice['- identifierForVendor'].implementation, {
                onLeave: function (retval) {
                    var fake = ObjC.classes.NSUUID.UUIDWithUUIDString_(
                        '00000000-0000-0000-0000-000000000000');
                    retval.replace(fake);
                    console.log('[+] identifierForVendor spoofed');
                }
            });
        }
    } catch (e) { console.log('[-] ' + e); }
}
console.log('[+] udid_spoof installed');
"""
    p = cwd / "udid_spoof.js"
    p.write_text(script, "utf-8")
    return {"ok": True, "artifacts": [p.name],
            "summary": "Đã tạo udid_spoof.js — hook UIDevice.identifierForVendor"}


# ── dispatcher ───────────────────────────────────────────────────────────────
DISPATCH = {
    "on_device_patch": _patch_on_device,
    "frida_hook": _patch_frida_hook,
    "bypass_remote": _patch_bypass_remote,
    "fake_receipt": _patch_fake_receipt,
    "jwt_none": _patch_jwt_none,
    "keychain_mock": _patch_keychain_mock,
    "udid_spoof": _patch_udid_spoof,
}


def _render_patch_plan(report: Dict[str, Any], approach: str, result: Dict[str, Any]) -> str:
    lines = [
        f"# Patch Plan — {report.get('bundle_id') or (report.get('bundle') or {}).get('bundle_id') or '?'}",
        f"- **Approach**: {approach}",
        f"- **Key type**: {report.get('server_key_type') or '?'}",
        f"- **File**: {report.get('file') or '?'}",
        "",
        "## Summary",
        str(result.get("summary") or ""),
        "",
        "## Artifacts",
        *[f"- {a}" for a in (result.get("artifacts") or [])],
        "",
        "## Verify",
        "- Jailbreak + Frida: frida -U -f <bundle_id> -l hook.js",
        "- Sideload: Esign / Sideloadly (Apple ID)",
        "- Re-sign: ldid -S hoặc codesign --force --sign - <app>",
    ]
    if result.get("patches"):
        lines += ["", "## Patches"] + [f"- `{json.dumps(p, ensure_ascii=False)}`"
                                       for p in result["patches"]]
    return "\n".join(lines) + "\n"


async def re_patch(args: Dict[str, Any], cwd: Path) -> str:
    """args: {path, approach, target_method?, target_url?}"""
    cwd = Path(cwd)
    raw_path = str((args or {}).get("path") or "").strip()
    path = Path(raw_path)
    if not path.is_absolute():
        path = cwd / path
    if not path.exists():
        return json.dumps({"ok": False, "error": "file không tồn tại"}, ensure_ascii=False)
    report = _read_report(cwd, path)
    if not report:
        return json.dumps({"ok": False,
                           "error": "chưa có report — chạy re_analyze trước"},
                          ensure_ascii=False)
    approach = str((args or {}).get("approach") or "").strip()
    fn = DISPATCH.get(approach)
    if fn is None:
        return json.dumps({"ok": False, "error": f"approach không hỗ trợ: {approach}"},
                          ensure_ascii=False)
    try:
        result = await fn(report, path, cwd, args or {})
    except Exception as exc:  # noqa: BLE001
        result = {"ok": False, "summary": f"{type(exc).__name__}: {exc}", "artifacts": []}

    (cwd / "patch_plan.md").write_text(_render_patch_plan(report, approach, result), "utf-8")
    return json.dumps({
        "ok": result.get("ok", True),
        "approach": approach,
        "artifacts": result.get("artifacts", []),
        "patch_plan_path": "patch_plan.md",
        "summary": result.get("summary", ""),
        "patches": result.get("patches", []),
    }, ensure_ascii=False)[:8000]
