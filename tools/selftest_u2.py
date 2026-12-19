#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""tools/selftest_u2.py — test THẬT cho U2. Không "chắc là chạy".

Chạy: python3 tools/selftest_u2.py
"""
from __future__ import annotations

import json
import struct
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import runtime_u2 as u2  # noqa: E402

FIX = ROOT / "u2-fixtures"

# thiếu fixture (bản zip đã lọc) → tự sinh lại, không để test fail oan
if not (FIX / "FlutterApp.app").is_dir():
    import subprocess
    subprocess.run([sys.executable, str(ROOT / "tools" / "make_u2_fixtures.py")],
                   check=False, capture_output=True)
PASS: list[str] = []
FAIL: list[str] = []


def ck(cond: bool, name: str, detail: str = "") -> None:
    if cond:
        PASS.append(name)
    else:
        FAIL.append(f"{name}" + (f" — {detail}" if detail else ""))


def eq(a, b, name: str) -> None:
    ck(a == b, name, f"{a!r} != {b!r}")


def main() -> int:
    # ── 0. fixtures tồn tại ────────────────────────────────────────────────
    for app in ("FlutterApp.app", "UnityApp.app", "SwiftApp.app",
                "RNApp.app", "NativeApp.app"):
        ck((FIX / app).is_dir(), f"fixture {app} tồn tại")
    ck((FIX / "FlutterApp.ipa").is_file(), "fixture FlutterApp.ipa tồn tại")

    tmp = Path(tempfile.mkdtemp(prefix="u2test_"))

    # ── 1. helpers ─────────────────────────────────────────────────────────
    raw = b"\x1f\x20\x03\xd5license_expired\x00hello world here\x00"
    ss = u2.scan_strings(raw, 5)
    texts = [x["s"] for x in ss]
    ck("license_expired" in texts, "scan_strings: chuỗi ngay sau byte 0xd5 vẫn đọc được",
       str(texts))
    ck(all(x["off"] >= 0 for x in ss), "scan_strings: offset hợp lệ")
    eq(u2.scan_strings(b"ab\x00", 4), [], "scan_strings: bỏ chuỗi ngắn")
    vn = "giá trị vip".encode("utf-8")
    ck(any("vip" in x["s"] for x in u2.scan_strings(b"\x00" + vn + b"\x00", 3)),
       "scan_strings: đọc được chuỗi UTF-8")

    buf = bytearray(b"xxTRIALyy")
    r = u2.apply_string_patch(buf, 2, "TRIAL", "VIP  ")
    ck(r["ok"] and bytes(buf) == b"xxVIP  yy", "apply_string_patch: vá đúng cùng độ dài")
    buf2 = bytearray(b"xxTRIALyy")
    r = u2.apply_string_patch(buf2, 2, "TRIAL", "VIP")
    ck(not r["ok"], "apply_string_patch: chặn độ dài lệch")
    buf3 = bytearray(b"xxTRIALyy")
    r = u2.apply_string_patch(buf3, 2, "WRONG", "VIP  ")
    ck(not r["ok"], "apply_string_patch: expect sai → không vá")
    ck(bytes(buf3) == b"xxTRIALyy", "apply_string_patch: expect sai → file không đổi")

    j = u2.js_check("var a = 1; function f(){return a;}")
    ck(j.get("ok"), "js_check: JS hợp lệ")
    jbad = u2.js_check("function ( {")
    if jbad.get("skipped"):
        ck(True, "js_check: bỏ qua (không có node)")
    else:
        ck(not jbad.get("ok"), "js_check: bắt JS sai syntax")

    # ── 2. ELF ─────────────────────────────────────────────────────────────
    app = FIX / "FlutterApp.app"
    elfdata = (app / "App.framework" / "App").read_bytes()
    elf = u2.Elf(elfdata)
    ck(elf.ok, "ELF: parse ok", elf.error)
    ck(len(elf.sections) >= 3, "ELF: đủ section", str([s.name for s in elf.sections]))
    syms = [s.name for s in elf.symbols]
    ck("_kDartVmSnapshotData" in syms, "ELF: đọc symtab", str(syms[:6]))
    snap_sym = next((s for s in elf.symbols if s.name == "_kDartVmSnapshotData"), None)
    off = elf.vaddr_to_off(snap_sym.value) if snap_sym else -1
    ck(off > 0, "ELF: vaddr→file offset", str(off))
    eq(u2._u32(elfdata, off), u2.DART_MAGICS and 0xF5F5DCDC, "ELF: magic tại offset")
    bad_elf = u2.Elf(b"NOTELF" + b"\x00" * 100)
    ck(not bad_elf.ok, "ELF: file lạ → không parse")

    # ── 3. FLUTTER ─────────────────────────────────────────────────────────
    f = u2.engine_flutter(app, tmp / "fl")
    ck(f["ok"], "flutter: engine ok", f.get("error", ""))
    fd = f.get("findings") or {}
    snaps = fd.get("snapshots") or []
    ck(len(snaps) >= 2, "flutter: thấy snapshot symbol", str(snaps))
    ck(any(s["magic_ok"] for s in snaps), "flutter: magic Dart AOT đúng")
    lic = [x["s"] for x in (fd.get("license_strings") or [])]
    ck("license_expired" in lic, "flutter: bóc string license", str(lic))
    ck("flutter_cpp.js" in (f.get("hooks") or {}), "flutter: sinh hook C++")
    ck(u2.js_check((f["hooks"]["flutter_cpp.js"]))["ok"], "flutter: hook JS syntax ok")
    pats = u2._build_string_patches(f)
    ck(any(p["old"].find("trial") >= 0 for p in pats), "flutter: gợi ý patch trial→vip",
       str(pats[:2]))
    ck(all(len(p["old"].encode()) == len(p["new"].encode()) for p in pats),
       "flutter: patch cùng độ dài byte")

    # ── 4. UNITY ───────────────────────────────────────────────────────────
    uni = u2.engine_unity(FIX / "UnityApp.app", tmp / "un")
    ck(uni["ok"], "unity: engine ok", uni.get("error", ""))
    ud = uni.get("findings") or {}
    eq(ud.get("version"), 29, "unity: đọc version metadata")
    ck("LicenseManager" in (ud.get("classes") or []), "unity: list class",
       str((ud.get("classes") or [])[:6]))
    ck("IsVip" in (ud.get("methods") or []), "unity: list method",
       str((ud.get("methods") or [])[:6]))
    ck(any("trial" in x.lower() for x in (ud.get("license_literals") or [])),
       "unity: bắt string literal license", str(ud.get("license_literals")))
    ck("LicenseManager" in (ud.get("license_classes") or []),
       "unity: đoán class license", str(ud.get("license_classes")))
    il2 = uni["hooks"]["il2cpp_hook.js"]
    ck("il2cpp_class_from_name" in il2, "unity: hook dùng il2cpp API")
    ck(u2.js_check(il2)["ok"], "unity: hook JS syntax ok")
    # negative: magic sai
    baddir = tmp / "badmeta" / "Bad.app"
    (baddir / "Data" / "Managed" / "Metadata").mkdir(parents=True)
    (baddir / "Info.plist").write_bytes(b"<plist/>")
    (baddir / "Data" / "Managed" / "Metadata" / "global-metadata.dat").write_bytes(
        struct.pack("<II", 0xDEADBEEF, 29) + b"x\x00")
    bu = u2.engine_unity(baddir, tmp / "badmeta")
    ck(not bu["ok"] and "magic" in (bu.get("error") or ""), "unity: magic sai → báo lỗi",
       bu.get("error", ""))

    # ── 5. SWIFT ───────────────────────────────────────────────────────────
    sw = u2.engine_swift(FIX / "SwiftApp.app", tmp / "sw")
    ck(sw["ok"], "swift: engine ok", sw.get("error", ""))
    sd = sw.get("findings") or {}
    types = sd.get("types") or []
    names = [t["name"] for t in types]
    ck("LicenseVC" in names, "swift: đọc __swift5_types", str(names))
    lvc = next((t for t in types if t["name"] == "LicenseVC"), {})
    eq(lvc.get("kind"), "class", "swift: kind class")
    eq(lvc.get("objc"), "_TtC5MyApp9LicenseVC", "swift: map ObjC bridge name")
    eq("PaywallView" in names, True, "swift: đọc type thứ 2")
    eq(u2.swift_demangle_light("_$s5MyApp9LicenseVMC"), "MyApp.LicenseVM",
       "swift: demangle rút gọn")
    ck(any("License" in x["sym"] for x in (sd.get("license_symbols") or [])),
       "swift: lọc symbol license", str(sd.get("license_symbols")))
    ck(u2.js_check(sw["hooks"]["swift_hook.js"])["ok"], "swift: hook JS syntax ok")

    # ── 6. HERMES ──────────────────────────────────────────────────────────
    rn = u2.engine_hermes(FIX / "RNApp.app", tmp / "rn")
    ck(rn["ok"], "hermes: engine ok", rn.get("error", ""))
    rd = rn.get("findings") or {}
    bundles = rd.get("bundles") or []
    eq(len(bundles), 1, "hermes: không trùng file")
    ck(bundles and bundles[0]["magic_ok"], "hermes: magic HBC đúng")
    eq(bundles[0]["version"], 96, "hermes: đọc version")
    ck(any("license" in x["s"].lower() for x in (bundles[0]["license_strings"] or [])),
       "hermes: bóc string license", str(bundles[0]["license_strings"])[:200])
    ck(u2.js_check(rn["hooks"]["rn_js_hook.js"])["ok"], "hermes: hook JS syntax ok")

    # ── 7. NATIVE + XREF ───────────────────────────────────────────────────
    nv = u2.engine_native(FIX / "NativeApp.app", tmp / "nv")
    ck(nv["ok"], "native: engine ok", nv.get("error", ""))
    nd = nv.get("findings") or {}
    eq(nd.get("symbols"), 2, "native: đọc symtab")
    xr = nd.get("xrefs") or []
    le = next((x for x in xr if x["s"] == "license_expired"), None)
    ck(le is not None, "native: tìm thấy chuỗi license")
    ck(le and le.get("xrefs") == ["0x120"], "native: quét adrp/add đúng chỗ",
       json.dumps(le))
    ck(le and le.get("vaddr") == "0x100004000", "native: offset→vaddr đúng")
    ck(len(nd.get("license_symbols") or []) >= 1, "native: lọc symbol license")
    ck(u2.js_check(nv["hooks"]["native_hook.js"])["ok"], "native: hook JS syntax ok")

    # ── 8. DETECT + PLAN ───────────────────────────────────────────────────
    dt = u2.detect_runtimes(FIX / "FlutterApp.app")
    eq(dt["primary"], "flutter", "detect: FlutterApp → flutter")
    dt2 = u2.detect_runtimes(FIX / "UnityApp.app")
    eq(dt2["primary"], "unity", "detect: UnityApp → unity")
    dt3 = u2.detect_runtimes(FIX / "SwiftApp.app")
    ck("swift" in dt3["runtimes"], "detect: SwiftApp có dấu hiệu swift",
       str(dt3["rank"]))
    plan = u2.plan_u2(dt, {"flutter": f})
    ck(any(p["step"] == "fallback_native" for p in plan), "plan: luôn có fallback")
    ck(any(p["step"] == "patch_string" and p["ok"] for p in plan),
       "plan: patch_string khả thi", json.dumps(plan)[:300])
    ck(any(p["step"] == "hook_cpp" and p["ok"] for p in plan), "plan: hook_cpp khả thi")

    # ── 9. PIPELINE end-to-end (từ .ipa) ───────────────────────────────────
    work = tmp / "pipe"
    res = u2.run_u2(FIX / "FlutterApp.ipa", work)
    ck(res["ok"], "pipeline: chạy từ .ipa ok", res.get("error", ""))
    ck(Path(res.get("report", "")).is_file(), "pipeline: report tồn tại")
    md = Path(res["report"]).read_text("utf-8")
    ck("BÁO CÁO U2" in md, "pipeline: report có nội dung")
    ck(Path(res.get("hooks_zip", "")).is_file(), "pipeline: hooks zip tồn tại")
    fjson = json.loads((work / "findings.json").read_text("utf-8"))
    ck("flutter" in fjson, "pipeline: findings.json có engine flutter")
    ck((work / "patches.json").is_file(), "pipeline: patches.json tồn tại")
    ck((work / "hooks" / "flutter_cpp.js").is_file(), "pipeline: hook ghi ra file")
    sm = u2.summarize(res)
    ck("U2 RUNTIME ENGINES" in sm and "flutter" in sm, "pipeline: summarize có nội dung")

    # ── 10. EDGE ───────────────────────────────────────────────────────────
    empty = tmp / "Empty.app"
    empty.mkdir(parents=True, exist_ok=True)
    (empty / "Info.plist").write_bytes(b"<plist/>")
    e1 = u2.engine_flutter(empty, tmp / "e1")
    ck(not e1["ok"], "edge: Flutter app rỗng → báo lỗi, không crash")
    e2 = u2.engine_unity(empty, tmp / "e2")
    ck(not e2["ok"], "edge: Unity không metadata → báo lỗi")
    appx, err = u2._unpack_if_ipa(tmp / "nope.txt", tmp / "e3")
    ck(appx is None and err, "edge: file lạ → error", err)
    u = u2.run_u2(tmp / "nope.txt", tmp / "e4")
    ck(not u["ok"] and u.get("error"), "edge: run_u2 file lạ → ok=False")

    # ── tổng kết ───────────────────────────────────────────────────────────
    print(f"\n{'='*60}\nU2 SELFTEST — {len(PASS)} PASS / {len(FAIL)} FAIL\n{'='*60}")
    for p in PASS:
        print(f"  PASS  {p}")
    for x in FAIL:
        print(f"  FAIL  {x}")
    return 0 if not FAIL else 1


if __name__ == "__main__":
    raise SystemExit(main())
