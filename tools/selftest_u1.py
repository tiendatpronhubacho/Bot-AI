#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""U1 selftest — chạy thật, không PASS rỗng. Mỗi test đều kiểm artifact thật."""
from __future__ import annotations
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import universal as U           # noqa: E402
import make_chained_fixture as FX  # noqa: E402
import make_app_fixture as AF   # noqa: E402

PASS = FAIL = 0
FAILED: list[str] = []


def check(name: str, cond, detail: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ✅ {name}" + (f" — {detail}" if detail else ""))
    else:
        FAIL += 1
        FAILED.append(name)
        print(f"  ❌ {name}" + (f" — {detail}" if detail else ""))


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="u1test_"))
    print(f"work = {tmp}\n")

    # ── A. PARSE ────────────────────────────────────────────────────────
    print("[A] Mach-O parser + chained fixups")
    d_room = FX.build(0x800)
    d_tight = FX.build(-1)
    d_e = FX.build(-1, arm64e=True)
    d_enc = FX.build(-1, encrypted=True)
    d_dylib = FX.build(-1, dylib="@rpath/OldLib.dylib")
    (tmp / "room.bin").write_bytes(d_room)
    (tmp / "tight.bin").write_bytes(d_tight)

    m = U.MachO(d_room)
    check("parse binary có chained fixups", m.ok and m.has_chained(), m.error)
    check("đọc đúng pointer format", m.chained.segments[1]["format_name"] == "PTR_64_OFFSET",
          m.chained.segments[1]["format_name"])
    check("đọc đúng segment", [s.name for s in m.segments] == ["__TEXT", "__DATA", "__LINKEDIT"])
    check("header_room tính đúng (có chỗ)", m.header_room() > 1000, f"{m.header_room()}B")
    mt = U.MachO(d_tight)
    check("header_room nhỏ khi tight", 0 < mt.header_room() < 100, f"{mt.header_room()}B")
    check("phát hiện FairPlay", U.MachO(d_enc).encrypted() is True)
    check("phát hiện arm64e", U.MachO(d_e).arch == "arm64e", U.MachO(d_e).arch)
    check("đọc dylib có sẵn", [x["name"] for x in U.MachO(d_dylib).dylibs] == ["@rpath/OldLib.dylib"])

    # ── B. INJECT ───────────────────────────────────────────────────────
    print("\n[B] Inject dylib (3 đường)")
    LIB = "@executable_path/Frameworks/FridaGadget.dylib"
    r = U.inject_direct(d_room, LIB)
    check("đường (a) chèn thẳng OK", r.get("ok"), r.get("error", ""))
    check("đường (a) không dịch byte nào", r.get("shifted") == 0)
    check("đường (a) verify sạch", r.get("verify", {}).get("ok"), str(r.get("verify", {}).get("problems")))
    check("đường (a) LC_LOAD_DYLIB có mặt", LIB in [x["name"] for x in U.MachO(r["data"]).dylibs])

    r = U.inject_direct(d_tight, LIB)
    check("đường (a) từ chối khi hết chỗ", not r.get("ok") and "header" in str(r.get("error")), r.get("error", ""))

    rb = U.inject_rebuild(d_tight, LIB)
    check("đường (b) rebuild OK", rb.get("ok"), str(rb.get("error")))
    check("đường (b) delta = 1 page", rb.get("delta") == U.PAGE, str(rb.get("delta")))
    check("đường (b) verify sạch", rb.get("verify", {}).get("ok"), str(rb.get("verify", {}).get("problems")))
    check("đường (b) relocate pointer rebase", rb.get("chained_patched", 0) >= 1, str(rb.get("chained_patched")))
    m2 = U.MachO(rb["data"])
    check("đường (b) cập nhật segment_offset",
          m2.chained.segments[1]["segment_offset"] == U.TEXT_SIZE_PLACEHOLDER
          if hasattr(U, "TEXT_SIZE_PLACEHOLDER") else
          m2.chained.segments[1]["segment_offset"] == 0xC000,
          hex(m2.chained.segments[1]["segment_offset"]))
    a, b = struct.unpack_from("<QQ", rb["data"], 0xC040)
    check("pointer vào __TEXT giữ nguyên", (a & ((1 << 36) - 1)) == 0x4000, hex(a & ((1 << 36) - 1)))
    check("pointer vào __DATA đã +delta", (b & ((1 << 36) - 1)) == 0xC000, hex(b & ((1 << 36) - 1)))

    re_ = U.inject_rebuild(d_e, LIB)
    check("đường (b) arm64e OK", re_.get("ok") and re_.get("verify", {}).get("ok"),
          str(re_.get("verify", {}).get("problems")))
    a2, b2 = struct.unpack_from("<QQ", re_["data"], 0xC040)
    check("arm64e auth pointer +delta", (b2 & 0xFFFFFFFF) == 0xC000 and (b2 >> 63) == 1,
          hex(b2 & 0xFFFFFFFF))

    check("từ chối patch FairPlay (direct)", not U.inject_direct(d_enc, LIB).get("ok"))
    check("từ chối patch FairPlay (rebuild)", not U.inject_rebuild(d_enc, LIB).get("ok"))

    rp = U.repoint_existing_dylib(d_dylib, "@rpath/OldLib.dylib", "@rpath/U1.dylib")
    check("đường (c) repoint path ngắn hơn", rp.get("ok"), rp.get("error", ""))
    rp2 = U.repoint_existing_dylib(d_dylib, "@rpath/", "@executable_path/Frameworks/" + "x" * 80)
    check("đường (c) từ chối path dài hơn", not rp2.get("ok"))

    auto = U.inject_auto(d_tight, LIB)
    check("inject_auto tự rơi xuống rebuild", auto.get("method") == "rebuild", str(auto.get("method")))

    # fat
    fat = FX.build_fat([(0x0100000C, 0, d_tight), (0x0100000C, 2, d_e)])
    (tmp / "fat.bin").write_bytes(fat)
    rf = U.inject_binary_file(tmp / "fat.bin", LIB, tmp / "fat.u1")
    ok_slices = rf.get("ok") and all(s.get("ok") for s in rf.get("slices", []))
    check("fat binary: chèn cả 2 slice", ok_slices, str(rf.get("error", "")))
    if ok_slices:
        new_fat = (tmp / "fat.u1").read_bytes()
        cnt = struct.unpack_from(">I", new_fat, 4)[0]
        have = 0
        for i in range(cnt):
            cpu, sub, off, size, al = struct.unpack_from(">IIIII", new_fat, 8 + i * 20)
            sl = U.MachO(new_fat, off, size)
            if LIB in [x["name"] for x in sl.dylibs]:
                have += 1
        check("fat binary: 2/2 slice có LC_LOAD_DYLIB", have == 2, f"{have}/2")

    # verify phải BẮT ĐƯỢC lỗi
    bad = bytearray(rb["data"])
    struct.pack_into("<Q", bad, 24 + 8, 0x100000000)   # phá vmaddr __TEXT segment
    v = U.verify_injection(bytes(bad), LIB)
    check("verify bắt được binary bị phá", not v.get("ok") and v.get("problems"),
          str(v.get("problems"))[:80])

    # load command nhiều field offset: không được làm hỏng count/field khác
    d_full = FX.build(-1, full_lc=True)
    rfull = U.inject_rebuild(d_full, LIB)
    check("rebuild với LC_DYSYMTAB + FUNCTION_STARTS OK",
          rfull.get("ok") and rfull["verify"].get("ok"), str(rfull.get("error")))
    if rfull.get("ok"):
        bfull = rfull["data"]
        mfull = U.MachO(bfull)
        dys = [c for c in mfull.cmds if c.cmd == 0xB][0]
        fst = [c for c in mfull.cmds if c.cmd == 0x26][0]
        tocoff = struct.unpack_from("<I", bfull, dys.off + 32)[0]
        extrel = struct.unpack_from("<I", bfull, dys.off + 64)[0]
        nlocrel = struct.unpack_from("<I", bfull, dys.off + 76)[0]
        fs_off = struct.unpack_from("<I", bfull, fst.off + 8)[0]
        check("LC_DYSYMTAB: offset +delta", tocoff == 0x10100 and extrel == 0x10200,
              f"toc={tocoff:#x} extrel={extrel:#x}")
        check("LC_DYSYMTAB: count KHÔNG bị dịch", nlocrel == 7, str(nlocrel))
        check("LC_FUNCTION_STARTS: offset +delta", fs_off == 0x10300, hex(fs_off))

    # ── C. RUNTIME DETECTION ────────────────────────────────────────────
    print("\n[C] Nhận runtime + quét state")
    ipas = {}
    for kind in ("objc", "unity", "flutter", "rn"):
        ipas[kind] = AF.make_ipa(tmp / f"T-{kind}.ipa", kind)
    facts = {}
    for kind, ipa in ipas.items():
        f = U.analyze_bundle(ipa, tmp / f"an_{kind}")
        facts[kind] = f
        want = "reactnative" if kind == "rn" else kind
        check(f"nhận runtime {kind}", f.get("ok") and f.get("primary_runtime") == want,
              f.get("primary_runtime", f.get("error")))
    check("objc: thấy classlist", "objc" in facts["objc"].get("runtimes", {}))
    check("unity: thấy global-metadata",
          any("global-metadata" in e for v in facts["unity"]["runtimes"].values()
              for e in v["evidence"]))
    check("flutter: thấy App.framework",
          any("App.framework" in e for v in facts["flutter"]["runtimes"].values()
              for e in v["evidence"]))
    check("rn: thấy hermes bytecode",
          any("hermes" in e.lower() for v in facts["rn"]["runtimes"].values()
              for e in v["evidence"]))
    stor = [s["file"] for s in facts["objc"].get("storage", [])]
    check("quét state: thấy plist license",
          any("Preferences" in s for s in stor), str(stor))
    check("quét state: thấy Documents/license.json",
          any("license.json" in s for s in stor), str(stor))

    # ── D. STRATEGY MATRIX ──────────────────────────────────────────────
    print("\n[D] Ma trận chiến lược + fallback")
    p_objc = U.plan_strategies(facts["objc"])
    p_uni = U.plan_strategies(facts["unity"])
    check("objc → objc_license đứng đầu", p_objc[0]["id"] == "objc_license", p_objc[0]["id"])
    check("unity → unity_il2cpp đứng đầu", p_uni[0]["id"] == "unity_il2cpp", p_uni[0]["id"])
    check("luôn có net_hook + state_hook",
          {"net_hook", "state_hook"} <= {s["id"] for s in p_objc})
    check("luôn có fallback no_inject", "no_inject" in {s["id"] for s in p_objc})
    enc_facts = dict(facts["objc"], encrypted=True)
    p_enc = {s["id"]: s for s in U.plan_strategies(enc_facts)}
    check("FairPlay bật → inject_gadget bị skip", not p_enc["inject_gadget"]["ok"],
          p_enc["inject_gadget"]["skip"])
    quiet = dict(facts["objc"], jailbreak_words=[], debug_words=[], integrity_words=[])
    pq = {s["id"]: s for s in U.plan_strategies(quiet)}
    check("không có dấu hiệu detect → antidetect skip", not pq["antidetect"]["ok"])
    noisy = dict(facts["objc"], jailbreak_words=["frida"], debug_words=["ptrace"],
                 integrity_words=["SecStaticCodeCheckValidity"])
    pn = {s["id"]: s for s in U.plan_strategies(noisy)}
    check("có dấu hiệu detect → antidetect bật", pn["antidetect"]["ok"])

    # ── E. HOOK JS ──────────────────────────────────────────────────────
    print("\n[E] Sinh hook JS + kiểm cú pháp bằng node")
    hooks = U.gen_hooks(facts["unity"])
    check("sinh đủ hook cơ bản",
          {"hook_net.js", "hook_state.js", "hook_antidetect.js", "u1_all.js"} <= set(hooks))
    check("có hook theo runtime unity", "hook_unity.js" in hooks)
    all_ok = True
    for name, js in hooks.items():
        chk = U.js_check(js)
        if chk.get("ok") is not True:
            all_ok = False
            print(f"     ! {name}: {chk.get('error')}")
    check("mọi hook JS cú pháp OK", all_ok)
    merged = hooks["u1_all.js"]
    for needle, label in (("UNPIN", "unpin"), ("SOCK", "socket layer"),
                          ("Keychain", "keychain"), ("SQLite", "sqlite"),
                          ("il2cpp", "unity"), ("SecTrustEvaluateWithError", "trust")):
        check(f"u1_all có tầng {label}", needle in merged)
    h_objc = U.gen_hooks(facts["objc"])
    check("objc hook có CLSRE", "CLSRE" in h_objc.get("hook_objc.js", ""))
    check("flutter hook có note AOT", "AOT" in U.gen_hooks(facts["flutter"]).get("hook_flutter.js", ""))

    # ── F. MOCK SERVER ──────────────────────────────────────────────────
    print("\n[F] Mock license server chạy thật")
    port = free_port()
    srv = tmp / "mock_server.py"
    srv.write_text(U.gen_mock_server(port))
    try:
        compile(srv.read_text(), "mock", "exec")
        check("mock_server.py compile OK", True)
    except SyntaxError as exc:
        check("mock_server.py compile OK", False, str(exc))
    proc = subprocess.Popen([sys.executable, str(srv), "--port", str(port)],
                            cwd=str(tmp), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        body = None
        for _ in range(40):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/verify", timeout=1) as r_:
                    body = json.loads(r_.read())
                break
            except Exception:
                time.sleep(0.1)
        check("mock server trả JSON VIP", bool(body) and body.get("vip") is True, str(body)[:120])
        req = urllib.request.Request(f"http://127.0.0.1:{port}/license",
                                     data=json.dumps({"udid": "x"}).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=2) as r_:
            post = json.loads(r_.read())
        check("mock server POST echo đúng", post.get("echo", {}).get("udid") == "x", str(post)[:120])
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()

    # ── G. PIPELINE END-TO-END ──────────────────────────────────────────
    print("\n[G] Pipeline end-to-end trên IPA")
    work = tmp / "pipe"
    res = U.universal_crack(ipas["objc"], work)
    check("pipeline chạy xong", res.get("ok"), str(res.get("error")))
    check("có báo cáo MD", Path(res.get("report", "")).exists())
    check("có mock_server.py", Path(res.get("mock", "")).exists())
    check("có u1_result.json", (work / "u1_result.json").exists())
    inj = res.get("inject", {})
    check("inject IPA thành công", inj.get("ok"), str(inj.get("error")))
    patched = Path(inj.get("out", ""))
    check("file IPA đã vá tồn tại", patched.exists() and patched.stat().st_size > 0)
    if patched.exists():
        ex = tmp / "recheck"
        app2 = U.unpack_ipa(patched, ex)
        check("IPA vá mở ra được", app2 is not None)
        if app2:
            bin2 = U.main_binary(app2)
            m3 = U.MachO(bin2.read_bytes())
            check("binary trong IPA vá có LC_LOAD_DYLIB",
                  "@executable_path/Frameworks/FridaGadget.dylib" in [x["name"] for x in m3.dylibs])
            check("chained fixups vẫn parse sau khi vá", m3.has_chained())
            check("verify sau khi vá sạch", U.verify_injection(bin2.read_bytes(),
                                                               "@executable_path/Frameworks/FridaGadget.dylib").get("ok"))
            f2 = U.analyze_bundle(app2, tmp / "an2")
            check("phân tích lại IPA vá OK", f2.get("ok"), str(f2.get("error")))
    rep = Path(res.get("report", "")).read_text(encoding="utf-8") if res.get("report") else ""
    for sec in ("Runtime nhận diện", "Ma trận chiến lược", "Hook sinh ra", "Cách chạy", "Giới hạn thật"):
        check(f"báo cáo có mục «{sec}»", sec in rep)
    s = U.summarize(res)
    check("summarize có runtime + inject", "runtime chính" in s and "inject:" in s, s[:100])

    # ── H. CLI ──────────────────────────────────────────────────────────
    print("\n[H] CLI")
    out = subprocess.run([sys.executable, str(ROOT / "universal.py"), "scan", str(ipas["objc"]),
                          "--work", str(tmp / "cli")], capture_output=True, text=True, timeout=120)
    check("CLI scan trả JSON", out.returncode == 0 and '"primary_runtime"' in out.stdout,
          out.stderr[-120:])
    out = subprocess.run([sys.executable, str(ROOT / "universal.py"), "inject",
                          str(tmp / "tight.bin"), "--dylib", LIB],
                         capture_output=True, text=True, timeout=120)
    check("CLI inject không ghi đè file gốc", (tmp / "tight.bin.u1").exists(), out.stderr[-120:])

    print("\n" + "═" * 62)
    print(f"  U1 SELFTEST: {PASS} PASS / {FAIL} FAIL")
    if FAILED:
        print("  FAILED: " + ", ".join(FAILED))
    print("═" * 62)
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
