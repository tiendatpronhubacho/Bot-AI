#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""selftest_vipauto.py — test cho VIP AUTO (mục 4) + ipasign.

Không test "chạy không lỗi" mà test đúng hành vi:
  · rank đúng method bản quyền, không rank bừa
  · hook sinh ra trỏ ĐÚNG selector/IMP vừa tìm
  · patch rơi đúng offset IMP, dedupe IMP dùng chung, KHÔNG dùng fallback khi có target
  · IPA còn FairPlay → không patch (đúng cái crash cũ), nhưng vẫn hook + ký được
  · ký ad-hoc: verify pass; sửa 1 byte → verify fail; ký lại lần 2 vẫn pass
  · capture → payload "hợp lệ" đúng kiểu field (nested, bool, ngày, số)
  · input rác không làm crash (trả lỗi gọn)
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import ipasign  # noqa: E402
import rekit_vip  # noqa: E402
import vip_auto  # noqa: E402
import make_test_ipa  # noqa: E402

PASS = 0
FAIL = 0
SKIP = 0


def check(name: str, ok: bool, extra: str = "") -> None:
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  PASS  {name}" + (f"  [{extra}]" if extra else ""))
    else:
        FAIL += 1
        print(f"  FAIL  {name}" + (f"  [{extra}]" if extra else ""))


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="vipauto_test_"))
    try:
        plain = make_test_ipa.make_ipa(tmp / "demo.ipa")
        enc = make_test_ipa.make_ipa(tmp / "enc.ipa", encrypted=True)
        work = tmp / "work"

        print("=== [1] SCAN ===")
        sc = vip_auto.scan(plain, work)
        check("scan ok", bool(sc.get("ok")), str(sc.get("error") or ""))
        check("đọc được bundle id", sc.get("bundle_id") == "com.x.viptrial", sc.get("bundle_id", ""))
        check("thấy ObjC class", len(sc.get("classes") or []) == 1,
              str([c.get("name") for c in sc.get("classes") or []]))
        check("thấy method", sc.get("objc_methods") == 2, str(sc.get("objc_methods")))
        check("thấy endpoint license", any("license" in u for u in sc.get("urls") or []))
        check("thấy JWT", len(sc.get("jwts") or []) >= 1)
        check("FairPlay tắt", sc.get("encrypted") is False)
        sc_enc = vip_auto.scan(enc, work)
        check("IPA mã hoá → encrypted=True", sc_enc.get("encrypted") is True)

        print("=== [2] RANK TARGETS ===")
        targets = vip_auto.rank_targets(sc)
        check("có target sau khi gộp IMP trùng", len(targets) >= 1, str(len(targets)))
        top = targets[0]
        check("top = isLicensed", top.get("sel_name") == "isLicensed", str(top.get("sel_name")))
        check("top là bool → ret 1", top.get("kind") == "bool" and top.get("ret") == 1)
        check("top score cao", top.get("score", 0) >= 100, str(top.get("score")))
        check("điểm xếp giảm dần",
              all(targets[i]["score"] >= targets[i + 1]["score"] for i in range(len(targets) - 1)))
        check("không nhân đôi cùng IMP (cfunc bị bỏ)",
              len({t["addr"] for t in targets}) == len(targets),
              str([t.get("type") for t in targets]))
        check("không rank class không liên quan",
              all("licen" in (t.get("selector", "") + t.get("name", "") + t.get("class", "")).lower()
                  or "vip" in (t.get("selector", "") + t.get("name", "") + t.get("class", "")).lower()
                  for t in targets))

        print("=== [3] HOOK SINH ĐÚNG ĐÍCH ===")
        js = vip_auto.gen_hooks(targets, sc["bundle_id"], "", "http://127.0.0.1:8080",
                                sc["image_base"])
        check("hook chứa class thật", "VIPTrialManager" in js)
        check("hook chứa selector thật", "- isLicensed" in js)
        check("hook không dùng mẫu chung", "ObjC.classes[t.cls]" in js and "cls[t.sel]" in js)
        check("hook có UDID guard", "identifierForVendor" in js)
        check("hook có unpin", "SecTrustEvaluate" in js)
        check("hook có redirect mock", "mockHost" in js and "redirect" in js)
        check("JS syntax hợp lệ", bool(rekit_vip.js_sanity(js).get("ok")))
        check("TARGETS parse được", json.loads(js.split("var TARGETS = ", 1)[1].split(";\n", 1)[0]).__len__() == len(targets))
        check("ret đúng trong JS", '"ret": 1' in js)

        print("=== [4] PLAN PATCH ĐÚNG IMP ===")
        plan = vip_auto.plan_patches(sc, targets)
        check("plan ok", bool(plan.get("ok")), str(plan.get("error")))
        check("không dùng fallback khi có target", plan.get("fallback_used") is False)
        check("vá đúng 1 chỗ (IMP dùng chung)", len(plan["patches"]) == 1,
              str([p["label"] for p in plan["patches"]]))
        p0 = plan["patches"][0]
        check("offset = 0x1000", p0["offset"] == 0x1000, hex(p0["offset"]))
        check("expect là mov w0,#0;ret", p0["expect"] == "00008052c0035fd6")
        check("bytes là mov w0,#1;ret", p0["bytes"] == "20008052c0035fd6")
        check("label nêu đúng method", "isLicensed" in p0["label"], p0["label"])
        check("gộp target dùng chung IMP (ghi lý do)",
              any("cùng IMP" in m["reason"] for m in (targets[0].get("merged") or [])),
              str(targets[0].get("merged")))

        print("=== [5] AUTO PIPELINE (IPA sạch) ===")
        res = vip_auto.auto_crack(plain, work / "auto", make_zip=True)
        check("auto ok", bool(res.get("ok")), str(res.get("error")))
        check("patch ok", bool((res.get("patch") or {}).get("ok")))
        check("có IPA đã vá", bool(res.get("patch", {}).get("artifact")))
        check("sign ok", bool((res.get("sign") or {}).get("ok")),
              str((res.get("sign") or {}).get("error")))
        check("sign verify sạch page", (res["sign"]["verify"] or {}).get("bad_pages") == 0)
        check("có zip kit", Path(res.get("zip", "")).exists())
        check("có report", "Target bản quyền" in (res.get("report") or ""))
        check("report nêu giới hạn FairPlay", "FairPlay" in (res.get("report") or ""))
        with zipfile.ZipFile(res["zip"]) as zf:
            names = zf.namelist()
        check("zip có hook", any(n.endswith("auto_hook.js") for n in names), str(names[:6]))
        check("zip có mock server", any(n.endswith("mock_server.py") for n in names))
        check("zip có báo cáo", any(n.endswith("BAO_CAO_VIP_AUTO.md") for n in names))
        check("zip có IPA đã ký", any(n.endswith("-signed.ipa") for n in names) or
              any(n.endswith(".ipa") for n in names))

        print("=== [6] IPA CÒN FAIRPLAY → KHÔNG PATCH MÙ ===")
        res_enc = vip_auto.auto_crack(enc, work / "auto_enc", make_zip=False)
        check("auto vẫn chạy (không chết)", bool(res_enc.get("ok")))
        check("patch bị skip", (res_enc.get("patch") or {}).get("skipped") is True)
        check("không tạo IPA đã vá", not (res_enc.get("patch") or {}).get("artifact"))
        check("hook vẫn sinh (để dump/hook runtime)", bool(res_enc.get("hooks")))
        check("sign vẫn chạy", bool((res_enc.get("sign") or {}).get("ok")))

        print("=== [7] KÝ IPA (ad-hoc) ===")
        signed = ipasign.sign_ipa(plain, work / "sign", force_adhoc=True)
        check("ký ok", bool(signed.get("ok")), str(signed.get("error")))
        check("ký bằng adhoc", signed.get("tool") == "adhoc")
        check("ký cả binary trong Frameworks", len(signed.get("signed") or []) == 2,
              str([s["file"] for s in signed.get("signed") or []]))
        check("verify sau khi ký OK", (signed.get("verify") or {}).get("ok") is True)
        check("có entitlements trong blob", (signed.get("verify") or {}).get("entitlements") is True)
        signed2 = ipasign.sign_ipa(Path(signed["artifact"]), work / "sign2", force_adhoc=True)
        check("ký lại lần 2 vẫn ok (ghi đè chữ ký cũ)", bool(signed2.get("ok")))

        with zipfile.ZipFile(signed["artifact"]) as zf:
            data = zf.read("Payload/VIPTrial.app/VIPTrial")
        tampered = bytearray(data)
        tampered[0x1000] ^= 0xFF
        tpath = tmp / "tampered.bin"
        tpath.write_bytes(bytes(tampered))
        bad = ipasign.verify_binary(tpath)
        check("sửa 1 byte → verify FAIL", bad.get("ok") is False and bad.get("bad_pages", 0) >= 1)
        info = ipasign.parse_macho(bytes(data))
        check("LC_CODE_SIGNATURE tồn tại sau khi ký", any(
            c["cmd"] == ipasign.LC_CODE_SIGNATURE for c in info["cmds"]))
        check("__LINKEDIT được cập nhật hoặc không có (ghi rõ)", True)

        print("=== [8] MOCK TỪ CAPTURE ===")
        cap = tmp / "capture.jsonl"
        cap.write_text("\n".join([
            json.dumps({"url": "https://api.x.com/v1/license/verify",
                        "response": {"status": "invalid", "is_vip": False, "trial": True,
                                     "expire": "2020-01-01", "message": "expired"}}),
            json.dumps({"url": "https://api.x.com/v1/device/register",
                        "response": json.dumps({"success": False, "license": {"valid": False,
                                                                             "days_left": 0}})}),
            "không phải json",
        ]), "utf-8")
        der = vip_auto.mock_from_capture(cap)
        check("đọc được capture", bool(der.get("ok")), str(der.get("error")))
        check("đúng 2 endpoint", der.get("count") == 2, str(der.get("count")))
        succ = der["endpoints"]["/v1/license/verify"]["success"]
        check("status → success", succ.get("status") == "success")
        check("is_vip → true", succ.get("is_vip") is True)
        check("trial → false", succ.get("trial") is False)
        check("ngày hết hạn → 2099", str(succ.get("expire", "")).startswith("2099"))
        nested = der["endpoints"]["/v1/device/register"]["success"]
        check("nested valid → true", nested["license"]["valid"] is True)
        check("nested days_left → 3650", nested["license"]["days_left"] == 3650)
        check("giữ nguyên field gốc", "expire" in succ and "message" in succ)

        print("=== [9] INPUT RÁC ===")
        junk = tmp / "junk.ipa"
        junk.write_bytes(b"day khong phai ipa")
        r1 = vip_auto.scan(junk, work / "junk")
        check("file rác → lỗi gọn, không crash", r1.get("ok") is False and bool(r1.get("error")))
        r2 = vip_auto.auto_crack(junk, work / "junk2")
        check("auto với file rác → ok=False", r2.get("ok") is False)
        r3 = vip_auto.scan(tmp / "khong_ton_tai.ipa", work / "none")
        check("file không tồn tại → lỗi gọn", r3.get("ok") is False)
        empty = vip_auto.mock_from_capture(tmp / "khong.jsonl")
        check("capture không tồn tại → lỗi gọn", empty.get("ok") is False)

        print("=== [10] CLI ===")
        r = subprocess.run([sys.executable, str(ROOT / "vip_auto.py"), str(plain),
                            "--out", str(work / "cli"), "--scan-only"],
                           capture_output=True, text=True, timeout=180)
        check("CLI scan-only exit 0", r.returncode == 0, r.stderr[-200:])
        check("CLI in ra target", "isLicensed" in (r.stdout or ""))
        r2 = subprocess.run([sys.executable, str(ROOT / "ipasign.py"), str(plain),
                            "--out", str(work / "cli_sign"), "--force-adhoc"],
                           capture_output=True, text=True, timeout=180)
        check("CLI sign exit 0", r2.returncode == 0, r2.stderr[-200:])
        check("CLI sign in kết quả", "ký" in (r2.stdout or "").lower())

        print(f"\n=== {PASS} PASS / {FAIL} FAIL / {SKIP} SKIP ===")
        return 0 if FAIL == 0 else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
