#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Selftest cho licensecrack (universal, S1–S11). Không có "chắc là chạy":
mỗi test đọc lại byte từ file / từ IPA đóng gói rồi so.
"""
from __future__ import annotations

import json
import struct
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import licensecrack as LC          # noqa: E402
from make_lc_fixture import build, make_ipa, BASE, TEXT_FOFF  # noqa: E402

PASS = FAIL = 0
TMP = Path("/tmp/lcselftest")


def ok(name: str, cond: bool, extra: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  PASS  {name}" + (f"  [{extra}]" if extra else ""))
    else:
        FAIL += 1
        print(f"  FAIL  {name}  {extra}")


def run(ipa: Path, tag: str, dry: bool = False) -> dict:
    work = TMP / f"work_{tag}"
    work.mkdir(parents=True, exist_ok=True)
    eng = LC.Engine(ipa, work, dry_run=dry)
    return eng.run(work / f"{tag}_cracked.ipa")


def case_universal() -> None:
    """Fixture: 1 hàm quyết định thật + 3 hàm phải BỊ BỎ QUA (ca âm)."""
    print("\n[1] fixture Mach-O thật: patch đúng hàm, bỏ qua hàm log/UI/dotted")
    funcs = [
        {"name": "check_license", "str_index": 0, "branch": True},   # → phải vá
        {"name": "log_license", "str_index": 0, "branch": False},    # → KHÔNG vá
        {"name": "keychain", "str_index": 1, "branch": True},        # → KHÔNG vá (dotted)
        {"name": "ui_label", "str_index": 2, "branch": True},        # → KHÔNG vá (loose)
    ]
    strings = ["License is invalid", "com.apple.mobile.keychain.license",
               "Premium unlocked now"]
    exe = build(funcs, strings)
    ipa = make_ipa(TMP / "uni.ipa", "com.test.uni", exe)
    rep = run(ipa, "uni")

    ok("verdict = PATCHED", rep["verdict"] == "PATCHED", rep["verdict"])
    xs = [p for p in rep["patches"] if p["strategy"] == "S11-xref"]
    ok("S11 vá đúng 1 hàm", len(xs) == 1, f"{len(xs)} hàm")

    # toạ độ hàm 1 trong __text = BASE+TEXT_FOFF (hàm đầu tiên)
    f1_va = BASE + TEXT_FOFF
    if xs:
        ok("đúng địa chỉ hàm quyết định", int(xs[0]["vaddr"], 16) == f1_va,
           xs[0]["vaddr"])
    ok("tất cả bản vá verify", all(p.get("verified") for p in rep["patches"]),
       f"{sum(1 for p in rep['patches'] if p.get('verified'))}/{len(rep['patches'])}")

    vstep = [s for s in rep["steps"] if s["step"] == "Verify"][0]
    ok("ngoài vùng vá 0 byte đổi", "0 byte đổi" in vstep["detail"], vstep["detail"][:90])

    # đọc lại IPA đóng gói: byte tại hàm 1 phải là mov w0,#1 ; ret ; nop
    out = TMP / "work_uni" / "uni_cracked.ipa"
    ok("IPA ra đời", out.exists() and out.stat().st_size > 0,
       f"{out.stat().st_size if out.exists() else 0} B")
    with zipfile.ZipFile(out) as z:
        patched = z.read("Payload/TestApp.app/TestApp")
    off = TEXT_FOFF
    words = struct.unpack_from("<II", patched, off)
    ok("byte trong IPA = mov w0,#1 ; ret",
       words == (0x52800020, 0xD65F03C0), str([hex(w) for w in words]))

    # hàm log (thứ 2) phải còn nguyên là mov w0,#0 (không bị vá)
    # độ dài hàm 1 = 12 word (stp/adrp/add/cmp/b.eq/mov/ret/mov/ret/nop) = 40B
    f2 = TEXT_FOFF + 40
    w0 = struct.unpack_from("<I", patched, f2)[0]
    ok("hàm log KHÔNG bị vá (còn stp)", w0 == 0xA9BF7BFD, hex(w0))


def case_encrypted() -> None:
    print("\n[2] app còn FairPlay (cryptid=1) → phải TỪ CHỐI, không được báo OK")
    exe = build([{"name": "check", "str_index": 0, "branch": True}],
                ["License is invalid"], encrypted=True)
    ipa = make_ipa(TMP / "enc.ipa", "com.test.enc", exe)
    rep = run(ipa, "enc")
    ok("verdict = FAIRPLAY_ENCRYPTED", rep["verdict"] == "FAIRPLAY_ENCRYPTED",
       rep["verdict"])
    ok("không có bản vá nào", len(rep["patches"]) == 0, str(len(rep["patches"])))
    out = TMP / "work_enc" / "enc_cracked.ipa"
    ok("không xuất IPA rác", not out.exists())


def case_nolicense() -> None:
    print("\n[3] app không có chuỗi license → phải nói CHƯA crack (NO_PATCH)")
    exe = build([{"name": "foo", "str_index": None, "branch": True}], ["Hello world"])
    ipa = make_ipa(TMP / "nol.ipa", "com.test.nol", exe)
    rep = run(ipa, "nol")
    ok("verdict = NO_PATCH", rep["verdict"] == "NO_PATCH", rep["verdict"])
    ok("có cảnh báo giải thích", bool(rep["warnings"]), str(rep["warnings"])[:80])


def case_dry_run() -> None:
    print("\n[4] dry-run: báo cáo giống thật nhưng KHÔNG ghi file")
    exe = build([{"name": "check", "str_index": 0, "branch": True}],
                ["License is invalid"])
    ipa = make_ipa(TMP / "dry.ipa", "com.test.dry", exe)
    before = ipa.read_bytes()
    rep = run(ipa, "dry", dry=True)
    out = TMP / "work_dry" / "dry_cracked.ipa"
    ok("không tạo IPA", not out.exists())
    ok("IPA gốc không bị đụng", ipa.read_bytes() == before)
    ok("vẫn tìm ra bản vá", len(rep["patches"]) > 0, str(len(rep["patches"])))


def case_kit() -> None:
    print("\n[5] kit: hook Frida + mock server + resign, JS phải đúng cú pháp")
    exe = build([{"name": "check", "str_index": 0, "branch": True}],
                ["License is invalid"])
    ipa = make_ipa(TMP / "kit.ipa", "com.test.kit", exe)
    work = TMP / "work_kit"
    work.mkdir(parents=True, exist_ok=True)
    eng = LC.Engine(ipa, work)
    rep = eng.run(TMP / "work_kit" / "kit_cracked.ipa")
    kit = work / "kit"
    LC.write_kit(eng, kit)
    for f in ("hooks.js", "mock_license_server.py", "resign.sh", "entitlements.plist"):
        ok(f"kit có {f}", (kit / f).exists())
    js_ok, msg = LC.check_js(kit / "hooks.js")
    ok("hooks.js cú pháp OK", js_ok, msg[:60])
    ok("hooks.js nhắc tới hàm đã vá", "NATIVE" in (kit / "hooks.js").read_text())
    ok("report.json đọc được", json.loads((kit / "report.json").read_text())["verdict"]
       == rep["verdict"])


def main() -> int:
    TMP.mkdir(parents=True, exist_ok=True)
    print("selftest licensecrack — universal license crack")
    case_universal()
    case_encrypted()
    case_nolicense()
    case_dry_run()
    case_kit()
    print(f"\n=== {PASS} PASS / {FAIL} FAIL ===")
    return 1 if FAIL else 0


if __name__ == "__main__":
    raise SystemExit(main())
