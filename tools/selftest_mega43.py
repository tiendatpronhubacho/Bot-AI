#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""V89 · 4.2 — E2E: app KHONG co metadata ObjC (native/Swift/Flutter).

Kiem tra:
  - buoc ObjC tu chuyen engine U2 (khong con bo qua trang)
  - va chuoi license cung do dai (byte that + doc lai tu IPA dong goi)
  - hook sinh theo tang runtime, JS dung cu phap
  - ca am: binary khong co dau hieu license -> KHONG duoc claim da crack
"""
from __future__ import annotations

import json
import plistlib
import shutil
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

from make_chained_fixture import build as build_macho  # noqa: E402

import mega  # noqa: E402

PASS = FAIL = 0


def chk(name: str, cond: bool, info: object = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  PASS  {name}" + (f"  [{str(info)[:120]}]" if info not in ("", None) else ""))
    else:
        FAIL += 1
        print(f"  FAIL  {name}  [{str(info)[:200]}]")


def make_ipa(out: Path, strings: bytes, name: str = "NoObjCApp") -> Path:
    """IPA co binary Mach-O arm64 KHONG co __objc_* + chuoi license nhu app that."""
    work = out.parent / f"_fx_{out.stem}"
    if work.exists():
        shutil.rmtree(work)
    app = work / "Payload" / f"{name}.app"
    app.mkdir(parents=True)
    macho = bytearray(build_macho(-1, objc=False))
    # chuoi license nam trong vung __DATA (giong app that: UTF-8 C-string)
    dbase = 0x4000
    macho[dbase + 0x100:dbase + 0x100 + len(strings)] = strings
    (app / name).write_bytes(bytes(macho))
    info = {
        "CFBundleIdentifier": "com.aim.noobjc",
        "CFBundleExecutable": name,
        "CFBundleShortVersionString": "1.4.0",
        "CFBundleVersion": "140",
        "MinimumOSVersion": "14.0",
    }
    (app / "Info.plist").write_bytes(plistlib.dumps(info))
    (app / "Library" / "Preferences").mkdir(parents=True, exist_ok=True)
    (app / "Library" / "Preferences" / "com.aim.noobjc.plist").write_bytes(
        plistlib.dumps({"isVip": False, "state": "trial"}))
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in (work / "Payload").rglob("*"):
            if f.is_file():
                zf.write(f, f.relative_to(work))
    return out


def step_of(res: dict, key: str) -> dict:
    return next((s for s in res.get("steps") or [] if s.get("key") == key), {})


def main() -> int:
    print("=" * 72)
    print("V89 · 4.2 — E2E APP KHÔNG CÓ METADATA OBJC (fallback engine U2)")
    print("=" * 72)

    base = Path("/tmp/v89_mega43")
    if base.exists():
        shutil.rmtree(base)
    base.mkdir(parents=True, exist_ok=True)

    lic = (b"license invalid\x00VIP trial expired\x00"
           b"https://api.aimmod.com/v1/license/verify\x00"
           b"Please enter your license key\x00")

    # ── [1] Duong fallback: app native khong ObjC nhung co chuoi license
    print("\n[1] App không ObjC + có chuỗi license → phải chuyển engine U2 và vá thật")
    ipa = make_ipa(base / "NoObjC_Real.ipa", lic)
    res = mega.run(ipa, base / "work1", do_sign=False)
    objc = step_of(res, "objc")
    chk("pipeline chạy xong", bool(res), res.get("error") or "")
    chk("bước ObjC dùng engine U2 (không bỏ qua)", objc.get("status") == "ok",
        f"{objc.get('status')} {objc.get('note') or ''}")
    chk("ghi rõ lý do không có ObjC", bool(objc.get("result", {}).get("why_objc")),
        objc.get("result", {}).get("why_objc"))
    chk("có engine chạy ok", bool(objc.get("result", {}).get("engines_ok")),
        objc.get("result", {}).get("engines_ok"))

    patch = step_of(res, "patch")
    pres = patch.get("result") or {}
    chk("vá tĩnh chạy (không skip)", patch.get("status") == "ok",
        f"{patch.get('status')} {patch.get('note') or ''}")
    chk("vá qua engine U2", pres.get("engine") == "u2", pres.get("engine"))
    chk("có byte thật bị đổi", (pres.get("patched") or 0) > 0, pres.get("patched"))
    chk("verify đủ", pres.get("verified") == pres.get("patched"),
        f"{pres.get('verified')}/{pres.get('patched')}")
    detail = pres.get("detail") or []
    chk("vá đúng chuỗi license (invalid→valid / trial→vip)",
        any(("invalid" in str(d.get("old")).lower()) or ("trial" in str(d.get("old")).lower())
            for d in detail), detail[:2])

    # byte trong IPA dong goi
    repack = step_of(res, "repack").get("result") or {}
    chk("đọc lại từ IPA: byte chuỗi mới có mặt",
        repack.get("string_patches_in_ipa") == repack.get("string_patches_expected")
        and (repack.get("string_patches_expected") or 0) > 0,
        f"{repack.get('string_patches_in_ipa')}/{repack.get('string_patches_expected')}")

    # hook theo runtime
    hooks = step_of(res, "hooks")
    hres = hooks.get("result") or {}
    rh = hres.get("runtime_hooks") or []
    chk("có hook theo tầng runtime", bool(rh), rh)
    hj = [p for p in (res.get("hooks") or []) if Path(p).name.startswith("20_")]
    chk("file hook runtime tồn tại trên đĩa", bool(hj), [Path(p).name for p in hj])
    chk("hook runtime không rỗng", all(Path(p).stat().st_size > 200 for p in hj),
        [Path(p).stat().st_size for p in hj])
    verify = step_of(res, "verify").get("result") or {}
    chk("hook JS đúng cú pháp", verify.get("generated") and not verify.get("why"),
        verify.get("why") or verify.get("generated"))

    chk("kết luận: đã crack", res.get("cracked") is True, res.get("cracked"))
    md = Path(res.get("report") or "").read_text(encoding="utf-8") if res.get("report") else ""
    chk("báo cáo ghi engine U2", "engine U2" in md or "không có metadata ObjC" in md,
        md[:1])
    chk("báo cáo có mục vá chuỗi", "chuỗi license" in md, "")

    # ── [2] Ca am: khong co dau hieu license → khong duoc claim crack
    print("\n[2] App không ObjC, không có chuỗi license → không được claim đã crack")
    ipa2 = make_ipa(base / "NoObjC_Empty.ipa", b"\x00" * 64)
    res2 = mega.run(ipa2, base / "work2", do_sign=False)
    patch2 = step_of(res2, "patch")
    chk("vá tĩnh skip (đúng)", patch2.get("status") == "skip",
        f"{patch2.get('status')} {patch2.get('note') or ''}")
    hooks2 = step_of(res2, "hooks").get("result") or {}
    chk("không có bằng chứng license → không tính hook", not (hooks2.get("evidence") or 0),
        hooks2.get("evidence"))
    chk("cracked=False", res2.get("cracked") is False, res2.get("cracked"))
    chk("ok=False", res2.get("ok") is False, res2.get("ok"))

    # ── [3] FairPlay van phai tu choi
    print("\n[3] App còn FairPlay (cryptid≠0) → dù có chuỗi license vẫn phải báo chưa crack")
    work = base / "_fx_fp"
    if work.exists():
        shutil.rmtree(work)
    app = work / "Payload" / "FP.app"
    app.mkdir(parents=True)
    macho = bytearray(build_macho(-1, encrypted=True))
    macho[0x4100:0x4100 + len(lic)] = lic
    (app / "FP").write_bytes(bytes(macho))
    (app / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundleIdentifier": "com.aim.fp", "CFBundleExecutable": "FP",
        "CFBundleShortVersionString": "1.0"}))
    ipa3 = base / "FP.ipa"
    with zipfile.ZipFile(ipa3, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in (work / "Payload").rglob("*"):
            if f.is_file():
                zf.write(f, f.relative_to(work))
    res3 = mega.run(ipa3, base / "work3", do_sign=False)
    chk("nhận FairPlay", (step_of(res3, "fingerprint").get("result") or {}).get("cryptid") == 1,
        (step_of(res3, "fingerprint").get("result") or {}).get("cryptid"))
    chk("không claim đã crack", res3.get("cracked") is False, res3.get("cracked"))

    print("\n" + "=" * 72)
    print(f"KẾT QUẢ: {PASS} PASS / {FAIL} FAIL")
    print("=" * 72)
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
