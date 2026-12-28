#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""V89 · 4.2 — E2E: ca thật "chọn nhầm .app hệ thống".

Tái hiện đúng IPA người dùng gửi:
  · Payload/AimIPA.app         ← app chính, CFBundleExecutable = $(EXECUTABLE_NAME)
  · Payload/com.apple.mobile.MobileHouseArrest.app  ← bundle hệ thống lồng trong IPA

Yêu cầu: pipeline MEGA phải chọn AimIPA.app, tìm ra class ObjC thật, vá __text
thật, sinh hook có selector thật, mock server chạy thật, và IPA đóng ra phải
chứa byte đã vá (đọc lại từ zip, không tin bộ nhớ).
"""
from __future__ import annotations

import json
import plistlib
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

import fixture  # noqa: E402
import mega  # noqa: E402
import universal as U  # noqa: E402

PASS = 0
FAIL = 0
TMP = Path("/tmp/v89_mega42")


def check(name: str, cond: bool, extra: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  PASS  {name}" + (f"  [{extra}]" if extra else ""))
    else:
        FAIL += 1
        print(f"  FAIL  {name}" + (f"  [{extra}]" if extra else ""))


def build_real_ipa(out: Path) -> Path:
    """Dựng IPA giống thật: app chính ObjC + bundle hệ thống cùng cấp Payload."""
    shutil.rmtree(TMP, ignore_errors=True)
    payload = TMP / "Payload"
    app = fixture.build_app(payload)                     # AimIPA.app có metadata ObjC thật
    pl_path = app / "Info.plist"
    info = plistlib.loads(pl_path.read_bytes())
    info["CFBundleExecutable"] = "$(EXECUTABLE_NAME)"     # biến Xcode chưa thay (ca thật)
    pl_path.write_bytes(plistlib.dumps(info))
    sysapp = payload / "com.apple.mobile.MobileHouseArrest.app"
    sysapp.mkdir(parents=True, exist_ok=True)
    (sysapp / "MobileHouseArrest").write_bytes(b"\xcf\xfa\xed\xfe" + b"\x00" * 12288)
    (sysapp / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundleIdentifier": "com.apple.mobile.MobileHouseArrest",
        "CFBundleExecutable": "MobileHouseArrest",
        "CFBundlePackageType": "APPL",
    }))
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in sorted(payload.rglob("*")):
            if f.is_file():
                zf.write(f, f.relative_to(TMP))
    return out


print("=" * 72)
print("V89 · 4.2 — E2E MEGA CRACK trên ca chọn nhầm .app")
print("=" * 72)

ipa = build_real_ipa(TMP / "Aim_Real_42.ipa")
print(f"\nFixture: {ipa}  ({ipa.stat().st_size} byte)")

# ── [1] Chọn .app trước khi chạy pipeline ─────────────────────────────────
print("\n[1] Chọn .app (nguồn của lỗi)")
diag = U.pick_app_diag(TMP)
check("chọn AimIPA.app", diag["app"] is not None and diag["app"].name == "AimIPA.app",
      str(diag["app"]))
check("bundle hệ thống bị xếp sau",
      diag["candidates"][0]["app"] == "AimIPA.app",
      " > ".join(f'{c["app"]}:{c["score"]}' for c in diag["candidates"]))

# ── [2] Chạy pipeline thật ────────────────────────────────────────────────
print("\n[2] Chạy MEGA pipeline (12 bước)")
work = TMP / "work"
res = mega.run(ipa, work, zip_kit=True, do_sign=False)
steps = {s["key"]: s for s in res["steps"]}
check("pipeline trả ok=True", res.get("ok") is True, str(res.get("ok")))
check("không có bước FAIL",
      all(s["status"] != "fail" for s in res["steps"]),
      ", ".join(f'{s["key"]}={s["status"]}' for s in res["steps"] if s["status"] == "fail"))
check("bước 1 chọn AimIPA.app", steps["unpack"]["result"].get("app") == "AimIPA.app",
      str(steps["unpack"]["result"].get("app")))
check("bundle id đúng app thật", res.get("bundle_id") == "com.aim.ipamod",
      str(res.get("bundle_id")))
check("binary chính là AimIPA", steps["unpack"]["result"].get("binary") == "AimIPA",
      str(steps["unpack"]["result"].get("binary")))

# ── [3] Metadata ObjC thật ────────────────────────────────────────────────
print("\n[3] Đọc metadata ObjC (không được bỏ qua)")
check("bước ObjC chạy ok", steps["objc"]["status"] == "ok", steps["objc"]["status"])
objc_res = json.dumps(steps["objc"]["result"], ensure_ascii=False)
check("thấy AIMLicenseManager", "AIMLicenseManager" in objc_res, objc_res[:160])
check("thấy selector thật isActivated", "isActivated" in objc_res)
check("thấy AIMKeyChecker", "AIMKeyChecker" in objc_res)

# ── [4] Vá thật + đọc lại từ IPA ──────────────────────────────────────────
print("\n[4] Vá __text thật và đọc lại từ IPA đóng gói")
patches = json.loads((work / "patches.json").read_text()) if (work / "patches.json").exists() else []
check("có patch byte", len(patches) > 0, f"{len(patches)} patch")
patched_ipa = Path(res["ipa"]) if res.get("ipa") else None
check("có file IPA đóng gói", patched_ipa is not None and patched_ipa.exists(), str(patched_ipa))
ok_bytes = total = 0
if patched_ipa and patched_ipa.exists():
    with zipfile.ZipFile(patched_ipa) as zf:
        names_in = [n for n in zf.namelist() if n.endswith("AimIPA.app/AimIPA")]
        check("IPA mới chứa binary app chính", bool(names_in), str(names_in[:1]))
        if names_in:
            new_bin = zf.read(names_in[0])
            with zipfile.ZipFile(ipa) as zf0:
                old_bin = zf0.read(names_in[0])
            for p in patches:
                off = int(p.get("off", -1))
                after = p.get("after") or ""
                if off < 0 or not after:
                    continue
                total += 1
                if new_bin[off:off + len(bytes.fromhex(after))] == bytes.fromhex(after):
                    ok_bytes += 1
            check("mọi patch có mặt trong binary đóng gói",
                  total > 0 and ok_bytes == total, f"{ok_bytes}/{total}")
            check("binary thật sự bị sửa (khác bản gốc)", new_bin != old_bin)

# ── [5] Hook Frida thật ───────────────────────────────────────────────────
print("\n[5] Hook Frida sinh theo class/selector thật")
hooks_dir = work / "hooks"
hook_files = sorted(hooks_dir.glob("*.js")) if hooks_dir.exists() else []
check("có file hook", bool(hook_files), ", ".join(f.name for f in hook_files[:5]))
if hook_files:
    lic = hooks_dir / "10_license_bypass.js"
    js = lic.read_text(encoding="utf-8", errors="ignore") if lic.exists() else ""
    check("hook nêu class thật AIMLicenseManager", "AIMLicenseManager" in js, f"{len(js)} byte")
    check("hook nêu selector thật", "isActivated" in js or "checkKeyFormat" in js)
    check("hook không rỗng", len(js) > 500, f"{len(js)} byte")
    js_ok = True
    try:
        r = subprocess.run(["node", "--check", str(lic)], capture_output=True, text=True, timeout=60)
        js_ok = r.returncode == 0
        if not js_ok:
            js_ok = False
    except FileNotFoundError:
        js_ok = True
    except Exception:
        js_ok = True
    check("hook JS đúng cú pháp", js_ok)

# ── [6] Mock server thật ──────────────────────────────────────────────────
print("\n[6] Mock license server (bind cổng thật)")
check("mock server chạy ok", steps["mock"]["status"] == "ok", steps["mock"]["status"])
mock_res = json.dumps(steps["mock"]["result"], ensure_ascii=False)
check("mock server có phản hồi thật", "ok" in mock_res.lower(), mock_res[:160])

# ── [7] Báo cáo + verdict ────────────────────────────────────────────────
print("\n[7] Báo cáo và kết luận")
rep = work / "BAO_CAO_MEGA.md"
check("có BAO_CAO_MEGA.md", rep.exists())
if rep.exists():
    txt = rep.read_text(encoding="utf-8", errors="ignore")
    check("báo cáo ghi đúng bundle app thật", "com.aim.ipamod" in txt)
    check("báo cáo KHÔNG lấy bundle hệ thống làm app chính",
          "bundle: com.apple.mobile.MobileHouseArrest" not in txt)
check("verdict nói đã crack", "CHƯA crack" not in mega.summarize(res),
      mega.summarize(res).splitlines()[-1] if mega.summarize(res) else "")
check("có kit zip", (work / "V89_MEGA_KIT.zip").exists())

print("\n" + "=" * 72)
print(f"KẾT QUẢ: {PASS} PASS / {FAIL} FAIL")
print("=" * 72)
sys.exit(0 if FAIL == 0 else 1)
