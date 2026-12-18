#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""V89 · 4.2 — SELFTEST chọn .app chính trong IPA.

Ca thật đã xảy ra: IPA của Aim có thêm bundle hệ thống
`Payload/com.apple.mobile.MobileHouseArrest.app`; app chính khai báo
CFBundleExecutable = "$(EXECUTABLE_NAME)" (biến Xcode chưa thay) nên bản 4.1
chấm app chính 90 điểm, thua bundle hệ thống 110 → chọn sai .app, cả pipeline
chạy trên binary hệ thống → báo "12/12 OK" mà app vẫn khoá.

Bộ này kiểm bằng bằng chứng: mỗi ca dựng .app thật (Mach-O magic) rồi đòi
đúng đường dẫn app chính.
"""
from __future__ import annotations

import plistlib
import shutil
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))

import universal as U  # noqa: E402

MACHO = b"\xcf\xfa\xed\xfe" + b"\x00" * 4096

PASS = 0
FAIL = 0


def check(name: str, cond: bool, extra: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  PASS  {name}" + (f"  [{extra}]" if extra else ""))
    else:
        FAIL += 1
        print(f"  FAIL  {name}" + (f"  [{extra}]" if extra else ""))


def mk_app(parent: Path, name: str, bundle: str, exe: str,
           binary_name: str | None = None, size: int = 4096,
           pkgtype: str = "APPL") -> Path:
    app = parent / name
    app.mkdir(parents=True, exist_ok=True)
    (app / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundleIdentifier": bundle,
        "CFBundleExecutable": exe,
        "CFBundlePackageType": pkgtype,
    }))
    if binary_name:
        (app / binary_name).write_bytes(b"\xcf\xfa\xed\xfe" + b"\x00" * size)
    return app


def fresh(tag: str) -> Path:
    root = Path("/tmp") / f"fx_appsel_{tag}"
    shutil.rmtree(root, ignore_errors=True)
    (root / "Payload").mkdir(parents=True)
    return root


def build_ipa(root: Path, out: Path) -> Path:
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in root.rglob("*"):
            if f.is_file():
                zf.write(f, f.relative_to(root))
    return out


print("=" * 72)
print("V89 · 4.2 — SELFTEST CHỌN .app CHÍNH")
print("=" * 72)

# ── [1] Ca thật: app chính có biến Xcode chưa thay + bundle hệ thống ────────
print("\n[1] App chính CFBundleExecutable=$(EXECUTABLE_NAME) + bundle hệ thống com.apple.*")
root = fresh("real")
main = mk_app(root / "Payload", "Aim.app", "com.aim.ipamod",
              "$(EXECUTABLE_NAME)", binary_name="Aim")
sysapp = mk_app(root / "Payload", "com.apple.mobile.MobileHouseArrest.app",
                "com.apple.mobile.MobileHouseArrest", "MobileHouseArrest",
                binary_name="MobileHouseArrest", size=8192)
got = U.pick_app(root)
check("chọn đúng Aim.app (không phải bundle hệ thống)", got == main, str(got))
check("nhận ra CFBundleExecutable chưa thay biến", U._unexpanded("$(EXECUTABLE_NAME)"))
check("vẫn tìm được binary thật của app chính",
      U._exe_binary(main, "$(EXECUTABLE_NAME)") == main / "Aim")
diag = U.pick_app_diag(root)
check("report ghi đúng app chính", diag["app"] == main)
ms = {c["app"]: c for c in diag["candidates"]}
check("điểm app chính > điểm bundle hệ thống",
      ms["Aim.app"]["score"] > ms["com.apple.mobile.MobileHouseArrest.app"]["score"],
      f'{ms["Aim.app"]["score"]} vs {ms["com.apple.mobile.MobileHouseArrest.app"]["score"]}')

# ── [2] App chính hợp lệ + Watch app + appex ────────────────────────────────
print("\n[2] App chính hợp lệ + Watch + extension (không được chọn nhầm)")
root = fresh("watch")
main = mk_app(root / "Payload", "Shop.app", "com.shop.app", "Shop", binary_name="Shop")
mk_app(root / "Payload", "ShopWatch.app", "com.shop.app.watchkitapp", "ShopWatch",
       binary_name="ShopWatch", pkgtype="APPL")
mk_app(root / "Payload", "Share.appex", "com.shop.app.share", "Share",
       binary_name="Share", pkgtype="XPC!")
got = U.pick_app(root)
check("chọn Shop.app", got == main, str(got))

# ── [3] Chỉ có 1 app ───────────────────────────────────────────────────────
print("\n[3] Chỉ một .app duy nhất")
root = fresh("single")
main = mk_app(root / "Payload", "Solo.app", "com.solo.app", "Solo", binary_name="Solo")
check("trả đúng .app duy nhất", U.pick_app(root) == main)

# ── [4] App chính chỉ có helper lồng bên trong ─────────────────────────────
print("\n[4] Helper .appex lồng trong .app (không được lấy helper làm app chính)")
root = fresh("nested")
main = mk_app(root / "Payload", "Host.app", "com.host.app", "Host", binary_name="Host")
mk_app(main, "PlugIns/Widget.appex", "com.host.app.widget", "Widget",
       binary_name="Widget", pkgtype="XPC!")
got = U.pick_app(root)
check("chọn Host.app, không chọn Widget.appex", got == main, str(got))

# ── [5] Tên file binary lệch CFBundleExecutable nhưng là Mach-O thật ───────
print("\n[5] CFBundleExecutable lệch tên file, binary thật tên khác")
root = fresh("mismatch")
main = mk_app(root / "Payload", "Odd.app", "com.odd.app", "WrongName",
              binary_name="RealBinary")
mk_app(root / "Payload", "com.apple.mobile.Helper.app", "com.apple.mobile.Helper",
       "Helper", binary_name="Helper", size=16384)
got = U.pick_app(root)
check("vẫn chọn Odd.app (binary Mach-O thật)", got == main, str(got))

# ── [6] Chỉ có bundle hệ thống → vẫn trả về (không None) ───────────────────
print("\n[6] Chỉ còn bundle hệ thống — vẫn trả về thay vì None")
root = fresh("onlysys")
sysapp = mk_app(root / "Payload", "com.apple.mobile.Restore.app",
                "com.apple.mobile.Restore", "Restore", binary_name="Restore")
check("trả bundle hệ thống khi không còn lựa chọn nào khác", U.pick_app(root) == sysapp)

# ── [7] Đường .ipa thật (unpack_ipa phải chọn đúng) ───────────────────────
print("\n[7] unpack_ipa() trên file .ipa")
root = fresh("ipa")
main = mk_app(root / "Payload", "Aim.app", "com.aim.ipamod",
              "$(EXECUTABLE_NAME)", binary_name="Aim")
mk_app(root / "Payload", "com.apple.mobile.MobileHouseArrest.app",
       "com.apple.mobile.MobileHouseArrest", "MobileHouseArrest",
       binary_name="MobileHouseArrest", size=8192)
ipa = build_ipa(root, Path("/tmp/AimSelect42.ipa"))
dest = Path("/tmp/fx_appsel_unpack")
shutil.rmtree(dest, ignore_errors=True)
got = U.unpack_ipa(ipa, dest)
check("unpack_ipa chọn đúng Aim.app", got is not None and got.name == "Aim.app", str(got))
check("binary chính là Aim", U.main_binary(got) is not None and
      U.main_binary(got).name == "Aim", str(U.main_binary(got) if got else None))

# ── [8] Không có .app nào ──────────────────────────────────────────────────
print("\n[8] Thư mục rỗng")
root = fresh("empty")
check("trả None khi không có .app", U.pick_app(root) is None)

# ── [9] Tên .app khớp tên file IPA (hint) ─────────────────────────────────
print("\n[9] Hint tên IPA khớp app chính")
root = fresh("hint")
a = mk_app(root / "Payload", "Aim.app", "com.aim.ipamod", "Aim", binary_name="Aim", size=100)
b = mk_app(root / "Payload", "Other.app", "com.other.app", "Other", binary_name="Other", size=100)
check("hint 'Aim' chọn Aim.app", U.pick_app(root, "Aim") == a)
check("hint 'Other' chọn Other.app", U.pick_app(root, "Other") == b)

print("\n" + "=" * 72)
print(f"KẾT QUẢ: {PASS} PASS / {FAIL} FAIL")
print("=" * 72)
sys.exit(0 if FAIL == 0 else 1)
