#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Sinh .app/.ipa giả (ObjC / Unity / Flutter) để test U1 end-to-end."""
from __future__ import annotations
import json, plistlib, sys, zipfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from make_chained_fixture import build as build_macho


def make_app(root: Path, kind: str = "objc") -> Path:
    app = root / "Payload" / "TestApp.app"
    app.mkdir(parents=True, exist_ok=True)
    (app / "TestApp").write_bytes(build_macho(-1, objc=(kind == "objc")))
    info = {
        "CFBundleIdentifier": f"com.u1test.{kind}",
        "CFBundleExecutable": "TestApp",
        "CFBundleShortVersionString": "3.2.1",
        "CFBundleVersion": "321",
        "CFBundleName": "U1Test",
    }
    (app / "Info.plist").write_bytes(plistlib.dumps(info))
    (app / "Library" / "Preferences").mkdir(parents=True, exist_ok=True)
    (app / "Library" / "Preferences" / f"com.u1test.{kind}.plist").write_bytes(
        plistlib.dumps({"isVip": False, "license_state": "trial", "expires_at": "2020-01-01"}))
    (app / "Documents").mkdir(exist_ok=True)
    (app / "Documents" / "license.json").write_text(
        json.dumps({"vip": False, "plan": "free", "expires": "2020-01-01"}), encoding="utf-8")
    if kind == "unity":
        meta = app / "Data" / "Managed" / "Metadata"
        meta.mkdir(parents=True, exist_ok=True)
        (meta / "global-metadata.dat").write_bytes(b"IL2CPP" + b"\x00" * 4096 +
                                                   b"LicenseManager\x00isPremium\x00")
        fw = app / "Frameworks" / "UnityFramework.framework"
        fw.mkdir(parents=True, exist_ok=True)
        (fw / "UnityFramework").write_bytes(b"\xcf\xfa\xed\xfe" + b"\x00" * 512)
    if kind == "flutter":
        fw = app / "Frameworks" / "App.framework"
        fw.mkdir(parents=True, exist_ok=True)
        (fw / "App").write_bytes(b"\xc0\xde\x00\x00" + b"libapp.so" + b"license_check" * 20)
        fe = app / "Frameworks" / "Flutter.framework"
        fe.mkdir(parents=True, exist_ok=True)
        (fe / "Flutter").write_bytes(b"\xcf\xfa\xed\xfe" + b"flutter::" * 30)
    if kind == "rn":
        (app / "main.jsbundle").write_bytes(b"\xc6\x1f\xbc\x03" + b"license" * 50)
    return root / "Payload"


def make_ipa(out: Path, kind: str = "objc") -> Path:
    work = out.parent / f"_fx_{kind}"
    if work.exists():
        import shutil; shutil.rmtree(work)
    make_app(work, kind)
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in (work / "Payload").rglob("*"):
            if f.is_file():
                zf.write(f, f.relative_to(work))
    return out


if __name__ == "__main__":
    kind = sys.argv[1] if len(sys.argv) > 1 else "objc"
    out = Path(sys.argv[2] if len(sys.argv) > 2 else f"/tmp/TestApp-{kind}.ipa")
    print("OK", make_ipa(out, kind), out.stat().st_size)
