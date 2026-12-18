#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""selftest_mega4.py — kiểm MEGA v4 bằng số liệu đọc lại từ file, không "chắc là chạy".

Điểm khác bộ test cũ (chỉ đếm PASS theo việc hàm không ném exception):
  * byte trong IPA xuất ra được đọc lại và so với patches.json
  * hàm được vá phải trả về đúng giá trị mới (mô phỏng lệnh arm64)
  * hook JS phải chứa class/selector LẤY TỪ binary, không phải chuỗi bịa
  * app còn FairPlay (cryptid≠0) PHẢI ra ok=False + lý do rõ, không được báo xong
  * IPA không có metadata ObjC → ok=False, không được claim đã crack

Chạy: python3 tools/selftest_mega4.py
"""
from __future__ import annotations

import json
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

PASS = 0
FAIL = 0
FAILS = []


def check(name: str, ok: bool, detail: str = "") -> None:
    global PASS, FAIL
    if ok:
        PASS += 1
        print(f"  PASS  {name}" + (f"  [{detail}]" if detail else ""))
    else:
        FAIL += 1
        FAILS.append(f"{name} — {detail}")
        print(f"  FAIL  {name}  [{detail}]")


def _mov_w0(value: int) -> bytes:
    """mov w0,#imm (imm 0..65535) — dùng để mô phỏng prologue hàm trả bool."""
    return struct.pack("<I", 0x52800000 | ((value & 0xFFFF) << 5))


def _make_encrypted_ipa(dest: Path) -> Path:
    """IPA tối thiểu có LC_ENCRYPTION_INFO_64 cryptid=1 (mô phỏng app App Store)."""
    MH_MAGIC_64 = 0xFEEDFACF
    CPU_ARM64 = 0x0100000C
    LC_SEGMENT_64 = 0x19
    LC_ENCRYPTION_INFO_64 = 0x2C
    LC_MAIN = 0x80000028
    VM_PAGE = 0x4000
    text_off, text_size = 0x4000, 0x4000
    cmds = b""
    # __TEXT
    cmds += struct.pack("<II16sQQQQiiII", LC_SEGMENT_64, 72 + 80, b"__TEXT",
                        0, text_off + text_size, text_off, text_off, 5, 5, 1, 0)
    sec = struct.pack("<16s16sQQIIIIIIII", b"__text", b"__TEXT",
                      0x100000000 + text_off, text_size, text_off, 4, 0, 0,
                      0x80000400, 0, 0, 0)
    cmds += sec
    cmds += struct.pack("<II", LC_ENCRYPTION_INFO_64,
                        12 + 4 + 4 + 4 + 4)  # cmd, cmdsize
    cmds += struct.pack("<IIII", text_off, text_size, 1, 0)
    cmds += struct.pack("<IIQQ", LC_MAIN, 24, text_off, 0)
    hdr_size = 32 + len(cmds)
    header = struct.pack("<IiiIIIII", MH_MAGIC_64, CPU_ARM64, 0, 2, len(cmds), len(cmds), 0, 0)
    blob = bytearray(header + cmds)
    blob += b"\x00" * (text_off - len(blob))
    blob += b"\xc0\x03\x5f\xd6" * (text_size // 4)  # ret
    app = dest / "Payload" / "EncApp.app"
    app.mkdir(parents=True, exist_ok=True)
    (app / "EncApp").write_bytes(bytes(blob))
    (app / "Info.plist").write_bytes(
        b'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>'
        b"<key>CFBundleIdentifier</key><string>com.test.enc</string>"
        b"<key>CFBundleExecutable</key><string>EncApp</string>"
        b"<key>CFBundleShortVersionString</key><string>1.0</string></dict></plist>")
    out = dest / "EncApp.ipa"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in sorted(app.rglob("*")):
            if f.is_file():
                zf.write(f, f.relative_to(dest))
    return out


def main() -> int:
    import mega
    import objcmeta

    tmp = Path(tempfile.mkdtemp(prefix="m4test-"))
    src = ROOT / "fixtures" / "AimIPA.ipa"

    print("\n[1] Pipeline trên app ObjC có gate license (fixture thật)")
    work = tmp / "w1"
    res = mega.run(src, work, zip_kit=True, do_sign=False)
    check("chạy xong 12 bước", res.get("total") == 12, str(res.get("total")))
    check("ok=True (có vá thật)", bool(res.get("ok")), str(res.get("ok")))
    check("cracked=True", bool(res.get("cracked")))
    check("không báo FairPlay", not res.get("encrypted_fairplay"))

    print("\n[2] Byte vá phải có thật trong IPA đóng gói (đọc lại từ zip)")
    patches = json.loads((work / "patches.json").read_text(encoding="utf-8"))
    check("có patches.json", bool(patches), f"{len(patches)} patch")
    with zipfile.ZipFile(res["ipa"]) as zf:
        names = [n for n in zf.namelist() if n.endswith("/AimIPA")]
        ship = zf.read(names[0]) if names else b""
    check("tìm thấy binary trong IPA mới", bool(ship), f"{len(ship)} byte")
    good = 0
    for p in patches:
        want = bytes.fromhex(p["after"])
        got = ship[p["off"]:p["off"] + len(want)]
        if got == want:
            good += 1
    check("mọi patch có mặt trong binary đóng gói", good == len(patches),
          f"{good}/{len(patches)}")

    print("\n[3] Hàm vá xong phải TRẢ VỀ giá trị mới (mô phỏng prologue)")
    moved = [p for p in patches
             if len(p["after"]) >= 8
             and p["after"].lower().startswith("20008052")]
    check("có hàm vá thành mov w0,#1", bool(moved), f"{len(moved)}")
    if moved:
        p = moved[0]
        word = struct.unpack("<I", bytes.fromhex(p["after"][:8]))[0]
        val = (word >> 5) & 0xFFFF
        check("lệnh sau vá trả về 1", val == 1, f"w0={val}")
        check("kèm ret để không chạy tiếp thân hàm", p["after"].lower().endswith("c0035fd6"),
              p["after"][-8:])
        check("byte trước/sau khác nhau", p["before"] != p["after"],
              f"{p['before']} → {p['after']}")

    print("\n[4] Hook JS có selector THẬT lấy từ binary")
    hook = (work / "hooks" / "10_license_bypass.js")
    check("có file hook license", hook.exists(), str(hook.name))
    js = hook.read_text(encoding="utf-8") if hook.exists() else ""
    check("hook nêu class thật AIMLicenseManager", "AIMLicenseManager" in js)
    check("hook nêu selector thật isActivated", "isActivated" in js)
    check("hook KHÔNG rỗng danh sách targets", '"targets": [' in js and len(js) > 800,
          f"{len(js)} byte")
    if shutil.which("node"):
        r = subprocess.run(["node", "--check", str(hook)], capture_output=True, timeout=60)
        check("hook JS đúng cú pháp", r.returncode == 0,
              (r.stderr or b"").decode("utf-8", "ignore")[:80])
    else:
        print("  SKIP  node không có → bỏ qua kiểm cú pháp JS")

    print("\n[5] App còn FairPlay (cryptid≠0) → PHẢI báo không crack được")
    enc = _make_encrypted_ipa(tmp)
    w2 = tmp / "w2"
    r2 = mega.run(enc, w2, zip_kit=False, do_sign=False)
    check("nhận diện FairPlay", bool(r2.get("encrypted_fairplay")))
    check("ok=False (không được claim xong)", r2.get("ok") is False)
    patch_step = [s for s in r2["steps"] if s["key"] == "patch"]
    check("bước vá bị bỏ qua", patch_step and patch_step[0]["status"] == "skip",
          patch_step[0].get("note", "")[:60] if patch_step else "thiếu bước")
    check("lý do nêu cryptid", "cryptid" in json.dumps(patch_step, ensure_ascii=False))
    check("tóm tắt có cảnh báo FairPlay", "FairPlay" in mega.summarize(r2))

    print("\n[6] Binary không có metadata ObjC → không được bịa là đã crack")
    plain = tmp / "Plain"
    (plain / "Payload" / "P.app").mkdir(parents=True)
    (plain / "Payload" / "P.app" / "P").write_bytes(
        b"\xcf\xfa\xed\xfe" + b"\x00" * (0x4000 - 4) + b"\xc0\x03\x5f\xd6" * 64)
    (plain / "Payload" / "P.app" / "Info.plist").write_bytes(
        b'<?xml version="1.0"?><plist version="1.0"><dict>'
        b"<key>CFBundleExecutable</key><string>P</string></dict></plist>")
    pipa = tmp / "Plain.ipa"
    with zipfile.ZipFile(pipa, "w") as zf:
        for f in sorted((plain / "Payload").rglob("*")):
            if f.is_file():
                zf.write(f, f.relative_to(plain))
    r3 = mega.run(pipa, tmp / "w3", zip_kit=False, do_sign=False)
    check("ok=False khi không có gate để vá", r3.get("ok") is False)
    check("cracked=False", not r3.get("cracked"))
    check("tóm tắt nói chưa crack", "CHƯA crack" in mega.summarize(r3)
          or "KHÔNG" in mega.summarize(r3))

    print("\n[7] Chạy CLI như người dùng")
    r = subprocess.run([sys.executable, str(ROOT / "mega.py"), str(src),
                        "--work", str(tmp / "cli"), "--no-sign"],
                       capture_output=True, timeout=300, cwd=str(ROOT))
    check("CLI exit 0", r.returncode == 0,
          (r.stderr or b"").decode("utf-8", "ignore")[-120:])
    check("CLI in báo cáo", b"BAO_CAO" in r.stdout or b"MEGA" in r.stdout.upper())

    print("\n" + "=" * 72)
    print(f"KẾT QUẢ: {PASS} PASS / {FAIL} FAIL")
    if FAILS:
        for f in FAILS:
            print("  - " + f)
    print("=" * 72)
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
