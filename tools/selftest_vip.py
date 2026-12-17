#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""selftest_vip.py — test THẬT cho rekit_vip (không mock kết quả).

    python3 tools/selftest_vip.py

Tạo 1 IPA giả có Mach-O arm64 hợp lệ (header + __TEXT/__text chứa mẫu
`mov w0,#0; ret` + chuỗi license/udid/endpoint), rồi kiểm:
    phân loại key · patch bool · auto-heal offset · rollback · decrypt AES/RSA/XOR ·
    JWT · capture · hook JS syntax · mock server chạy thật · resign (strip + entitlements)
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import plistlib
import shutil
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

import rekit_vip as rv  # noqa: E402

PASS = FAIL = SKIP = 0


def check(name: str, cond: Any, detail: str = "") -> None:  # noqa: F821
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  PASS  {name}" + (f"  [{detail}]" if detail else ""))
    else:
        FAIL += 1
        print(f"  FAIL  {name}" + (f"  [{detail}]" if detail else ""))


def skip(name: str, why: str) -> None:
    global SKIP
    SKIP += 1
    print(f"  SKIP  {name}  ({why})")


# ───────────────────────────────────────────────────────────── Mach-O builder
def build_macho() -> bytes:
    text_off = 0x400
    text = bytearray()
    # 3 hàm "return false" + 1 hàm thật
    text += bytes.fromhex("fd7bbfa9fd030091fd7b41a9c0035fd6")   # prologue/epilogue
    text += bytes.fromhex("00008052c0035fd6")                   # mov w0,#0; ret  ← vá
    text += bytes.fromhex("00008052c0035fd6")                   # mov w0,#0; ret  ← vá
    text += b"\x1f\x20\x03\xd5" * 4                             # nop
    text += bytes.fromhex("000080d2c0035fd6")                   # mov x0,#0; ret  ← vá
    text += b"\x1f\x20\x03\xd5" * 8
    # chuỗi license/udid/endpoint để bộ phân loại có tín hiệu
    strings = (b"https://api.licensesrv.example.com/v1/license/verify\x00"
               b"https://api.licensesrv.example.com/v1/device/activate\x00"
               b"identifierForVendor\x00udid\x00device_id\x00"
               b"licenseKey\x00activationCode\x00isVip\x00isPremium\x00"
               b"SecKeyVerifySignature\x00CC_SHA256\x00CCHmac\x00kSecClass\x00"
               b"9f2b8c1e4d7a6f3b5e0c8d1a2b4c6e8f\x00"
               b"-----BEGIN PUBLIC KEY-----\x00")
    text += strings
    text_size = len(text)

    def pad(b: bytes, n: int) -> bytes:
        return b + b"\x00" * (n - len(b))

    sect = pad(b"__text", 16) + pad(b"__TEXT", 16) + struct.pack(
        "<QQIIIIIIII", 0x100000400, text_size, text_off, 4, 0, 0, 0x80000400, 0, 0, 0)

    def segment(name: bytes, vmaddr: int, vmsize: int, fileoff: int, filesize: int,
                nsects: int, sects: bytes = b"") -> bytes:
        return (struct.pack("<II", 0x19, 72 + len(sects)) + pad(name, 16) +
                struct.pack("<QQQQIIII", vmaddr, vmsize, fileoff, filesize, 5, 5, nsects, 0) +
                sects)

    seg_text = segment(b"__TEXT", 0x100000000, 0x4000, 0, text_off + text_size, 1, sect)
    seg_data = segment(b"__DATA", 0x100004000, 0x4000, 0x4000, 0x0, 0)
    crypt = struct.pack("<IIIIII", 0x2C, 24, 0, 0, 0, 0)  # LC_ENCRYPTION_INFO_64, cryptid=0

    cmds = seg_text + seg_data + crypt
    hdr = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0x0, 2, 3, len(cmds), 0, 0)
    body = pad(hdr + cmds, text_off) + bytes(text)
    return body


def build_ipa(dest: Path) -> Path:
    app = dest / "Payload" / "TestApp.app"
    app.mkdir(parents=True)
    (app / "TestApp").write_bytes(build_macho())
    (app / "Info.plist").write_bytes(plistlib.dumps({
        "CFBundleIdentifier": "com.example.vipapp",
        "CFBundleExecutable": "TestApp",
        "CFBundleShortVersionString": "1.2.3",
    }))
    # file rác để IPA giống thật
    (app / "Assets.car").write_bytes(b"\x00" * 64)
    ipa = dest / "TestApp.ipa"
    with zipfile.ZipFile(ipa, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in app.parent.parent.rglob("*"):
            if f.is_file():
                zf.write(f, f.relative_to(app.parent.parent).as_posix())
    return ipa


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="v89_vip_test_"))
    try:
        print("\n=== [1] PHÂN LOẠI KEY ===")
        ipa = build_ipa(tmp / "in")
        cls = rv.classify_ipa(ipa, tmp / "work")
        check("classify ok", cls.get("ok"), str(cls.get("error") or ""))
        check("phát hiện loại key", cls.get("kind") in ("udid", "license", "jwt", "hmac"),
              f"kind={cls.get('kind')} conf={cls.get('confidence')}")
        check("thấy endpoint license", any("license" in u for u in cls.get("endpoints", [])),
              f"{len(cls.get('endpoints', []))} endpoint")
        check("bóc được key ứng viên", (cls.get("keys", {}).get("count") or 0) > 0,
              str(cls.get("keys", {}).get("count")))
        check("FairPlay = tắt", cls.get("encrypted") is False)
        check("plan có ≥5 bước", len(cls.get("plan") or []) >= 5, str(len(cls.get("plan") or [])))

        print("\n=== [2] PATCH BOOL + AUTO-HEAL + ROLLBACK ===")
        w = tmp / "patch"
        res_unpack = rv._unpack(ipa, w / "un")
        check("unpack ipa", res_unpack.get("ok"))
        binary = res_unpack["binary"]
        before = binary.read_bytes()
        pb = rv.patch_bool_vip(binary, w)
        check("patch_bool_vip ok", pb.get("ok"), str(pb.get("error") or "")[:120])
        check("vá đúng 3 chỗ return-false", pb.get("count") == 3, str(pb.get("count")))
        after = binary.read_bytes()
        check("byte thật đã đổi", before != after)
        check("có backup", Path(pb.get("backup", "")).exists())
        check("vẫn parse Mach-O sau patch", rv._rk.parse_macho(after) is not None)

        # auto-heal: dùng expect của mẫu nhưng offset lệch 16 byte
        target = before.find(bytes.fromhex("00008052c0035fd6"))
        heal_bin = w / "heal.bin"
        heal_bin.write_bytes(before)
        heal = rv.patch_vip(heal_bin, [{
            "offset": target + 16, "expect": "00008052c0035fd6",
            "bytes": "20008052c0035fd6", "label": "heal-test"}], w)
        check("auto-heal offset lệch", heal.get("ok") and heal.get("healed"),
              f"healed={heal.get('healed')}")
        check("auto-heal đánh dấu ambiguous khi mẫu trùng",
              bool(heal.get("healed")) and heal["healed"][0].get("ambiguous") is True,
              str(heal.get("healed")))
        # offset đưa vào = target+16 → chỗ gần nhất đúng là occurrence thứ 2 (target+8)
        occ = [i for i in range(len(before)) if before[i:i + 8] == bytes.fromhex("00008052c0035fd6")]
        nearest = min(occ, key=lambda h: abs(h - (target + 16)))
        check("heal chọn đúng chỗ gần nhất",
              bool(heal.get("healed")) and heal["healed"][0]["new_offset"] == nearest,
              f"{heal.get('healed')} occ={[hex(o) for o in occ]}")

        # từ chối offset ngoài __text → rollback nguyên trạng
        bad_bin = w / "bad.bin"
        bad_bin.write_bytes(before)
        bad = rv.patch_vip(bad_bin, [{"offset": 4, "bytes": "ffff", "label": "outside"}], w)
        check("từ chối offset ngoài __text", not bad.get("ok"),
              str(bad.get("error") or "")[:60])
        check("file không bị ghi khi từ chối", bad_bin.read_bytes() == before)

        print("\n=== [3] GIẢI MÃ ===")
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        key = hashlib.sha256(b"v89-test-key").digest()
        plain = json.dumps({"status": "success", "vip": True, "plan": "lifetime"}).encode()
        iv = b"0123456789abcdef"
        padn = 16 - len(plain) % 16
        padded = plain + bytes([padn]) * padn
        enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
        cbc = enc.update(padded) + enc.finalize()
        d1 = rv.decrypt_blob(cbc, [key], [iv])
        check("AES-CBC decrypt", d1.get("ok") and b"lifetime" in (d1.get("plain") or b""),
              str(d1.get("how")))
        nonce = b"0123456789ab"
        gcm = AESGCM(key).encrypt(nonce, plain, None)
        d2 = rv.decrypt_blob(nonce + gcm, [key])
        check("AES-GCM decrypt", d2.get("ok"), str(d2.get("how")))
        b64 = base64.b64encode(plain)
        d3 = rv.decrypt_blob(b64)
        check("base64 lồng JSON", d3.get("ok") and d3.get("json", {}).get("vip") is True)
        xor = bytes(c ^ 0x5A for c in plain)
        d4 = rv.decrypt_blob(xor)
        check("XOR 1 byte", d4.get("ok"), str(d4.get("how")))
        d5 = rv.decrypt_blob(os.urandom(64), [key], [iv])
        check("blob rác → báo không giải được (không bịa)", not d5.get("ok"))

        tok = rv.decode_jwt(
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiIxMjMiLCJ2aXAiOnRydWUsInBsYW4iOiJsaWZldGltZSIsImV4cCI6NDA3MDkwODgwMH0."
            "x")
        check("JWT decode (không verify)", tok.get("ok") and tok["payload"].get("vip") is True,
              str(tok.get("alg")))

        print("\n=== [4] CAPTURE + DECRYPT TỰ ĐỘNG ===")
        cap = tmp / "capture.jsonl"
        with cap.open("w", encoding="utf-8") as fh:
            fh.write(json.dumps({"tag": "req", "url": "https://api.licensesrv.example.com/v1/license/verify",
                                 "method": "POST", "body": base64.b64encode(b'{"udid":"X"}').decode()}) + "\n")
            fh.write(json.dumps({"tag": "resp", "url": "https://api.licensesrv.example.com/v1/license/verify",
                                 "status": 200, "body": base64.b64encode(cbc).decode()}) + "\n")
            fh.write(json.dumps({"tag": "crypto", "fn": "CCCrypt", "key": key.hex(),
                                 "iv": iv.hex(), "alg": "AES128"}) + "\n")
        an = rv.analyse_capture(cap, [], [])
        check("đọc capture", an.get("ok") and an.get("events") == 3, str(an.get("events")))
        check("dùng key runtime giải được body",
              an.get("decrypted", 0) >= 1, json.dumps({k: an.get(k) for k in
                                                       ("decrypted", "recovered_with_runtime_keys")}))

        print("\n=== [5] HOOK FRIDA (cú pháp + nội dung) ===")
        hooks = {
            "full": rv.gen_full_hook("com.example.vipapp", "ABCD1234-1111-2222-3333-444455556666",
                                     "http://127.0.0.1:8080"),
            "net": rv.gen_net_hook("com.example.vipapp"),
            "crypto": rv.gen_crypto_hook("com.example.vipapp"),
            "sig": rv.gen_sig_hook("com.example.vipapp"),
            "license": rv.gen_license_hook("com.example.vipapp"),
            "udid": rv.gen_udid_hook("abcd1234-1111-2222-3333-444455556666"),
            "dump": rv.gen_dump_hook("com.example.vipapp"),
            "redirect": rv.gen_redirect_hook("http://127.0.0.1:8080"),
        }
        for name, code in hooks.items():
            s = rv.js_sanity(code)
            check(f"JS {name} cân ngoặc", s.get("ok"), str(s.get("error") or "")[:80])
        full = hooks["full"]
        for needle in ("SecKeyVerifySignature", "SecKeyRawVerify", "CC_SHA256", "CCCrypt",
                       "CCHmac", "identifierForVendor", "SecTrustEvaluate", "objc_exception_throw"):
            check(f"full_hook có {needle}", needle in full)
        check("full_hook có CFG.udid", '"udid"' in full)
        node = shutil.which("node")
        if node:
            ok_node = True
            for name, code in hooks.items():
                f = tmp / f"{name}.js"
                f.write_text(code, "utf-8")
                r = subprocess.run([node, "--check", str(f)], capture_output=True, text=True)
                if r.returncode != 0:
                    ok_node = False
                    print("    node stderr:", r.stderr.strip()[:300])
            check("node --check toàn bộ hook", ok_node)
        else:
            skip("node --check", "không có node")

        print("\n=== [6] MOCK SERVER (chạy thật) ===")
        srv_dir = tmp / "srv"
        srv_dir.mkdir()
        srv = srv_dir / "mock_server.py"
        srv.write_text(rv.gen_mock_server(18081, ["/v1/license/verify"], udid="ABCD1234-1111-2222-3333-444455556666",
                                          bundle_id="com.example.vipapp", kind="license"), "utf-8")
        r = subprocess.run([sys.executable, "-m", "py_compile", str(srv)], capture_output=True, text=True)
        check("mock_server.py compile", r.returncode == 0, r.stderr.strip()[:200])
        proc = subprocess.Popen([sys.executable, str(srv), "--port", "18081"],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            ok = False
            for _ in range(30):
                time.sleep(0.3)
                try:
                    with urllib.request.urlopen("http://127.0.0.1:18081/__v89/health", timeout=1) as resp:
                        ok = json.loads(resp.read()).get("ok") is True
                    break
                except Exception:
                    continue
            check("server trả health", ok)
            with urllib.request.urlopen("http://127.0.0.1:18081/v1/license/verify?udid=x", timeout=2) as resp:
                body = json.loads(resp.read())
            check("route license trả valid=True", body.get("valid") is True and body.get("plan") == "lifetime")
            check("payload có nhiều biến thể field",
                  all(k in body for k in ("is_vip", "isVip", "is_premium", "entitlements")))
            req = urllib.request.Request("http://127.0.0.1:18081/v1/device/activate",
                                         data=b'{"udid":"x","license":"y"}',
                                         headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req, timeout=2) as resp:
                body2 = json.loads(resp.read())
            check("POST activate trả success", body2.get("success") is True)
            check("log request ra file", (srv_dir / "mock_requests.jsonl").exists())
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()

        print("\n=== [7] KÝ LẠI (strip + entitlements) ===")
        rs = rv.resign_ipa(ipa, tmp / "sign", entitlements_extra={"get-task-allow": True})
        check("strip chữ ký + đóng gói lại", Path(rs.get("artifact", "")).exists(),
              str(rs.get("artifact") or rs.get("error"))[:100])
        ent = Path(rs.get("entitlements", ""))
        check("entitlements hợp lệ", ent.exists() and
              plistlib.loads(ent.read_bytes()).get("get-task-allow") is True)
        has_tool = bool(shutil.which("ldid") or shutil.which("codesign"))
        if not has_tool:
            check("thiếu ldid/codesign → báo đúng, không claim đã ký",
                  rs.get("signed") is False and rs.get("hint"))
        else:
            check("ký thành công", rs.get("signed") is True)

        print("\n=== [8] PIPELINE TỔNG (end-to-end) ===")
        pipe = rv.vip_pipeline(ipa, tmp / "pipe", udid="abcd1234-1111-2222-3333-444455556666",
                               do_patch=True, do_sign=False, zip_kit=True)
        check("pipeline ok", pipe.get("ok"), str(pipe.get("error") or "")[:120])
        check("có report", "BÁO CÁO" in (pipe.get("report") or ""))
        kitdir = Path(pipe.get("kit", ""))
        check("kit đủ hooks+tools", (kitdir / "hooks" / "full_hook.js").exists()
              and (kitdir / "tools" / "mock_server.py").exists()
              and (kitdir / "tools" / "resign.sh").exists())
        check("zip kit tồn tại", Path(pipe.get("zip", "")).exists(),
              f"{os.path.getsize(pipe['zip'])}B" if pipe.get("zip") else "")
        check("patched ipa tồn tại", Path(pipe.get("patched_ipa", "")).exists())
        check("config.json đọc được",
              json.loads((kitdir / "config.json").read_text("utf-8")).get("bundle_id") == "com.example.vipapp")

        print("\n=== [9] CHỐNG CRASH ===")
        check("UDID rác → chuẩn hoá", rv.normalize_udid("abc") ==
              "11111111-2222-3333-4444-555555555555")
        check("UDID 40 hex → giữ", rv.normalize_udid("a" * 40) == "A" * 40)
        check("UDID có gạch → chuẩn UUID",
              rv.normalize_udid("abcd1234111122223333444455556666") ==
              "ABCD1234-1111-2222-3333-444455556666")
        bad_ipa = tmp / "bad.ipa"
        bad_ipa.write_bytes(b"not a zip")
        check("IPA hỏng → báo lỗi gọn", not rv.classify_ipa(bad_ipa, tmp / "w2").get("ok"))
        enc_bin = tmp / "enc.bin"
        enc_data = bytearray(build_macho())
        # bật crypt_id trong LC_ENCRYPTION_INFO_64
        idx = enc_data.find(struct.pack("<IIIIII", 0x2C, 24, 0, 0, 0, 0))
        if idx > 0:
            enc_data[idx + 16:idx + 20] = struct.pack("<I", 1)
        enc_bin.write_bytes(bytes(enc_data))
        enc_res = rv.patch_vip(enc_bin, [{"offset": 0x400 + 16, "bytes": "20008052"}], tmp / "w3")
        check("FairPlay bật → từ chối patch", not enc_res.get("ok") and "FairPlay" in str(enc_res.get("error")))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\n=== {PASS} PASS / {FAIL} FAIL / {SKIP} SKIP ===")
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
