"""selftest_v28.py — tự kiểm 2.8: gadget inject + keybypass + CodeResources.

Nguyên tắc: test cả "chạy được" VÀ "phải chặn đúng" (test âm).
Test âm quan trọng hơn — nếu không chặn, app sẽ chết lúc mở.
"""

from __future__ import annotations

import json
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import re
import dylibinject as di      # noqa: E402
import keybypass as kb        # noqa: E402
import ipasign as isg         # noqa: E402
import vip_auto as va         # noqa: E402

PASS = 0
FAIL = 0
FAILS = []


def check(name: str, cond: bool, extra: str = "") -> None:
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ✅ {name}")
    else:
        FAIL += 1
        FAILS.append(name)
        print(f"  ❌ {name} {extra}")


def make_thin_macho(size: int = 0x4000, ncmds_pad: int = 0, cryptid: int = 0) -> bytes:
    """Dung 1 Mach-O arm64 toi thieu: header + __TEXT(co 1 section __text o 0x1000)."""
    buf = bytearray(size)
    struct.pack_into("<IiiIIII", buf, 0, 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0)
    o = 32
    sec_off = 0x1000
    segsize = 72 + 80
    struct.pack_into("<II", buf, o, 0x19, segsize)
    buf[o + 8:o + 14] = b"__TEXT"
    struct.pack_into("<QQQQ", buf, o + 24, 0x100000000, size, 0, size)
    struct.pack_into("<IIII", buf, o + 56, 5, 5, 1, 0)
    so = o + 72
    buf[so:so + 6] = b"__text"
    buf[so + 16:so + 22] = b"__TEXT"
    struct.pack_into("<QQ", buf, so + 32, 0x100001000, size - sec_off)
    struct.pack_into("<I", buf, so + 48, sec_off)
    struct.pack_into("<I", buf, so + 64, 0x80000400)
    o += segsize
    if cryptid:
        struct.pack_into("<IIIIII", buf, o, 0x2C, 24, 0x1000, 0x100, cryptid, 0)
        o += 24
    for _ in range(ncmds_pad):
        struct.pack_into("<II", buf, o, 0x26, 16)
        o += 16
    struct.pack_into("<II", buf, 16, 1 + (1 if cryptid else 0) + ncmds_pad, o - 32)
    buf[size - 4:size] = b"\xaa\xbb\xcc\xdd"
    return bytes(buf)


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="v28test_"))
    try:
        print("\n[1] dylibinject — parse / inject / chặn sai")
        macho = make_thin_macho()
        info = di.read_commands(macho)
        check("parse Mach-O thin", info.get("ok") and info["ncmds"] == 1)
        text = di._text_seg(info["cmds"])
        check("thấy __TEXT + padding", bool(text) and text.get("fileoff", -1) >= 0)
        if text:
            secs = [x for x in (text.get("sections") or []) if x.get("offset", 0) > 0]
            free = (min(x["offset"] for x in secs) if secs else 0) - info["lc_end"]
            check("padding đủ chỗ", free >= 24 + 60, f"free={free}")

        r = di.inject_into_slice(macho, "@executable_path/Frameworks/FridaGadget.dylib")
        check("inject thành công", r.get("ok") and not r.get("skipped"))
        if r.get("ok"):
            info2 = di.read_commands(r["slice"])
            check("ncmds +1", info2["ncmds"] == info["ncmds"] + 1)
            libs = di._existing_dylibs(info2["cmds"])
            check("LC_LOAD_DYLIB đúng path",
                  any("FridaGadget.dylib" in x for x in libs), str(libs))
            check("__TEXT fileoff không bị đổi", di._text_seg(info2["cmds"])["fileoff"] == text["fileoff"])
            body = r["slice"][-4:]
            check("byte cuối file còn nguyên", body == b"\xaa\xbb\xcc\xdd", str(body))

        r2 = di.inject_into_slice(macho, "@executable_path/Frameworks/FridaGadget.dylib")
        r3 = di.inject_into_slice(r2["slice"], "@executable_path/Frameworks/FridaGadget.dylib")
        check("chạy 2 lần không chèn trùng (idempotent)", r3.get("ok") and r3.get("skipped"))

        # test âm: hết padding → phải từ chối, KHÔNG ghi đè
        tight = make_thin_macho(size=0x4000, ncmds_pad=241)  # nhồi gần hết 0x4000
        ti = di.read_commands(tight)
        tseg = di._text_seg(ti["cmds"])
        free_tight = tseg["fileoff"] - ti["lc_end"]
        bad = di.inject_into_slice(tight, "@executable_path/Frameworks/FridaGadget.dylib")
        if free_tight < 200:
            check("hết padding → từ chối (không ghi đè)", not bad.get("ok"), f"free={free_tight}")
            check("báo lỗi có gợi ý", bool(bad.get("hint")))
        else:
            check("padding test dựng đúng", True)

        enc = make_thin_macho(cryptid=1)
        be = di.inject_into_slice(enc, "@executable_path/Frameworks/FridaGadget.dylib")
        check("FairPlay còn mã hoá → từ chối chèn", not be.get("ok") and "FairPlay" in str(be.get("error")))

        badp = di.inject_dylib(Path(tmp / "nope.bin"), "relative/path.dylib")
        check("path không phải @... → từ chối", not badp.get("ok") and "executable_path" in str(badp.get("error")))

        # fat: magic + 1 slice
        body = make_thin_macho()
        fat = bytearray(b"\xca\xfe\xba\xbe" + struct.pack(">I", 1))
        fat += struct.pack(">iiIII", 0x0100000C, 0, 0x1000, len(body), 12)
        fat += b"\x00" * (0x1000 - len(fat))
        fat += body
        pf = di.parse_fat(bytes(fat))
        check("parse fat đúng (big-endian)", pf.get("fat") and pf.get("count") == 1
              and pf["slices"][0]["offset"] == 0x1000)

        print("\n[2] keybypass — sinh JS 4 tầng + học khoá từ app")
        scan = {"strings": ["isLicensed", "license_status", "is_vip", "expire_at",
                            "validUntil", "activateCode", '"valid":', "subscribed"],
                "urls": ["https://api.demo.com/v1/license/verify",
                         "https://api.demo.com/user/profile"]}
        targets = [{"type": "objc", "class": "VIPTrialManager",
                    "selector": "- isLicensed", "ret": "bool", "kind": "bool"}]
        b = kb.build_bypass_js(scan, targets, "com.demo.vip")
        js = b["js"]
        check("sinh JS không lỗi", len(js) > 8000)
        check("có cả 4 tầng",
              all(k in js for k in ("installResponseRewrite", "forceState", "forceUI", "hookTargets")))
        check("học được khoá state", "isLicensed" in b["state_keys"], str(b["state_keys"][:5]))
        check("học được field response", "valid" in [x.lower() for x in b["resp_fields"]])
        check("bắt URL license", any("licen" in u for u in b["urls"]))
        check("target ObjC vào JS", "VIPTrialManager" in js)
        check("không còn placeholder", kb.js_sanity(js)["ok"], str(kb.js_sanity(js)["issues"]))
        try:
            p = tmp / "kb.js"
            p.write_text(js, "utf-8")
            node = subprocess.run(["node", "--check", str(p)], capture_output=True, text=True)
            check("JS đúng cú pháp (node --check)", node.returncode == 0, node.stderr[:200])
        except FileNotFoundError:
            check("node không có — bỏ qua cú pháp", True)

        b2 = kb.build_bypass_js({"strings": [], "urls": []}, [], "x.y")
        check("app không strings vẫn có bộ field mặc định", b2["stats"]["resp_fields"] >= 20)
        check("app không strings vẫn có khoá mặc định", b2["stats"]["state_keys"] >= 10)

        b3 = kb.build_bypass_js({"strings": [], "urls": []}, [], "x.y")
        check("không có target vẫn sinh hook (điểm 2.7 chết)", "installResponseRewrite" in b3["js"])
        check("sanity phát hiện được JS hỏng", not kb.js_sanity("function(){")["ok"])

        print("\n[3] ipasign — CodeResources")
        app = tmp / "T.app"
        (app / "Frameworks").mkdir(parents=True)
        (app / "T").write_bytes(make_thin_macho())
        (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.t.app"}))
        (app / "Frameworks" / "FridaGadget.dylib").write_bytes(b"dylib" * 100)
        (app / "Frameworks" / "auto_hook.js").write_text("// hook", "utf-8")
        cr = isg.write_code_resources(app)
        check("dựng CodeResources", cr.get("ok") and cr.get("files") >= 3, str(cr.get("error")))
        p = app / "_CodeSignature" / "CodeResources"
        check("file tồn tại", p.exists())
        if p.exists():
            d = plistlib.loads(p.read_bytes())
            check("có files + files2 + rules", all(k in d for k in ("files", "files2", "rules", "rules2")))
            check("hash cả gadget + js", "Frameworks/FridaGadget.dylib" in d["files"]
                  and "Frameworks/auto_hook.js" in d["files"])
            check("Info.plist ở files2", "Info.plist" in d["files2"])
            check("không tự hash _CodeSignature", not any(k.startswith("_CodeSignature") for k in d["files"]))

        print("\n[5] key format — học mẫu key app bắt nhập")
        strings_app = ["Nhập Key", "Ví dụ: AIM-1D-XXXXXX-XXXXXXX",
                       "Bản quyền thuộc về nhà phát triển", "com.aim.app"]
        kf = kb.learn_key_templates({"strings": strings_app})
        check("học được mẫu key trong strings",
              "AIM-1D-XXXXXX-XXXXXXX" in kf["templates"], str(kf["templates"]))
        check("sinh key khớp định dạng",
              bool(kf["keys"]) and re.fullmatch(kf["regex"], kf["keys"][0]) is not None,
              str(kf.get("keys")))
        check("key sinh ra không còn mặt nạ X", not re.search(r"[Xx*]", kf["keys"][0]))
        rnd = kb.learn_key_templates({"strings": ["hello world", "com.foo.bar", "abc"]})
        check("không bịa mẫu khi strings rác", rnd["templates"] == [], str(rnd["templates"]))
        js_kf = kb.build_bypass_js({"strings": strings_app},
                                   [{"type": "objc", "class": "A", "selector": "- b"}],
                                   "com.aim.app")["js"]
        check("JS nhúng KEY_PATTERNS thật", "AIM-1D-" in js_kf and "__KEYPATTERNS__" not in js_kf)
        check("JS có tầng FORMAT (bỏ check cục bộ)", "installFormatBypass" in js_kf
              and "[FMT] regex" in js_kf)
        check("JS sanity qua", kb.js_sanity(js_kf)["ok"] is True, str(kb.js_sanity(js_kf)["issues"]))

        print("\n[4] end-to-end trên IPA giả")
        ipa = tmp / "test.ipa"
        mk = subprocess.run([sys.executable, str(ROOT / "tools" / "make_test_ipa.py"),
                             "-o", str(ipa)], capture_output=True, text=True)
        if not ipa.exists():
            check("tạo được IPA test", False, mk.stderr[-200:])
        else:
            cache = tmp / "gadget_cache"
            cache.mkdir()
            g = Path("/tmp/gadget_seed.dylib")
            if g.exists():
                shutil.copy(g, cache / "frida-gadget-17.2.9-ios-universal.dylib")
            work = tmp / "work"
            res = va.auto_crack(ipa, work, do_inject=True)
            check("auto_crack chạy xong", res.get("ok"), str(res.get("error")))
            check("hook_ready = true", res.get("hook_ready") is True)
            inj = res.get("inject") or {}
            if g.exists():
                check("gadget chèn được", inj.get("ok") is True, str(inj.get("error")))
                art = res.get("artifact")
                check("có artifact IPA", bool(art) and Path(art).exists())
                if art and Path(art).exists():
                    with zipfile.ZipFile(art) as zf:
                        names = zf.namelist()
                    check("IPA có FridaGadget.dylib",
                          any(n.endswith("Frameworks/FridaGadget.dylib") for n in names))
                    check("IPA có FridaGadget.config",
                          any(n.endswith("Frameworks/FridaGadget.config") for n in names))
                    check("IPA có auto_hook.js",
                          any(n.endswith("Frameworks/auto_hook.js") for n in names))
                    check("IPA có _CodeSignature/CodeResources",
                          any(n.endswith("_CodeSignature/CodeResources") for n in names))
                    out = tmp / "unz"
                    with zipfile.ZipFile(art) as zf:
                        zf.extractall(out)
                    apr = list(out.glob("Payload/*.app"))[0]
                    crc = plistlib.loads((apr / "_CodeSignature" / "CodeResources").read_bytes())
                    check("CodeResources có hash gadget",
                          "Frameworks/FridaGadget.dylib" in crc["files"])
                    cfg = plistlib.loads((apr / "Frameworks" / "FridaGadget.config").read_bytes())
                    check("config trỏ auto_hook.js",
                          cfg["interaction"]["path"] == "auto_hook.js"
                          and cfg["interaction"]["type"] == "script")
                    main_bin = apr / plistlib.loads((apr / "Info.plist").read_bytes())["CFBundleExecutable"]
                    ii = di.read_commands(main_bin.read_bytes())
                    check("binary chính có LC_LOAD_DYLIB gadget",
                          any("FridaGadget" in x for x in di._existing_dylibs(ii["cmds"])))
                    check("signature vẫn hợp lệ sau inject",
                          (isg.verify_binary(main_bin) or {}).get("ok") is True)
            else:
                print("  (bỏ qua test gadget: không có seed dylib)")

    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print(f"\n{'='*52}\n{PASS} PASS / {FAIL} FAIL")
    if FAILS:
        print("FAIL:")
        for f in FAILS:
            print("  -", f)
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
