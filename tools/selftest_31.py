#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""selftest_31.py — kiểm bản 3.1 (chatmap + MEGA) không cần Telegram token.

Chạy:  python3 tools/selftest_31.py
Đếm PASS/FAIL, exit code != 0 nếu có FAIL.
"""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ.setdefault("TELEGRAM_TOKEN", "123456:selftest")

PASS: list[str] = []
FAIL: list[str] = []


def check(name: str, cond: bool, detail: str = "") -> None:
    if cond:
        PASS.append(name)
        print(f"  PASS  {name}" + (f"  [{detail}]" if detail else ""))
    else:
        FAIL.append(name)
        print(f"  FAIL  {name}" + (f"  [{detail}]" if detail else ""))


def main() -> int:
    print("═" * 72)
    print("V89 3.1 SELFTEST — chatmap + MEGA CRACK ALL")
    print("═" * 72)

    # ── import ────────────────────────────────────────────────────────────
    import chatmap
    import mega
    import smartrouter as SR
    import bot

    print("\n[1] module & bảng lệnh")
    check("chatmap import", bool(chatmap.VERSION))
    check("smartrouter >= 3.1", tuple(int(x) for x in SR.VERSION.split(".")[:2]) >= (3, 1),
          SR.VERSION)
    check("mega >= 4.0", tuple(int(x) for x in mega.VERSION.split(".")[:2]) >= (4, 0),
          mega.VERSION)

    ids = [i.id for i in SR.INTENTS]
    cov = chatmap.coverage(ids)
    check("chatmap phủ 100%", cov["ok"], f"{cov['covered']}/{cov['total']}")
    check("intent không trùng id", len(ids) == len(set(ids)), str(len(ids)))
    check("có intent mega", "mega" in SR.BY_ID)

    print("\n[2] mọi intent đều có đường chạy")
    special = {"secrets", "unpack", "strings"}
    handlers = bot._cmd_handlers()
    unrouted = []
    for it in SR.INTENTS:
        if it.id in bot.SMART_DIRECT or it.id in bot.SMART_OPS or it.id in special:
            continue
        if it.kind in ("menu", "code", "project", "doc"):
            continue
        if it.id in handlers:
            continue
        unrouted.append(it.id)
    check("không intent mồ côi", not unrouted, ", ".join(unrouted) or "0")
    check("/mega đã đăng ký", "mega" in handlers, getattr(handlers.get("mega"), "__name__", "?"))

    print("\n[3] router hiểu câu tự nhiên")
    cases = [
        ("crack file ipa này đi", True, "autocrack"),
        ("crack hết đi", True, "mega"),
        ("làm hết các cách crack", True, "mega"),
        ("mega crack", True, "mega"),
        ("đọc bộ nhớ game tìm offset máu", False, "mem"),
        ("làm cho tôi trainer free fire", False, "game"),
        ("viết code C++ esp cho free fire", False, "game"),
        ("tạo menu có nút Aimbot và ESP", False, "menu"),
        ("học repo này đi", False, "learn_repo"),
        ("quét port cho tôi", False, "scan"),
        ("chạy shell ls -la", False, "shell"),
        ("bypass ssl pinning", True, "frida_ssl"),
        ("dump class", True, "frida_dump"),
        ("toàn bộ 5 lớp bảo vệ vượt hết", True, "mega"),
    ]
    bad = []
    for text, hf, want in cases:
        d = SR.route(text, has_file=hf, file_name="A.ipa" if hf else "")
        if d["intent"] != want:
            bad.append(f"{text!r}→{d['intent']}(≠{want})")
    check(f"{len(cases)} câu tự nhiên route đúng", not bad, "; ".join(bad))

    print("\n[4] MEGA pipeline chạy thật")
    ipa = ROOT / "test-fixtures" / "VIPTrial.ipa"
    if not ipa.exists():
        import subprocess
        subprocess.run([sys.executable, str(ROOT / "tools" / "make_test_ipa.py")],
                       cwd=str(ROOT), check=False)
    check("có fixture IPA", ipa.exists(), f"{ipa.stat().st_size} B" if ipa.exists() else "missing")
    if ipa.exists():
        work = Path("/tmp") / f"zaka-31-{int(time.time())}"
        seen: list[tuple[int, str]] = []
        t0 = time.time()
        res = mega.run(ipa, work, progress=lambda p, m: seen.append((int(p), str(m))))
        el = round(time.time() - t0, 1)
        # bản 4.0 ghi status thật: ok / skip / fail. "chạy được" = 12 bước, không bước nào fail
        check("12 bước đều chạy", res.get("total") == 12
              and (res.get("ok_count") or 0) + (res.get("skip_count") or 0) == 12
              and (res.get("fail_count") or 0) == 0,
              f"{res.get('ok_count')}/{res.get('total')} {el}s")
        check("sinh IPA mới", bool(res.get("ipa")) and Path(res["ipa"]).exists())
        check("sinh kit zip", bool(res.get("kit")) and Path(res["kit"]).exists(),
              f"{Path(res['kit']).stat().st_size // 1024} KB" if res.get("kit") else "")
        check("callback tiến trình", len(seen) >= 12, f"{len(seen)} lần")
        check("báo cáo md", (work / "BAO_CAO_MEGA.md").exists())

    print("\n[5] hợp đồng payload/task")
    d = SR.route("crack hết đi", has_file=True, file_name="A.ipa")
    check("mega cần file khi thiếu", SR.route("crack hết đi", has_file=False)["missing"] == ["file"])
    check("mega op = mega", d["op"] == "mega")
    check("SMART_OPS map mega", bot.SMART_OPS.get("mega") == "mega")
    check("legacy kind có handler", "legacy" in bot.KIND_HANDLERS)

    print("\n" + "═" * 72)
    print(f"KẾT QUẢ: {len(PASS)} PASS / {len(FAIL)} FAIL")
    if FAIL:
        for f in FAIL:
            print("  ✗", f)
    print("═" * 72)
    return 0 if not FAIL else 1


if __name__ == "__main__":
    sys.exit(main())
