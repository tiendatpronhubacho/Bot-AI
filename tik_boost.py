#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
tik_boost.py — adapter engine buff TikTok cho bot V89 CodeFactory 4.5.

Engine thật nằm trong bot_buff_follow.py (đã tích hợp sẵn). Nếu file đó tồn tại
cùng thư mục thì import trực tiếp; nếu không, chạy ở chế độ MOCK (dry-run) để
test luồng Telegram mà không gọi API TikTok thật.
"""
from __future__ import annotations

import random
import time
from pathlib import Path
from typing import Any, Callable, Dict, Optional

HERE = Path(__file__).resolve().parent
_HAS_REAL = False
try:
    from bot_buff_follow import Engine as _RealEngine  # type: ignore
    _HAS_REAL = True
except Exception:
    _RealEngine = None  # type: ignore


def run(target: str, kind: str = "follow", amount: int = 50,
        log: Optional[Callable[[str], None]] = None,
        workdir: Optional[str] = None) -> Dict[str, Any]:
    """Chạy 1 phiên buff. Trả về dict {ok, fail, csv, logs}."""
    _log = log or (lambda s: None)
    work = Path(workdir) if workdir else HERE / "tiktok_work"
    work.mkdir(parents=True, exist_ok=True)
    csv_path = work / f"{kind}_{int(time.time())}.csv"

    if _HAS_REAL:
        eng = _RealEngine(workdir=str(work), log=_log)
        return eng.run(target=target, kind=kind, amount=amount, csv=str(csv_path))

    # ── MOCK MODE (chưa có bot_buff_follow.py trên server) ──
    _log(f"[mock] chưa có bot_buff_follow.py → dry-run")
    _log(f"[mock] target=@{target} kind={kind} amount={amount}")
    ok = 0
    with open(csv_path, "w", encoding="utf-8") as f:
        f.write("index,user,status\n")
        for i in range(min(amount, 5)):
            _log(f"[mock] gửi {kind} #{i+1} → OK (giả lập)")
            f.write(f"{i+1},{target},MOCK_OK\n")
            ok += 1
            time.sleep(0.1)
    _log(f"[mock] xong: {ok} OK / 0 fail (mock)")
    return {"ok": ok, "fail": 0, "csv": str(csv_path)}


if __name__ == "__main__":
    import json
    print(json.dumps(run(target="test_user", kind="follow", amount=3,
                         log=print), ensure_ascii=False, indent=1))
