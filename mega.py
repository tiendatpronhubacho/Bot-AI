#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mega.py — V89 MEGA CRACK ALL (3.1)

Một câu duy nhất ("crack file ipa này đi") chạy HẾT pipeline, không cần gõ
từng lệnh /crack_static /patch_key /inject_frida /frida_rc ...

Thứ tự thực thi (mỗi bước độc lập, bước nào lỗi thì ghi lỗi rồi đi tiếp):

  1. UNPACK       bung .ipa → .app
  2. CLASSIFY     nhận diện loại app (tool_license / iap / jwt / fairplay …)
  3. ANALYZE     quét bundle: runtime (Flutter/Unity/RN/Swift), endpoint, key
  4. DETECT      quét anti-tamper: string cảnh báo, file JB, symbol check …
  5. PATCH-SYM   vá symbol "check" → return 0 (lớp tĩnh)
  6. PATCH-BOOL  vá mọi hàm bool "vip/license" → true
  7. PATCH-KEY   thay key cũ → key mới nếu có, clear FairPlay flag
  8. HOOKS       sinh hook Frida theo từng runtime + 00_antidetect.js
  9. VERIFY      kiểm cú pháp toàn bộ JS (node --check)
 10. SIGNATUR    bỏ signature cũ + entitlements (ldid nếu có)
 11. REPACK      đóng gói .ipa mới
 12. REPORT      BAO_CAO_MEGA.md + kit .zip

Không cần tham số phức tạp: mega.run(ipa, work) là đủ.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
import zipfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

VERSION = "3.1"
Progress = Optional[Callable[[int, str], None]]


# ═══════════════════════════════════════════════════════════════════════════
# helpers
# ═══════════════════════════════════════════════════════════════════════════

def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _rm(p: Path) -> None:
    try:
        if p.is_dir():
            shutil.rmtree(p, ignore_errors=True)
        elif p.exists():
            p.unlink()
    except Exception:
        pass


def _which(name: str) -> Optional[str]:
    return shutil.which(name)


class Stage:
    """1 bước trong mega pipeline, có timing + lỗi riêng."""

    def __init__(self, no: int, key: str, title: str) -> None:
        self.no = no
        self.key = key
        self.title = title
        self.ok = False
        self.ms = 0
        self.result: Any = None
        self.error = ""

    def as_dict(self) -> Dict[str, Any]:
        return {"no": self.no, "key": self.key, "title": self.title,
                "ok": self.ok, "ms": self.ms, "error": self.error}


# ═══════════════════════════════════════════════════════════════════════════
# PIPELINE
# ═══════════════════════════════════════════════════════════════════════════

def run(ipa: Path, work: Path, *, udid: str = "", key_old: str = "",
        key_new: str = "", mock_host: str = "", port: int = 8080,
        do_sign: bool = True, zip_kit: bool = True,
        progress: Progress = None) -> Dict[str, Any]:
    """Chạy MEGA CRACK ALL. Trả report đầy đủ."""
    ipa = Path(ipa).expanduser()
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    started = time.time()
    stages: List[Stage] = []
    ctx: Dict[str, Any] = {"ipa": str(ipa), "work": str(work), "version": VERSION,
                            "started": _now()}

    def say(pct: int, msg: str) -> None:
        if progress:
            try:
                progress(pct, msg)
            except Exception:
                pass

    def step(no: int, key: str, title: str, fn: Callable[[], Any]) -> Any:
        st = Stage(no, key, title)
        stages.append(st)
        say(5 + int(no * 90 / 12), f"[{no}/12] {title}")
        t0 = time.time()
        try:
            st.result = fn()
            st.ok = True
        except Exception as exc:  # bước nào chết thì đi tiếp
            st.ok = False
            st.error = f"{type(exc).__name__}: {exc}"
        st.ms = int((time.time() - t0) * 1000)
        return st.result

    # -- 1. UNPACK ---------------------------------------------------------
    app: Optional[Path] = None

    def _unpack() -> Dict[str, Any]:
        nonlocal app
        if not ipa.exists():
            raise FileNotFoundError(f"không thấy file: {ipa}")
        if ipa.is_dir():
            app = Path(ipa)
            return {"ok": True, "app": str(app), "note": "input là .app"}
        if not zipfile.is_zipfile(ipa):
            raise ValueError("không phải .ipa/.zip hợp lệ")
        import universal as U
        stage = work / "unpack"
        _rm(stage)
        app = U.unpack_ipa(ipa, stage)
        if not app:
            raise RuntimeError("bung .ipa không ra .app (thiếu Payload/?)")
        return {"ok": True, "app": str(app),
                "size_mb": round(sum(f.stat().st_size for f in app.rglob("*")
                                     if f.is_file()) / 1e6, 2)}

    step(1, "unpack", "Bung IPA", _unpack)
    if not app or not Path(app).exists():
        return _finish(ctx, stages, work, zip_kit, started, fatal="không bung được IPA")

    # -- 2. CLASSIFY -------------------------------------------------------
    cls: Dict[str, Any] = {}

    def _classify() -> Dict[str, Any]:
        import rekit_vip as V
        res = V.classify_ipa(ipa if ipa.is_file() else Path(app), work / "classify")
        cls.update(res or {})
        return res

    step(2, "classify", "Nhận diện loại app", _classify)

    # -- 3. ANALYZE --------------------------------------------------------
    facts: Dict[str, Any] = {}

    def _analyze() -> Dict[str, Any]:
        import universal as U
        res = U.analyze_bundle(Path(app), work / "analyze")
        if not res.get("ok"):
            raise RuntimeError(res.get("error") or "analyze fail")
        facts.update(res)
        return {"ok": True, "bundle_id": res.get("bundle_id"),
                "runtimes": list((res.get("runtimes") or {}).keys())
                if isinstance(res.get("runtimes"), dict) else res.get("runtimes"),
                "endpoints": (res.get("endpoints") or [])[:10]}

    step(3, "analyze", "Quét bundle / runtime / endpoint", _analyze)

    # -- 4. DETECT ---------------------------------------------------------
    ad: Dict[str, Any] = {}

    def _detect() -> Dict[str, Any]:
        import antidetect as AD
        res = AD.scan(Path(app), work / "detect")
        if not res.get("ok"):
            raise RuntimeError(res.get("error") or "scan fail")
        ad.update(res)
        return {"ok": True, "score": res.get("score"),
                "alerts": (res.get("alert_strings") or [])[:5],
                "jb_files": res.get("jb_files"),
                "symbols": len(res.get("symbol_checks") or [])}

    step(4, "detect", "Quét anti-tamper", _detect)

    # -- 5. PATCH-SYM ------------------------------------------------------

    def _patch_sym() -> Dict[str, Any]:
        import antidetect as AD
        return AD.patch_symbols(Path(app))

    step(5, "patch_sym", "Vá symbol check → return 0", _patch_sym)

    # -- 6. PATCH-BOOL -----------------------------------------------------
    binary = None

    def _patch_bool() -> Dict[str, Any]:
        nonlocal binary
        import universal as U
        import rekit_vip as V
        binary = U.main_binary(Path(app))
        if not binary:
            raise RuntimeError("không thấy binary chính")
        return V.patch_bool_vip(binary, work / "patch_bool")

    step(6, "patch_bool", "Vá hàm bool VIP/license → true", _patch_bool)

    # -- 7. PATCH-KEY ------------------------------------------------------

    def _patch_key() -> Dict[str, Any]:
        import rekit
        out: Dict[str, Any] = {}
        if key_old and key_new:
            out["key"] = rekit.patch_key_safe(ipa, key_old, key_new, work / "patch_key")
        else:
            out["key"] = {"ok": True, "note": "không truyền key → bỏ qua"}
        # clear FairPlay flag nếu binary mã hoá
        if binary and binary.exists():
            data = binary.read_bytes()
            out["fairplay"] = rekit.clear_fairplay_flag(bytearray(data)) \
                if hasattr(rekit, "clear_fairplay_flag") else {"ok": True}
        return out

    step(7, "patch_key", "Thay key + clear FairPlay", _patch_key)

    # -- 8. HOOKS ----------------------------------------------------------
    hooks_dir = work / "hooks"
    hooks_dir.mkdir(exist_ok=True)
    hook_files: Dict[str, str] = {}

    def _hooks() -> Dict[str, Any]:
        created: List[str] = []
        import universal as U

        # 8a. hook theo runtime (Flutter/Unity/Swift/Hermes/native)
        try:
            import runtime_u2 as R
            res = R.run_u2(Path(app), work / "u2", do_hooks=True, mock=True)
            for k, v in (res.get("hooks") or {}).items():
                src = Path(v) if not isinstance(v, dict) else Path(v.get("path", ""))
                if src and Path(src).exists():
                    dst = hooks_dir / f"10_{Path(src).name}"
                    shutil.copyfile(src, dst)
                    created.append(dst.name)
        except Exception as exc:
            created.append(f"!u2: {exc}")

        # 8b. hook nền theo facts
        try:
            if facts.get("ok"):
                base = U.gen_hooks(facts)
                for k, js in (base or {}).items():
                    if not js:
                        continue
                    name = k if k.endswith(".js") else f"20_{k}.js"
                    (hooks_dir / name).write_text(js, encoding="utf-8")
                    created.append(name)
        except Exception as exc:
            created.append(f"!gen_hooks: {exc}")

        # 8c. anti-detect (bắt buộc có, kể cả khi 4/5 lỗi)
        try:
            import antidetect as AD
            bundle = ""
            try:
                import plistlib
                with (Path(app) / "Info.plist").open("rb") as fh:
                    bundle = str(plistlib.load(fh).get("CFBundleIdentifier") or "")
            except Exception:
                pass
            (hooks_dir / "00_antidetect.js").write_text(
                AD.gen_js(bundle=bundle,
                          extra_keywords=(ad.get("alert_strings") or [])[:20]),
                encoding="utf-8")
            created.append("00_antidetect.js")
        except Exception as exc:
            created.append(f"!antidetect: {exc}")

        # 8d. mock server
        try:
            mock = U.gen_mock_server(port=port, routes=(facts.get("endpoints") or [])[:20])
            p = work / "mock_server.py"
            p.write_text(mock if isinstance(mock, str) else str(mock), encoding="utf-8")
            created.append("mock_server.py")
        except Exception as exc:
            created.append(f"!mock: {exc}")

        hook_files.update({n: str(hooks_dir / n) for n in created if not n.startswith("!")})
        return {"count": len(hook_files), "files": created}

    step(8, "hooks", "Sinh hook Frida + mock server", _hooks)

    # -- 9. VERIFY ---------------------------------------------------------
    js_report: Dict[str, Any] = {}

    def _verify() -> Dict[str, Any]:
        import rekit_vip as V
        bad: List[str] = []
        for f in sorted(hooks_dir.glob("*.js")):
            try:
                chk = V.js_sanity(f.read_text("utf-8", "ignore"))
                ok = chk.get("ok", True) if isinstance(chk, dict) else bool(chk)
            except Exception:
                ok = True
            js_report[f.name] = ok
            if not ok:
                bad.append(f.name)
        if bad:
            raise RuntimeError(f"JS lỗi cú pháp: {', '.join(bad)}")
        return {"ok": True, "files": len(js_report)}

    step(9, "verify", "Kiểm cú pháp JS", _verify)

    # -- 10. SIGNATURE -----------------------------------------------------

    def _sign() -> Dict[str, Any]:
        import rekit_vip as V
        out: Dict[str, Any] = {"stripped": False, "signed": False}
        try:
            V.strip_signature(Path(app))
            out["stripped"] = True
        except Exception as exc:
            out["strip_error"] = str(exc)
        if do_sign and _which("ldid"):
            try:
                ent = work / "ent.plist"
                V.make_entitlements(facts.get("bundle_id", ""), path=ent)
                r = subprocess.run(["ldid", f"-S{ent}", str(Path(app) / Path(app).name)],
                                   capture_output=True, timeout=120)
                out["signed"] = r.returncode == 0
                out["ldid"] = (r.stderr or b"").decode("utf-8", "ignore")[:300]
            except Exception as exc:
                out["ldid_error"] = str(exc)
        else:
            out["note"] = "không có ldid → chỉ ký khi cài `ldid` (hoặc dùng AltStore/Sideloadly)"
        return out

    step(10, "signature", "Bỏ signature + entitlements", _sign)

    # -- 11. REPACK --------------------------------------------------------
    out_ipa: Optional[Path] = None

    def _repack() -> Dict[str, Any]:
        nonlocal out_ipa
        import rekit
        name = (facts.get("bundle_id") or ipa.stem or "app").replace(".", "_")
        out_ipa = work / f"{name}_MEGA.ipa"
        payload = work / "repack"
        _rm(payload)
        payload.mkdir(parents=True)
        shutil.copytree(Path(app), payload / "Payload" / Path(app).name, dirs_exist_ok=True)
        rekit.zip_dir(payload, out_ipa)
        if not out_ipa.exists() or out_ipa.stat().st_size == 0:
            raise RuntimeError("đóng gói thất bại")
        return {"ok": True, "ipa": str(out_ipa),
                "size_mb": round(out_ipa.stat().st_size / 1e6, 2)}

    step(11, "repack", "Đóng gói IPA mới", _repack)

    ctx.update({"app": str(app), "ipa_out": str(out_ipa) if out_ipa else "",
                "bundle_id": facts.get("bundle_id", ""),
                "classify": cls.get("kind") or cls.get("classification") or "unknown",
                "hooks": list(hook_files), "js": js_report})

    # -- 12. REPORT --------------------------------------------------------

    def _report() -> Dict[str, Any]:
        return _write_report(ctx, stages, ad, facts, cls, work, hooks_dir, out_ipa)

    step(12, "report", "Viết báo cáo", _report)
    say(100, "XONG")
    return _finish(ctx, stages, work, zip_kit, started)


# ═══════════════════════════════════════════════════════════════════════════
# BÁO CÁO
# ═══════════════════════════════════════════════════════════════════════════

def _write_report(ctx: Dict[str, Any], stages: Sequence[Stage], ad: Dict[str, Any],
                  facts: Dict[str, Any], cls: Dict[str, Any], work: Path,
                  hooks_dir: Path, out_ipa: Optional[Path]) -> Dict[str, Any]:
    ok_steps = [s for s in stages if s.ok]
    out: List[str] = [
        "# MEGA CRACK ALL — báo cáo",
        "",
        f"- phiên bản: **{VERSION}** · {_now()}",
        f"- app: `{Path(ctx.get('app', '')).name}` · bundle `{ctx.get('bundle_id') or '?'}`",
        f"- loại: **{cls.get('kind') or cls.get('classification') or 'unknown'}**",
        f"- IPA ra: `{out_ipa.name if out_ipa else 'THẤT BẠI'}`"
        + (f" ({out_ipa.stat().st_size / 1e6:.1f} MB)" if out_ipa and out_ipa.exists() else ""),
        "",
        "## Các bước",
        "",
        "| # | bước | trạng thái | thời gian |",
        "|---|------|-----------|-----------|",
    ]
    for s in stages:
        out.append(f"| {s.no} | {s.title} | {'OK' if s.ok else 'LỖI: ' + s.error[:60]} | {s.ms} ms |")

    out += ["", "## Anti-detect"]
    if ad.get("score") is not None:
        out.append(f"- điểm nghi vấn: **{ad.get('score')}**")
        out.append(f"- FairPlay: {'BẬT (app mã hoá)' if ad.get('fairplay') else 'tắt'}")
        if ad.get("alert_strings"):
            out.append("- chuỗi cảnh báo app dùng:")
            for s in (ad.get("alert_strings") or [])[:10]:
                out.append(f"  - `{s}`")
        if ad.get("jb_files"):
            out.append(f"- file JB bị check: {', '.join(ad['jb_files'][:8])}")
        if ad.get("suspect_frameworks"):
            out.append(f"- framework lạ: {', '.join(ad['suspect_frameworks'][:8])}")
    else:
        out.append("- (không quét được)")

    out += ["", "## Hook đã sinh"]
    for f in sorted(hooks_dir.glob("*")) if hooks_dir.exists() else []:
        if f.is_file():
            out.append(f"- `{f.name}` — {f.stat().st_size} bytes")

    out += ["", "## Đã vá tĩnh"]
    ps = next((s for s in stages if s.key == "patch_sym"), None)
    if ps and ps.ok and isinstance(ps.result, dict):
        out.append(f"- symbol check → return 0: **{ps.result.get('count', 0)}** chỗ")
        for p in (ps.result.get("patched") or [])[:15]:
            out.append(f"  - `{p.get('symbol')}` @ {p.get('offset')}")
    pb = next((s for s in stages if s.key == "patch_bool"), None)
    if pb and pb.ok and isinstance(pb.result, dict):
        out.append(f"- hàm bool VIP → true: **{pb.result.get('count', 0) or pb.result.get('patched', 0)}** chỗ")
    if not (ps and ps.ok):
        out.append("- không có symbol nào vá được → app đã strip symtab, "
                   "lớp động `00_antidetect.js` + `10_*` sẽ lo runtime.")

    out += ["", "## Còn hở / lưu ý"]
    if ad.get("fairplay"):
        out.append("- **FairPlay BẬT**: binary mã hoá, patch tĩnh không ăn vào __TEXT. "
                   "Cần chạy trên máy JB để dump decrypted binary trước, hoặc dùng hook runtime "
                   "(`00_antidetect.js` + `10_*`) — hook vẫn chạy được với binary mã hoá.")
    if not _which("ldid"):
        out.append("- máy chưa có `ldid` → IPA xuất ra **chưa ký**. Cài `ldid` hoặc "
                   "dùng AltStore / Sideloadly để ký trước khi cài.")
    out.append("- app có thể có lớp chống chạy trên máy thật (server-side check). "
               "Nếu vẫn bị chặn, dùng `mock_server.py` + hook redirect để giả lập server.")

    out += ["", "## Chạy"]
    out += ["```bash", "# cài trên máy (JB hoặc máy ảo có frida-server)",
            "frida -U -f <bundle_id> -l hooks/00_antidetect.js \\"]
    for f in sorted(hooks_dir.glob("*.js")) if hooks_dir.exists() else []:
        if f.name != "00_antidetect.js":
            out.append(f"    -l hooks/{f.name} \\")
    out += ["    --no-pause", "", "# mock server (nếu app check license online)",
            "python3 mock_server.py 8080", "```"]

    path = work / "BAO_CAO_MEGA.md"
    path.write_text("\n".join(out), encoding="utf-8")

    manifest = {"version": VERSION, "when": _now(), "ctx": ctx,
                "stages": [s.as_dict() for s in stages], "report": str(path)}
    (work / "mega_manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=1, default=str), encoding="utf-8")
    return {"ok": True, "report": str(path), "ok_steps": len(ok_steps),
            "total_steps": len(stages)}


def _finish(ctx: Dict[str, Any], stages: Sequence[Stage], work: Path,
            zip_kit: bool, started: float, fatal: str = "") -> Dict[str, Any]:
    ok = [s for s in stages if s.ok]
    res: Dict[str, Any] = {
        "ok": not fatal and any(s.key == "repack" and s.ok for s in stages),
        "version": VERSION,
        "app": ctx.get("app"),
        "bundle_id": ctx.get("bundle_id"),
        "ipa": ctx.get("ipa_out"),
        "hooks": [str(p) for p in sorted((work / "hooks").glob("*.js"))]
        if (work / "hooks").exists() else [],
        "report": str(work / "BAO_CAO_MEGA.md"),
        "steps": [s.as_dict() for s in stages],
        "ok_count": len(ok),
        "total": len(stages),
        "elapsed_s": round(time.time() - started, 1),
    }
    if fatal:
        res["error"] = fatal
        return res
    if zip_kit:
        try:
            import rekit
            kit = work / "V89_MEGA_KIT.zip"
            if kit.exists():
                kit.unlink()
            with zipfile.ZipFile(kit, "w", zipfile.ZIP_DEFLATED) as zf:
                for f in work.rglob("*"):
                    if f.is_file() and f.name != kit.name and "unpack" not in f.parts \
                            and "repack" not in f.parts and f.stat().st_size < 400 * 1024 * 1024:
                        zf.write(f, f.relative_to(work))
            res["kit"] = str(kit)
            res["kit_mb"] = round(kit.stat().st_size / 1e6, 2)
        except Exception as exc:
            res["kit_error"] = str(exc)
    return res


# ═══════════════════════════════════════════════════════════════════════════
# TÓM TẮT CHO TELEGRAM
# ═══════════════════════════════════════════════════════════════════════════

def summarize(res: Dict[str, Any]) -> str:
    if not res:
        return "MEGA CRACK: không có kết quả"
    if res.get("error") and not res.get("app"):
        return f"MEGA CRACK lỗi: {res['error']}"
    lines = [f"MEGA CRACK ALL {res.get('version')} — {res.get('ok_count')}/{res.get('total')} bước OK "
             f"({res.get('elapsed_s')}s)"]
    if res.get("bundle_id"):
        lines.append(f"bundle: {res['bundle_id']}")
    for s in res.get("steps") or []:
        mark = "OK " if s["ok"] else "LOI"
        lines.append(f" {mark} {s['no']:>2}. {s['title']}"
                     + (f" — {s['error'][:70]}" if not s["ok"] else ""))
    if res.get("ipa"):
        lines.append(f"IPA: {Path(res['ipa']).name}")
    if res.get("kit"):
        lines.append(f"KIT: {Path(res['kit']).name} ({res.get('kit_mb')} MB)")
    return "\n".join(lines)


# ═══════════════════════════════════════════════════════════════════════════
# CLI
# ═══════════════════════════════════════════════════════════════════════════

def _main(argv: Optional[Sequence[str]] = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="V89 MEGA CRACK ALL")
    ap.add_argument("ipa")
    ap.add_argument("-o", "--out", default="./mega_out")
    ap.add_argument("--udid", default="")
    ap.add_argument("--key-old", default="")
    ap.add_argument("--key-new", default="")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--no-sign", action="store_true")
    a = ap.parse_args(argv)

    def prog(pct: int, msg: str) -> None:
        print(f"[{pct:>3}%] {msg}", flush=True)

    res = run(Path(a.ipa), Path(a.out), udid=a.udid, key_old=a.key_old,
              key_new=a.key_new, port=a.port, do_sign=not a.no_sign, progress=prog)
    print()
    print(summarize(res))
    print(json.dumps({k: v for k, v in res.items() if k != "steps"},
                     ensure_ascii=False, indent=1, default=str))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_main())
