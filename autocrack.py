#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""autocrack.py — V89 AUTO CRACK ENGINE (2.5 · mục B + C)

Gộp TOÀN BỘ cách crack (crack_static · keyvip · serverkey · hookvip · mockvip ·
resignvip · offsetfix · decryptvip) thành MỘT đường chạy duy nhất:

    gửi .ipa  →  tự dò  →  tự chọn cách phù hợp  →  chạy đúng thứ tự an toàn
              →  gộp artifact  →  1 file zip + 1 báo cáo

Điểm khác biệt so với chạy từng lệnh rời:
  · PROBE trước khi đụng vào binary: FairPlay/cryptid, bundle, framework, dylib,
    entitlement, provisioning, endpoint, JWT, khoá nghi vấn, chữ ký.
  · PLAN theo dữ kiện thật: binary còn mã hoá thì KHÔNG vá mù (đó chính là
    crash cũ), chỉ dump/hook; máy đã decrypt mới vá tĩnh.
  · DEDUPE: một bước lỗi không kéo sập cả pipeline; bước trùng được bỏ qua
    (ví dụ đã patch tĩnh thành công thì không patch lại bằng đường khác).
  · RUN: mỗi bước độc lập, ghi log, tổng hợp artifact, xuất 1 zip duy nhất.
  · Lệnh cũ vẫn chạy y như trước — module này chỉ THÊM đường auto.

CLI:
    python3 autocrack.py plan   app.ipa
    python3 autocrack.py run    app.ipa --udid <udid> --mode auto
    python3 autocrack.py run    app.ipa --mode full --no-sign
"""
from __future__ import annotations

import json
import os
import re
import shutil
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

try:  # nền 2.3
    import rekit as _rk  # type: ignore
except Exception:  # pragma: no cover
    _rk = None  # type: ignore

try:  # kit 2.4
    import rekit_vip as _vip  # type: ignore
except Exception:  # pragma: no cover
    _vip = None  # type: ignore

try:  # analyzer 2.5
    import deeppy as _deep  # type: ignore
except Exception:  # pragma: no cover
    _deep = None  # type: ignore

VERSION = "2.5"

URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,140}")
JWT_RE = re.compile(rb"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}")

KEY_WORDS = (
    "license", "licence", "activate", "activation", "verify", "receipt",
    "entitlement", "subscription", "premium", "purchase", "restore",
    "udid", "deviceid", "identifierforvendor", "jwt", "hmac", "apikey",
    "api_key", "secret", "signature", "fairplay", "drm",
)

BIZ_WORDS = {
    "revenuecat": ("revenuecat", "purchases", "entitlement"),
    "firebase": ("firebase", "firestore", "firebaseauth"),
    "supabase": ("supabase",),
    "storekit": ("storekit", "skpayment", "appstorereceipt"),
}


def _now() -> int:
    return int(time.time())


def _mkdir(p: Path) -> Path:
    Path(p).mkdir(parents=True, exist_ok=True)
    return Path(p)


def _safe_rmtree(p: Path) -> None:
    shutil.rmtree(str(p), ignore_errors=True)


# ═══════════════════════════════════════════════════════════════════════════
# 0. TIỆN ÍCH ZIP
# ═══════════════════════════════════════════════════════════════════════════
def _zip_dir(src: Path, out: Path, skip_suffix: Sequence[str] = (".ipa",)) -> Path:
    """Nén thư mục → 1 file zip. Bỏ file quá lớn (>400MB) để không chết RAM."""
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for f in sorted(Path(src).rglob("*")):
            if not f.is_file():
                continue
            try:
                if f.stat().st_size > 400 * 1024 * 1024:
                    continue
                zf.write(f, str(f.relative_to(src)))
            except Exception:
                continue
    return out


def _copy_in(src: Optional[Path], dest: Path) -> Optional[Path]:
    if not src:
        return None
    src = Path(src)
    if not src.exists():
        return None
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        shutil.copy2(src, dest)
        return dest
    except Exception:
        return None


# ═══════════════════════════════════════════════════════════════════════════
# 1. PROBE — dò dữ kiện thật của IPA (mục B)
# ═══════════════════════════════════════════════════════════════════════════
def probe(ipa: Path, work: Path) -> Dict[str, Any]:
    """Bóc IPA ra đĩa rồi đọc: Mach-O, plist, framework, dylib, string khoá."""
    ipa = Path(ipa)
    facts: Dict[str, Any] = {
        "ok": False, "ipa": str(ipa), "name": ipa.name,
        "size": ipa.stat().st_size if ipa.exists() else 0,
        "is_zip": zipfile.is_zipfile(ipa) if ipa.exists() else False,
        "encrypted": None, "bundle_id": "", "version": "", "min_os": "",
        "executable": "", "arch": [], "fat": False, "dylibs": [], "frameworks": [],
        "plugins": [], "has_signature": False, "has_provision": False,
        "endpoints": [], "jwts": [], "key_hits": [], "biz": {},
        "needs_decrypt": False, "notes": [],
    }
    if not ipa.exists():
        facts["error"] = "không thấy file IPA"
        return facts
    if not facts["is_zip"]:
        # người dùng có thể đang giữ binary đã unpack — thử tìm IPA gốc cạnh đó
        cand = None
        if ipa.suffix == "" and ipa.parent.parent.name == "Payload":
            # .../unpacked/<ipa>_.../Payload/*.app/<binary>
            pass
        with contextlib.suppress(Exception):
            ipa_dir = Path(ipa).resolve()
            for parent in ipa_dir.parents[:6]:
                ipas = sorted(parent.glob("*.ipa"), key=lambda p: p.stat().st_mtime, reverse=True)
                if ipas:
                    cand = ipas[0]
                    break
        if cand:
            ipa = cand
            facts["ipa"] = str(ipa)
            facts["name"] = ipa.name
            facts["is_zip"] = True
            facts["notes"].append(f"đổi sang IPA gốc: {ipa.name}")
        else:
            facts["error"] = ("file này không phải .ipa — nếu đang giữ binary đã unpack, "
                              "gửi lại IPA gốc hoặc dùng /download để lấy")
            return facts

    work = _mkdir(Path(work))
    box = work / f"probe_{_now()}"
    app: Optional[Path] = None
    binary: Optional[Path] = None
    if _rk is not None:
        try:
            res = _rk.unpack_ipa(ipa, box)
            if res.get("ok"):
                app = Path(res["app"])
                binary = Path(res["binary"]) if res.get("binary") else None
            else:
                facts["notes"].append(f"unpack: {res.get('error')}")
        except Exception as exc:  # noqa: BLE001
            facts["notes"].append(f"unpack lỗi: {exc}")
    else:
        facts["notes"].append("thiếu rekit.py — chỉ đọc zip")

    if app is None and facts["is_zip"]:
        with zipfile.ZipFile(ipa) as zf:
            names = zf.namelist()
            apps = [n for n in names if n.startswith("Payload/") and n.count("/") == 2 and n.endswith(".app/")]
            if apps:
                app_out = apps[0].rstrip("/")
                exe = facts["name"]
                facts["notes"].append(f"thấy {app_out} (không bung)")
                facts["executable"] = exe

    # ── Info.plist ──
    if app is not None:
        import plistlib
        try:
            with open(app / "Info.plist", "rb") as fh:
                info = plistlib.load(fh) or {}
        except Exception:
            info = {}
        facts["bundle_id"] = str(info.get("CFBundleIdentifier") or "")
        facts["version"] = str(info.get("CFBundleShortVersionString") or "")
        facts["min_os"] = str(info.get("MinimumOSVersion") or "")
        facts["executable"] = str(info.get("CFBundleExecutable") or "")
        facts["family"] = info.get("UIDeviceFamily") or []
        facts["has_signature"] = (app / "_CodeSignature").is_dir()
        facts["has_provision"] = (app / "embedded.mobileprovision").is_file()
        fw = app / "Frameworks"
        if fw.is_dir():
            facts["frameworks"] = sorted(p.name for p in fw.iterdir())[:80]
        pl = app / "PlugIns"
        if pl.is_dir():
            facts["plugins"] = sorted(p.name for p in pl.iterdir())[:40]
        facts["dylibs"] = sorted(p.name for p in app.rglob("*.dylib"))[:80]
        facts["app_path"] = str(app)

    # ── Mach-O ──
    if binary is not None and binary.exists():
        try:
            data = binary.read_bytes()
            smy = _rk.macho_summary(data) if _rk else {}
            facts["encrypted"] = bool(smy.get("encrypted"))
            facts["arch"] = smy.get("arch") or []
            facts["fat"] = bool(smy.get("fat"))
            facts["platform"] = smy.get("platform")
            facts["binary"] = str(binary)
            facts["binary_size"] = len(data)
            try:
                enc = data.find(b"LC_ENCRYPTION_INFO")
                facts["crypt_info_found"] = enc > 0
            except Exception:
                pass
            # string khoá / endpoint / jwt
            seen: set = set()
            for m in URL_RE.finditer(data):
                try:
                    u = m.group().decode("ascii", "ignore")
                except Exception:
                    continue
                if len(u) > 160 or u in seen:
                    continue
                seen.add(u)
                facts["endpoints"].append(u)
                if len(facts["endpoints"]) >= 24:
                    break
            jw = set()
            for m in JWT_RE.finditer(data):
                try:
                    t = m.group().decode("ascii", "ignore")
                except Exception:
                    continue
                if t not in jw and len(jw) < 8:
                    jw.add(t)
            facts["jwts"] = sorted(jw)
            low = data[:4 << 20].lower()
            for w in KEY_WORDS:
                if w.encode() in low:
                    facts["key_hits"].append(w)
            for kind, words in BIZ_WORDS.items():
                hit = [w for w in words if w.encode() in low]
                if hit:
                    facts["biz"][kind] = hit
        except Exception as exc:  # noqa: BLE001
            facts["notes"].append(f"macho lỗi: {exc}")

    # ── chẩn đoán chung ──
    facts["needs_decrypt"] = bool(facts["encrypted"])
    facts["has_server_key"] = bool(facts["jwts"] or facts["endpoints"] or
                                   any(k in facts["key_hits"] for k in ("license", "udid", "activation", "entitlement")))
    facts["ok"] = bool(facts.get("binary") or facts.get("bundle_id") or app is not None)
    if facts["encrypted"]:
        facts["notes"].append("binary còn FairPlay (cryptid≠0) → patch mù = crash ngay khi mở, phải dump/hook trước")
    return facts


# ═══════════════════════════════════════════════════════════════════════════
# 2. PLAN — chọn cách crack (mục B)
# ═══════════════════════════════════════════════════════════════════════════
def build_plan(facts: Dict[str, Any], mode: str = "auto") -> List[Dict[str, Any]]:
    """Trả về danh sách bước có thứ tự + lý do + mức an toàn.

    step: {id, title, why, safe(bool), run(bool), skip_reason}
    """
    steps: List[Dict[str, Any]] = []

    def add(sid: str, title: str, why: str, safe: bool = True,
            run: bool = True, skip_reason: str = "") -> None:
        steps.append({"id": sid, "title": title, "why": why, "safe": safe,
                      "run": run, "skip_reason": skip_reason})

    add("classify", "Phân loại key (UDID / JWT / license / StoreKit / FairPlay)",
        "biết app kiểm tra bản quyền ở tầng nào trước khi đụng vào binary")

    if facts.get("encrypted"):
        add("static", "Vá tĩnh return-false trong __text",
            "binary CÒN mã hoá FairPlay → vá tĩnh vô nghĩa và gây crash ngay khi mở",
            safe=False, run=False,
            skip_reason="binary còn mã hoá (cryptid≠0) — cần dump bộ nhớ trên máy thật trước")
        add("dump", "Sinh hook dump bộ nhớ (frida) để lấy binary đã giải mã",
            "chỉ có bản decrypt mới vá tĩnh được", safe=True)
    else:
        add("static", "Vá tĩnh return-false trong __text (có backup + verify)",
            "binary đã sạch (cryptid=0) → vá tĩnh là cách rẻ và chắc nhất", safe=True)

    if facts.get("has_server_key"):
        add("serverkey", "SOP server-key: bóc endpoint / JWT / UDID, mock license",
            f"phát hiện {len(facts.get('endpoints') or [])} endpoint, "
            f"{len(facts.get('jwts') or [])} JWT, từ khoá: {', '.join(facts.get('key_hits') or [])[:80] or '—'}",
            safe=True)
    else:
        add("serverkey", "SOP server-key", "không thấy endpoint/JWT — bỏ qua để đỡ tốn thời gian",
            safe=True, run=(mode == "full"))

    add("hooks", "Sinh hook pack Frida (net / crypto / sig / license / udid / redirect)",
        "hook là đường duy nhất bắt được key sinh runtime", safe=True)

    add("deepen", "Phân tích sâu Mach-O / ObjC / Swift / xref + báo cáo",
        "biết app gọi hàm nào trước khi patch tiếp", safe=True)

    if facts.get("encrypted"):
        add("resign", "Ký lại IPA", "chưa có binary sạch để ký — chờ dump",
            safe=True, run=False, skip_reason="chờ binary đã giải mã")
    else:
        add("resign", "Ký lại IPA sau patch (ldid/codesign + entitlements)",
            "IPA đã vá phải được ký lại mới cài được", safe=True)

    if mode == "full":
        add("legacy_static", "Chạy thêm đường crack_static cũ (2.3) để đối chiếu",
            "mode=full: chạy song song 2 đường, so kết quả", safe=True)

    add("package", "Gộp toàn bộ artifact → 1 file zip + báo cáo",
        "một lần giao = một file, không gửi lắt nhắt", safe=True)
    return steps


# ═══════════════════════════════════════════════════════════════════════════
# 3. RUN — pipeline duy nhất (mục C)
# ═══════════════════════════════════════════════════════════════════════════
def run(ipa: Path, work: Path, udid: str = "", mock_host: str = "",
        port: int = 8080, mode: str = "auto", do_sign: bool = True,
        deep: bool = True) -> Dict[str, Any]:
    """Chạy trọn pipeline. Không raise — mọi lỗi nằm trong steps[i]['error']."""
    ipa = Path(ipa)
    work = _mkdir(Path(work))
    stamp = _now()
    out_dir = _mkdir(work / f"auto_{stamp}")
    result: Dict[str, Any] = {
        "ok": False, "version": VERSION, "mode": mode, "ipa": str(ipa),
        "started": stamp, "steps": [], "facts": {}, "plan": [],
        "artifacts": {}, "patched_ipa": "", "zip": "", "report": "",
        "notes": [],
    }
    if not ipa.exists():
        result["error"] = f"không thấy file: {ipa}"
        return result
    if not zipfile.is_zipfile(ipa):
        result["error"] = "file phải là .ipa/.zip thật (Payload/*.app)"
        return result
    if _rk is None:
        result["error"] = "thiếu module rekit.py (nền Mach-O)"
        return result

    def rec(sid: str, title: str, res: Optional[Dict[str, Any]] = None,
            skipped: str = "", note: str = "") -> None:
        item = {"id": sid, "title": title, "ok": bool(res.get("ok")) if res else False,
                "note": note, "skipped": skipped}
        if res:
            if res.get("error"):
                item["error"] = str(res["error"])[:400]
            for k in ("count", "kind", "confidence", "error"):
                if k in res:
                    item[k] = res.get(k)
        result["steps"].append(item)

    # ── B1: probe ─────────────────────────────────────────────────────────
    facts = probe(ipa, work)
    result["facts"] = facts
    if not facts.get("ok"):
        result["error"] = facts.get("error") or "không đọc được IPA"
        return result
    plan = build_plan(facts, mode)
    result["plan"] = plan
    run_map = {s["id"]: s for s in plan}
    bundle = facts.get("bundle_id") or ""
    cls: Dict[str, Any] = {}

    # ── B2: classify ──────────────────────────────────────────────────────
    if _vip is not None:
        try:
            cls = _vip.classify_ipa(ipa, work)
            rec("classify", "phân loại key", cls,
                note=f"kind={cls.get('kind')} conf={cls.get('confidence')}")
        except Exception as exc:  # noqa: BLE001
            rec("classify", "phân loại key", {"ok": False, "error": str(exc)})
    else:
        rec("classify", "phân loại key", None, skipped="thiếu rekit_vip.py")

    patched: Optional[Path] = None
    # ── C1: static patch (chỉ khi an toàn) ────────────────────────────────
    st = run_map.get("static", {})
    if st.get("run") and _vip is not None:
        try:
            un = work / f"static_{_now()}"
            up = _rk.unpack_ipa(ipa, un)
            if not up.get("ok") or not up.get("binary"):
                rec("static", "vá tĩnh", {"ok": False, "error": up.get("error") or "unpack lỗi"})
            else:
                pb = _vip.patch_bool_vip(Path(up["binary"]), work)
                rec("static", "vá tĩnh", pb, note=f"patch {pb.get('count', 0)} chỗ")
                if pb.get("ok") and pb.get("count"):
                    patched = work / f"patched_{ipa.stem}_{_now()}.ipa"
                    _rk.rezip_ip_unchecked(un, patched)
                    result["patched_ipa"] = str(patched)
            _safe_rmtree(un)
        except Exception as exc:  # noqa: BLE001
            rec("static", "vá tĩnh", {"ok": False, "error": str(exc)})
    elif st and not st.get("run"):
        rec("static", "vá tĩnh", None, skipped=st.get("skip_reason") or "không an toàn")

    # ── C2: dump hook (khi binary mã hoá) ─────────────────────────────────
    st = run_map.get("dump")
    if st and _vip is not None:
        try:
            hook_dir = _mkdir(out_dir / "hooks")
            cryptoff = 0
            cryptsize = 0
            binp = Path(facts.get("binary") or "")
            if binp.exists():
                smy = _rk.macho_summary(binp.read_bytes())
                cryptoff = int(smy.get("cryptoff") or 0)
                cryptsize = int(smy.get("cryptsize") or 0)
            js = _vip.gen_dump_hook(bundle, cryptoff, cryptsize)
            (hook_dir / "dump.js").write_text(js, "utf-8")
            ok = bool(_vip.js_sanity(js).get("ok", True))
            rec("dump", "hook dump bộ nhớ", {"ok": ok}, note="hooks/dump.js")
        except Exception as exc:  # noqa: BLE001
            rec("dump", "hook dump bộ nhớ", {"ok": False, "error": str(exc)})

    # ── C3: server key SOP ────────────────────────────────────────────────
    st = run_map.get("serverkey", {})
    if st.get("run"):
        try:
            sk_work = work / f"sk_{_now()}"
            res = _rk.serverkey_sop(ipa, sk_work, udid or None)
            rec("serverkey", "server-key SOP", res,
                note=f"{len(res.get('notes') or [])} ghi chú")
            if res.get("ok"):
                result["artifacts"]["serverkey_zip"] = res.get("artifacts_zip") or ""
                result["artifacts"]["serverkey_report"] = res.get("report") or ""
                if res.get("patched_ipa") and not result.get("patched_ipa"):
                    result["patched_ipa"] = res["patched_ipa"]
                    patched = Path(res["patched_ipa"])
        except Exception as exc:  # noqa: BLE001
            rec("serverkey", "server-key SOP", {"ok": False, "error": str(exc)})
    elif st:
        rec("serverkey", "server-key SOP", None, skipped=st.get("skip_reason") or "")

    # ── C4: hook pack ─────────────────────────────────────────────────────
    st = run_map.get("hooks", {})
    if st and _vip is not None:
        try:
            kit = _vip.build_kit(ipa, work, udid, mock_host, port, cls or None)
            rec("hooks", "hook pack", kit,
                note=f"bundle={kit.get('config', {}).get('bundle_id') or bundle}")
            if kit.get("ok"):
                result["artifacts"]["kit"] = str(kit.get("kit") or "")
                result["artifacts"]["kit_zip"] = str(kit.get("zip") or "")
                result["artifacts"]["js_checks"] = kit.get("js_checks") or {}
        except Exception as exc:  # noqa: BLE001
            rec("hooks", "hook pack", {"ok": False, "error": str(exc)})

    # ── C5: phân tích sâu ─────────────────────────────────────────────────
    st = run_map.get("deepen", {})
    if st and _deep is not None and deep:
        try:
            ana = _deep.analyze(ipa, deep=True, xref_limit=160)
            rec("deepen", "phân tích sâu", ana,
                note=f"{len(ana.get('objc') or [])} class ObjC")
            if ana.get("ok"):
                ad = _mkdir(out_dir / "analysis")
                (ad / "analysis.json").write_text(_deep.report_json(ana), "utf-8")
                (ad / "BAO_CAO_PHAN_TICH.md").write_text(_deep.report_md(ana), "utf-8")
                result["artifacts"]["analysis_dir"] = str(ad)
        except Exception as exc:  # noqa: BLE001
            rec("deepen", "phân tích sâu", {"ok": False, "error": str(exc)})

    # ── C6: ký lại ────────────────────────────────────────────────────────
    st = run_map.get("resign", {})
    if st.get("run") and patched and do_sign and _vip is not None:
        try:
            sg = _vip.resign_ipa(patched, work, bundle_id=bundle,
                                 entitlements_extra={"get-task-allow": True})
            if sg.get("ok"):
                rec("resign", "ký lại IPA", sg, note=str(sg.get("artifact") or ""))
            else:
                _hint = str(sg.get("hint") or "").strip()
                _note = _hint or "máy này thiếu ldid/codesign — strip chữ ký xong, ký trên macOS bằng tools/resign.sh"
                rec("resign", "ký lại IPA", None, skipped=_note)
                result["notes"].append("resign: " + _note)
            if sg.get("ok") and sg.get("artifact"):
                result["patched_ipa"] = str(sg["artifact"])
        except Exception as exc:  # noqa: BLE001
            rec("resign", "ký lại IPA", {"ok": False, "error": str(exc)})
    elif st:
        rec("resign", "ký lại IPA", None, skipped=st.get("skip_reason") or "chưa có bản vá")

    # ── C7: đường legacy (đối chiếu) ─────────────────────────────────────
    st = run_map.get("legacy_static")
    if st and _rk is not None:
        try:
            lw = work / f"legacy_{_now()}"
            res = _rk.crack_ipa_static_safe(ipa, lw)
            rec("legacy_static", "crack_static 2.3", res)
        except Exception as exc:  # noqa: BLE001
            rec("legacy_static", "crack_static 2.3", {"ok": False, "error": str(exc)})

    # ── C8: gói 1 zip ─────────────────────────────────────────────────────
    report = report_md(result)
    result["report"] = report
    rep_path = out_dir / "00-BAO-CAO-AUTO.md"
    rep_path.write_text(report, "utf-8")
    _copy_in(Path(result.get("patched_ipa") or ""), out_dir / "03-patched" / (Path(result.get("patched_ipa") or "patched.ipa").name))
    kit_dir = Path(result["artifacts"].get("kit") or "")
    if kit_dir.exists():
        try:
            shutil.copytree(kit_dir, out_dir / "02-kit", dirs_exist_ok=True)
        except Exception:
            pass
    skz = Path(result["artifacts"].get("serverkey_zip") or "")
    if skz.exists():
        _copy_in(skz, out_dir / "04-serverkey" / skz.name)
    (out_dir / "steps.json").write_text(json.dumps(
        {"facts": {k: v for k, v in facts.items() if k != "notes"},
         "plan": plan, "steps": result["steps"]}, ensure_ascii=False, indent=1,
        default=str), "utf-8")
    zip_path = work / f"AUTO-CRACK-{re.sub(r'[^A-Za-z0-9_.-]', '_', ipa.stem)[:40]}-{stamp}.zip"
    try:
        _zip_dir(out_dir, zip_path)
        result["zip"] = str(zip_path)
        result["ok"] = True
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"nén zip lỗi: {exc}"
    result["finished"] = _now()
    result["duration"] = result["finished"] - stamp
    return result


# ═══════════════════════════════════════════════════════════════════════════
# 4. BÁO CÁO
# ═══════════════════════════════════════════════════════════════════════════
def _icon(step: Dict[str, Any]) -> str:
    if step.get("skipped"):
        return "⏭"
    return "✅" if step.get("ok") else "❌"


def report_md(res: Dict[str, Any]) -> str:
    f = res.get("facts") or {}
    L: List[str] = []
    L.append(f"# V89 AUTO-CRACK — BÁO CÁO ({VERSION})")
    L.append("")
    L.append(f"- file: `{f.get('name') or Path(res.get('ipa', '')).name}` "
             f"({(f.get('size') or 0) / 1048576:.1f} MB)")
    if not res.get("ok") and res.get("error"):
        L.append(f"- ❌ {res['error']}")
    L.append(f"- mode: `{res.get('mode')}`")
    L.append("")
    L.append("## 1. Dữ kiện dò được")
    L.append(f"- bundle id: `{f.get('bundle_id') or '?'}`   version: `{f.get('version') or '?'}`   min iOS: `{f.get('min_os') or '?'}`")
    L.append(f"- FairPlay: **{'BẬT (cần dump/decrypt)' if f.get('encrypted') else 'tắt (vá tĩnh được)'}**   "
             f"arch: {', '.join(f.get('arch') or []) or '?'}   fat: {f.get('fat')}")
    L.append(f"- framework: {', '.join(f.get('frameworks') or [])[:300] or '—'}")
    L.append(f"- dylib: {', '.join(f.get('dylibs') or [])[:200] or '—'}")
    L.append(f"- chữ ký: {'có' if f.get('has_signature') else 'không'}   provisioning: {'có' if f.get('has_provision') else 'không'}")
    if f.get("endpoints"):
        L.append("- endpoint:")
        for u in f["endpoints"][:12]:
            L.append(f"  - `{u}`")
    if f.get("jwts"):
        L.append(f"- JWT nhúng: {len(f['jwts'])} (vd `{f['jwts'][0][:40]}…`)")
    if f.get("key_hits"):
        L.append(f"- từ khoá bản quyền: {', '.join(f['key_hits'])}")
    if f.get("biz"):
        L.append(f"- dấu hiệu SDK: {f['biz']}")
    L.append("")
    L.append("## 2. Kế hoạch đã chọn")
    for i, s in enumerate(res.get("plan") or [], 1):
        L.append(f"{i}. **{s['title']}** — {s['why']}"
                 + (f"  \n   ⏭ _bỏ qua: {s['skip_reason']}_" if s.get("skip_reason") else ""))
    L.append("")
    L.append("## 3. Đã chạy")
    for s in res.get("steps") or []:
        tail = ""
        if s.get("skipped"):
            tail = f" — bỏ qua: {s['skipped']}"
        elif s.get("error"):
            tail = f" — lỗi: {s['error']}"
        elif s.get("note"):
            tail = f" — {s['note']}"
        L.append(f"- {_icon(s)} {s['title']}{tail}")
    L.append("")
    patched = res.get("patched_ipa")
    L.append("## 4. Kết quả")
    L.append(f"- IPA đã vá: `{Path(patched).name}`" if patched else "- IPA đã vá: chưa có (xem mục 3)")
    L.append(f"- thời gian: {res.get('duration', 0)}s")
    L.append("")
    L.append("## 5. Bước tiếp theo trên máy thật")
    _next: List[str] = []
    if f.get("encrypted"):
        _next.append("Chạy `frida -U -f <bundle_id> -l hooks/dump.js` để dump binary đã giải mã.")
        _next.append("Thay binary trong `Payload/*.app/`, chạy lại auto (lúc đó cryptid=0 → vá tĩnh được).")
    _next.append("Cài hook: `frida -U -f <bundle_id> -l hooks/full_hook.js` (net + crypto + sig + license + udid).")
    _next.append("Bắt request: chạy `tools/capture_host.py`, mở app, rồi `tools/decrypt_capture.py capture.jsonl`.")
    _next.append("Mock license: `python3 tools/mock_server.py --port 8080 --udid <udid>` rồi cài lại IPA đã ký.")
    for _i, _t in enumerate(_next, 1):
        L.append(f"{_i}. {_t}")
    L.append("")
    L.append("_Báo cáo do V89 AUTO-CRACK sinh tự động; mọi thay đổi đều có backup trong thư mục bước._")
    return "\n".join(L)


def summary_line(res: Dict[str, Any]) -> str:
    """1 dòng cho telegram."""
    if not res.get("ok"):
        return f"❌ {res.get('error') or 'lỗi'}"
    done = [s for s in res.get("steps") or [] if s.get("ok")]
    skip = [s for s in res.get("steps") or [] if s.get("skipped")]
    bad = [s for s in res.get("steps") or [] if not s.get("ok") and not s.get("skipped")]
    return (f"✅ {len(done)} bước xong · ⏭ {len(skip)} bỏ qua · ❌ {len(bad)} lỗi "
            f"· {(res.get('duration') or 0)}s")


# ═══════════════════════════════════════════════════════════════════════════
# 5. CLI
# ═══════════════════════════════════════════════════════════════════════════
def _main(argv: Optional[List[str]] = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description="V89 auto crack pipeline")
    ap.add_argument("cmd", choices=["plan", "run", "probe"])
    ap.add_argument("ipa")
    ap.add_argument("--udid", default="")
    ap.add_argument("--mock", default="")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--mode", default="auto", choices=["auto", "full"])
    ap.add_argument("--work", default="")
    ap.add_argument("--no-sign", action="store_true")
    ap.add_argument("--no-deep", action="store_true")
    a = ap.parse_args(argv)
    ipa = Path(a.ipa)
    work = Path(a.work) if a.work else Path("autocrack_out")
    if a.cmd == "probe":
        print(json.dumps(probe(ipa, work), ensure_ascii=False, indent=1, default=str))
        return 0
    if a.cmd == "plan":
        facts = probe(ipa, work)
        print(json.dumps(build_plan(facts, a.mode), ensure_ascii=False, indent=1))
        return 0
    res = run(ipa, work, a.udid, a.mock, a.port, a.mode, not a.no_sign, not a.no_deep)
    print(summary_line(res))
    print(res.get("report") or res.get("error") or "")
    if res.get("zip"):
        print(f"\n📦 {res['zip']}")
    return 0 if res.get("ok") else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_main())
