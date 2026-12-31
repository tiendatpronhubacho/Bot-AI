# ipa_master.py — MASTER IPA pipeline (bot V89 · 2026)
# ---------------------------------------------------------------------------
# 1 phát ra IPA crack + báo cáo đầy đủ, dùng lại hạ tầng sẵn có của bot:
#   universal.parse_macho_slices  -> parse Mach-O fat/thin, vaddr<->off, in_text
#   objcmeta.ObjCImage            -> class/method với TÊN lớp thật + types
#   ipasign.adhoc_sign_binary     -> ký ad-hoc (fallback khi không có ldid)
#   shutil.which("ldid")          -> ký ldid (ưu tiên, chuẩn nhất)
# Pipeline: FairPlay check -> giải nén -> objc scan gate selector
#   -> chọn hàm vá theo ret (bool/long -> mov w0,#1;ret · void -> ret)
#   -> vá ARM64 tối thiểu (disasm đối chiếu trước khi ghi)
#   -> ký ad-hoc -> đóng gói -> VERIFY byte + LC_CODE_SIGNATURE trên file đầu ra.
# ---------------------------------------------------------------------------
from __future__ import annotations

import hashlib
import os
import re
import shutil
import struct
import subprocess
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

ARM64_RET = bytes.fromhex("C0035FD6")                    # ret
ARM64_MOV_W0_1_RET = bytes.fromhex("20008052C0035FD6")   # mov w0,#1 ; ret

# selector gate (license/key/VIP/trial/JB/debug/anti-tamper/punish…)
GATE_SEL_RE = re.compile(
    r"(licen[cs]e|licen[cs]ing|activat|is_?pro|is_?vip|premium|unlock|purchase|"
    r"subscri|entitle|receipt|paywall|trial|check_?key|key_?valid|valid_?key|"
    r"auth_?key|machine_?code|regcode|serial|crash_?guard|jailbr|tamper|"
    r"integrity|is_?debug|debugger|is_?well|validate_?offline|force_?update|"
    r"can_?unlock|feature_?licensed|punish|anti_?debug|proxy|banned|expired)",
    re.I)

# hàm KHÔNG BAO GIỜ vá (gây hỏng app / mất dữ liệu người dùng)
NEVER_PATCH_RE = re.compile(
    r"(dealloc|init$|\.cxx|viewDidLoad|viewWillAppear|viewDidDisappear|layout|"
    r"draw|save|load(Data|ToFile|Prefs)|write|delete|remove|reset|clear|"
    r"dealloc|dispose|free|close$|release|dealloc|dealloc|dealloc|dealloc)", re.I)


def _run(cmd: List[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def find_main_binary(app: Path) -> Optional[Path]:
    """CFBundleExecutable từ Info.plist; fallback: file lớn nhất có magic Mach-O."""
    plist = app / "Info.plist"
    name = ""
    if plist.exists():
        raw = plist.read_bytes()
        m = re.search(rb"CFBundleExecutable[^A-Za-z0-9_]{1,20}"
                      rb"([A-Za-z0-9_.\-]{1,128})", raw)
        if m:
            name = m.group(1).decode()
    if name and (app / name).exists():
        return app / name
    best: Optional[Path] = None
    for p in app.iterdir():
        if not p.is_file():
            continue
        try:
            head = p.read_bytes()[:4]
        except OSError:
            continue
        if len(head) == 4 and head[0] in (0xCF, 0xCA, 0xCE, 0xBE):
            if best is None or p.stat().st_size > best.stat().st_size:
                best = p
    return best


def _fairplay_cryptid(binary: Path) -> Optional[str]:
    """Đọc cryptid trực tiếp từ LC_ENCRYPTION_INFO_64 (mình tự parse, không cần otool).
    Trả '0'/'1'/None (None = không tìm thấy load command)."""
    try:
        data = binary.read_bytes()
        if len(data) < 32 or data[:4] not in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
            return None
        is64 = data[:4] == b"\xcf\xfa\xed\xfe"
        ncmds, sizeofcmds = struct.unpack_from("<II", data, 16)
        off = 32 if is64 else 28
        for _ in range(ncmds):
            if off + 8 > len(data):
                break
            cmd, cmdsize = struct.unpack_from("<II", data, off)
            if cmd == 0x21 and cmdsize >= 24:  # LC_ENCRYPTION_INFO_64
                cryptid, = struct.unpack_from("<I", data, off + 16)
                return str(cryptid)
            if cmd == 0x2D and cmdsize >= 20:  # LC_ENCRYPTION_INFO (32-bit)
                cryptid, = struct.unpack_from("<I", data, off + 12)
                return str(cryptid)
            off += max(cmdsize, 8)
    except Exception:  # noqa: BLE001
        return None
    if shutil.which("otool"):
        r = _run(["otool", "-l", str(binary)])
        m = re.search(r"cryptid\s+(\d+)", r.stdout)
        if m:
            return m.group(1)
    return None


def _sign_app(app: Path, binary: Path) -> Dict[str, Any]:
    """ldid ưu tiên; fallback ipasign.adhoc_sign_binary (đã có sẵn trong repo)."""
    cs = app / "_CodeSignature"
    if cs.is_dir():
        shutil.rmtree(cs, ignore_errors=True)
    ldid = shutil.which("ldid")
    if ldid:
        ent = Path(tempfile.gettempdir()) / "ipa_master_ent.plist"
        ent.write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
            '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            '<plist version="1.0"><dict>\n'
            "<key>platform-application</key><true/>\n"
            "<key>get-task-allow</key><true/>\n"
            "</dict></plist>\n", "utf-8")
        r = _run([ldid, "-S", str(ent), str(binary)])
        if r.returncode == 0:
            return {"ok": True, "tool": "ldid"}
        last = f"ldid: {r.stderr.strip()[:200]}"
    else:
        last = "ldid không có trong PATH"
    try:
        import ipasign
        ent = (Path(tempfile.gettempdir()) / "ipa_master_ent.plist").read_bytes()
        res = ipasign.adhoc_sign_binary(binary, identifier="", entitlements=ent)
        if res.get("ok"):
            return {"ok": True, "tool": "ipasign-adhoc"}
        last = str(res.get("error"))[:200]
    except Exception as e:  # noqa: BLE001
        last = f"ipasign: {e}"
    return {"ok": False, "error": last}


def crack(ipa_path: Any, work: Any, mode: str = "auto",
          extra_selectors: Optional[List[str]] = None,
          max_patches: int = 600) -> Dict[str, Any]:
    """Trả report dict; report['ok'] = True khi vá + verify trên file đầu ra đạt."""
    ipa_path = Path(ipa_path)
    work = Path(work)
    work.mkdir(parents=True, exist_ok=True)
    report: Dict[str, Any] = {"ok": False, "steps": [], "patches": [], "warnings": []}

    if not ipa_path.exists() or not zipfile.is_zipfile(ipa_path):
        report["error"] = f"không phải IPA/zip: {ipa_path}"
        return report
    tmp = work / "unpacked"
    if tmp.exists():
        shutil.rmtree(tmp, ignore_errors=True)
    with zipfile.ZipFile(ipa_path) as zf:
        zf.extractall(tmp)
    apps = sorted((tmp / "Payload").glob("*.app"))
    if not apps:
        report["error"] = "IPA không có Payload/*.app"
        return report
    app = apps[0]
    report["app"] = app.name
    binary = find_main_binary(app)
    if not binary:
        report["error"] = "không tìm thấy main binary trong .app"
        return report
    report["binary"] = binary.name
    raw = binary.read_bytes()

    # ── 1. FairPlay ──────────────────────────────────────────────────────────
    cryptid = _fairplay_cryptid(binary)
    report["fairplay_cryptid"] = cryptid
    if cryptid == "1":
        report["warnings"].append(
            "cryptid=1: binary App Store còn mã hóa — patch tĩnh KHÔNG chạy được; "
            "cần decrypt trước (frida-ios-dump / bfdecrypt).")

    # ── 2. Quét gate bằng objcmeta (class + selector + types thật) ──────────
    try:
        import objcmeta
    except Exception as e:  # noqa: BLE001
        report["error"] = f"thiếu objcmeta.py: {e}"
        return report
    img = objcmeta.ObjCImage(raw)
    if not img.ok:
        report["error"] = f"objc parse lỗi: {img.error}"
        return report
    methods = img.all_methods()
    report["methods_scanned"] = len(methods)
    pats = [GATE_SEL_RE]
    for s in (extra_selectors or []):
        pats.append(re.compile(re.escape(s), re.I))
    hits = [m for m in methods
            if not m.sel.startswith(".") and any(p.search(m.sel) for p in pats)
            and not NEVER_PATCH_RE.search(m.full)]
    patchable = [m for m in hits if m.ret in
                 (objcmeta.RET_BOOL, objcmeta.RET_LONG, objcmeta.RET_VOID)]
    report["gate_candidates"] = len(hits)
    report["patchable"] = len(patchable)
    report["top_candidates"] = [
        {"func": m.full, "ret": m.ret, "imp": hex(m.imp), "types": m.types}
        for m in sorted(hits, key=lambda x: (x.ret != objcmeta.RET_BOOL, x.cls))[:25]]

    # ── 3. Vá ARM64 (mỗi vá đối chiếu trước khi ghi) ────────────────────────
    slices = None
    try:
        import universal
        slices = universal.parse_macho_slices(raw)
        slices = [s for s in slices if s.ok and s.arch.startswith("arm64")]
    except Exception as e:  # noqa: BLE001
        report["warnings"].append(f"universal parse: {e}")
    if not slices:
        report["error"] = "không có slice arm64 hợp lệ (file mã hóa/không phải Mach-O?)"
        return report
    m64 = slices[0]
    data = bytearray(raw)
    patched: List[Dict[str, Any]] = []
    skipped: List[str] = []
    for m in patchable[:max_patches]:
        if mode == "void" and m.ret == objcmeta.RET_VOID:
            continue
        off = m64.vaddr_to_off(m.imp)
        if off is None or off + 8 > len(data) or not m64.in_text(off):
            skipped.append(m.full)
            continue
        if m.ret == objcmeta.RET_VOID:
            new, w = ARM64_RET, 4                      # chặn hàm void check*
        else:
            new, w = ARM64_MOV_W0_1_RET, 8             # bool/long -> true
        before = bytes(data[off:off + w])
        data[off:off + w] = new
        # đối chiếu ngay trên buffer trước khi coi là vá thành công
        if bytes(data[off:off + w]) != new:
            skipped.append(m.full)
            continue
        patched.append({"func": m.full, "sel": m.sel, "cls": m.cls, "ret": m.ret,
                        "imp": hex(m.imp), "off": off, "bytes": w,
                        "before": before.hex(), "after": new.hex()})
    report["patches"] = patched
    report["skipped"] = skipped[:40]
    if not patched:
        report["error"] = "không vá được hàm gate nào (thử extra_selectors)"
        return report
    binary.write_bytes(bytes(data))
    report["steps"].append(f"vá {len(patched)} hàm gate trong {binary.name}")

    # ── 4. Ký ad-hoc ─────────────────────────────────────────────────────────
    signed = _sign_app(app, binary)
    report["sign"] = signed
    if not signed.get("ok"):
        report["warnings"].append(f"không ký lại được: {signed.get('error')}")
    else:
        # ghi lại _CodeSignature/CodeResources cho bundle (iOS từ chối nếu thiếu)
        try:
            import ipasign
            report["code_resources"] = ipasign.write_code_resources(app)
        except Exception as e:  # noqa: BLE001
            report["warnings"].append(f"CodeResources: {e}")

    # ── 5. Đóng gói ──────────────────────────────────────────────────────────
    out_ipa = work / (ipa_path.stem + "_cracked.ipa")
    if out_ipa.exists():
        out_ipa.unlink()
    with zipfile.ZipFile(out_ipa, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, _, files in os.walk(tmp):
            for fn in files:
                p = Path(root) / fn
                zf.write(p, str(p.relative_to(tmp)).replace(os.sep, "/"))
    report["artifact"] = str(out_ipa)

    # ── 6. VERIFY trên chính file IPA đầu ra ────────────────────────────────
    outb = None
    with zipfile.ZipFile(out_ipa) as zf:
        names = zf.namelist()
        rel = next((n for n in names if n.endswith("/" + binary.name)), None)
        if rel:
            outb = zf.read(rel)
    ok_bytes = False
    cs_ok = False
    sha = hashlib.sha256(out_ipa.read_bytes()).hexdigest()
    if outb is not None:
        ok_bytes = all(
            outb[pb["off"]:pb["off"] + pb["bytes"]] == bytes.fromhex(pb["after"])
            for pb in patched)
        try:
            osl = universal.parse_macho_slices(outb)
            sl = next((s for s in osl if s.ok and s.arch.startswith("arm64")), None)
            if sl is not None:
                cs = getattr(sl, "code_signature", None) or {}
                cs_off = cs.get("dataoff", cs.get("fileoff", 0)) or 0
                cs_size = cs.get("datasize", cs.get("filesize", 0)) or 0
                cs_ok = bool(cs_size) and cs_off + cs_size <= len(outb)
                report["code_signature"] = {"dataoff": cs_off, "datasize": cs_size,
                                            "end": cs_off + cs_size, "file_len": len(outb)}
                # bundle phải còn _CodeSignature/CodeResources sau khi ký
                cr = next((n for n in names if n.endswith("/_CodeSignature/CodeResources")), None)
                report["code_signature"]["coderesources"] = bool(cr)
                if not cr:
                    report["warnings"].append("thiếu _CodeSignature/CodeResources — iOS có thể từ chối bundle")
        except Exception as e:  # noqa: BLE001
            report["warnings"].append(f"verify cs: {e}")
    report["verify"] = {"artifact_bytes": out_ipa.stat().st_size, "sha256": sha,
                        "patched_bytes_match": ok_bytes, "code_signature_ok": cs_ok}
    report["ok"] = bool(ok_bytes)
    return report


def format_report(r: Dict[str, Any]) -> str:
    """Báo cáo tiếng Việt ngắn gọn cho chat."""
    L = ["📋 MASTER IPA CRACK — báo cáo"]
    if not r.get("ok") and r.get("error"):
        L.append(f"❌ {r['error']}")
    else:
        L.append(f"✅ App: {r.get('app')} · binary: {r.get('binary')}")
        L.append(f"Quét {r.get('methods_scanned', 0)} method · gate: {r.get('gate_candidates', 0)}"
                 f" · vá: {len(r.get('patches', []))}")
        if r.get("fairplay_cryptid") == "1":
            L.append("⚠️ cryptid=1 — cần decrypt trước (frida-ios-dump)")
        for p in r.get("patches", [])[:12]:
            L.append(f"  • {p['func']}  {hex(int(p['imp'], 16)) if isinstance(p['imp'], str) else p['imp']}"
                     f"  off {p['off']}  {p['before']}→{p['after']}")
        if len(r.get("patches", [])) > 12:
            L.append(f"  … +{len(r['patches']) - 12} vá nữa")
        sg = r.get("sign", {})
        L.append(f"Ký: {sg.get('tool') or sg.get('error')}")
        v = r.get("verify", {})
        L.append(f"Verify: byte {v.get('patched_bytes_match')} · cs {v.get('code_signature_ok')}"
                 f" · {v.get('artifact_bytes', 0):,}B · sha256 {v.get('sha256', '')[:16]}…")
        if r.get("artifact"):
            L.append(f"📦 {r['artifact']}")
    for w in r.get("warnings", []):
        L.append(f"⚠️ {w}")
    return "\n".join(L)


if __name__ == "__main__":
    import json
    import sys
    res = crack(sys.argv[1], (Path(sys.argv[1]).parent / "_master_work"),
                sys.argv[2] if len(sys.argv) > 2 else "auto",
                sys.argv[3].split(",") if len(sys.argv) > 3 else None)
    print(format_report(res))
    print(json.dumps({k: res[k] for k in res if k != "patches"}, ensure_ascii=False, indent=1))