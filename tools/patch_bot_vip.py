#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""patch_bot_vip.py — gắn module rekit_vip (VIP key crack kit) vào bot.py.

Chèn: import · 6 lệnh Telegram · 6 tool cho agent · menu.
Idempotent: chạy 2 lần không nhân đôi (kiểm tra marker).
"""
from pathlib import Path
import sys

BOT = Path("bot.py")
src = BOT.read_text("utf-8")
if "rekit_vip" in src and "VIP_KEY_COMMANDS" in src:
    print("đã patch rồi, bỏ qua")
    sys.exit(0)

# ───────────────────────────────────────────────────── 1. import
anchor = """try:
    import srcpatch as _srcpatch  # type: ignore
except Exception:  # pragma: no cover
    _srcpatch = None  # type: ignore
"""
add_import = anchor + '''
# ── 2.4: VIP IPA KEY CRACK KIT (phân loại key · bắt/giải mã request · hook sig · ký lại) ──
try:
    import rekit_vip as _vip  # type: ignore
except Exception:  # pragma: no cover
    _vip = None  # type: ignore
'''
assert anchor in src, "không thấy anchor import"
src = src.replace(anchor, add_import, 1)

# ───────────────────────────────────────────────────── 2. lệnh Telegram
cmd_anchor = "# ── 2.3 · mục 3: sửa source đa ngôn ngữ trong zip ───────────────────────────"
assert cmd_anchor in src, "không thấy anchor lệnh"

commands = '''# ═══════════════════════════════════════════════════════════════════════════════
# 2.4 · VIP_KEY_COMMANDS — CRACK KEY IPA + SERVER KEY (bản đầy đủ, chống crash)
#   /keyvip · /keyclass · /hookvip · /mockvip · /resignvip · /decryptvip · /offsetfix
# ═══════════════════════════════════════════════════════════════════════════════
VIP_USAGE = (
    "🔑 <b>VIP KEY CRACK KIT</b> — crack IPA có server key, chống crash\\n"
    "Gửi file <code>.ipa</code> lên trước, rồi:\\n"
    "• <code>/keyvip [udid]</code> — full: phân loại key → hook → patch → ký lại → mock + báo cáo\\n"
    "• <code>/keyclass</code> — chỉ chẩn đoán loại key (UDID / JWT / license / FairPlay…)\\n"
    "• <code>/hookvip [udid]</code> — sinh bộ hook Frida (net · crypto · sig · license · udid)\\n"
    "• <code>/mockvip [port]</code> — sinh mock license server (replay + mã hoá lại)\\n"
    "• <code>/resignvip</code> — strip chữ ký cũ + entitlements + ký lại\\n"
    "• <code>/decryptvip &lt;base64|hex&gt; [key_hex]</code> — giải mã 1 blob\\n"
    "• <code>/decryptvip capture.jsonl</code> — giải mã cả file capture của hook\\n"
    "• <code>/offsetfix &lt;vaddr&gt; &lt;expect_hex&gt; &lt;new_hex&gt;</code> — vá 1 chỗ, tự dò offset lệch"
)


def _vip_work(user_id: int, name: str) -> Path:
    return user_dir(user_id) / "vip" / f"{slugify(name)}_{int(time.time())}"


@dp.message(Command("keyvip"))
async def cmd_keyvip(message: Message, command: CommandObject) -> None:
    if _vip is None:
        return await send_html(message.chat.id, "❌ thiếu module rekit_vip.py")
    path = await _need_file(message)
    if not path or not zipfile.is_zipfile(path):
        return await send_html(message.chat.id, VIP_USAGE)
    arg = (command.args or "").strip()
    udid = arg.split()[0] if arg else ""
    work = _vip_work(message.from_user.id, path.stem)
    note = await bot.send_message(
        message.chat.id,
        "🔬 B1/4 · phân loại server key (UDID / JWT / license / FairPlay) + bóc endpoint…")
    try:
        res = await run_in_thread(_vip.vip_pipeline, path, work, udid)
    except Exception as exc:  # noqa: BLE001
        log.exception("keyvip lỗi")
        return await send_html(message.chat.id, f"❌ lỗi xử lý: {html_escape(str(exc)[:300])}")
    if not res.get("ok"):
        await note.edit_text(f"❌ {res.get('error')}")
        return await send_html(message.chat.id,
                               "Gợi ý: file phải là <code>.ipa</code> thật (Payload/*.app). "
                               "Gõ /keyclass để xem chẩn đoán chi tiết.")
    with contextlib.suppress(Exception):
        await note.edit_text(f"✅ xong · {_vip.summarize(res)}")
    await send_html(message.chat.id, truncate(res.get("report") or "", 3200))
    if res.get("zip") and Path(res["zip"]).exists():
        await send_doc(message.chat.id, Path(res["zip"]), "📦 VIP kit (hooks + tools + báo cáo)")
    if res.get("patched_ipa") and Path(res["patched_ipa"]).exists():
        await send_doc(message.chat.id, Path(res["patched_ipa"]), "💊 IPA đã patch")


@dp.message(Command("keyclass"))
async def cmd_keyclass(message: Message) -> None:
    if _vip is None:
        return await send_html(message.chat.id, "❌ thiếu module rekit_vip.py")
    path = await _need_file(message)
    if not path or not zipfile.is_zipfile(path):
        return await send_html(message.chat.id, VIP_USAGE)
    work = _vip_work(message.from_user.id, path.stem)
    res = await run_in_thread(_vip.classify_ipa, path, work)
    if not res.get("ok"):
        return await send_html(message.chat.id, f"❌ {html_escape(str(res.get('error')))}")
    await send_html(message.chat.id, "<pre>" + html_escape(truncate(res.get("report") or "", 3600)) + "</pre>")


@dp.message(Command("hookvip"))
async def cmd_hookvip(message: Message, command: CommandObject) -> None:
    if _vip is None:
        return await send_html(message.chat.id, "❌ thiếu module rekit_vip.py")
    path = await _need_file(message)
    if not path:
        return await send_html(message.chat.id, VIP_USAGE)
    arg = (command.args or "").strip()
    udid = arg.split()[0] if arg else ""
    work = _vip_work(message.from_user.id, path.stem)
    note = await bot.send_message(message.chat.id, "📜 đang sinh hook Frida…")
    kit = await run_in_thread(_vip.build_kit, path, work, udid)
    if not kit.get("ok"):
        await note.edit_text(f"❌ {kit.get('error')}")
        return
    bad = [k for k, v in (kit.get("js_checks") or {}).items() if not v.get("ok")]
    z = Path(kit["kit"]) / "hooks.zip"
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in (Path(kit["kit"]) / "hooks").glob("*.js"):
            zf.write(f, f.name)
    await note.edit_text("✅ hook xong")
    await send_html(
        message.chat.id,
        f"📜 <b>Hook pack</b> — bundle <code>{html_escape(kit['config'].get('bundle_id') or '?')}</code>\\n"
        f"UDID ghim: <code>{html_escape(kit['config'].get('udid') or '')}</code>\\n"
        f"JS syntax: {'OK' if not bad else 'LỖI ' + ', '.join(bad)}\\n"
        "Chạy: <code>frida -U -f &lt;bundle&gt; -l full_hook.js --no-pause</code>")
    await send_doc(message.chat.id, z, "📜 hooks.zip")


@dp.message(Command("mockvip"))
async def cmd_mockvip(message: Message, command: CommandObject) -> None:
    if _vip is None:
        return await send_html(message.chat.id, "❌ thiếu module rekit_vip.py")
    path = _current_file(message.from_user.id)
    arg = (command.args or "").strip()
    port = int(arg) if arg.isdigit() else 8080
    endpoints, bundle, kind = [], "", "unknown"
    if path and zipfile.is_zipfile(path):
        work = _vip_work(message.from_user.id, path.stem)
        cls = await run_in_thread(_vip.classify_ipa, path, work)
        if cls.get("ok"):
            endpoints = cls.get("endpoints") or []
            bundle = cls.get("bundle_id") or ""
            kind = cls.get("kind") or "unknown"
    code = _vip.gen_mock_server(port, endpoints, "", bundle, kind,
                                path.name if path else "")
    out_dir = user_dir(message.from_user.id) / "vip"
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / "mock_server.py"
    out.write_text(code, "utf-8")
    await send_html(
        message.chat.id,
        f"🧪 <b>Mock license server</b> · port {port}\\n"
        f"Bundle: <code>{html_escape(bundle or '?')}</code> · loại key: {html_escape(kind)}\\n"
        f"Endpoint seed: {len(endpoints)}\\n"
        "Chạy: <code>python3 mock_server.py --replay capture.jsonl</code>\\n"
        "Trỏ app về mock: <code>frida -U -f &lt;bundle&gt; -l redirect_hook.js</code>")
    await send_doc(message.chat.id, out, "🧪 mock_server.py")


@dp.message(Command("resignvip"))
async def cmd_resignvip(message: Message) -> None:
    if _vip is None:
        return await send_html(message.chat.id, "❌ thiếu module rekit_vip.py")
    path = await _need_file(message)
    if not path or not zipfile.is_zipfile(path):
        return await send_html(message.chat.id, VIP_USAGE)
    note = await bot.send_message(message.chat.id, "🖋 strip chữ ký cũ + entitlements…")
    res = await run_in_thread(_vip.resign_ipa, path, _vip_work(message.from_user.id, path.stem))
    if res.get("ok"):
        await note.edit_text("✅ đã ký lại")
        await send_html(message.chat.id,
                        f"🖋 <b>Ký lại OK</b> bằng <code>{html_escape(str(res.get('tool')))}</code>")
    else:
        await note.edit_text("⚠️ đã strip chữ ký nhưng chưa ký được")
        await send_html(message.chat.id,
                        "🖋 Đã strip chữ ký cũ + tạo <code>entitlements.plist</code>.\\n"
                        "Máy này không có <code>ldid</code>/<code>codesign</code> (chỉ có trên macOS) → "
                        "dùng <code>tools/resign.sh</code> trong kit, hoặc sideload bằng AltStore/Sideloadly.")
    if res.get("artifact") and Path(res["artifact"]).exists():
        await send_doc(message.chat.id, Path(res["artifact"]), "📦 IPA đã strip/ký")


@dp.message(Command("decryptvip"))
async def cmd_decryptvip(message: Message, command: CommandObject) -> None:
    if _vip is None:
        return await send_html(message.chat.id, "❌ thiếu module rekit_vip.py")
    args = (command.args or "").strip().split()
    if not args:
        return await send_html(message.chat.id, VIP_USAGE)
    target = args[0]
    key_hex = args[1] if len(args) > 1 else ""
    keys = []
    if key_hex:
        raw = _vip._hexd(key_hex)
        if raw:
            keys = [raw]
        else:
            await send_html(message.chat.id, "⚠️ key không phải hex hợp lệ")
    if Path(target).exists():
        res = await run_in_thread(_vip.analyse_capture, Path(target), keys, [])
        if not res.get("ok"):
            return await send_html(message.chat.id, f"❌ {html_escape(str(res.get('error')))}")
        lines = [f"📥 {res['events']} event · giải được {res['decrypted']} body"]
        for it in (res.get("items") or [])[:8]:
            if not isinstance(it, dict):
                continue
            body = it.get("resp_body_dec") or it.get("body_dec") or it.get("resp_body_plain") or ""
            lines.append(f"· {html_escape(str(it.get('tag')))} {html_escape(str(it.get('url'))[:70])}"
                         + (f"\\n  <code>{html_escape(truncate(body, 300))}</code>" if body else ""))
        lines.append("\\nDùng lại key runtime: /decryptvip " + html_escape(Path(target).name) + " &lt;key_hex&gt;")
        return await send_html(message.chat.id, "\\n".join(lines))
    raw = _vip._b64d(target) or _vip._hexd(target)
    if not raw:
        return await send_html(message.chat.id, "❌ blob không phải base64/hex hợp lệ")
    res = await run_in_thread(_vip.decrypt_blob, raw, keys, [])
    if not res.get("ok"):
        return await send_html(message.chat.id, f"❌ {html_escape(str(res.get('error')))}")
    await send_html(
        message.chat.id,
        f"🔓 <b>Giải được</b> · {html_escape(str(res.get('how')))} · "
        f"mode {html_escape(str(res.get('mode') or '?'))}\\n"
        f"<code>{html_escape(truncate(res.get('text') or '', 3000))}</code>")


@dp.message(Command("offsetfix"))
async def cmd_offsetfix(message: Message, command: CommandObject) -> None:
    if _vip is None:
        return await send_html(message.chat.id, "❌ thiếu module rekit_vip.py")
    parts = (command.args or "").split()
    if len(parts) < 3:
        return await send_html(message.chat.id,
                               "Dùng: <code>/offsetfix &lt;vaddr|offset&gt; &lt;expect_hex&gt; &lt;new_hex&gt;</code>\\n"
                               "VD: <code>/offsetfix 0x1000041a0 00008052c0035fd6 20008052c0035fd6</code>")
    path = await _need_file(message)
    if not path:
        return
    try:
        where = int(parts[0], 16) if parts[0].lower().startswith("0x") else int(parts[0])
    except ValueError:
        return await send_html(message.chat.id, "❌ địa chỉ không hợp lệ")
    patch = {"label": "offsetfix", "expect": parts[1], "bytes": parts[2]}
    patch["vaddr" if where >= 0x100000000 else "offset"] = where
    res = await run_in_thread(_vip.patch_vip, path, [patch], _vip_work(message.from_user.id, path.stem))
    if not res.get("ok"):
        return await send_html(
            message.chat.id,
            f"❌ {html_escape(str(res.get('error')))}\\n"
            + ("\\n" + html_escape(str(res.get("failed"))) if res.get("failed") else ""))
    healed = res.get("healed") or []
    await send_html(
        message.chat.id,
        f"✅ vá {res.get('count')} chỗ · backup <code>{html_escape(Path(res.get('backup','')).name)}</code>"
        + (f"\\n🔧 auto-heal: {html_escape(str(healed))}" if healed else ""))


'''

src = src.replace(cmd_anchor, commands + cmd_anchor, 1)

# ───────────────────────────────────────────────────── 3. tool specs
spec_anchor = '''     "args": {"path": "string", "edits": "array|null", "instruction": "string|null"}},
]'''
assert spec_anchor in src, "không thấy anchor TOOL_SPECS"
specs = '''     "args": {"path": "string", "edits": "array|null", "instruction": "string|null"}},
    # ── 2.4 · VIP key crack kit (chống crash) ──
    {"name": "vip_key_scan",
     "description": "Phân loại server key IPA (UDID / JWT / HMAC / license-key / RevenueCat / "
                    "Firebase / Supabase / FairPlay) + endpoint + key ứng viên + kế hoạch crack.",
     "args": {"path": "string|null"}},
    {"name": "vip_key_pipeline",
     "description": "Chạy full quy trình crack key IPA: scan → sinh hook → patch bool (tự dò offset) "
                    "→ ký lại → mock server → zip kit + báo cáo.",
     "args": {"path": "string|null", "udid": "string|null"}},
    {"name": "vip_frida_hooks",
     "description": "Sinh hook Frida: SecKeyVerifySignature/SecKeyRawVerify, CC_SHA256/CC_MD5, "
                    "CCCrypt/CCHmac, license check ObjC+Swift, keychain, UDID pin, SSL unpin, redirect mock.",
     "args": {"path": "string|null", "udid": "string|null", "mock_host": "string|null"}},
    {"name": "vip_decrypt_blob",
     "description": "Giải mã blob (base64/hex) bằng key: AES-GCM/CBC/CTR/ECB, ChaCha20, RSA, XOR. "
                    "Không có key thì tự thử key bóc từ binary + XOR brute.",
     "args": {"blob": "string", "key": "string|null", "iv": "string|null"}},
    {"name": "vip_decrypt_capture",
     "description": "Đọc file capture.jsonl của hook → liệt kê request/response, giải mã body "
                    "(tự dùng key runtime bắt được từ CCCrypt/CCHmac).",
     "args": {"path": "string", "key": "string|null"}},
    {"name": "vip_mock_server",
     "description": "Sinh mock license server trả VIP cho mọi request, replay response thật, "
                    "mã hoá lại AES-GCM/CBC/XOR hoặc JWT HS256.",
     "args": {"path": "string|null", "port": "int=8080"}},
    {"name": "vip_patch_safe",
     "description": "Vá byte an toàn trong binary Mach-O: có expect, tự dò lại offset lệch, "
                    "chỉ vá __text, backup + verify + rollback. patches=[{vaddr|offset, expect, bytes, label}].",
     "args": {"path": "string", "patches": "array|null"}},
    {"name": "vip_resign_ipa",
     "description": "Strip chữ ký cũ + sinh entitlements + ký lại IPA bằng ldid/codesign rồi đóng gói.",
     "args": {"path": "string|null", "bundle_id": "string|null"}},
]'''
src = src.replace(spec_anchor, specs, 1)

# ───────────────────────────────────────────────────── 4. handlers dict
h_anchor = '            "srcpatch_zip": self.t_srcpatch_zip,\n'
assert h_anchor in src, "không thấy anchor handlers"
src = src.replace(h_anchor, h_anchor + '''            # 2.4 · VIP key crack kit
            "vip_key_scan": self.t_vip_key_scan,
            "vip_key_pipeline": self.t_vip_key_pipeline,
            "vip_frida_hooks": self.t_vip_hooks,
            "vip_decrypt_blob": self.t_vip_decrypt_blob,
            "vip_decrypt_capture": self.t_vip_decrypt_capture,
            "vip_mock_server": self.t_vip_mock,
            "vip_patch_safe": self.t_vip_patch,
            "vip_resign_ipa": self.t_vip_resign,
''', 1)

# ───────────────────────────────────────────────────── 5. tool methods
m_anchor = "    def catalog(self) -> str:"
assert m_anchor in src, "không thấy anchor catalog"
methods = '''    # ── 2.4 · VIP key crack kit ────────────────────────────────────────────
    def t_vip_key_scan(self, a: Dict[str, Any]) -> str:
        if _vip is None:
            return "❌ thiếu module rekit_vip.py"
        ipa = self._resolve_ipa_arg(a.get("path"))
        if not ipa:
            return "❌ chưa có IPA — gửi file .ipa lên trước hoặc truyền path"
        res = _vip.classify_ipa(ipa, user_dir(self.user_id) / "vip")
        if not res.get("ok"):
            return f"❌ {res.get('error')}"
        out = [res.get("report") or ""]
        out.append(f"\\n↳ kind={res['kind']} conf={res['confidence']} "
                   f"encrypted={res.get('encrypted')}")
        if res.get("plan"):
            out.append("kế hoạch:\\n" + "\\n".join(f"  {i+1}. {s}" for i, s in enumerate(res["plan"])))
        keys = (res.get("keys") or {}).get("aes") or []
        if keys:
            out.append("key ứng viên: " + " | ".join(f"{k['value']}({k['score']})" for k in keys[:8]))
        return "\\n".join(out)

    def t_vip_key_pipeline(self, a: Dict[str, Any]) -> str:
        if _vip is None:
            return "❌ thiếu module rekit_vip.py"
        ipa = self._resolve_ipa_arg(a.get("path"))
        if not ipa:
            return "❌ chưa có IPA"
        res = _vip.vip_pipeline(ipa, user_dir(self.user_id) / "vip",
                                str(a.get("udid") or ""))
        if not res.get("ok"):
            return f"❌ {res.get('error')}"
        return (f"✅ {_vip.summarize(res)}\\nkit: {res['kit']}\\nzip: {res.get('zip')}\\n"
                f"patched: {res.get('patched_ipa')}\\n\\n{truncate(res.get('report') or '', 4000)}")

    def t_vip_hooks(self, a: Dict[str, Any]) -> str:
        if _vip is None:
            return "❌ thiếu module rekit_vip.py"
        ipa = self._resolve_ipa_arg(a.get("path"))
        if not ipa:
            return "❌ chưa có IPA"
        udid = str(a.get("udid") or "")
        mock = str(a.get("mock_host") or "")
        work = user_dir(self.user_id) / "vip"
        cls = _vip.classify_ipa(ipa, work)
        if not cls.get("ok"):
            return f"❌ {cls.get('error')}"
        kit = _vip.build_kit(ipa, work, udid, mock, 8080, cls)
        if not kit.get("ok"):
            return f"❌ {kit.get('error')}"
        bad = [k for k, v in (kit.get("js_checks") or {}).items() if not v.get("ok")]
        return (f"✅ hook pack: {kit['kit']}/hooks\\n"
                f"files: {', '.join(kit['files'])}\\n"
                f"JS syntax: {'OK' if not bad else 'LỖI ' + ', '.join(bad)}\\n"
                f"bundle={cls.get('bundle_id')} kind={cls.get('kind')}")

    def t_vip_decrypt_blob(self, a: Dict[str, Any]) -> str:
        if _vip is None:
            return "❌ thiếu module rekit_vip.py"
        blob = str(a.get("blob") or "")
        raw = _vip._b64d(blob) or _vip._hexd(blob) or blob.encode()
        keys = []
        for k in (a.get("key"), a.get("iv")):
            if k:
                b = _vip._hexd(str(k)) or _vip._b64d(str(k))
                if b:
                    keys.append(b)
        res = _vip.decrypt_blob(raw, keys[:1], keys[1:2])
        if not res.get("ok"):
            return f"❌ {res.get('error')} (đã thử {res.get('tried')} tổ hợp)"
        return (f"✅ {res.get('how')} · mode={res.get('mode')}\\n"
                f"{truncate(res.get('text') or '', 3000)}")

    def t_vip_decrypt_capture(self, a: Dict[str, Any]) -> str:
        if _vip is None:
            return "❌ thiếu module rekit_vip.py"
        p = Path(str(a.get("path") or ""))
        if not p.is_absolute():
            p = user_dir(self.user_id) / p
        if not p.exists():
            return f"❌ không thấy file capture: {p}"
        keys = []
        k = a.get("key")
        if k:
            b = _vip._hexd(str(k))
            if b:
                keys = [b]
        res = _vip.analyse_capture(p, keys, [])
        if not res.get("ok"):
            return f"❌ {res.get('error')}"
        return json.dumps(res, ensure_ascii=False)[:4000]

    def t_vip_mock(self, a: Dict[str, Any]) -> str:
        if _vip is None:
            return "❌ thiếu module rekit_vip.py"
        ipa = self._resolve_ipa_arg(a.get("path"))
        port = int(a.get("port") or 8080)
        endpoints, bundle, kind = [], "", "unknown"
        if ipa:
            cls = _vip.classify_ipa(ipa, user_dir(self.user_id) / "vip")
            if cls.get("ok"):
                endpoints = cls.get("endpoints") or []
                bundle = cls.get("bundle_id") or ""
                kind = cls.get("kind") or "unknown"
        code = _vip.gen_mock_server(port, endpoints, "", bundle, kind,
                                    ipa.name if ipa else "")
        out = user_dir(self.user_id) / "vip" / "mock_server.py"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(code, "utf-8")
        return (f"✅ mock server: {out} (port {port}, {len(endpoints)} endpoint seed, "
                f"kind={kind})\\nchạy: python3 {out} --replay capture.jsonl")

    def t_vip_patch(self, a: Dict[str, Any]) -> str:
        if _vip is None:
            return "❌ thiếu module rekit_vip.py"
        p = Path(str(a.get("path") or ""))
        if not p.exists():
            return f"❌ không thấy file: {p}"
        patches = a.get("patches") or []
        if not patches:
            return "❌ cần patches=[{vaddr|offset, expect, bytes, label}]"
        res = _vip.patch_vip(p, patches, user_dir(self.user_id) / "vip")
        return json.dumps(res, ensure_ascii=False)[:3000]

    def t_vip_resign(self, a: Dict[str, Any]) -> str:
        if _vip is None:
            return "❌ thiếu module rekit_vip.py"
        ipa = self._resolve_ipa_arg(a.get("path"))
        if not ipa:
            return "❌ chưa có IPA"
        res = _vip.resign_ipa(ipa, user_dir(self.user_id) / "vip",
                              str(a.get("bundle_id") or ""))
        return json.dumps(res, ensure_ascii=False)[:2500]

'''
src = src.replace(m_anchor, methods + m_anchor, 1)

# ───────────────────────────────────────────────────── 6. menu
menu_anchor = '        ("srcpatch", "🧩 Sửa source đa ngôn ngữ trong zip"),\n'
assert menu_anchor in src, "không thấy anchor menu"
src = src.replace(menu_anchor, menu_anchor + '''        ("keyvip", "🔑 Crack key IPA + server key (VIP)"),
        ("keyclass", "🔍 Phân loại key: UDID/JWT/FairPlay"),
        ("hookvip", "📜 Hook sig/SHA256/license"),
        ("mockvip", "🧪 Mock license server"),
        ("resignvip", "🖋 Ký lại IPA"),
''', 1)

BOT.write_text(src, "utf-8")
print("patched bot.py OK")
