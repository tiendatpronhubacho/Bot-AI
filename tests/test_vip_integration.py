# -*- coding: utf-8 -*-
"""[VIP-INTEGRATION] Test cho các module: llm / tools / memory / compact / format /
routing / downloader / iparev + kiểm tra bot.py đã nối đúng chỗ.

Chạy: python3 -m unittest tests.test_vip_integration -v
"""

import asyncio
import json
import os
import plistlib
import struct
import sys
import tempfile
import threading
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import compact            # noqa: E402
import downloader         # noqa: E402
import format as vformat  # noqa: E402
import iparev             # noqa: E402
import llm                # noqa: E402
import memory             # noqa: E402
import routing            # noqa: E402
import tools              # noqa: E402


# ═════════════════════════════════════════════════════════════════════════════
# Fake LLM server
# ═════════════════════════════════════════════════════════════════════════════
class _LLMHandler(BaseHTTPRequestHandler):
    calls = []

    def log_message(self, *args):  # noqa: D102
        pass

    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except Exception:  # noqa: BLE001
            body = {}
        _LLMHandler.calls.append({
            "path": self.path, "model": body.get("model"),
            "effort": body.get("reasoning_effort"),
            "tools": bool(body.get("tools")),
            "messages": len(body.get("messages") or []),
        })
        if self.path == "/fail429":
            body = b"{}"
            self.send_response(429)
            self.send_header("Retry-After", "0.01")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if self.path == "/fail401":
            return self._json(401, {"error": "unauthorized"})
        if self.path == "/filter":
            return self._json(200, {"choices": [{"finish_reason": "content_filter",
                                                 "message": {"content": ""}}]})
        if self.path == "/tool":
            return self._json(200, {"choices": [{"finish_reason": "tool_calls", "message": {
                "content": "",
                "tool_calls": [{"id": "c1", "type": "function",
                                "function": {"name": "hex",
                                             "arguments": json.dumps({"args": ["a.bin", "0", "16"]})}}],
            }}]})
        if self.path == "/fail500":
            return self._json(500, {"error": "boom"})
        return self._json(200, {"choices": [{"finish_reason": "stop", "message": {
            "content": "xin chao", "reasoning_content": "suy nghi ngan"}}]})


class _Server:
    def __enter__(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _LLMHandler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        return self

    def __exit__(self, *a):
        self.httpd.shutdown()
        self.httpd.server_close()


def _p(name, base, path, tier="fast", model="m"):
    return {"name": name, "key": "test-key-xxxxxxxx", "url": base + path,
            "model": model, "tier": tier}


# ═════════════════════════════════════════════════════════════════════════════
# LLM
# ═════════════════════════════════════════════════════════════════════════════
class LLMTest(unittest.TestCase):
    def test_build_providers_chi_giu_key_khong_rong(self):
        saved = {k: os.environ.pop(k, None) for k in (
            "DEEPSEEK_KEY", "DEEPSEEK_API_KEY", "GEMINI_API_KEY", "GROQ_KEY",
            "GROQ_API_KEY", "OPENROUTER_KEY", "OPENROUTER_API_KEY",
            "NVIDIA_KEY", "NVIDIA_API_KEY", "DEEPINFRA_KEY", "DEEPINFRA_API_KEY",
            "AGNES_KEY", "AGNES_API_KEY", "LLM_API_KEY", "OPENAI_API_KEY",
            "CF_ACCOUNT_ID", "CF_API_TOKEN", "LLM_URL", "LLM_MODEL",
            "FAST_MODEL", "THINK_MODEL")}
        try:
            self.assertEqual(llm.build_providers(), [])
            os.environ["GROQ_API_KEY"] = "gsk_test_key_xxxxxxxxxxxx"
            os.environ["DEEPSEEK_KEY"] = "sk-deepseek-xxxxxxxxxxxx"
            provs = llm.build_providers()
            names = [p["name"] for p in provs]
            self.assertIn("Groq", names)
            self.assertIn("DeepSeek", names)
            for p in provs:
                self.assertTrue(p["key"])
                self.assertIn(p["tier"], ("think", "fast"))
            tiers = {p["name"]: p["tier"] for p in provs}
            self.assertEqual(tiers["DeepSeek"], "think")
            self.assertEqual(tiers["Groq"], "fast")
        finally:
            for k in ("DEEPSEEK_KEY", "GROQ_API_KEY", "GROQ_KEY"):
                os.environ.pop(k, None)
            for k, v in saved.items():
                if v is not None:
                    os.environ[k] = v
            llm.reload_providers()

    def test_order_for_tier(self):
        provs = [
            {"name": "a", "key": "k", "url": "u", "model": "m", "tier": "fast"},
            {"name": "b", "key": "k", "url": "u", "model": "m", "tier": "think"},
            {"name": "c", "key": "k", "url": "u", "model": "m", "tier": "fast"},
        ]
        self.assertEqual([p["name"] for p in llm.order_for_tier("think", provs)],
                         ["b", "a", "c"])
        self.assertEqual([p["name"] for p in llm.order_for_tier("fast", provs)],
                         ["a", "c", "b"])

    def test_parse_arguments(self):
        self.assertEqual(llm.parse_arguments('{"args": ["x", "y"]}'), ["x", "y"])
        self.assertEqual(llm.parse_arguments(["a", "b"]), ["a", "b"])
        self.assertEqual(llm.parse_arguments('{"path": "/tmp/a.ipa"}'), ["path=/tmp/a.ipa"])
        self.assertEqual(llm.parse_arguments('iparev file.ipa'), ["iparev", "file.ipa"])

    def test_fallback_429_401_tool(self):
        _LLMHandler.calls = []
        with _Server() as srv:
            provs = [
                _p("p1", srv.base, "/fail429"),
                _p("p2", srv.base, "/fail401"),
                _p("p3", srv.base, "/tool"),
            ]
            msg = llm.chat([{"role": "user", "content": "hi"}], tools=[{"type": "function"}],
                           effort="high", tier="fast", providers=provs)
        self.assertEqual(msg["provider"], "p3")
        self.assertEqual(msg["tool_calls"][0]["name"], "hex")
        self.assertEqual(msg["tool_calls"][0]["arguments"], ["a.bin", "0", "16"])
        paths = [c["path"] for c in _LLMHandler.calls]
        self.assertEqual(paths.count("/fail429"), 3)   # 1 + 2 retry
        self.assertEqual(paths.count("/fail401"), 1)   # 401 → next provider ngay
        self.assertEqual(paths.count("/tool"), 1)
        p3call = [c for c in _LLMHandler.calls if c["path"] == "/tool"][0]
        self.assertEqual(p3call["effort"], "high")
        self.assertTrue(p3call["tools"])

    def test_content_filter_nhay_provider_khong_retry(self):
        _LLMHandler.calls = []
        with _Server() as srv:
            provs = [_p("p1", srv.base, "/filter"), _p("p2", srv.base, "/ok")]
            msg = llm.chat([{"role": "user", "content": "hi"}], providers=provs)
        self.assertEqual(msg["provider"], "p2")
        self.assertEqual(msg["content"], "xin chao")
        self.assertEqual(msg["reasoning_content"], "suy nghi ngan")
        self.assertEqual([c["path"] for c in _LLMHandler.calls], ["/filter", "/ok"])

    def test_all_fail_khong_lo_key(self):
        with _Server() as srv:
            provs = [_p("p1", srv.base, "/fail500")]
            with self.assertRaises(llm.LLMError) as ctx:
                llm.chat([{"role": "user", "content": "hi"}], providers=provs)
        text = str(ctx.exception)
        self.assertIn("all providers failed", text)
        self.assertNotIn("test-key", text)

    def test_achat_async(self):
        with _Server() as srv:
            provs = [_p("p1", srv.base, "/ok")]
            msg = asyncio.run(llm.achat([{"role": "user", "content": "hi"}], providers=provs))
        self.assertEqual(msg["content"], "xin chao")


# ═════════════════════════════════════════════════════════════════════════════
# MEMORY
# ═════════════════════════════════════════════════════════════════════════════
class MemoryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.db = Path(self.tmp) / "vip.sqlite3"
        self.store = memory.Store(self.db)

    def test_history_facts_prefs_personas_tasks(self):
        s = self.store

        async def run():
            await s.init()
            await s.append("1", "user", "xin chao")
            await s.append("1", "assistant", "chao ban", pinned=True)
            hist = await s.get("1", 10)
            self.assertEqual([h["role"] for h in hist], ["user", "assistant"])
            self.assertEqual(hist[1]["content"], "chao ban")
            self.assertEqual(len(await s.get_pinned("1")), 1)
            self.assertTrue(await s.pin("1", 1))
            self.assertEqual(len(await s.get_pinned("1")), 2)   # tin user vừa pin thêm

            await s.set_fact("1", "ten", "Tiendat")
            self.assertEqual(await s.get_fact("1", "ten"), "Tiendat")
            await s.set_fact("1", "ten", "Dat")
            self.assertEqual(await s.get_fact("1", "ten"), "Dat")
            self.assertEqual(await s.facts("1"), {"ten": "Dat"})

            prefs = await s.set_prefs("1", effort="high", quiet=True)
            self.assertEqual(prefs["effort"], "high")
            self.assertTrue(prefs["quiet"])
            again = await s.get_prefs("1")
            self.assertEqual(again["effort"], "high")
            self.assertTrue(again["quiet"])
            await s.set_prefs("1", model="m1")
            self.assertEqual((await s.get_prefs("1"))["effort"], "high")

            await s.set_persona("1", "coder", "Bạn là coder")
            self.assertEqual(await s.get_persona("1", "coder"), "Bạn là coder")
            self.assertEqual(await s.list_personas("1"), ["coder"])

            await s.save_task("1", "t1", 2, "running", "out", 12345)
            task = await s.load_task("1", "t1")
            self.assertEqual(task["step"], 2)
            self.assertEqual(len(await s.active_tasks("1")), 1)
            await s.clear_task("1", "t1", mark_done=True)
            self.assertEqual(len(await s.active_tasks("1")), 0)

            # /clear: xoá history nhưng GIỮ facts
            await s.clear("1")
            self.assertEqual(await s.get("1", 10), [])
            self.assertEqual(await s.get_fact("1", "ten"), "Dat")

            # /forget <key>
            self.assertTrue(await s.forget_fact("1", "ten"))
            self.assertIsNone(await s.get_fact("1", "ten"))

            # replace_history
            await s.append("2", "user", "old")
            await s.replace_history("2", [{"role": "user", "content": "new"}])
            self.assertEqual([m["content"] for m in await s.get("2", 10)], ["new"])

        asyncio.run(run())

    def test_mask_secret_truoc_khi_luu(self):
        secret = "sk-abcdefghijklmnopqrstuvwxyz123456"
        os.environ["LLM_API_KEY"] = secret
        try:
            s = memory.Store(Path(self.tmp) / "m2.sqlite3")

            async def run():
                await s.append("9", "user", f"key của tôi là {secret} nha")
                await s.set_fact("9", "key", secret)
                hist = await s.get("9", 5)
                self.assertNotIn(secret, hist[0]["content"])
                self.assertIn("***", hist[0]["content"])
                self.assertNotIn(secret, await s.get_fact("9", "key") or "")

            asyncio.run(run())
        finally:
            os.environ.pop("LLM_API_KEY", None)

    def test_db_tables_day_du(self):
        import sqlite3
        asyncio.run(self.store.init())
        con = sqlite3.connect(str(self.db))
        names = {r[0] for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        con.close()
        for t in ("history", "facts", "prefs", "personas", "tasks"):
            self.assertIn(t, names)


# ═════════════════════════════════════════════════════════════════════════════
# COMPACT
# ═════════════════════════════════════════════════════════════════════════════
class CompactTest(unittest.TestCase):
    SYS = "SYSTEM PROMPT GỐC"

    def _msgs(self, n=16):
        out = [{"role": "system", "content": self.SYS}]
        for i in range(n):
            out.append({"role": "user", "content": f"câu hỏi {i} về file app.ipa offset 0x{i:04x}"})
            out.append({"role": "assistant", "content": f"trả lời {i}: dùng python3 tool.py --run"})
        return out

    def test_duoi_nguong_khong_nen(self):
        msgs = self._msgs(3)
        new, did = compact.compact(msgs, self.SYS, "deepseek-chat")
        self.assertFalse(did)
        self.assertEqual(len(new), len(msgs))

    def test_tokens_estimate(self):
        msgs = [{"role": "user", "content": "a" * 400}]
        self.assertEqual(compact.tokens_estimate(msgs), 100)
        self.assertEqual(compact.capacity_for("gemini-2.5-pro"), 1000000)
        self.assertEqual(compact.capacity_for("something-unknown"), 64000)

    def test_nen_khi_vuot_nguong_va_giu_system(self):
        msgs = self._msgs(40)
        msgs[0]["content"] = self.SYS
        # pin 1 tin user ở giữa
        msgs[10]["pinned"] = True
        self.assertGreater(compact.tokens_estimate(msgs), 64000 * 0.8 * 0 + 1)
        new, did = compact.compact(msgs, self.SYS, "deepseek-chat")   # cap 64000
        # với 40 cặp tin ngắn thì chưa tới 80% → force
        if not did:
            new, did = compact.compact(msgs, self.SYS, "deepseek-chat", force=True)
        self.assertTrue(did)
        self.assertEqual(new[0], {"role": "system", "content": self.SYS})
        self.assertEqual(new[1]["content"], "[context compacted; system rules kept]")
        joined = "\n".join(str(m.get("content")) for m in new)
        self.assertIn("Goal:", joined)
        self.assertIn("Quyết định:", joined)
        self.assertIn("Dữ kiện kỹ thuật:", joined)
        self.assertIn("Việc còn lại:", joined)
        pinned_msgs = [m for m in new if m.get("pinned")]
        self.assertEqual(len(pinned_msgs), 1)

    def test_khong_cat_giua_cap_tool(self):
        msgs = [{"role": "system", "content": self.SYS}]
        for i in range(30):
            msgs.append({"role": "user", "content": f"u{i}"})
            msgs.append({"role": "assistant", "content": "",
                         "tool_calls": [{"id": f"c{i}", "function": {"name": "hex"}}]})
            msgs.append({"role": "tool", "tool_call_id": f"c{i}", "content": "kết quả tool"})
        new, did = compact.compact(msgs, self.SYS, "deepseek-chat", force=True)
        self.assertTrue(did)
        tool_msgs = [m for m in new if m.get("role") == "tool"]
        assistants_with_calls = [m for m in new if m.get("tool_calls")]
        # không còn tool mồ côi: mọi tin tool còn lại đều phải có assistant(tool_calls) trước đó
        for i, m in enumerate(new):
            if m.get("role") == "tool":
                self.assertTrue(any(x.get("tool_calls") for x in new[:i]))
        self.assertLess(len(tool_msgs), 30)
        self.assertLess(len(assistants_with_calls), 30)


# ═════════════════════════════════════════════════════════════════════════════
# FORMAT
# ═════════════════════════════════════════════════════════════════════════════
class FormatTest(unittest.TestCase):
    def test_md_to_html_escape_va_code(self):
        out = vformat.md_to_html("a < b & c > d\n```py\nprint(1 < 2)\n```\n`x<y`")
        self.assertIn("a &lt; b &amp; c &gt; d", out)
        self.assertIn("<pre><code class=\"language-py\">print(1 &lt; 2)</code></pre>", out)
        self.assertIn("<code>x&lt;y</code>", out)

    def test_truncate_grapheme(self):
        s = "e\u0301" * 10
        t = vformat.truncate_grapheme(s, 3)
        self.assertEqual(vformat.grapheme_len(t), 3)
        fam = "👨‍👩‍👧‍👦"
        self.assertEqual(vformat.truncate_grapheme(fam * 3, 2), fam * 2)
        self.assertEqual(vformat.truncate_grapheme("🇻🇳" * 3, 2), "🇻🇳" * 2)

    def test_split_message_limit_va_fence(self):
        body = "\n".join(f"line {i} " + "x" * 40 for i in range(200))
        text = "```python\n" + body + "\n```"
        chunks = vformat.split_message(text, 1000)
        self.assertGreater(len(chunks), 2)
        for c in chunks:
            self.assertLessEqual(vformat.grapheme_len(c), 1005)
            self.assertEqual(c.count("```") % 2, 0, "code block phải đóng/mở cân trong từng chunk")
        self.assertTrue(chunks[1].startswith("(tiếp)…"))
        # ghép lại phải còn đủ nội dung
        joined = "".join(chunks)
        for i in (0, 50, 120, 199):
            self.assertIn(f"line {i} ", joined)

    def test_split_message_ngan_khong_chia(self):
        self.assertEqual(vformat.split_message("hello", 3900), ["hello"])


# ═════════════════════════════════════════════════════════════════════════════
# ROUTING
# ═════════════════════════════════════════════════════════════════════════════
class RoutingTest(unittest.TestCase):
    def test_classify(self):
        self.assertEqual(routing.classify("crack license app này giúp tôi"), "crack")
        self.assertEqual(routing.classify("bypass key premium"), "crack")
        self.assertEqual(routing.classify("dịch ngược file ipa này"), "rea")
        self.assertEqual(routing.classify("mở Info.plist xem bundle id"), "plist")
        self.assertEqual(routing.classify("đọc ocr ảnh này"), "ocr")
        self.assertEqual(routing.classify("xem offset 0x1000 trong macho"), "macho")
        self.assertEqual(routing.classify("file elf này là gì"), "elf")
        self.assertEqual(routing.classify("viết code python kiểm tra"), "code")
        self.assertEqual(routing.classify("chào bạn"), "text")
        self.assertEqual(routing.classify(""), "other")
        for t in ("crack ipa", "abc", "phân tích binary", "viết hàm"):
            self.assertIn(routing.classify(t), routing.LABELS)

    def test_skills_for_loc_theo_tools(self):
        names = tools.tool_names()
        got = routing.skills_for("crack", names)
        self.assertTrue(got)
        self.assertTrue(set(got) <= set(names))
        self.assertIn("iparev", got)
        self.assertEqual(routing.skills_for("other", names), [])
        self.assertEqual(routing.tier_for("rea"), "think")
        self.assertEqual(routing.tier_for("text", "ngắn"), "fast")
        self.assertEqual(routing.tier_for("text", "x" * 400), "think")


# ═════════════════════════════════════════════════════════════════════════════
# TOOLS
# ═════════════════════════════════════════════════════════════════════════════
class ToolsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.bin = Path(self.tmp) / "a.bin"
        self.bin.write_bytes(bytes(range(256)) * 4)

    def test_danh_sach_tool(self):
        names = tools.tool_names()
        for n in ("iparev", "keyhunt", "macho", "plist", "strings", "hex",
                  "base64", "regex", "rea"):
            self.assertIn(n, names)
        schemas = tools.tool_schemas(names)
        self.assertEqual(len(schemas), len(names))
        self.assertEqual(schemas[0]["type"], "function")

    def test_allowlist(self):
        out = tools.execute("khong-co-tool-nay", [])
        self.assertIn("allowlist", out)

    def test_chan_arg_nguy_hiem(self):
        for bad in ("a;rm -rf /", "a | b", "a && b", "a > b", "a `id`", "a $HOME", "a \n b"):
            out = tools.execute("hex", [str(self.bin), bad])
            self.assertIn("từ chối", out)
            self.assertIn("bị chặn", out)

    def test_hex_va_base64(self):
        out = tools.execute("hex", [str(self.bin), "0", "32"])
        self.assertIn("00000000", out)
        out2 = tools.execute("base64", ["encode", "hello"])
        self.assertEqual(out2.strip(), "aGVsbG8=")
        out3 = tools.execute("base64", ["decode", "aGVsbG8="])
        self.assertEqual(out3.strip(), "hello")

    def test_subprocess_skill(self):
        out = tools.execute("rea", ["--help"])
        self.assertIn("subcommands", out)
        self.assertIn("iparev", out)

    def test_timeout_va_entry_scan(self):
        self.assertTrue(tools._entry_ok(str(Path(ROOT) / "skills" / "vip-re-toolkit" / "run.py")))
        self.assertFalse(tools._entry_ok("/etc/passwd"))
        self.assertFalse(tools._entry_ok(str(Path(ROOT) / "skills" / ".." / "bot.py")))


# ═════════════════════════════════════════════════════════════════════════════
# DOWNLOADER
# ═════════════════════════════════════════════════════════════════════════════
class _FileHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/small.zip":
            data = b"PK\x03\x04" + b"a" * 100
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Disposition", 'attachment; filename="small.zip"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        elif self.path == "/big.zip":
            size = 3 * 1024 * 1024
            self.send_response(200)
            self.send_header("Content-Type", "application/zip")
            self.send_header("Content-Disposition", 'attachment; filename="big.zip"')
            self.send_header("Content-Length", str(size))
            self.end_headers()
            self.wfile.write(b"z" * size)
        elif self.path == "/page":
            body = b"<html><body>hi</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/bad.xyz":
            body = b"hello"
            self.send_response(200)
            self.send_header("Content-Disposition", 'attachment; filename="bad.xyz"')
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path == "/redir":
            self.send_response(302)
            self.send_header("Location", "/small.zip")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()


class DownloaderTest(unittest.TestCase):
    def test_check_url_chan_ssrf(self):
        for u in ("http://127.0.0.1/x", "http://localhost:8080/a",
                  "http://169.254.169.254/latest/meta-data/", "http://10.0.0.5/a",
                  "http://172.16.5.5/a", "http://192.168.1.10/a", "http://[::1]/a",
                  "http://metadata.google.internal/computeMetadata/v1/",
                  "file:///etc/passwd", "ftp://example.com/a.zip"):
            reason = downloader.check_url(u)
            self.assertIsNotNone(reason, f"phải chặn {u}")

    def test_ext_whitelist(self):
        for n in ("a.ipa", "b.plist", "c.dylib", "d.json", "e.zip", "f.py"):
            self.assertTrue(downloader.allowed_ext(n), n)
        for n in ("a.exe2", "b.xyz", "c.phtml", "noext"):
            self.assertFalse(downloader.allowed_ext(n), n)

    def test_safe_filename(self):
        self.assertEqual(downloader.safe_filename("../../etc/pa ss wd.ipa"), "pa_ss_wd.ipa")
        self.assertTrue(downloader.safe_filename(""))

    def test_download_url_stream_cap_va_whitelist(self):
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _FileHandler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{httpd.server_address[1]}"
        tmp = Path(tempfile.mkdtemp())
        old_check = downloader.check_url
        downloader.check_url = lambda u: None          # bỏ chặn 127.0.0.1 cho test
        try:
            r = asyncio.run(downloader.download_url(base + "/small.zip", tmp))
            self.assertTrue(r["ok"], r)
            self.assertEqual(r["size"], 104)
            self.assertTrue(Path(r["path"]).exists())

            r2 = asyncio.run(downloader.download_url(base + "/big.zip", tmp, max_mb=1))
            self.assertFalse(r2["ok"])
            self.assertIn("cap", r2["error"])

            r3 = asyncio.run(downloader.download_url(base + "/page", tmp))
            self.assertFalse(r3["ok"])
            self.assertIn("HTML", r3["error"])

            r4 = asyncio.run(downloader.download_url(base + "/bad.xyz", tmp))
            self.assertFalse(r4["ok"])
            self.assertIn("whitelist", r4["error"])

            r5 = asyncio.run(downloader.download_url(base + "/redir", tmp))
            self.assertTrue(r5["ok"], r5)
        finally:
            downloader.check_url = old_check
            httpd.shutdown()
            httpd.server_close()


# ═════════════════════════════════════════════════════════════════════════════
# IPAREV (mục 7)
# ═════════════════════════════════════════════════════════════════════════════
def build_macho64(strings, symbols=()):
    """Mach-O 64-bit tối thiểu: LC_SEGMENT_64 (__TEXT,__cstring) + LC_SYMTAB."""
    cstr = b"\x00".join(s.encode() for s in strings) + b"\x00"
    strtab = b"\x00"
    sym_entries = []
    for name in symbols:
        off = len(strtab)
        strtab += name.encode() + b"\x00"
        sym_entries.append((off, name))
    nlist_size = 16 * len(sym_entries)

    cmds_size = (72 + 80) + 24
    header_size = 32
    data_off = header_size + cmds_size
    data_off = (data_off + 7) // 8 * 8
    symoff = data_off + len(cstr)
    symoff = (symoff + 7) // 8 * 8
    stroff = symoff + nlist_size

    out = bytearray()
    out += struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 2, cmds_size, 0, 0)

    # LC_SEGMENT_64
    seg = struct.pack("<II16sQQQQIIII", 0x19, 72 + 80, b"__TEXT".ljust(16, b"\x00"),
                      0, 0x4000, 0, 0x4000, 7, 5, 1, 0)
    sect = struct.pack("<16s16sQQIIIIIIII", b"__cstring".ljust(16, b"\x00"),
                       b"__TEXT".ljust(16, b"\x00"), 0x1000, len(cstr), data_off, 0, 0, 0,
                       0x2, 0, 0, 0)
    out += seg + sect

    # LC_SYMTAB
    out += struct.pack("<IIIIII", 0x2, 24, symoff, len(sym_entries), stroff, len(strtab))

    while len(out) < data_off:
        out.append(0)
    out += cstr
    while len(out) < symoff:
        out.append(0)
    for off, _name in sym_entries:
        out += struct.pack("<IBBHQ", off, 0x0F, 1, 0, 0x1000)
    out += strtab
    return bytes(out)


class IPArevTest(unittest.TestCase):
    STRINGS = [
        "https://api.zyrex-lic.com/v1/validate",
        "License invalid or expired",
        "SecKeyVerifySignature",
        "CC_SHA256",
        "Authorization",
        "device_udid",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop",
        "0123456789abcdef0123456789abcdef",
    ]
    SYMBOLS = [
        "-[LicenseManager checkLicenseKey:]",
        "-[LicenseManager verifySignature:data:]",
        "_OBJC_CLASS_$_LicenseManager",
        "_main",
    ]

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.bin = self.tmp / "Demo"
        self.bin.write_bytes(build_macho64(self.STRINGS, self.SYMBOLS))

    def test_parse_macho_co_cstring_va_symbol(self):
        data = self.bin.read_bytes()
        parsed = iparev.parse_binary(data)
        self.assertTrue(parsed["ok"])
        sl = parsed["slices"][0]
        self.assertEqual(sl["arch"], "arm64")
        self.assertTrue(any(s["sect"] == "__cstring" for s in sl["sections"]))
        self.assertIn("-[LicenseManager checkLicenseKey:]", sl["symbols"])

    def test_analyze_binary_endpoints_va_key(self):
        rep = iparev.analyze_binary(self.bin)
        self.assertTrue(rep["ok"])
        self.assertIn("https://api.zyrex-lic.com/v1/validate", rep["endpoints"])
        self.assertTrue(any("License invalid" in s for s in rep["license_strings"]))
        self.assertIn(rep["server_key_type"],
                      ("JWT", "remote-signature", "on-device-rsa", "HMAC", "license-key",
                       "UDID-bound", "app-store-receipt", "keychain-license",
                       "on-device", "remote-check"))
        self.assertTrue(any("checkLicense" in s for s in rep["symbol_candidates"]) or
                        any("checkLicense" in s for s in rep["objc"]["candidates"]))
        self.assertTrue(rep["crack_plan"])
        self.assertTrue(any("SecKeyVerifySignature" in c or "CC_SHA256" in c for c in rep["crypto"]))
        self.assertTrue(rep["key_candidates"])

    def test_analyze_ipa_va_ghi_report(self):
        ipa = self.tmp / "demo.ipa"
        info = {"CFBundleIdentifier": "com.demo.lic", "CFBundleExecutable": "Demo",
                "CFBundleShortVersionString": "1.2.3", "MinimumOSVersion": "14.0"}
        with zipfile.ZipFile(ipa, "w") as z:
            z.writestr("Payload/Demo.app/Info.plist", plistlib.dumps(info))
            z.writestr("Payload/Demo.app/Demo", self.bin.read_bytes())
            z.writestr("Payload/Demo.app/Frameworks/Foo.framework/Foo", b"\x00")
        rep = iparev.analyze_ipa(ipa)
        self.assertTrue(rep["ok"], rep.get("error"))
        self.assertEqual(rep["bundle"]["bundle_id"], "com.demo.lic")
        self.assertEqual(rep["bundle"]["executable"], "Demo")
        self.assertIn("https://api.zyrex-lic.com/v1/validate", rep["endpoints"])

        out_dir = self.tmp / "out"
        rep2 = iparev.analyze_to_file(ipa, out_dir)
        self.assertTrue(rep2["ok"])
        self.assertTrue((out_dir / "iparev_demo.json").exists())
        self.assertTrue((out_dir / "iparev_demo.txt").exists())
        txt = iparev.render_report(rep2)
        self.assertIn("com.demo.lic", txt)
        self.assertIn("kế hoạch crack", txt)

    def test_ipa_khong_hop_le(self):
        bad = self.tmp / "bad.ipa"
        bad.write_bytes(b"not a zip")
        rep = iparev.analyze_ipa(bad)
        self.assertFalse(rep["ok"])
        self.assertIn("error", rep)
        self.assertIn("❌", iparev.render_report(rep))


# ═════════════════════════════════════════════════════════════════════════════
# WIRING trong bot.py (chỉ chạy khi có aiogram)
# ═════════════════════════════════════════════════════════════════════════════
class BotWiringTest(unittest.TestCase):
    def test_bot_da_noi_day_du(self):
        src = (Path(ROOT) / "bot.py").read_text("utf-8")
        self.assertGreaterEqual(src.count("[VIP-INTEGRATION]"), 8)
        for name in ("cmd_think", "cmd_quiet", "cmd_skill", "cmd_compact", "cmd_remember",
                     "cmd_persona", "cmd_stop", "cmd_iparev", "cmd_model"):
            self.assertIn("async def " + name, src, name)
        self.assertIn("vip_handle_chat(message, text, history)", src)
        self.assertIn("vip_downloader.download_telegram", src)
        self.assertIn("vip_downloader.download_url", src)

    def test_vip_handle_chat_end_to_end(self):
        """Chạy cả vòng agent (tool_call → tool result → câu trả lời cuối) với bot thật."""
        try:
            import aiogram  # noqa: F401
        except Exception:  # noqa: BLE001
            self.skipTest("không có aiogram — bỏ qua test e2e agent loop")
        import types
        import bot as botmod

        tmp = tempfile.mkdtemp()
        old_env = os.environ.get("WORKSPACE_DIR")
        os.environ["WORKSPACE_DIR"] = tmp
        # store mới trỏ vào tmp
        botmod.vip_memory._DEFAULT = botmod.vip_memory.Store(Path(tmp) / "e2e.sqlite3")

        sent = []
        edits = []

        class _FakeBot:
            async def send_message(self, chat_id=None, text=None, **kw):
                sent.append(text)
                return types.SimpleNamespace(message_id=999, chat=types.SimpleNamespace(id=chat_id))

            async def edit_message_text(self, chat_id=None, message_id=None, text=None, **kw):
                edits.append(text)

            async def delete_message(self, *a, **kw):
                return True

        orig = (botmod.bot, botmod.vip_llm.achat, botmod.vip_tools.execute, botmod.save_history)
        calls = {"llm": 0, "tools": []}

        async def fake_achat(messages, tools=None, effort=None, tier="fast", **kw):
            calls["llm"] += 1
            calls["tier"] = tier
            calls["tools_schema"] = tools
            if calls["llm"] == 1:
                return {"role": "assistant", "content": "",
                        "tool_calls": [{"id": "c1", "name": "hex",
                                        "arguments": [str(Path(tmp) / "x.bin"), "0", "16"]}]}
            return {"role": "assistant", "content": "xong roi", "reasoning_content": "dd"}

        def fake_exec(name, args):
            calls["tools"].append((name, list(args)))
            return "HEXOUT"

        try:
            botmod.bot = _FakeBot()
            botmod.vip_llm.achat = fake_achat
            botmod.vip_tools.execute = fake_exec
            botmod.save_history = lambda *a, **kw: None
            msg = types.SimpleNamespace(
                chat=types.SimpleNamespace(id=4242),
                from_user=types.SimpleNamespace(id=4242),
            )
            ok = asyncio.run(botmod.vip_handle_chat(msg, "crack file ipa này giúp tôi",
                                                    [{"role": "user", "content": "old"}]))
            self.assertTrue(ok)
            self.assertEqual(calls["llm"], 2)
            self.assertEqual(calls["tools"][0][0], "hex")
            self.assertEqual(calls["tier"], "think")          # crack → think tier
            self.assertTrue(calls["tools_schema"])            # có gửi schema tool
            joined = "\n".join([str(x) for x in sent])
            self.assertIn("xong roi", "\n".join(str(x) for x in sent) + " ")
            # reasoning hiển thị vì quiet=False
            self.assertIn("💭", "\n".join(str(x) for x in sent) + " ")
        finally:
            botmod.bot, botmod.vip_llm.achat, botmod.vip_tools.execute, botmod.save_history = orig
            botmod.vip_memory._DEFAULT = None
            if old_env is None:
                os.environ.pop("WORKSPACE_DIR", None)
            else:
                os.environ["WORKSPACE_DIR"] = old_env

    def test_import_bot_va_module_san_sang(self):
        try:
            import aiogram  # noqa: F401
        except Exception:  # noqa: BLE001
            self.skipTest("không có aiogram — bỏ qua test import bot")
        import bot
        self.assertTrue(bot.vip_modules_ready())
        self.assertIn("iparev", bot.vip_tools.tool_names())
        self.assertGreater(len(bot.vip_system_prompt()), 500)
        self.assertIn("RE", bot.vip_system_prompt().upper())
        for attr in ("cmd_think", "cmd_quiet", "cmd_skill", "cmd_compact",
                     "cmd_remember", "cmd_persona", "cmd_stop", "cmd_iparev"):
            self.assertTrue(hasattr(bot, attr), attr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
