#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""chatmap.py — BẢNG PHỦ CÂU TỰ NHIÊN → LỆNH (3.1)

Vì sao cần: bot có ~95 lệnh nhưng router chỉ hiểu vài chục câu mẫu. Người dùng
gõ "crack file ipa này đi" thì ra autocrack, còn gõ "soi con app này xem có gì"
lại rơi về agent → tool gọi sai.

File này map MỖI lệnh → nhiều câu tự nhiên (vi/en/zh), và map cả câu gộp
("crack hết đi") về MEGA. Dùng bởi smartrouter:

    import chatmap
    INTENTS.extend(chatmap.build(Intent))      # thêm intent còn thiếu
    if chatmap.MEGA_RE.search(low): ...        # ưu tiên mega

Kiểm phủ: chatmap.coverage([i.id for i in INTENTS]) → dict cmd→bool
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Sequence

VERSION = "3.1"

# ═══════════════════════════════════════════════════════════════════════════
# MEGA — câu gộp "làm hết" phải thắng mọi lệnh lẻ
# ═══════════════════════════════════════════════════════════════════════════

MEGA_RE = re.compile(
    r"(mega\s*-?\s*crack|full\s*-?\s*crack|"
    r"crack\s*(het|all|toan bo|moi cach)|"
    r"(lam|chay|build|lam luon)\s*(het|tat ca)\s*(cac\s*)?(cach|luong)|"
    r"(chay|lam)\s*(het|tat ca)\s*(cac\s*)?(buoc|stage)|"
    r"(be|be khoa)\s*(het|toan bo|all)|"
    r"vuot\s*(het|5|nam|toan bo)\s*(lop|tang)|"
    r"(toan bo|tat ca|het)?\s*\d+\s*(lop|tang)\s*(bao ve|bao mat)?|"
    r"(lam|chay)\s*(het|toan bo)\s*(cac\s*)?cach|"
    r"mot\s*(lenh|cau)\s*(chay|lam)\s*het|"
    r"one\s*shot|"
    r"tu dong\s*(crack|be khoa)\s*(het|toan bo)|"
    r"quy trinh\s*crack|sop\s*crack|"
    r"crack\s*(full|day du)\s*(quy trinh|pipeline))",
    re.I,
)

# ═══════════════════════════════════════════════════════════════════════════
# BẢNG: mỗi lệnh → nhóm + câu tự nhiên (đã bỏ dấu, khớp với smartrouter.norm)
# ═══════════════════════════════════════════════════════════════════════════

TABLE: List[Dict[str, Any]] = [

    # ── CRACK / RE ────────────────────────────────────────────────────────
    {"cmd": "auto", "op": "autocrack", "title": "🧠 Auto crack", "group": "crack",
     "needs_file": True,
     "phrases": [r"/auto\b", r"\bauto\s*-?\s*crack\b", r"tu dong crack",
                 r"crack (giup|ho|dum|giu) (minh|toi|em)", r"be khoa (giup|ho)"]},

    {"cmd": "owngate", "op": "owngate", "title": "🧩 OWNGATE", "group": "crack",
     "needs_file": True,
     "phrases": [r"/owngate\b", r"\bowngate\b", r"gate license",
                 r"chen gate", r"gan gate", r"nhet gate",
                 r"gate rieng", r"license gate", r"tu tao key",
                 r"tao key rieng", r"key rieng (cua )?(toi|minh|ban)",
                 r"lam gate", r"them gate", r"chay gate",
                 r"gate cua toi", r"独立授权", r"自制授权", r"自己的授权"]},

    {"cmd": "gatecfg", "op": "gatecfg", "title": "⚙️ Gate config", "group": "crack",
     "phrases": [r"/gatecfg\b", r"\bgatecfg\b", r"cau hinh gate",
                 r"gate config", r"config gate", r"授权配置"]},

    {"cmd": "deep", "op": "deepan", "title": "🔬 Deep analyze", "group": "re",
     "needs_file": True,
     "phrases": [r"/deep\b", r"\bdeep\s*(analy[sz]e|phan tich|scan)\b",
                 r"phan tich (sau|ky|ki)\b", r"soi (sau|ky|ki)\b",
                 r"dich nguoc (app|ipa|binary)", r"reverse engineer"]},

    {"cmd": "runtime", "op": "u1", "title": "🧬 Runtime detect", "group": "re",
     "needs_file": True,
     "phrases": [r"/runtime\b", r"\bruntime\b", r"app (nay|do) (viet|dung) (gi|ngon ngu)",
                 r"ngon ngu (gi|nao)", r"framework (gi|nao)"]},

    {"cmd": "u1", "op": "u1", "title": "🧩 U1 universal", "group": "re",
     "needs_file": True,
     "phrases": [r"/u1\b", r"\bu1\b", r"universal crack", r"crack (tong hop|da nang)"]},

    {"cmd": "u1net", "op": "u1net", "title": "🌐 U1 network", "group": "re",
     "needs_file": True,
     "phrases": [r"/u1net\b", r"hook (mang|network|http)", r"bat (request|response)"]},

    {"cmd": "u1state", "op": "u1state", "title": "🔑 U1 state", "group": "re",
     "needs_file": True,
     "phrases": [r"/u1state\b", r"(gia|fake) (lap|len) state", r"khoa (state|trang thai)"]},

    {"cmd": "u1anti", "op": "u1anti", "title": "🛡 U1 anti-detect", "group": "re",
     "needs_file": True,
     "phrases": [r"/u1anti\b", r"(chong|bypass|vuot) (phat hien|detect|anti ?tamper)",
                 r"an (frida|tool|dau vet)"]},

    {"cmd": "u1inject", "op": "u1inject", "title": "💉 U1 inject", "group": "re",
     "needs_file": True,
     "phrases": [r"/u1inject\b", r"(chen|nhung|inject) (dylib|frida|gadget)"]},

    {"cmd": "u2", "op": "u2", "title": "⚙️ U2 engine", "group": "re",
     "needs_file": True,
     "phrases": [r"/u2\b", r"\bu2\b", r"boc (engine|runtime)", r"engine (flutter|unity|swift)"]},

    {"cmd": "u2flutter", "op": "u2_flutter", "title": "🦋 U2 Flutter", "group": "re",
     "needs_file": True,
     "phrases": [r"/u2flutter\b", r"\bflutter\b", r"boc flutter", r"libapp\.so"]},

    {"cmd": "u2unity", "op": "u2_unity", "title": "🎮 U2 Unity", "group": "re",
     "needs_file": True,
     "phrases": [r"/u2unity\b", r"\bunity\b", r"il2cpp", r"assembly-?csharp"]},

    {"cmd": "u2swift", "op": "u2_swift", "title": "🐦 U2 Swift", "group": "re",
     "needs_file": True,
     "phrases": [r"/u2swift\b", r"\bswift\b", r"swiftui", r"demangle swift"]},

    {"cmd": "u2hermes", "op": "u2_hermes", "title": "🟡 U2 Hermes", "group": "re",
     "needs_file": True,
     "phrases": [r"/u2hermes\b", r"\bhermes\b", r"\breact ?native\b", r"index\.android\.bundle"]},

    {"cmd": "u2native", "op": "u2_native", "title": "🔧 U2 native", "group": "re",
     "needs_file": True,
     "phrases": [r"/u2native\b", r"native (code|arm64|assembly)", r"objc xref"]},

    {"cmd": "u2flatten", "op": "u2", "title": "🧱 U2 flatten", "group": "re",
     "needs_file": True,
     "phrases": [r"/u2flatten\b", r"control ?flow ?flatten", r"lam phang (code|luong)"]},

    {"cmd": "u2what", "op": "u2", "title": "🔎 U2 what", "group": "re",
     "needs_file": True,
     "phrases": [r"/u2what\b", r"app (nay|do) lam (gi|gi vay)", r"chuc nang (app|ipa)"]},

    {"cmd": "u2whats", "op": "u2", "title": "🔎 U2 whats", "group": "re",
     "needs_file": True,
     "phrases": [r"/u2whats\b", r"co (gi|nhung gi) trong (app|ipa)"]},

    {"cmd": "get_strings", "op": "strings", "title": "🔤 Get strings", "group": "re",
     "needs_file": True,
     "phrases": [r"/get_strings\b", r"(lay|trich|xuat) (chuoi|string)",
                 r"liet ke (chuoi|string)", r"doc (chuoi|string)"]},

    {"cmd": "serverkey", "op": "serverkey_crack", "title": "🔑 Server key", "group": "crack",
     "needs_file": True,
     "phrases": [r"/serverkey\b", r"server ?-? ?key", r"(lay|boc|tim) key server",
                 r"key (server|license) (o dau|nam o dau)"]},

    {"cmd": "mem", "op": "memtool", "title": "🧠 Memory tool", "group": "game",
     "needs_file": False,
     "phrases": [r"/mem\b", r"\bcheat ?engine\b", r"(doc|ghi|sua) (bo nho|memory)",
                 r"tim (offset|dia chi) (bo nho|memory)", r"memory (read|write|scan)"]},

    # ── GAME / TRAINER ────────────────────────────────────────────────────
    {"cmd": "game", "op": "game", "title": "🎮 Game trainer", "group": "game",
     "needs_file": False,
     "phrases": [r"/game\b", r"(lam|tao|viet) (trainer|cheat|esp|aimbot|mod menu)",
                 r"\besp\b", r"\baimbot\b", r"mod menu", r"menu (game|hack)",
                 r"(hack|cheat) (game|free ?fire|pubg|roblox)"]},

    # ── FRIDA ─────────────────────────────────────────────────────────────
    {"cmd": "frida", "op": "frida_full", "title": "🎣 Frida", "group": "frida",
     "needs_file": True,
     "phrases": [r"/frida\b", r"\bfrida\b", r"hook (app|ham|function)"]},

    {"cmd": "frida_ssl", "op": "frida_full", "title": "🔓 Frida SSL", "group": "frida",
     "needs_file": True,
     "phrases": [r"/frida_ssl\b", r"ssl ?pinning", r"bypass (ssl|https|pinning)"]},

    {"cmd": "frida_jb", "op": "frida_full", "title": "🕵 Frida Jailbreak", "group": "frida",
     "needs_file": True,
     "phrases": [r"/frida_jb\b", r"bypass (jailbreak|jb) (detect|check)", r"an jailbreak"]},

    {"cmd": "frida_dump", "op": "frida_full", "title": "💾 Frida dump", "group": "frida",
     "needs_file": True,
     "phrases": [r"/frida_dump\b", r"dump (memory|binary|class)", r"boc class"]},

    {"cmd": "frida_hook", "op": "frida_full", "title": "🎣 Frida hook (class+method)", "group": "frida",
     "needs_file": True,
     "phrases": [r"/frida_hook\b", r"hook (class|lop|method) [\w.]+",
                 r"gen (hook|frida) (cho|class)"]},

    {"cmd": "frida_gen", "op": "frida_full", "title": "🧪 Frida gen", "group": "frida",
     "needs_file": True,
     "phrases": [r"/frida_gen\b", r"sinh (script )?frida", r"viet (script )?frida"]},

    {"cmd": "frida_rc", "op": "frida_full", "title": "💳 Frida RevenueCat", "group": "frida",
     "needs_file": True,
     "phrases": [r"/frida_rc\b", r"revenue ?cat", r"bypass (iap|mua hang|purchase)"]},

    {"cmd": "frida_time", "op": "frida_full", "title": "⏰ Frida time", "group": "frida",
     "needs_file": True,
     "phrases": [r"/frida_time\b", r"(be|bypass|fake) (check )?thoi gian",
                 r"doi (time|ngay) (he thong|may)"]},

    {"cmd": "frida_full", "op": "frida_full", "title": "🎣 Frida full", "group": "frida",
     "needs_file": True,
     "phrases": [r"/frida_full\b", r"frida (full|day du|all)", r"hook (toan bo|het)"]},

    {"cmd": "frida_json", "op": "frida_full", "title": "🧾 Frida JSON spoof", "group": "frida",
     "needs_file": True,
     "phrases": [r"/frida_json\b", r"(spoof|fake|sua) (json|response)",
                 r"gia (lap|len) (response|json)"]},

    # ── IPA / BINARY ──────────────────────────────────────────────────────
    {"cmd": "crack_static", "op": "crack_static", "title": "🔨 Crack static", "group": "crack",
     "needs_file": True,
     "phrases": [r"/crack_static\b", r"crack (tinh|static)", r"patch (tinh|static)"]},

    {"cmd": "inject_frida", "op": "inject_frida", "title": "💉 Inject Frida", "group": "crack",
     "needs_file": True,
     "phrases": [r"/inject_frida\b", r"(nhung|chen|inject) (frida|dylib) (vao|vào)? ?(ipa|app)?"]},

    {"cmd": "patch_key", "op": "patch_key", "title": "🔑 Patch key", "group": "crack",
     "needs_file": True,
     "phrases": [r"/patch_key\b", r"(thay|doi|patch) key", r"key cu (->|=>|sang) key moi"]},

    {"cmd": "extract_api", "op": "extract_api", "title": "🌐 Extract API", "group": "re",
     "needs_file": True,
     "phrases": [r"/extract_api\b", r"(boc|trich|lay|tim) (api|endpoint|url)",
                 r"endpoint (nao|gi)"]},

    {"cmd": "apk", "op": "apk", "title": "🤖 APK", "group": "re",
     "needs_file": True,
     "phrases": [r"/apk\b", r"\bapk\b", r"android (app|package)"]},

    {"cmd": "unpack", "op": "unpack", "title": "📦 Unpack", "group": "re",
     "needs_file": True,
     "phrases": [r"/unpack\b", r"(bung|giai nen|unzip) (ipa|app)"]},

    {"cmd": "patch", "op": "patch", "title": "🩹 Patch byte", "group": "re",
     "needs_file": True,
     "phrases": [r"/patch\b", r"patch ?(byte|offset|hex)", r"va (byte|offset)"]},

    {"cmd": "disasm", "op": "disasm", "title": "🔍 Disasm", "group": "re",
     "needs_file": True,
     "phrases": [r"/disasm\b", r"disassemble", r"xem (assembly|arm64)"]},

    {"cmd": "asm", "op": "asm", "title": "🔧 Asm", "group": "re",
     "needs_file": True,
     "phrases": [r"/asm\b", r"\bassemble\b", r"arm64 (->|sang) (byte|hex)"]},

    {"cmd": "sym", "op": "sym", "title": "🔣 Symbol", "group": "re",
     "needs_file": True,
     "phrases": [r"/sym\b", r"(tim|search|grep) (symbol|ten ham)", r"\bsymbol\b"]},

    {"cmd": "secrets", "op": "secrets", "title": "🔐 Secrets", "group": "re",
     "needs_file": True,
     "phrases": [r"/secrets\b", r"(quet|tim|boc) (secret|api key|token)",
                 r"\bapi ?key\b"]},

    {"cmd": "info", "op": "info", "title": "ℹ️ Info", "group": "re",
     "needs_file": True,
     "phrases": [r"/info\b", r"info (file|app|ipa)", r"thong tin (file|app|ipa)"]},

    {"cmd": "strings", "op": "strings_ipa", "title": "🔤 Strings", "group": "re",
     "needs_file": True,
     "phrases": [r"/strings\b", r"\bstrings\b"]},

    # ── CODE FACTORY ──────────────────────────────────────────────────────
    {"cmd": "code", "op": "code", "title": "⌨️ Code", "group": "factory",
     "phrases": [r"/code\b", r"(viet|sinh|tao) (code|doan code|script)"]},

    {"cmd": "project", "op": "project", "title": "🏗 Project", "group": "factory",
     "phrases": [r"/project\b", r"(tao|lam|dung) (khung|du an|project)"]},

    {"cmd": "doc", "op": "doc", "title": "📄 Doc", "group": "factory",
     "phrases": [r"/doc\b", r"(viet|tao|lam) (tai lieu|readme|huong dan)"]},

    {"cmd": "build", "op": "build", "title": "🔨 Build", "group": "factory",
     "needs_file": True,
     "phrases": [r"/build\b", r"(bien dich|compile|build) (code|file|c\+\+|c#|lua)"]},

    {"cmd": "pack", "op": "pack", "title": "📦 Pack", "group": "factory",
     "needs_file": True,
     "phrases": [r"/pack\b", r"(dong goi|zip) (code|du an|project)"]},

    {"cmd": "integrate", "op": "integrate", "title": "🔗 Integrate", "group": "factory",
     "phrases": [r"/integrate\b", r"(tich hop|nhung) (repo|github)", r"github\.com/"]},

    {"cmd": "make_mod", "op": "make_mod", "title": "🧩 Make mod", "group": "factory",
     "phrases": [r"/make_mod\b", r"(lam|tao) (mod|mod menu) (cho|tu)"]},

    {"cmd": "imagine", "op": "imagine", "title": "🎨 Imagine", "group": "factory",
     "phrases": [r"/imagine\b", r"(ve|tao|sinh) (anh|hinh)"]},

    {"cmd": "script", "op": "script", "title": "📜 Script", "group": "factory",
     "phrases": [r"/script\b", r"(viet|chay) (script|python|bash)"]},

    {"cmd": "tpl", "op": "tpl", "title": "🧱 Template", "group": "factory",
     "phrases": [r"/tpl\b", r"template (hack|game|esp)", r"mau (code|template)"]},

    {"cmd": "snippets", "op": "snippets", "title": "✂️ Snippets", "group": "factory",
     "phrases": [r"/snippets\b", r"snip", r"luu (code|doan code)"]},

    {"cmd": "save", "op": "save", "title": "💾 Save", "group": "factory",
     "phrases": [r"/save\b", r"luu (lai|code)"]},

    {"cmd": "migrate", "op": "migrate", "title": "🔄 Migrate", "group": "factory",
     "phrases": [r"/migrate\b", r"migrate (db|du lieu|memory)"]},

    {"cmd": "deb", "op": "deb", "title": "📦 Deb", "group": "factory",
     "needs_file": True,
     "phrases": [r"/deb\b", r"(dong goi|build|lam) (deb|tweak)"]},

    # ── RAG ───────────────────────────────────────────────────────────────
    {"cmd": "rag", "op": "rag", "title": "📚 RAG", "group": "rag",
     "phrases": [r"/rag\b", r"(hoi|tra cuu) (kien thuc|tai lieu|repo)"]},

    {"cmd": "learn_repo", "op": "learn_repo", "title": "📖 Learn repo", "group": "rag",
     "phrases": [r"/learn_repo\b", r"(hoc|nap|index) (repo|github|code)"]},

    {"cmd": "forget_repo", "op": "forget_repo", "title": "🗑 Forget repo", "group": "rag",
     "phrases": [r"/forget_repo\b", r"xoa (repo|bo nho|memory)"]},

    {"cmd": "list_skills", "op": "list_skills", "title": "📋 List skills", "group": "rag",
     "phrases": [r"/list_skills\b", r"(liet ke|xem) (skill|ky nang)"]},

    # ── MẠNG / ATTACK ─────────────────────────────────────────────────────
    {"cmd": "scan", "op": "scan", "title": "📡 Scan", "group": "net",
     "phrases": [r"/scan\b", r"(quet|scan) (port|cong|host|ip)"]},

    {"cmd": "revshell", "op": "revshell", "title": "🐚 Reverse shell", "group": "net",
     "phrases": [r"/revshell\b", r"reverse ?shell", r"bind ?shell"]},

    {"cmd": "fuzz", "op": "fuzz", "title": "🌪 Fuzz", "group": "net",
     "phrases": [r"/fuzz\b", r"(fuzz|brute) (api|endpoint|param)"]},

    {"cmd": "firestore", "op": "firestore", "title": "🔥 Firestore", "group": "net",
     "phrases": [r"/firestore\b", r"fire ?store (hijack|doc)", r"firebase (doc|ghi)"]},

    {"cmd": "mockvip", "op": "mockvip", "title": "🎭 Mock VIP", "group": "crack",
     "phrases": [r"/mockvip\b", r"(gia lap|mock) (server|license)"]},

    {"cmd": "resignvip", "op": "resignvip", "title": "✍️ Resign", "group": "crack",
     "needs_file": True,
     "phrases": [r"/resignvip\b", r"(ky lai|resign|sign) (ipa|app)"]},

    {"cmd": "signipa", "op": "resignvip", "title": "✍️ Sign IPA", "group": "crack",
     "needs_file": True,
     "phrases": [r"/signipa\b", r"ky ipa"]},

    {"cmd": "decryptvip", "op": "decryptvip", "title": "🔓 Decrypt", "group": "crack",
     "needs_file": True,
     "phrases": [r"/decryptvip\b", r"(giam ma|decrypt) (binary|ipa|app)"]},

    {"cmd": "keyvip", "op": "keyvip", "title": "🔑 Key VIP", "group": "crack",
     "needs_file": True,
     "phrases": [r"/keyvip\b", r"(lay|tim|boc) key vip"]},

    {"cmd": "keyclass", "op": "keyclass", "title": "🗂 Key class", "group": "crack",
     "needs_file": True,
     "phrases": [r"/keyclass\b", r"phan loai (key|license)"]},

    {"cmd": "hookvip", "op": "hookvip", "title": "🎣 Hook VIP", "group": "crack",
     "needs_file": True,
     "phrases": [r"/hookvip\b", r"hook (vip|license|ban quyen)"]},

    {"cmd": "vipauto", "op": "vipauto", "title": "💎 VIP auto", "group": "crack",
     "needs_file": True,
     "phrases": [r"/vipauto\b", r"vip auto", r"tu dong (vip|mo khoa)"]},

    {"cmd": "crack_sop", "op": "crack_sop", "title": "🧭 Crack SOP", "group": "crack",
     "needs_file": True,
     "phrases": [r"/crack_sop\b", r"(quy trinh|sop) (crack|be khoa)",
                 r"vuot (5|nam) (lop|tang) (bao ve)?"]},

    {"cmd": "offsetfix", "op": "offsetfix", "title": "📍 Offset fix", "group": "re",
     "needs_file": True,
     "phrases": [r"/offsetfix\b", r"(sua|fix|tim) offset"]},

    {"cmd": "srcpatch", "op": "srcpatch", "title": "🧷 Source patch", "group": "re",
     "needs_file": True,
     "phrases": [r"/srcpatch\b", r"(sua|patch) (source|src)"]},

    # ── AGENT / HỆ THỐNG ──────────────────────────────────────────────────
    {"cmd": "agent", "op": "agent", "kind": "agent", "title": "🤖 Agent", "group": "sys",
     "phrases": [r"/agent\b", r"\bagent\b", r"tu lam (het|toan bo)"]},

    {"cmd": "shell", "op": "shell", "title": "🖥 Shell", "group": "sys",
     "phrases": [r"/shell\b", r"(chay|run) (lenh|shell|bash|terminal)"]},

    {"cmd": "ls", "op": "ls", "title": "📁 Ls", "group": "sys",
     "phrases": [r"/ls\b", r"(liet ke|xem) (file|thu muc|directory)"]},

    {"cmd": "download", "op": "download", "title": "⬇️ Download", "group": "sys",
     "phrases": [r"/download\b", r"(tai|download) (file|ve)"]},

    {"cmd": "status", "op": "status", "title": "📊 Status", "group": "sys",
     "phrases": [r"/status\b", r"trang thai (bot|task|server)"]},

    {"cmd": "quota", "op": "quota", "title": "🎫 Quota", "group": "sys",
     "phrases": [r"/quota\b", r"quota", r"con bao nhieu (luot|lan)"]},

    {"cmd": "models", "op": "models", "title": "🧠 Models", "group": "sys",
     "phrases": [r"/models\b", r"(model|llm) nao", r"dung (model|ai) gi"]},

    {"cmd": "test_api", "op": "test_api", "title": "🧪 Test API", "group": "sys",
     "phrases": [r"/test_api\b", r"test (api|key|provider)"]},

    {"cmd": "toolchains", "op": "toolchains", "title": "🧰 Toolchains", "group": "sys",
     "phrases": [r"/toolchains\b", r"(may|server) co (gi|nhung gi)",
                 r"compiler (nao|gi)"]},

    {"cmd": "help", "op": "help", "title": "❓ Help", "group": "sys",
     "phrases": [r"/help\b", r"(giup|help) (gi|voi)", r"huong dan (dung|su dung)"]},

    {"cmd": "mode", "op": "mode", "title": "🎛 Mode", "group": "sys",
     "phrases": [r"/mode\b", r"(doi|chuyen|set) mode", r"che do (coder|god|hacker)"]},

    {"cmd": "smart", "op": "smart", "title": "🧠 Smart", "group": "sys",
     "phrases": [r"/smart\b", r"ban hieu (cau|y) toi the nao"]},

    {"cmd": "clear", "op": "clear", "title": "🧹 Clear", "group": "sys",
     "phrases": [r"/clear\b", r"xoa (lich su|history|ngu canh)"]},

    {"cmd": "forget", "op": "forget", "title": "🗑 Forget", "group": "sys",
     "phrases": [r"/forget\b", r"quen (het|di|no)"]},

    {"cmd": "cancel", "op": "cancel", "title": "🛑 Cancel", "group": "sys",
     "phrases": [r"/cancel\b", r"(huy|dung|stop) (task|viec|di)"]},

    {"cmd": "selfadd", "op": "selfadd", "title": "➕ Self add", "group": "admin",
     "phrases": [r"/selfadd\b", r"tu them (module|tinh nang)"]},

    {"cmd": "selfmods", "op": "selfmods", "title": "🧩 Self mods", "group": "admin",
     "phrases": [r"/selfmods\b", r"(xem|liet ke) (module|tinh nang) cua (ban|bot)"]},

    {"cmd": "selfrm", "op": "selfrm", "title": "🗑 Self rm", "group": "admin",
     "phrases": [r"/selfrm\b", r"go (module|tinh nang)"]},

    {"cmd": "selfrestart", "op": "selfrestart", "title": "♻️ Restart", "group": "admin",
     "phrases": [r"/selfrestart\b", r"(khoi dong lai|restart) bot"]},

    # ── MEGA (đứng cuối, ưu tiên riêng) ───────────────────────────────────
    {"cmd": "mega", "op": "mega", "title": "💥 MEGA CRACK ALL", "group": "crack",
     "needs_file": True,
     "phrases": [r"/mega\b", r"mega ?crack", r"full ?crack",
                 r"crack (het|all|toan bo|moi cach)", r"chay (het|tat ca) cach",
                 r"(lam|chay) (het|toan bo) (cac )?cach",
                 r"cac cach crack", r"\d+ (lop|tang) (bao ve|bao mat)",
                 r"vuot (het|toan bo) (lop|tang)"]},
]

# Lệnh nào chưa có trong bảng (để coverage báo) — vẫn được build() bỏ qua an toàn
TABLE_BY_CMD: Dict[str, Dict[str, Any]] = {row["cmd"]: row for row in TABLE}


# ═══════════════════════════════════════════════════════════════════════════
# API
# ═══════════════════════════════════════════════════════════════════════════

def build(Intent: Any, existing: Iterable[str] = (), merge: bool = True,
          current: Any = None) -> List[Any]:
    """Trả list Intent còn THIẾU so với bảng.

    merge=True  → intent đã có thì CHỈ nối thêm mẫu câu (không đổi op/kind),
                  giúp lệnh cũ hiểu thêm cách nói tự nhiên.
    current     → dict id→Intent (để nối mẫu); bỏ trống thì chỉ thêm intent mới.
    """
    have = set(existing or ())
    out: List[Any] = []
    for row in TABLE:
        cid = row["cmd"]
        if cid in have:
            if merge and current and cid in current:
                it = current[cid]
                old_p = tuple(getattr(it, "patterns", ()) or ())
                new_p = tuple(p for p in (row.get("phrases") or ()) if p not in old_p)
                if new_p:
                    it.patterns = old_p + new_p
            continue
        out.append(Intent(
            cid,
            op=row.get("op", cid),
            kind=row.get("kind", "legacy"),
            title=row.get("title", cid),
            needs_file=bool(row.get("needs_file")),
            patterns=tuple(row.get("phrases") or ()),
            needs=("file",) if row.get("needs_file") else (),
            group=row.get("group", ""),
        ))
        have.add(cid)
    return out


def coverage(intent_ids: Sequence[str]) -> Dict[str, Any]:
    """Kiểm phủ: mỗi lệnh trong bảng đã có intent chưa."""
    have = set(intent_ids)
    missing = [r["cmd"] for r in TABLE if r["cmd"] not in have]
    return {"ok": not missing, "total": len(TABLE),
            "covered": len(TABLE) - len(missing), "missing": missing}


def match(text: str) -> List[str]:
    """Câu này khớp lệnh nào (dùng để debug / test)."""
    low = (text or "").lower()
    try:
        from smartrouter import norm  # type: ignore
        low = norm(text)
    except Exception:
        pass
    hits: List[str] = []
    for row in TABLE:
        for pat in row.get("phrases") or ():
            try:
                if re.search(pat, low):
                    hits.append(row["cmd"])
                    break
            except re.error:
                continue
    return hits


def is_mega(text: str) -> bool:
    try:
        from smartrouter import norm  # type: ignore
        low = norm(text)
    except Exception:
        low = (text or "").lower()
    return bool(MEGA_RE.search(low))


def catalog() -> str:
    """Danh sách lệnh theo nhóm (cho /help hoặc debug)."""
    groups: Dict[str, List[str]] = {}
    for row in TABLE:
        groups.setdefault(row.get("group", "khac"), []).append(row["cmd"])
    lines = [f"chatmap {VERSION} — {len(TABLE)} lệnh"]
    for g, cmds in groups.items():
        lines.append(f"  {g}: " + ", ".join(cmds))
    return "\n".join(lines)


if __name__ == "__main__":  # pragma: no cover
    print(catalog())
    for t in ["crack file ipa này đi", "làm hết các cách crack", "soi con app này xem có gì",
              "làm cho tôi menu có nút Aimbot và ESP", "viết code C++ esp",
              "học repo này đi", "quét port cho tôi"]:
        print(f"{t!r} → {match(t)} mega={is_mega(t)}")
