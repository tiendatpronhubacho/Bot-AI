#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""smartrouter.py — V89 SMART ROUTER (2.5 · mục A)

Một tầng "hiểu ý" duy nhất cho toàn bộ bot: thay vì bắt người dùng gõ đúng
77 lệnh, router nhận câu tự do (Việt / Anh / Trung), đoán ý định, bóc tham số
(path, udid, offset, bundle id, port, key, class…) rồi trả về payload để bot
chạy đúng task. Không khớp gì → đẩy sang agent (tự chọn tool).

Đặc điểm:
  · Bảng INTENT khai báo: id, op (payload op cũ), regex nhiều ngôn ngữ, cần file?
  · Chuẩn hoá tiếng Việt (bỏ dấu, đ→d) để "bẻ khoá" == "be khoa" == "crack".
  · Chấm điểm: nhiều mẫu khớp + mẫu đặc thù > mẫu chung; hoà → hỏi lại 1 câu.
  · Thiếu tham số bắt buộc (file / offset / udid…) → trả `question` đúng 1 câu.
  · Không khớp lệnh nào → kind="agent" (không bao giờ bí).

Dùng:
    from smartrouter import route
    d = route("crack file ipa này đi", has_file=True, file_name="App.ipa")
    d["op"], d["payload"], d["kind"], d["question"], d["confidence"]
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

VERSION = "3.2"

# ═══════════════════════════════════════════════════════════════════════════
# 0. CHUẨN HOÁ TEXT
# ═══════════════════════════════════════════════════════════════════════════
_VI_MAP = {"đ": "d", "Đ": "d"}


def strip_vi(text: str) -> str:
    """Bỏ dấu tiếng Việt: 'Bẻ khoá IPA' → 'be khoa ipa'."""
    out: List[str] = []
    for ch in text:
        if ch in _VI_MAP:
            out.append(_VI_MAP[ch])
            continue
        dec = unicodedata.normalize("NFD", ch)
        base = "".join(c for c in dec if not unicodedata.combining(c))
        out.append(base if base else ch)
    return "".join(out)


def norm(text: str) -> str:
    """lowercase + bỏ dấu + gộp khoảng trắng. Dùng để so mẫu."""
    t = strip_vi(text or "").lower()
    t = re.sub(r"[^\w\s./:\\\-+=*<>|~!#%&?@\[\](){}'\",;]", " ", t)
    t = re.sub(r"\s+", " ", t)
    return t.strip()


def detect_lang(text: str) -> str:
    """vi / zh / en — chỉ để chọn câu hỏi lại cho tự nhiên."""
    if re.search(r"[\u4e00-\u9fff]", text or ""):
        return "zh"
    low = strip_vi(text or "").lower()
    vi_hits = re.findall(
        r"\b(ban|toi|minh|giup|lam|cho|cai|nay|do|di|nhe|voi|khong|duoc|"
        r"file|gui|khoa|crack|giai|ma|sua|xem|tim|lay|tao|viet|chay|thu|"
        r"con|nua|het|tat|ca|bao nhieu|diem)\b", low)
    if len(vi_hits) >= 2 or re.search(r"[àáảãạăâêôơưđ]", (text or "").lower()):
        return "vi"
    return "en"



# ── Trung → token chuẩn (để câu tiếng Trung khớp cùng bảng INTENT) ──────────
ZH_MAP = {
    "破解": "crack", "破译": "crack", "脱壳": "unpack", "解密": "decrypt",
    "分析": "phan tich", "逆向": "dich nguoc", "反编译": "dich nguoc",
    "签名": "resign ky lai", "重签": "resign", "打包": "pack dong goi",
    "钩子": "hook", "注入": "inject", "抓包": "capture net", "拦截": "hook",
    "服务端": "server key", "授权": "license key ban quyen", "验证": "verify key",
    "字符串": "strings chuoi", "菜单": "menu", "代码": "code", "文档": "doc tai lieu",
    "项目": "project du an", "编译": "build compile", "扫描": "scan quet",
    "内存": "memory mem", "外挂": "game cheat esp", "越狱": "jailbreak jb",
    "偏移": "offset", "地址": "offset vaddr", "崩溃": "crash offset",
    "商品": "product", "漏洞": "fuzz", "脚本": "script", "设备": "udid device",
    "提取": "extract lay", "密钥": "key", "接口": "api endpoint",
    "修复": "fix sua", "修改": "sua patch", "替换": "replace thay",
}


def zh_expand(text: str) -> str:
    """Ghép token chuẩn từ khoá tiếng Trung để dùng chung một bảng intent."""
    if not re.search(r"[\u4e00-\u9fff]", text or ""):
        return ""
    out = []
    for zh, tok in ZH_MAP.items():
        if zh in text:
            out.append(tok)
    return " ".join(out)


QUESTIONS = {
    "file": {
        "vi": "Gửi file .ipa/.zip cho mình trước nhé (kéo file vào chat là được), rồi nhắn lại câu đó.",
        "en": "Send me the .ipa/.zip file first (just drop it in chat), then repeat that.",
        "zh": "先把 .ipa/.zip 文件发给我，然后再说一遍刚才那句。",
    },
    "offset": {
        "vi": "Cho mình offset cần vá (dạng 0x100004A20) — hoặc gửi crash log để mình dò.",
        "en": "Give me the offset to patch (like 0x100004A20) — or send the crash log and I'll find it.",
        "zh": "给我要改的 offset（例如 0x100004A20），或者把崩溃日志发我，我来定位。",
    },
    "udid": {
        "vi": "UDID bạn muốn ghim là gì? (không có thì mình tự sinh 1 UDID hợp lệ)",
        "en": "Which UDID should I pin? (leave empty and I'll generate a valid one)",
        "zh": "要绑定哪个 UDID？（不给的话我自动生成一个合法的）",
    },
    "bytes": {
        "vi": "Cho mình byte mới cần ghi (hex, ví dụ 00 00 80 52) — kèm offset nếu có.",
        "en": "Give me the new bytes in hex (e.g. 00 00 80 52), plus the offset if you have it.",
        "zh": "给我要写入的新字节（hex，例如 00 00 80 52），有 offset 就一起给。",
    },
    "request": {
        "vi": "Bạn muốn mình làm gì cụ thể? Nói 1 câu là được, mình tự chọn cách làm.",
        "en": "What exactly do you want me to do? One sentence is enough.",
        "zh": "具体要做什么？一句话就行。",
    },
    "confirm": {
        "vi": "Mình hiểu là «{what}» — đúng không? (đúng thì nhắn «đúng», sai thì nói lại)",
        "en": "I read that as «{what}» — right? (say «yes» or rephrase)",
        "zh": "我理解成「{what}」——对吗？（对就说「对」，不对就重新说）",
    },
}


def ask(kind: str, lang: str = "vi", **fmt: Any) -> str:
    bank = QUESTIONS.get(kind) or QUESTIONS["request"]
    text = bank.get(lang) or bank["vi"]
    try:
        return text.format(**fmt)
    except Exception:
        return text


# ═══════════════════════════════════════════════════════════════════════════
# 1. BẢNG INTENT
# ═══════════════════════════════════════════════════════════════════════════
@dataclass
class Intent:
    id: str
    op: str = ""                 # payload["op"] cho task legacy
    kind: str = "legacy"         # legacy | code | project | doc | menu | agent
    title: str = "V89"
    needs_file: bool = False
    file_ext: Tuple[str, ...] = (".ipa", ".zip")
    patterns: Tuple[str, ...] = ()
    needs: Tuple[str, ...] = ()   # tham số bắt buộc: file/offset/udid/bytes/request
    hint: str = ""
    group: str = ""


I = Intent

INTENTS: List[Intent] = [
    # ── CRACK / RE (mục B+C) ────────────────────────────────────────────────
    I("ipamaster", op="ipa_master_crack", title="🏆 IPA MASTER (pipeline đầy đủ)",
      needs_file=True, needs=("file",), group="crack",
      patterns=(r"ipa\s*master", r"pipeline\s*(master|day du)",
                r"master\s*crack", r"crack\s*(ipa|app)?\s*(master|pipeline)",
                r"(lam|chay)\s*(het\s*)?(cong|qua)\s*(crack|be khoa)\s*(day du|master)")),
    I("autocrack", op="autocrack", title="🧠 Auto crack",
      needs_file=True, needs=("file",), group="crack",
      patterns=(r"auto\s*-?\s*crack", r"tu dong (crack|be khoa|va|patch)",
                r"crack (het|toan bo|moi cach|all|full)", r"(lam|chay) (het|tat ca) cach crack",
                r"crack (file |app |ipa )?(nay|do)( di| luon)?",
                r"(be khoa|bẻ khoá) (file |app |ipa )?(nay|do|di)?",
                r"crack (file |app )?ipa", r"crack (app|game|ung dung)( nay| do)?",
                r"tu chon cach crack", r"chon cach crack", r"(tim|do) cach crack")),
    I("lccrack", op="lccrack", title="🔑 License crack",
      needs_file=True, needs=("file",), group="crack",
      patterns=(r"(crack|be khoa|va|patch|bypass)\s+(license|lisence|licence|ban quyen)",
                r"(license|lisence|licence)\s*key",
                r"(moi|all|toan bo)\s+(ipa|app)\s+(co|dung)?\s*(license|key)",
                r"crack (moi|all|toan bo) (ipa|app)",
                r"(va|patch) (license|ban quyen) (trong|cho) (ipa|app|binary)")),
    I("crack_static", op="crack_static", title="💥 Crack static",
      needs_file=True, needs=("file",), group="crack",
      patterns=(r"crack\s*static", r"static\s*(patch|va)", r"va tinh|patch tinh",
                r"patch bool", r"return false")),
    I("crack_sop", op="crack_sop", title="📋 Crack SOP",
      needs_file=True, needs=("file",), group="crack",
      patterns=(r"\bsop\b", r"quy trinh (crack|be khoa)", r"crack theo (quy trinh|bai ban)")),
    I("serverkey", op="serverkey_crack", title="🔑 Server key SOP",
      needs_file=True, needs=("file",), group="crack",
      patterns=(r"server\s*-?\s*key(?!\s*vip)", r"key server", r"\budid\b",
                r"license tool", r"key (licen[cs]e|ban quyen)", r"mock licen[cs]e")),
    I("keyvip", op="keyvip", title="👑 Key VIP",
      needs_file=True, needs=("file",), group="crack",
      patterns=(r"key\s*vip", r"vip\s*kit", r"(lay|bat|boc|be khoa)\s*key",
                r"crack key( ipa)?", r"key (ipa|app)", r"full vip key")),
    I("vipauto", op="vipauto", title="👑 VIP AUTO (mục 4)",
      needs_file=True, needs=("file",), group="crack",
      patterns=(r"vip\s*auto", r"auto\s*vip", r"crack (ipa|app)?\s*vip",
                r"(muc|phan)\s*4\b", r"lam\s*(muc|phan)\s*4",
                r"full\s*auto\s*crack", r"tu dong (hoan toan|toan bo|100%)",
                r"tu soi (app|ipa)", r"tu chon (cho|dung) (cho|vi tri) (va|hook)",
                r"crack (thong minh|theo phan tich)")),
    I("keyclass", op="keyclass", title="🔬 Key classify",
      needs_file=True, needs=("file",), group="crack",
      patterns=(r"(phan loai|classify|chan doan|kiem tra)\s*(key|server|loai key)",
                r"key (gi|nao|thuoc loai|loai gi)", r"app kiem tra (ban quyen|key) kieu gi")),
    I("hookvip", op="hookvip", title="📜 Hook VIP",
      needs_file=True, needs=("file",), group="crack",
      patterns=(r"(sinh|tao|gen|lam|build)\s*(bo\s*)?hook", r"hook\s*(pack|vip|frida)",
                r"bo hook frida", r"tao frida script")),
    I("mockvip", op="mockvip", title="🖥 Mock license",
      needs_file=True, needs=("file",), group="crack",
      patterns=(r"\bmock\b", r"gia lap (server|licen[cs]e)", r"fake server",
                r"server gia|license server|dung server ao")),
    I("resignvip", op="resignvip", title="✍️ Resign IPA",
      needs_file=True, needs=("file",), group="crack",
      patterns=(r"(ky|sign|resign)\s*(lai|ipa|app|file)", r"re-?sign", r"ky lai ipa")),
    I("decryptvip", op="decryptvip", title="🔓 Decrypt VIP",
      needs_file=False, group="crack",
      patterns=(r"(giai ma|decrypt|decode)\s*(blob|capture|request|response|chuoi|data)?",
                r"\bblob\b", r"giai ma base64")),
    I("offsetfix", op="offsetfix", title="🎯 Offset fix",
      needs_file=True, needs=("file",), group="crack",
      patterns=(r"(fix|dich|tim|sua)\s*offset", r"offset\s*(lech|sai|crash)",
                r"\bvaddr\b", r"dia chi (bi )?lech", r"crash (vi|do) offset")),
    I("srcpatch", op="srcpatch", title="🩹 Src patch",
      needs_file=True, group="crack",
      patterns=(r"src\s*patch", r"(sua|patch|edit|fix)\s*(source|src|code)\s*(trong|in|ben trong)?\s*(zip|file)?",
                r"sua (code|source) trong zip")),
    I("deeppy", op="deepan", title="🔬 Deep analyze",
      needs_file=True, needs=("file",), group="re",
      patterns=(r"(phan tich|analyze|analyse|soi|doc)\b.{0,26}\b(sau|binary|ipa|app|file|macho)",
                r"(xem|soi|kiem tra)\s*(cau truc|noi dung)\s*(app|ipa|binary|file)",
                r"\bphan tich\b", r"\bdich nguoc\b", r"reverse engineer",
                r"\bmach-?o\b", r"\bobjc\b",
                r"\bxref\b", r"cau truc (app|ipa|binary)")),
    I("disasm", op="disasm", title="🧮 Disasm",
      needs_file=True, needs=("file", "offset"), group="re",
      patterns=(r"\bdisasm\b", r"xem (assembly|arm64|lenh may)", r"dich nguoc (lenh|arm)")),
    I("strings", op="strings_ipa", title="🔍 Strings",
      needs_file=True, needs=("file",), group="re",
      patterns=(r"(lay|xem|liet ke|list|doc)\s*(strings|chuoi)", r"\bstrings\b")),
    I("secrets", op="secrets", title="🕵 Secrets",
      needs_file=True, needs=("file",), group="re",
      patterns=(r"(tim|scan|quet)\s*(secret|token|api ?key|hardcode)",
                r"lo (secret|key|token)", r"key hardcode")),
    I("unpack", op="unpack", title="📂 Unpack",
      needs_file=True, needs=("file",), group="re",
      patterns=(r"(bung|unpack|extract|giai nen|mo)\s*(ipa|zip|app|file)", r"\bunpack\b")),
    I("extract_api", op="extract_api", title="🕸 Extract API",
      needs_file=True, needs=("file",), group="re",
      patterns=(r"(extract|lay|boc|trich|capture|tim)\s*(ra\s*)?(api|endpoint|url|host)",
                r"api cua (app|ipa)", r"\bendpoints?\b", r"lay (api|url) trong (app|ipa)")),
    I("apk", op="apk", title="🤖 APK",
      needs_file=True, needs=("file",), group="re",
      patterns=(r"\bapk\b", r"\bandroid\b", r"bung apk")),
    I("patch", op="patch", title="🔨 Patch bytes",
      needs_file=True, needs=("file", "offset", "bytes"), group="re",
      patterns=(r"patch\s*(byte|hex|offset)", r"sua byte", r"ghi (byte|hex)")),
    I("patch_key", op="patch_key", title="🔑 Patch key",
      needs_file=True, needs=("file",), group="re",
      patterns=(r"patch\s*key", r"(doi|thay)\s*key(\s*(cu|moi))?", r"replace key")),
    I("inject_frida", op="inject_frida", title="💉 Inject Frida",
      needs_file=True, needs=("file",), group="re",
      patterns=(r"inject( frida)?", r"(chen|nhung)\s*(dylib|frida)")),
    # ── FRIDA ──────────────────────────────────────────────────────────────
    I("frida_ssl", op="frida_ssl", title="🔓 SSL unpin", group="frida",
      patterns=(r"ssl\s*(unpin|pin|bypass)", r"bypass ssl", r"pin(ning)?\s*(ssl|check)")),
    I("frida_jb", op="frida_jb", title="🛡 JB bypass", group="frida",
      patterns=(r"jailbreak|jb (detect|bypass)", r"(bypass|vuot)\s*(jb|jailbreak)",
                r"phat hien jailbreak")),
    I("frida_dump", op="frida_dump", title="💾 Dump binary", group="frida",
      patterns=(r"dump\s*(binary|memory|bo nho|app)", r"decrypt binary", r"lay binary sach")),
    I("frida_hook", op="frida_hook", title="🪝 Frida hook", group="frida",
      patterns=(r"hook\s*(class|ham|function|method|objc)", r"\bfrida hook\b")),
    I("frida_rc", op="frida_rc", title="📡 Frida RC", group="frida",
      patterns=(r"frida\s*-?\s*rc", r"frida (server|remote)")),
    I("frida_time", op="frida_time", title="⏰ Freeze time", group="frida",
      patterns=(r"(freeze|dong bang|fake|doi)\s*(time|thoi gian)", r"het han (trial|dung thu)")),
    I("frida_full", op="frida_full", title="🧬 Full hook", group="frida",
      patterns=(r"frida\s*full", r"full\s*hook", r"hook (tat ca|toan bo)")),
    I("frida_json", op="frida_json", title="🧩 JSON hook", group="frida",
      patterns=(r"(hook|sua|rewrite)\s*json", r"json (response|hook)", r"sua response api")),
    I("frida_gen", op="frida_gen", title="🧬 Frida gen", group="frida",
      patterns=(r"(sinh|gen|tao)\s*(script\s*)?frida", r"frida (script )?generator")),
    I("frida", op="frida", title="🧬 Frida", group="frida",
      patterns=(r"\bfrida\b",)),
    # ── CODE / BUILD ───────────────────────────────────────────────────────
    I("menu", op="menu", kind="menu", title="🎛 Menu builder", group="dev",
      patterns=(r"(tao|lam|dung|build|create|make)\s*(menu|ui)", r"menu (game|mod|cheat)")),
    I("project", op="project", kind="project", title="📦 Project", group="dev",
      needs=("request",),
      patterns=(r"(du an|project|fullstack|full-stack)",
                r"(tao|lam)\s*(ca|toan bo)\s*(app|ung dung)",
                r"(lam|tao|dung|xay|build|viet)\s*(cho (toi|minh)\s*)?(cai|con|1)?\s*"
                r"(web|website|trang web|landing|shop|app|ung dung|game|blog|dien dan|forum|"
                r"dashboard|api|backend|frontend|hệ thống|he thong)")),
    I("doc", op="doc", kind="doc", title="📄 Doc", group="dev", needs=("request",),
      patterns=(r"(tai lieu|readme|documentation|api ?doc)", r"viet (huong dan|doc)")),
    I("code", op="code", kind="code", title="💻 Code", group="dev", needs=("request",),
      patterns=(r"(viet|generate|tao|lam|build|fix|sua)\s*(cho (toi|minh)\s*)?"
                r"(cai|con|1)?\s*(code|tool|cong cu|script|dll|exe|so|cheat|hack|bot|"
                r"plugin|module|injector|esp|aimbot|trainer|ham|function|class)",
                r"\bcode\b",
                r"(viet|lam|tao|build|fix|sua)\s*(giup|ho|cho)\s*(toi|minh)?\s*"
                r"(cai|con|1)?\s*(tool|code|script|bot|plugin|app|game|ham|function|module)")),
    I("build", op="build", title="🔨 Build", group="dev",
      patterns=(r"(build|compile|bien dich)\s*(lai|code|project|file)?", r"\bcompile\b")),
    I("tpl", op="tpl", title="📄 Template", group="dev",
      patterns=(r"\btemplate\b", r"\bmau\b\s*(code|project)")),
    I("snippets", op="snippets", title="🗂 Snippets", group="dev",
      patterns=(r"\bsnippet", r"luu (code|doan code)", r"kho code")),
    I("integrate", op="integrate", title="🔗 Integrate", group="dev", needs=("request",),
      patterns=(r"(tich hop|integrate|ghep)\s*(code|module|api)",)),
    I("pack", op="pack", title="📦 Pack", group="dev", needs=("request",),
      patterns=(r"(dong goi|pack)\s*(code|source|project|zip)", r"\bzip\b\s*(lai|source|code)")),
    I("imagine", op="imagine", title="🎨 Image", group="dev", needs=("request",),
      patterns=(r"(tao|generate|ve)\s*(anh|hinh|image|logo)", r"\bimagine\b")),
    I("game", op="game", title="🎮 Game mod", group="dev",
      patterns=(r"game\s*(esp|aimbot|dll|mod|trainer|lua|cheat)", r"(mod|cheat)\s*game",
                r"\baimbot\b", r"\besp\b")),
    I("mem", op="memtool", title="🧠 Memory", group="dev",
      patterns=(r"(mem|memory|bo nho)\s*(tool|scan|edit|patch)", r"read ?memory|write ?memory")),
    I("scan", op="scan", title="🌐 Port scan", group="dev",
      patterns=(r"(scan|quet)\s*(port|host|ip|mang|network)", r"\bnmap\b", r"\bport\b")),
    I("revshell", op="revshell", title="🐚 Rev shell", group="dev",
      patterns=(r"reverse ?shell|rev ?shell", r"shell nguoc")),
    I("script", op="script", title="📜 Script", group="dev", needs=("request",),
      patterns=(r"(viet|tao)\s*script",)),
    I("fuzz", op="fuzz", title="🎯 Fuzz API", group="dev",
      patterns=(r"\bfuzz\b", r"brute ?force", r"thu (endpoint|api)")),
    I("deb", op="deb", title="📦 Deb", group="dev",
      patterns=(r"\bdeb\b", r"\btweak\b", r"\bcia\b")),
    I("migrate", op="migrate", title="🔁 Migrate", group="dev",
      patterns=(r"migrate", r"chuyen (db|du lieu|database)")),
    I("rag", op="rag", title="📚 RAG", group="dev",
      patterns=(r"\brag\b", r"knowledge ?base", r"kho tri thuc")),
    I("learn_repo", op="learn_repo", title="📖 Learn repo", group="dev",
      patterns=(r"(hoc|learn|doc)\s*(repo|github)", r"clone repo")),
    I("forget_repo", op="forget_repo", title="🗑 Forget repo", group="dev",
      patterns=(r"(quen|xoa)\s*repo",)),
    I("agent", op="agent", title="🤖 Agent", group="dev", needs=("request",),
      patterns=(r"\bagent\b", r"tu lam (het|toan bo)", r"tu xu ly nhieu buoc")),
    # ── TIỆN ÍCH ───────────────────────────────────────────────────────────
    I("download", op="download", title="⬇️ Download", group="util",
      patterns=(r"\bdownload\b", r"tai (file|ve|video)")),
    I("shell", op="shell", title="💻 Shell", group="util",
      patterns=(r"(chay|run|exec)\s*(lenh|shell|command)", r"\bshell\b")),
    I("ls", op="ls", title="📁 LS", group="util",
      patterns=(r"^(ls|dir)\b", r"(liet ke|xem)\s*(file|thu muc)")),
    I("sym", op="sym", title="🔎 Symbol", group="util",
      patterns=(r"(tim|xem)\s*symbol", r"\bsymbol\b")),
    I("status", op="status", title="📊 Status", group="util",
      patterns=(r"\bstatus\b", r"trang thai (bot|task)")),
    I("quota", op="quota", title="📈 Quota", group="util",
      patterns=(r"\bquota\b", r"(het|con) (luot|credit)")),
    I("info", op="info", title="ℹ️ Info", group="util",
      patterns=(r"\binfo\b", r"thong tin (bot|he thong)")),
    I("models", op="models", title="🧠 Models", group="util",
      patterns=(r"\bmodels?\b", r"danh sach (model|llm)")),
    I("test_api", op="test_api", title="🧪 Test API", group="util",
      patterns=(r"test\s*api", r"kiem tra (api|llm) key")),
    I("toolchains", op="toolchains", title="🧰 Toolchains", group="util",
      patterns=(r"tool ?chain", r"cong cu (co san|nao)")),
    I("help", op="help", title="❓ Help", group="util",
      patterns=(r"^(help|h|\?|giup|tro giup)\b", r"(co|nhung) lenh (gi|nao)",
                r"huong dan (dung|su dung)")),
    I("mode", op="mode", title="⚙️ Mode", group="util",
      patterns=(r"che do (bot|agent|lam viec)",)),
    I("list_skills", op="list_skills", title="🧠 Skills", group="util",
      patterns=(r"(liet ke|xem)\s*(skill|ky nang)", r"\bskills?\b")),

    # ══════════════════════════════════════════════════════════════════════
    # 3.0 — PHỦ 100% LỆNH: nhắn câu tự do là chạy, không cần gõ lệnh
    # ══════════════════════════════════════════════════════════════════════
    # ── U1 (universal core) ────────────────────────────────────────────────
    I("u1", op="u1", title="🧠 U1 universal", needs_file=True, needs=("file",), group="u1",
      patterns=(r"\bu1\b", r"universal (core|crack|engine)",
                r"(chay|lam|full|toan bo)\s*(u1|universal)")),
    I("u1net", op="u1net", title="🌐 Hook mạng 7 tầng",
      needs_file=True, needs=("file",), group="u1",
      patterns=(r"u1\s*net", r"hook\s*(mang|network|http)", r"7 tang",
                r"bat\s*(request|response|traffic)", r"unpin (boringssl|openssl)")),
    I("u1state", op="u1state", title="🗄 Hook state",
      needs_file=True, needs=("file",), group="u1",
      patterns=(r"u1\s*state", r"hook\s*(state|luu tru|storage)",
                r"(doc|ghi)\s*(userdefault|keychain|sqlite|plist|coredata)")),
    I("u1anti", op="u1anti", title="🛡 Bypass detect",
      needs_file=True, needs=("file",), group="u1",
      patterns=(r"u1\s*anti", r"bypass\s*(detect|jailbreak|jb|antidebug|debug)",
                r"jailbreak\s*(detect|detection|check|bypass)",
                r"anti.?debug|chong debug",
                r"(chong|vuot)\s*(phat hien|debug|jailbreak)",
                r"self.?integrity|kiem tra toan ven")),
    I("u1inject", op="u1inject", title="💉 Inject dylib",
      needs_file=True, needs=("file",), group="u1",
      patterns=(r"u1\s*inject", r"(chen|nhung|inject)\s*(dylib|gadget)",
                r"chen frida vao (ipa|app)")),
    I("universal", op="universal", title="🌍 Universal crack", needs_file=True,
      needs=("file",), group="u1",
      patterns=(r"\buniversal\b", r"crack (moi|all) (loai )?ipa")),
    # ── U2 (runtime engines) ──────────────────────────────────────────────
    I("u2", op="u2", title="🧬 U2 runtime engines", needs_file=True, needs=("file",), group="u2",
      patterns=(r"\bu2\b", r"runtime engine", r"(engine|may)\s*(theo )?runtime",
                r"phan tich (flutter|unity|swift|hermes)",
                r"(viet|lam|xay dung) bang (ngon ngu |framework )?gi",
                r"ngon ngu (gi|nao)", r"framework (gi|nao)", r"built with",
                r"app (nay|do) (chay|viet) (bang|tren) gi")),
    I("u2flutter", op="u2_flutter", title="💙 Flutter engine", needs_file=True,
      needs=("file",), group="u2",
      patterns=(r"\bflutter\b", r"libapp\.so", r"app\.framework/app", r"dart (aot|snapshot)")),
    I("u2unity", op="u2_unity", title="🎮 Unity IL2CPP engine", needs_file=True,
      needs=("file",), group="u2",
      patterns=(r"\bunity\b", r"il2cpp", r"global-metadata", r"unityframework",
                r"(doc|boc)\s*metadata")),
    I("u2swift", op="u2_swift", title="🧡 Swift engine", needs_file=True,
      needs=("file",), group="u2",
      patterns=(r"(hook|metadata|demangle|doc)\s*.{0,20}\bswift\b",
                r"swift5", r"\$s\s*[0-9]", r"_TtC")),
    I("u2hermes", op="u2_hermes", title="💛 Hermes engine", needs_file=True,
      needs=("file",), group="u2",
      patterns=(r"\bhermes\b", r"jsbundle", r"react.?native", r"\brn\b",
                r"index\.android\.bundle")),
    I("u2native", op="u2_native", title="⚙️ Native engine", needs_file=True,
      needs=("file",), group="u2",
      patterns=(r"\bnative\b", r"(xref|tham chieu)\s*(string|chuoi)",
                r"quét xref", r"adrp", r"symbol table")),
    # ── tiện ích / quản trị ────────────────────────────────────────────────
    I("cancel", op="cancel", title="🛑 Hủy task", group="chat",
      patterns=(r"\bcancel\b", r"\bstop\b", r"huy\s*(task|viec|chay|tat ca|het)",
                r"dung (lai|task|viec|chay|het)", r"ngung (lai|chay)", r"huy bo")),
    I("clear", op="clear", title="🧹 Xóa hội thoại", group="chat",
      patterns=(r"\bclear\b", r"(xoa|reset)\s*(hoi thoai|chat|history|ngu canh)",
                r"bat dau lai cuoc (noi chuyen|chat)")),
    I("forget", op="forget", title="🗑 Quên ký ức", group="chat",
      patterns=(r"\bforget\b", r"(quen|xoa)\s*(ky uc|memory|file dang giu|da hoc)")),
    I("save", op="save", title="💾 Lưu snippet", group="chat",
      patterns=(r"\bsave\b", r"(luu|save)\s*(snippet|code|doan code|vao kho)")),
    I("signipa", op="signipa", title="✍️ Ký IPA", needs_file=True, needs=("file",),
      group="re",
      patterns=(r"\bsignipa\b", r"(ky|sign|resign)\s*(ipa|app|file)",
                r"\bcodesign\b", r"\bldid\b")),
    I("asm", op="asm", title="🧮 Assemble", needs_file=True, needs=("file",), group="re",
      patterns=(r"\basm\b", r"(viet|tao|assemble)\s*(ma may|assembly|arm64)",
                r"keystone")),
    I("deep", op="deepan", title="🔬 Deep analyze", needs_file=True, needs=("file",),
      group="re",
      patterns=(r"\bdeep\b", r"phan tich sau", r"soi sau", r"analyze deep")),
    I("features", op="help", title="❓ Features", group="util",
      patterns=(r"\bfeatures?\b", r"(co|nhung) (gi|chuc nang gi)")),
    I("firestore", op="firestore", title="🔥 Firestore hijack", group="dev",
      patterns=(r"\bfirestore\b", r"firebase\s*(rule|hijack|config)",
                r"(sua|bypass)\s*firebase")),
    I("make_mod", op="make_mod", title="🧩 Make mod", group="dev",
      patterns=(r"\bmake.?mod\b", r"(lam|tao)\s*(mod|mod menu)")),
    I("selfadd", op="selfadd", title="➕ Self-add handler", group="admin",
      patterns=(r"self\s*add", r"tu them (lenh|handler|module)")),
    I("selfmods", op="selfmods", title="📋 Self-modules", group="admin",
      patterns=(r"self\s*mods?", r"danh sach module tu sinh")),
    I("selfrestart", op="selfrestart", title="♻️ Self restart", group="admin",
      patterns=(r"self\s*restart", r"khoi dong lai bot")),
    I("selfrm", op="selfrm", title="🗑 Self-remove", group="admin",
      patterns=(r"self\s*rm", r"(go|bo)\s*(module|selfmod)")),
    I("smart", op="smart", title="🧠 Smart router", group="admin",
      patterns=(r"\bsmart\b", r"(ban|bot) hieu (cau|y) (toi|minh) the nao")),
]


# ── chatmap 3.1: phủ thêm câu tự nhiên cho các lệnh còn thiếu ───────────────
try:
    import chatmap  # noqa: E402

    INTENTS.extend(chatmap.build(Intent, [i.id for i in INTENTS],
                                  current={i.id: i for i in INTENTS}))
except Exception:  # pragma: no cover - chatmap hỏng thì router vẫn chạy
    chatmap = None  # type: ignore

BY_ID: Dict[str, Intent] = {i.id: i for i in INTENTS}

# Lệnh cũ / alias gõ tay → intent tương ứng (để câu tự nhiên và /lệnh đi cùng một đường)
CMD_ALIASES: Dict[str, str] = {
    "auto": "autocrack", "autocrack": "autocrack",
    "get_strings": "strings", "strings": "strings",
    "runtime": "u1", "universal": "u1",
    "deepan": "deeppy", "deeppy": "deeppy",
    "gate": "owngate",
    # ── [VIP-INTEGRATION] lệnh mới dispatch trực tiếp, không qua smart router ──
    "think": "think", "quiet": "quiet", "model": "model", "skill": "skill", "compact": "compact",
    "remember": "remember", "persona": "persona", "stop": "stop", "iparev": "iparev",
    "buff": "buff",
}

# ═══════════════════════════════════════════════════════════════════════════
# 2. BÓC THAM SỐ
# ═══════════════════════════════════════════════════════════════════════════
EXT_RE = re.compile(
    r"[A-Za-z0-9_\-./\\]+?\.(?:ipa|zip|deb|dylib|bin|macho|elf|apk|plist|"
    r"mobileprovision|txt|json|md|py|js|swift|c|m|mm|h|hpp|cpp|cs|lua|go|rs|"
    r"java|php|kt|sh|yaml|yml)\b", re.I)
UUID_RE = re.compile(r"\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b")
HEX40_RE = re.compile(r"\b[0-9A-Fa-f]{40}\b")
HEXVAL_RE = re.compile(r"\b0x[0-9A-Fa-f]{2,16}\b")
BYTES_RE = re.compile(r"\b((?:[0-9A-Fa-f]{2}[\s,]+){1,15}[0-9A-Fa-f]{2})\b")
BUNDLE_RE = re.compile(r"\b(?:com|org|net|io|vn)\.[A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]+){1,4}\b")
URL_RE = re.compile(r"https?://[^\s\"'<>]{4,200}")
PORT_RE = re.compile(r"\bport\s*=?\s*(\d{2,5})\b|\b:(\d{2,5})\b", re.I)
CLASS_RE = re.compile(r"\b(?:class|lop|class name)\s*[=:]?\s*([A-Z][A-Za-z0-9_]{2,60})")
METHOD_RE = re.compile(r"\b([A-Z][A-Za-z0-9_]{2,40})\s*[.\-:]{1,2}\s*([a-zA-Z_][A-Za-z0-9_]{1,60})")
KEYPAIR_RE = re.compile(r"([A-Za-z0-9_\-]{3,64})\s*(?:->|=>|→|to|sang|thanh)\s*([A-Za-z0-9_\-]{3,64})", re.I)
GAME_RE = re.compile(
    r"\b(?:game|tua game|game name)\s*[:=]\s*([\"']?)([^,;.\n\"']{2,40})\1"
    r"|\bcho\s+(?:game\s+)?([^\W\d_][\w]*(?:\s+[^\W\d_][\w]*){0,2})", re.UNICODE)
_GAME_SKIP = ("esp", "aimbot", "mod", "menu", "trainer", "lua", "dll", "cheat", "hack")
PROC_RE = re.compile(r"\b(?:process|proc|tien trinh|tiến trình)\s*[:=]?\s*([\"']?)([A-Za-z0-9_.\-]{2,60})\1")
REPO_RE = re.compile(r"\b(?:https?://)?github\.com/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+")

LANGS = {
    "python": ("python", "py"), "javascript": ("javascript", "js", "node"),
    "c": ("c", "clang"), "cpp": ("c++", "cpp", "cxx"), "csharp": ("c#", "csharp", "cs"),
    "swift": ("swift",), "go": ("golang", "go"), "rust": ("rust", "rs"),
    "java": ("java",), "php": ("php",), "lua": ("lua",), "kotlin": ("kotlin", "kt"),
}


def extract_params(text: str) -> Dict[str, Any]:
    """Bóc mọi tham số nhìn thấy được trong câu."""
    p: Dict[str, Any] = {}
    files = [m.group(0) for m in EXT_RE.finditer(text or "")]
    files = [f for f in dict.fromkeys(files) if not f.lower().startswith(("http", "www"))]
    if files:
        p["file"] = files[0]
        p["files"] = files

    udid = None
    m = UUID_RE.search(text or "")
    if m:
        udid = m.group(0)
    else:
        m2 = HEX40_RE.search(text or "")
        if m2:
            udid = m2.group(0)
    if udid:
        p["udid"] = udid

    hexes = HEXVAL_RE.findall(text or "")
    if hexes:
        p["offset"] = hexes[0]
        if len(hexes) > 1:
            p["expect"] = hexes[1]
        if len(hexes) > 2:
            p["new"] = hexes[2]

    for m in BYTES_RE.finditer(text or ""):
        raw = m.group(1)
        pairs = re.findall(r"[0-9A-Fa-f]{2}", raw)
        if len(pairs) >= 2:
            p.setdefault("bytes", " ".join(pairs))
            break

    m = BUNDLE_RE.search(text or "")
    if m:
        p["bundle"] = m.group(0)
    m = URL_RE.search(text or "")
    if m:
        p["url"] = m.group(0)
        p.setdefault("host", re.sub(r"^https?://", "", m.group(0)).split("/")[0])
    m = PORT_RE.search(text or "")
    if m:
        try:
            p["port"] = int(m.group(1) or m.group(2))
        except Exception:
            pass
    m = CLASS_RE.search(text or "")
    if m:
        p["cls"] = m.group(1)
    m = METHOD_RE.search(text or "")
    if m and not p.get("cls"):
        p["cls"], p["method"] = m.group(1), m.group(2)

    low = norm(text)
    for lang, keys in LANGS.items():
        for k in keys:
            if re.search(rf"\b{re.escape(k)}\b", low):
                p["language"] = lang
                break
        if p.get("language"):
            break

    m = KEYPAIR_RE.search(text or "")
    if m and ("key" in low or "khoa" in low):
        p["old"], p["new_key"] = m.group(1), m.group(2)

    # ── 3.0: game / process / repo ─────────────────────────────────────────
    m = GAME_RE.search(text or "")
    if m:
        val = (m.group(2) or m.group(3) or "").strip(" .,:;")
        if val and not val.lower().startswith(_GAME_SKIP):
            p["game"] = val
    m = PROC_RE.search(text or "")
    if m:
        p["process"] = m.group(2).strip(" .,:;")
    m = REPO_RE.search(text or "")
    if m:
        p["repo"] = m.group(0)
        p["repo_name"] = m.group(0).rstrip("/").split("/")[-1]
    return p


# ═══════════════════════════════════════════════════════════════════════════
# 3. CHẤM ĐIỂM + QUYẾT ĐỊNH
# ═══════════════════════════════════════════════════════════════════════════
def _score(intent: Intent, low: str) -> Tuple[float, List[str]]:
    hits: List[str] = []
    score = 0.0
    for pat in intent.patterns:
        try:
            if re.search(pat, low):
                hits.append(pat)
                # mẫu càng đặc thù (dài) càng nặng
                score += 1.0 + min(len(pat) / 120.0, 0.8)
        except re.error:
            continue
    return score, hits


# bản cũ (chatmap) trùng op với bản mới → gộp về id chuẩn, tránh cướp chỗ
_CANON = {
    "auto": "autocrack",
    "deep": "deeppy",
    "frida_jb": "u1anti",
}


def rank(text: str) -> List[Tuple[Intent, float, List[str]]]:
    low = norm(text + " " + zh_expand(text))
    best: Dict[str, Tuple[Intent, float, List[str]]] = {}
    for i in INTENTS:
        sc, hits = _score(i, low)
        if sc <= 0:
            continue
        cid = _CANON.get(i.id, i.id)
        it = BY_ID.get(cid, i)
        cur = best.get(cid)
        if cur is None or (sc, len(hits)) > (cur[1], len(cur[2])):
            best[cid] = (it, sc, hits)
    out = list(best.values())
    out.sort(key=lambda x: (-x[1], -len(x[2]), len(x[0].patterns)))
    return out


def _clean(payload: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in payload.items() if v not in (None, "", [], {})}


def route(text: str, *, has_file: bool = False, file_path: str = "",
          file_name: str = "", has_upload: bool = False,
          last_intent: str = "", lang: str = "") -> Dict[str, Any]:
    """Câu tự do → quyết định thực thi.

    Trả về:
      {ok, intent, kind, op, title, payload, confidence, params, missing,
       question, alternatives, lang, reason}
    """
    text = (text or "").strip()
    lang = lang or detect_lang(text)
    params = extract_params(text)
    low = norm(text + " " + zh_expand(text))
    ranked = rank(text)
    files = params.get("files") or []
    target_file = file_path or (files[0] if files else "") or (file_name if has_file else "")

    def decide(it: Intent, conf: float, note: str = "") -> Dict[str, Any]:
        payload: Dict[str, Any] = {}
        missing: List[str] = []
        # file
        if it.needs_file:
            if target_file:
                payload["path"] = target_file
            elif has_upload or has_file:
                payload["path"] = ""      # bot tự lấy file upload gần nhất
                payload["use_last_upload"] = True
            elif "file" in it.needs:
                missing.append("file")
        # các tham số khác
        for need in it.needs:
            if need == "file":
                continue
            if need == "offset":
                if params.get("offset"):
                    payload["offset"] = params["offset"]
                    if params.get("expect"):
                        payload["expect"] = params["expect"]
                    if params.get("new") and not params.get("expect"):
                        payload["expect"] = params["new"]
                else:
                    missing.append("offset")
            elif need == "bytes":
                if params.get("bytes"):
                    payload["new_bytes"] = params["bytes"]
                else:
                    missing.append("bytes")
            elif need == "udid":
                payload["udid"] = params.get("udid") or ""
            elif need == "request":
                payload["request"] = text
        # tham số tuỳ chọn có thì nhét vào
        for k_src, k_dst in (("udid", "udid"), ("bundle", "bundle"), ("url", "url"),
                             ("host", "host"), ("port", "port"), ("cls", "cls"),
                             ("method", "method"), ("language", "language"),
                             ("old", "old"), ("new_key", "new"),
                             ("bytes", "new_bytes"), ("offset", "offset"),
                             ("game", "game"), ("process", "process"),
                             ("repo", "repo"), ("repo_name", "repo_name")):
            if k_src in params and k_dst not in payload:
                payload[k_dst] = params[k_src]
        if it.id == "keyvip" and params.get("udid") and "udid" not in payload:
            payload["udid"] = params["udid"]

        q = None
        if missing:
            q = ask(missing[0], lang)
        return {
            "ok": not missing,
            "intent": it.id,
            "kind": it.kind,
            "op": it.op,
            "title": it.title,
            "payload": _clean(payload),
            "confidence": round(min(conf, 1.0), 3),
            "params": params,
            "missing": missing,
            "question": q,
            "lang": lang,
            "reason": note,
            "alternatives": [],
        }

    # có file + câu mơ hồ ("file này", "crack đi") → ưu tiên auto crack
    if (target_file or has_file or has_upload) and not ranked:
        if re.search(r"(crack|be khoa|patch|\bva\b|key\s*vip|\bvip\b|"
                     r"phan tich|soi binary|lam gi voi|xu ly file)", low):
            return decide(BY_ID["autocrack"], 0.72, "có file + câu mơ hồ → auto crack")

    if not ranked:
        # câu gộp ("làm hết các cách", "crack toàn bộ") không khớp mẫu lẻ → mega
        if "mega" in BY_ID and chatmap is not None and chatmap.is_mega(text):
            return decide(BY_ID["mega"], 0.6, "câu gộp → mega pipeline")
        payload = {"task": text}
        if target_file:
            payload["path"] = target_file
        return {
            "ok": True, "intent": "agent", "kind": "agent", "op": "agent",
            "title": f"🤖 {text[:36] or 'Agent'}", "payload": payload,
            "confidence": 0.3, "params": params, "missing": [], "question": None,
            "lang": lang, "reason": "không khớp lệnh nào → agent tự chọn tool",
            "alternatives": [],
        }

    best, score, hits = ranked[0]
    second = ranked[1] if len(ranked) > 1 else None

    # ── MEM: "đọc/ghi bộ nhớ", "cheat engine", "tìm offset máu" → mem tool ──
    if re.search(r"(bo nho|memory|cheat ?engine|read ?mem|write ?mem)", low) and \
            re.search(r"(doc|ghi|sua|tim|scan|quet|offset|mau|hp|game|process|tien trinh)", low) and \
            best.id in ("offsetfix", "deeppy", "deep", "strings", "disasm", "sym",
                        "patch", "game", "srcpatch"):
        best, score, hits = BY_ID["mem"], max(score, 2.1), hits + ["mem"]

    # ── MEGA: "làm hết / crack hết / toàn bộ" thắng mọi lệnh lẻ ────────────
    if "mega" in BY_ID and (
            (chatmap is not None and chatmap.is_mega(text))
            or re.search(r"\bmega\b|full\s*-?\s*crack|crack\s*(het|all|toan bo)", low)):
        best, score, hits = BY_ID["mega"], max(score, 3.0), hits + ["mega"]

    # ưu tiên autocrack khi người dùng nói "crack ... đi" mà không nêu cách cụ thể
    if best.id in ("crack_static", "keyvip") and not re.search(
            r"(static|key\s*vip|vip\s*kit|server\s*-?\s*key|hook|mock|resign)", low):
        best, score, hits = BY_ID["autocrack"], score + 0.5, hits + ["auto"]

    # ưu tiên U2 khi câu nêu rõ engine runtime (đè "soi / phân tích" chung chung)
    if re.search(r"\b(u2|u2flutter|u2unity|u2swift|u2hermes|u2native)\b", low) and \
            best.id in ("deeppy", "deep", "strings", "disasm", "universal", "u1", "agent"):
        best, score = BY_ID["u2"], max(score, 2.0)

    # nêu rõ engine runtime (flutter / unity / swift / hermes) + có file → đi đúng engine U2,
    # không để "crack ... đi" kéo về auto crack chung (mất phần bóc engine)
    if (target_file or has_file or has_upload):
        _eng = ""
        if re.search(r"\bflutter\b|libapp\.so|app\.framework/app|dart (aot|snapshot)", low):
            _eng = "u2flutter"
        elif re.search(r"\bunity\b|il2cpp|global-metadata|unityframework", low):
            _eng = "u2unity"
        elif re.search(r"\bhermes\b|jsbundle|react.?native|index\.android\.bundle", low):
            _eng = "u2hermes"
        elif re.search(r"\bswift\b|swift5|_TtC", low):
            _eng = "u2swift"
        if _eng and best.id in ("autocrack", "u1", "universal", "deeppy", "deep", "strings",
                                "crack_static", "keyvip", "agent", "disasm"):
            best, score, hits = BY_ID[_eng], max(score, 2.2), hits + ["runtime"]

    # "tạo menu có nút ..." → menu builder (không bị luật game kéo đi)
    _menu_explicit = bool(
        re.search(r"(tao|lam|dung|build|create|make|thiet ke)\s*(cho (toi|minh)\s*)?"
                  r"(cai |con |1 )?(menu|inline ?keyboard)", low)
        or re.search(r"menu\s*(co|gom)\s*(nut|button)", low))
    if _menu_explicit:
        best, score = BY_ID["menu"], max(score, 2.5)

    # ưu tiên "game" khi câu nói về hack game (code/menu pattern cũng khớp nên dễ tranh)
    if best.id in ("code", "menu", "project", "game", "tpl") and not _menu_explicit:
        is_game_hack = bool(re.search(
            r"\b(esp|aimbot|trainer|wallhack|silent ?aim|speed ?hack|mod ?menu|no ?recoil)\b", low))
        game_plus_mod = bool(re.search(r"\bgame\b", low)) and bool(
            re.search(r"\b(mod|menu|cheat|hack|trainer|esp)\b", low))
        if is_game_hack or game_plus_mod:
            best, score = BY_ID["game"], max(score, 2.0)

    conf = min(0.55 + 0.09 * score, 0.97)

    # hoà / quá yếu → hỏi lại 1 câu
    ambiguous = False
    if second is not None and abs(score - second[1]) < 0.35 and score < 2.2:
        ambiguous = True
    if score < 1.05:
        ambiguous = True

    if ambiguous:
        names = []
        for it, sc, _ in ranked[:3]:
            names.append(it.title)
        question = ask("confirm", lang, what=" / ".join(names[:2]))
        d = decide(best, conf * 0.8, "mẫu yếu/hoà → cần xác nhận")
        d["ok"] = False
        d["question"] = question
        d["missing"] = ["confirm"]
        d["alternatives"] = [{"intent": it.id, "op": it.op, "kind": it.kind,
                              "title": it.title, "score": round(sc, 2)}
                             for it, sc, _ in ranked[:4]]
        return d

    d = decide(best, conf, f"khớp {len(hits)} mẫu")
    d["alternatives"] = [{"intent": it.id, "op": it.op, "kind": it.kind,
                          "title": it.title, "score": round(sc, 2)}
                         for it, sc, _ in ranked[1:4]]
    return d


# ═══════════════════════════════════════════════════════════════════════════
# 4. TIỆN ÍCH CHO BOT
# ═══════════════════════════════════════════════════════════════════════════
def catalog_md(groups: Sequence[str] = ()) -> str:
    """Danh sách intent theo nhóm — để in menu gợi ý."""
    titles = {"crack": "🔓 CRACK / IPA", "re": "🔬 PHÂN TÍCH / DỊCH NGƯỢC",
              "frida": "🧬 FRIDA", "dev": "🛠 CODE / BUILD",
              "u1": "🧠 U1 — UNIVERSAL CORE", "u2": "🧬 U2 — RUNTIME ENGINES",
              "chat": "💬 CHAT / QUẢN LÝ", "admin": "🔧 QUẢN TRỊ",
              "util": "⚙️ TIỆN ÍCH"}
    lines: List[str] = []
    for g, label in titles.items():
        if groups and g not in groups:
            continue
        items = [i for i in INTENTS if i.group == g]
        if not items:
            continue
        lines.append(f"<b>{label}</b>")
        for i in items:
            lines.append(f"• {i.title} — <code>/{i.id}</code>")
        lines.append("")
    return "\n".join(lines).strip()


def examples() -> List[Tuple[str, str]]:
    """Ví dụ câu tự do → intent (dùng cho /smart và selftest)."""
    return [
        ("crack file ipa này đi", "autocrack"),
        ("bẻ khoá app này hết cách đi", "autocrack"),
        ("gửi file cho bot, crack giúp mình", "autocrack"),
        ("crack static file này", "crack_static"),
        ("lấy key vip của ipa này", "keyvip"),
        ("bắt server key app này", "serverkey"),
        ("phân loại key giúp mình", "keyclass"),
        ("sinh hook frida cho app này", "hookvip"),
        ("mock license server đi", "mockvip"),
        ("ký lại ipa này", "resignvip"),
        ("giải mã base64 blob này", "decryptvip"),
        ("fix offset 0x100004A20 giúp mình", "offsetfix"),
        ("sửa source trong zip này", "srcpatch"),
        ("phân tích sâu binary này", "deeppy"),
        ("dịch ngược app này xem cấu trúc", "deeppy"),
        ("disasm 0x100004000 20 lệnh", "disasm"),
        ("lấy strings của ipa này", "strings"),
        ("tìm api key hardcode trong app", "secrets"),
        ("bung ipa này ra", "unpack"),
        ("trích api endpoint", "extract_api"),
        ("bypass ssl pinning", "frida_ssl"),
        ("dump binary app này", "frida_dump"),
        ("hook class AppDelegate", "frida_hook"),
        ("tạo menu có nút aimbot", "menu"),
        ("viết tool scan memory", "code"),
        ("tạo dự án fullstack", "project"),
        ("viết tài liệu readme", "doc"),
        ("build lại code này", "build"),
        ("mod game esp", "game"),
        ("scan port 10.0.0.5", "scan"),
        ("reverse shell", "revshell"),
        ("đóng gói zip source lại", "pack"),
        ("quét secret trong file", "secrets"),
        ("xem trạng thái bot", "status"),
        ("có lệnh gì", "help"),
    ]


def selftest() -> Dict[str, Any]:
    """Tự kiểm tra router — không cần mạng, không cần file."""
    ok = 0
    bad: List[Dict[str, Any]] = []
    for text, expect in examples():
        d = route(text, has_file=True, file_name="App.ipa")
        hit = d["intent"] == expect
        if hit:
            ok += 1
        else:
            bad.append({"text": text, "expect": expect, "got": d["intent"],
                        "conf": d["confidence"], "q": d["question"]})
    # tham số
    p1 = extract_params("crack App.ipa với udid 3f2504e0-4f89-11d3-9a0c-0305e82c3301")
    p2 = extract_params("fix offset 0x100004A20 thành 00 00 80 52")
    p3 = extract_params("resign com.tiendat.mod port 9090")
    cases = [
        ("file", p1.get("file") == "App.ipa"),
        ("udid", p1.get("udid") == "3f2504e0-4f89-11d3-9a0c-0305e82c3301"),
        ("offset", p2.get("offset") == "0x100004A20"),
        ("bytes", (p2.get("bytes") or "").replace(" ", "") == "00008052"),
        ("bundle", p3.get("bundle") == "com.tiendat.mod"),
        ("port", p3.get("port") == 9090),
        ("vi", detect_lang("cho mình hỏi cái này") == "vi"),
        ("zh", detect_lang("帮我分析这个文件") == "zh"),
        ("en", detect_lang("analyze this binary please") == "en"),
    ]
    for name, cond in cases:
        if cond:
            ok += 1
        else:
            bad.append({"case": name})
    total = len(examples()) + len(cases)
    # không khớp gì → agent
    d = route("hôm nay trời đẹp nhỉ", has_file=False)
    agent_ok = d["kind"] == "agent"
    if agent_ok:
        ok += 1
    else:
        bad.append({"case": "fallback_agent", "got": d["intent"]})
    total += 1
    # thiếu file → hỏi lại
    d2 = route("crack file ipa này đi", has_file=False)
    ask_ok = bool(d2.get("question")) and "file" in d2.get("missing", [])
    if ask_ok:
        ok += 1
    else:
        bad.append({"case": "ask_file", "got": d2})
    total += 1
    return {"ok": ok == total, "pass": ok, "total": total, "fail": bad}


if __name__ == "__main__":  # pragma: no cover
    import json
    print(json.dumps(selftest(), ensure_ascii=False, indent=1))
