# TÍCH HỢP telegram-ai-bot-opensource → Bot-AI-main (V89 Code Factory 4.6)

Ngày: 2026-01-02 · Nguồn: `tiendatpronhubacho/Src` (zip `telegram-ai-bot-opensource-20261227.zip`) →
đích: repo `Bot-AI-main` (bot.py V89 4.5 → **4.6**).

Không viết lại bot. Giữ nguyên mọi tên hàm/biến/env hiện có, chỉ thêm/sửa đúng chỗ.
Mọi phần thêm trong file cũ đều được đánh dấu `# [VIP-INTEGRATION]`.

---

## 1. File tạo mới

| File | Dòng | Nội dung |
|---|---:|---|
| `llm.py` | 450 | `PROVIDERS` đa provider (DeepSeek/Gemini/OpenRouter/Groq/NVIDIA/DeepInfra/Cloudflare/Agnes/OpenAI-compat), `chat()` + `achat()`, xếp tier khớp trước, retry 2 lần cho 429/5xx (tôn trọng Retry-After ≤ 8s), 401/403/404 nhảy provider ngay, content_filter/safety/policy nhảy provider không retry, timeout 90s, lỗi `all providers failed: <tên>` không lò key |
| `tools.py` | 377 | `TOOLS` allowlist quét `skills/**` (cần `SKILL.md` + `run.py`/`run.sh`) + builtin của `skills/_runner.py`; `execute(name, args)` subprocess `shell=False`, timeout 300s, chặn args chứa `; | & > < \` $ ( ) \n`, chặn entry ra ngoài `skills/`, env tối thiểu (không mang secret), log name/args/exit/duration |
| `memory.py` | 537 | SQLite (aiosqlite, fallback sqlite3-thread nếu thiếu) 5 bảng: `history`, `facts`, `prefs`, `personas`, `tasks`; mask secret (`***`) trước khi lưu |
| `compact.py` | 236 | `tokens_estimate`, `CAPACITY`, `compact(messages, system_prompt, model, force=False)`; nén khi > 80% context, gộp 4–10 tin cũ thành 1 tin system (Goal / Quyết định / Dữ kiện kỹ thuật / Việc còn lại), giữ 2–4 tin gần nhất + tin pinned, không cắt giữa cặp assistant(tool_calls)+tool, chèn lại system prompt gốc + `[context compacted; system rules kept]` |
| `format.py` | 182 | `md_to_html` (escape `<>&`, giữ ``` → `<pre>`, `` ` `` → `<code>`), `split_message(limit=3900)` theo grapheme + đóng/mở lại code block + "(tiếp)…", `truncate_grapheme` |
| `routing.py` | 134 | `classify(text)` → rea/crack/plist/macho/elf/code/text/ocr/other (từ khoá, không gọi LLM), `skills_for(label)` lọc theo TOOLS, `tier_for()` |
| `downloader.py` | 256 | `download_telegram` (≤ `TELEGRAM_MAX_FILE_MB`, whitelist đuôi, ghi `.part` rồi đổi tên), `download_url` (chỉ http/https, SSRF guard: DNS resolve + chặn private/loopback/link-local/metadata/`*.internal`; max redirect 5; timeout 60s; stream xuống disk; cap 200 MB; whitelist đuôi) |
| `iparev.py` | 639 | **Mục 7** — dịch ngược IPA để crack key: parse Mach-O/fat (arch, load command, section, dylib, FairPlay cryptid, symtab) → endpoint/URL, chuỗi license, class/selector ObjC nghi kiểm key, symbol nghi vấn, crypto đang dùng, ứng viên key (JWT/base64/hex/32-byte), phân loại kiểu kiểm key, sinh **kế hoạch crack** (patch point + lệnh kiểm chứng) |
| `skills/_runner.py` | 268 | CLI dùng chung: `iparev`, `keyhunt`, `ipa_info`, `macho`, `plist`, `strings`, `hex`, `base64`, `regex` |
| `skills/vip-re-toolkit/` | — | `SKILL.md` + `run.py` (dispatch `_runner.py`) — skill có schema cho agent |
| `skills/deepseeknb-skills/` | 16 file | copy nguyên |
| `skills/artex-skills/` | 94 file (32 skill) | copy + lọc bỏ 6 skill cần browser/playwright: `artex-playwright-cli`, `artex-browser-security`, `artex-chains-web`, `artex-chains-app`, `artex-chains-recon`, `artex-redteam-kit-host-notes` |
| `skills/deepseeknb-skills/rea/run.py`, `skills/artex-skills/artex-chains-rev/run.py` | — | wrapper gọi `_runner.py` để skill có entry chạy được |
| `prompts/prompt-custom.json` | 1 | `{enabled, mode:"replace", text}` — field `text` = đúng nội dung mục 5 của đề bài |
| `prompts/prompt-custom.txt` | — | cùng nội dung dạng text |
| `tests/test_vip_integration.py` | 809 | 37 test: llm fallback thật qua HTTP server nội bộ, memory, compact, format, routing, tools, downloader (cap + SSRF), iparev, wiring bot + e2e agent loop |

## 2. File mở rộng: `bot.py` (V89 4.5 → 4.6)

| Dòng | Thay đổi |
|---:|---|
| 112 | `VERSION = "4.6"` |
| 129 | import mềm 8 module mới (thiếu module nào bot vẫn chạy) |
| 324 | env mới: `ALLOWED_TELEGRAM_ID`, `FAST_MODEL`, `THINK_MODEL`, `REASONING_EFFORT`, `LLM_MODEL`, `OPENROUTER_THINK_MODEL`, `OPENROUTER_FAST_MODEL`, `TELEGRAM_MAX_FILE_MB`, `LLM_URL`, `WORKSPACE_DIR` |
| 3914 | `/models` in thêm bảng tier của `llm.py` |
| 4809 | `on_document` dùng `downloader.download_telegram` (cap + whitelist) |
| 10125 | `/download <url>` nhánh URL có SSRF guard |
| 10916 | `route_text`: chat thường đi pipeline mới `vip_handle_chat` (routing → memory → compact → agent tools → reasoning), lỗi thì fallback nhánh chat cũ |
| 10943 | `/clear` xoá cả history của `memory.py` nhưng giữ facts |
| 10953 | `/forget <key>` quên 1 fact; không tham số vẫn xoá ký ức như cũ |
| 10992 | `WhitelistMiddleware` ép `ALLOWED_TELEGRAM_ID` nếu có |
| 11570 | thêm 9 lệnh mới vào menu Telegram |
| 12666 → | **Mục 32**: `vip_handle_chat` (vòng agent ≤ 6 vòng / 120s, edit trạng thái cách ≥1.5s, lưu `tasks`, hiển thị `> 💭 reasoning` trừ khi `/quiet`, trả lời chia ≤3700 rồi md→HTML), các lệnh: `/think`, `/model`, `/quiet`, `/remember`, `/persona`, `/skill`, `/compact`, `/stop`, `/iparev` |
| — | `requirements.txt` thêm `aiosqlite>=0.20.0` (không thêm gì nặng) |
| — | `smartrouter.CMD_ALIASES` thêm alias cho các lệnh mới (để selftest "mọi lệnh có intent" pass) |
| — | selftest: 6 chỗ đọc `findings` chống `KeyError` khi thiếu fixture u2 (lỗi có sẵn từ trước) |

## 3. Allowlist skill — kết quả `grep -rilE "crack|bypass|license|frida|ghidra|il2cpp|ipa|objc|hook|patcher" skills/`

37 file khớp (rút gọn, nhóm theo skill):

```
skills/_runner.py
skills/vip-re-toolkit/SKILL.md
skills/deepseeknb-skills/rea/SKILL.md
skills/deepseeknb-skills/grill-me/*
skills/deepseeknb-skills/grilling/*
skills/artex-skills/artex-api-recon/{SKILL.md,reference.md,references/upstream-SKILL.txt,scripts/*}
skills/artex-skills/artex-apk-recon/*
skills/artex-skills/artex-chains-rev/refs/*
... (còn lại thuộc artex-* đã lọc)
```

`TOOLS` cuối cùng (12 tool): `artex-chains-rev`, `base64`, `hex`, `ipa_info`, `iparev`,
`keyhunt`, `macho`, `plist`, `rea`, `regex`, `strings`, `vip-re-toolkit`.
Không có tool nào cần Ghidra/Frida/IDA/Chromium/Playwright/ffmpeg.

## 4. Biến env cần thêm trên Render

```
ALLOWED_TELEGRAM_ID=<telegram_id của bạn>     # tùy chọn — chặn mọi user khác
FAST_MODEL=llama-3.3-70b-versatile            # tùy chọn
THINK_MODEL=deepseek-reasoner                 # tùy chọn
REASONING_EFFORT=medium                       # low|medium|high
LLM_MODEL=gpt-4o-mini                         # tùy chọn (OpenAI-compat)
OPENROUTER_THINK_MODEL=anthropic/claude-sonnet-4
OPENROUTER_FAST_MODEL=meta-llama/llama-3.3-70b-instruct
TELEGRAM_MAX_FILE_MB=20                       # mặc định 20 (Bot API getFile)
WORKSPACE_DIR=/app/workspace                  # tùy chọn
LLM_URL=https://api.openai.com/v1             # tùy chọn
```

Key cũ giữ nguyên: `TELEGRAM_TOKEN`, `GEMINI_API_KEY`, `GROQ_API_KEY`, `OPENROUTER_KEY`,
`NVIDIA_KEY`/`NVIDIA_API_KEY`, `DEEPSEEK_KEY`, `DEEPINFRA_KEY`, `CF_ACCOUNT_ID`,
`CF_API_TOKEN`, `AGNES_KEY`, `LLM_API_KEY`/`OPENAI_API_KEY`, `GITHUB_TOKEN`.

## 5. Bảng SQLite (`vip_memory.sqlite3`, trong `WORKSPACE_DIR`)

```
history(chat_id, role, content, ts, pinned)
facts(chat_id, key, value, ts)
prefs(chat_id, effort, model, quiet)
personas(chat_id, name, prompt_extra)
tasks(chat_id, turn_id, step, status, last_output, deadline)
```
Không xoá/không sửa DB cũ `v89.sqlite3` của bot.

## 6. compact.py — xác nhận

`compact()` chèn lại system prompt GỐC ở đầu danh sách, ngay sau đó là tin
`{"role":"system","content":"[context compacted; system rules kept]"}`,
rồi tới tin system tóm tắt (Goal / Quyết định / Dữ kiện kỹ thuật / Việc còn lại)
và các tin còn lại. Có test `test_nen_khi_vuot_nguong_va_giu_system`,
`test_khong_cat_giua_cap_tool` kiểm đúng các điều này.

## 7. Lệnh mới

```
/iparev <file.ipa>        dịch ngược IPA → báo cáo + kế hoạch crack key
/skill <name> [args...]   chạy skill trong allowlist (vd /skill iparev app.ipa)
/think low|med|high       mức reasoning (lưu vào prefs)
/model <tên>|auto         ép model (lưu vào prefs)
/quiet                    ẩn/hiện khối 💭 reasoning
/compact                  nén ngữ cảnh ngay
/remember key=value       lưu fact
/forget <key>             quên 1 fact
/persona [name] [mô tả]   đổi persona
/stop                     dừng task đang chạy của chat
/download <url>           tải URL (SSRF guard, cap 200MB)
```

## 8. Kết quả test

- `python -m unittest discover -s tests -t .` → **194 tests OK** (157 cũ + 37 mới, gồm 1 test e2e agent loop).
- `python bot.py --selftest` → **198 PASS / 9 FAIL**; 9 FAIL đều thuộc nhóm
  u2-flutter/unity/swift/hermes/native do thiếu fixture binary trong `u2-fixtures/` —
  có sẵn từ trước khi tích hợp, không liên quan phần thêm.
