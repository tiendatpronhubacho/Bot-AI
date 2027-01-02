# AGENT-MODE — bot tự chạy tool (bản 4.7)

Tài liệu ngắn: những gì đã thêm/sửa theo file `nội dung cần sửa`.

## 1. File mới

| File | Việc |
|---|---|
| `uploads.py` | nhận document: dedup tên+size → báo "TỆP ĐÃ CÓ SẴN" hoặc tải mới → hỏi "Bạn muốn mình làm gì với tệp này?" |
| `agent/task_registry.py` | đăng ký / huỷ task agent theo chat_id |
| `agent/progress.py` | khung ⚙️ Tiến trình xử lý + nút 🚫 Dừng agent, rate-limit edit 1.5s, tin 💡 giữa các bước |
| `agent/loop.py` | vòng lặp UNIFIED: pending → compact → LLM → tool → progress (≤25 bước / 480s) |
| `agent/crack_flow.py` | pending `crack_choice` (7 đường), `build_crack_options`, `parse_crack_choice` |
| `agent/actions.py` | ACTION_TOOLS: act_set_think/model/quiet/persona/remember/forget/clear/stop/compact/download/skill |
| `env/workspace.py` | file_list/tree/file_read/file_write/file_delete/search (chặn path escape) |
| `env/bash.py` | bash allowlist + python_exec (shell=False, timeout 60s, env stripped) |
| `tools_re/re_analyze.py` | phân tích IPA/Mach-O (iparev + lief/capstone full-depth) |
| `tools_re/re_patch.py` | 7 đường patch FRESH: on_device_patch, frida_hook, bypass_remote, fake_receipt, jwt_none, keychain_mock, udid_spoof |
| `tools_re/_macho.py` | đọc Mach-O + chained fixups + ObjC class/method/ivar |
| `tools_re/full_scan.py` + wrapper `*_full.py` | objc classes, strings, endpoints, crypto, protections, classify key, rank candidates, disasm |
| `tools_re/{macho_info,objc_classes,strings_scan,disasm,plist_read,ipa_unzip}.py` | tool lẻ |

## 2. File sửa

- **bot.py**
  - thêm import `uploads`, `agent.loop`, `agent.task_registry`, `agent.progress`, `agent.crack_flow`, `tools_re`, `env.*`
  - `on_document` → gọi `uploads.on_document` trước (dedup + hỏi), xong mới fallback luồng cũ
  - `route_text` → **UNIFIED**: mọi text không phải lệnh đi `agent.loop.run_agent` (giữ fallback)
  - callback `agent_stop` (nút 🚫 Dừng agent)
  - `bot_command_list()` → chỉ 5 lệnh: `/start /help /cancel /clear /status`
  - `/help` → 4 nhóm (nhắn tự nhiên · 7 đường crack · 22 lệnh ẩn · cứu hộ)
  - `/cancel` + `/stop` → `task_registry.cancel` + clear pending
  - `/status` → thêm effort/quiet/model, pending, agent running, số file workspace
  - **32 lệnh crack cũ**: gỡ decorator, đánh dấu `# [CRACK-REMOVED]`, thêm handler trả lời
    "Lệnh /<name> đã bỏ. Nhắn tự nhiên 'dịch ngược <file>' …"
- **memory.py**: bảng `pending(chat_id, action, args, expire_at)` + `Store.set_pending/get_pending/clear_pending`
  + module-level `set_pending/get_pending/clear_pending`
- **tools.py**: `TOOL_GROUPS` (`tool_groups()`), `RE_TOOLS`, `schemas_by_group()`, `build_schemas_for()`, `execute_tool()`
- **prompts/prompt-custom.json**: thêm 5 khối (MÔI TRƯỜNG CHAT TỰ DO · FLOW CRACK IPA 4 BƯỚC ·
  7 ĐƯỜNG CRACK · CHẾ ĐỘ AGENT RE · QUY TẮC CHUNG)
- **requirements.txt**: thêm `macholib` (lief/capstone/keystone đã có)

## 3. Danh sách lệnh

**Giữ (gõ tay được, ẩn khỏi menu)**:
`/ls /shell /script /code /build /download /deb /project /doc /snippets /toolchains /pack /scan /revshell /info /rag /learn_repo /forget_repo /list_skills /migrate /start /help /status /cancel /clear /smart /mode /selfadd /selfmods /selfrm /selfrestart`

**Đã bỏ (32)**: deep, keyvip, lccrack, vipauto, keyclass, hookvip, mockvip, resignvip,
crack_static, inject_frida, patch_key, extract_api, frida_rc, frida_time, frida_full,
frida_json, make_mod, fuzz, firestore, crack_sop, serverkey, srcpatch, auto, gatecfg,
sym, inject, gate, frida, apk, secrets, tpl, game, iparev.

## 4. Test nhanh

1. Nhắn "chào" → trả lời 1 tin, không có khung tiến trình, không gọi tool.
2. "viết script tính fib 100" → progress ⚙️ + nút 🚫 → file `fib.py` + kết quả.
3. Gửi file → "✅ Đã nhận … 🧷 Bạn muốn mình làm gì với tệp này?" (gửi lại lần 2 → "TỆP ĐÃ CÓ SẴN").
4. "dịch ngược file ipa này đi" → `re_analyze` → report + **hỏi 7 đường**, không tự patch.
5. Trả lời "1/2/3…" → `re_patch` tương ứng → hook.js / patched.ipa / patch_plan.md.
6. Gõ `/lccrack x.ipa` → "Lệnh /lccrack đã bỏ…".
7. Mở menu → chỉ còn 5 lệnh.
