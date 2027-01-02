---
name: vip-re-toolkit
description: Bộ tool tĩnh để dịch ngược IPA / Mach-O / plist và crack key (iparev, keyhunt, macho, plist, strings, hex, base64, regex).
entry: run.py
timeout: 300
---

# vip-re-toolkit

Chạy qua `run.py <subcommand> [args...]`:

| subcommand | tác dụng | ví dụ |
|---|---|---|
| `iparev <file.ipa\|binary>` | Pipeline dịch ngược IPA → báo cáo: bundle, arch, FairPlay, dylib, endpoint, chuỗi license, class/selector nghi kiểm key, ứng viên key, kiểu kiểm key, kế hoạch crack | `iparev app.ipa` |
| `keyhunt <file.ipa\|binary>` | Chỉ phần săn key: endpoint + selector + symbol + ứng viên key | `keyhunt app.ipa` |
| `ipa_info <file.ipa>` | Thông tin bundle nhanh từ IPA | `ipa_info app.ipa` |
| `macho <binary>` | Header/load command/section/dylib của Mach-O (kể cả fat) | `macho Payload/App.app/App` |
| `plist <file> [key]` | Đọc plist (kể cả binary plist) | `plist Info.plist CFBundleIdentifier` |
| `strings <file> [minlen] [filter]` | Bóc chuỗi ASCII, lọc theo từ khoá | `strings App license` |
| `hex <file> [offset] [length]` | Hexdump theo offset | `hex App 0x1000 256` |
| `base64 encode\|decode <text\|@file>` | Mã hoá/giải mã base64 | `base64 decode QUJD` |
| `regex <pattern> <text\|@file> [max]` | Chạy regex trên text/file | `regex "https?://[^\\s]+" @dump.txt` |

Ghi chú:
- `iparev` ghi báo cáo `iparev_<tên>.json` + `.txt` vào `WORKSPACE_DIR`.
- Không chạy được gì cần GUI (Ghidra/IDA/Frida/Playwright/Chromium) — chỉ tĩnh.
- Binary FairPlay (cryptid=1) phải dump bản giải mã trước khi vá.
