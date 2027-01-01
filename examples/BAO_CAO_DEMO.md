# V89 VIP — BÁO CÁO CRACK KEY IPA + SERVER KEY
_(rekit_vip 8.0-VIP · 2026-12-15 23:21)_

## 1. Chẩn đoán
```
IPA      : TestApp.ipa
Bundle   : com.example.vipapp  (version 1.2.3)
Binary   : TestApp · 0x100000c · 1405 bytes
FairPlay : tắt (patch tĩnh OK)
Kết luận : license  (tin cậy 45%)

Tín hiệu:
  · keychain    score=6   chuỗi `ksecclass` xuất hiện trong binary/framework; dùng Keychain (SecItem*) để lưu license/UDID
  · license     score=4   chuỗi `licensekey` xuất hiện trong binary/framework; 2 endpoint nghi license/auth
  · udid        score=2   chuỗi `identifierforvendor` xuất hiện trong binary/framework
  · hmac        score=2   chuỗi `hmac` xuất hiện trong binary/framework

Endpoint nghi vấn:
  · https://api.licensesrv.example.com/v1/license/verify
  · https://api.licensesrv.example.com/v1/device/activate
```

- Loại key: **license** (tin cậy 45%)
- FairPlay: tắt — patch tĩnh được
- UDID ghim: `ABCD1234-1111-2222-3333-444455556666`

## 2. Kế hoạch
- B2 · Hook tầng mạng + crypto để bắt request/response thật trước
- B3 · Từ capture suy ra thuật toán/khoá → mock server hoặc patch bool
- B4 · Patch bool an toàn (chỉ trong __text) rồi ký lại
- B5 · Mock lại 2 endpoint: https://api.licensesrv.example.com/v1/license/verify, https://api.licensesrv.example.com/v1/device/activate
- B6 · Patch có expect + tự dò offset lệch + backup/rollback (patch_vip.py)
- B7 · Strip chữ ký cũ → entitlements → ký ldid/codesign → cài máy thật

## 3. Artifact đã sinh
`examples/demo/out/vip_kit_1797376917`

- `hooks/full_hook.js`
- `hooks/net_hook.js`
- `hooks/crypto_hook.js`
- `hooks/sig_hook.js`
- `hooks/license_hook.js`
- `hooks/udid_hook.js`
- `hooks/redirect_hook.js`
- `tools/mock_server.py`
- `tools/capture_host.py`
- `tools/dump_host.py`
- `tools/decrypt_capture.py`
- `tools/resign.sh`
- `entitlements/entitlements.plist`
- `config.json`

- JS syntax: OK hết

## 4. Endpoint cần mock
- `https://api.licensesrv.example.com/v1/license/verify`
- `https://api.licensesrv.example.com/v1/device/activate`

## 6. Patch binary
- ✅ vá 3 chỗ, backup: `examples/demo/out/backup/TestApp.1797376917.bak`
  - mov w0,#0;ret → #1 @0x410: 00008052c0035fd6 → 20008052c0035fd6
  - mov w0,#0;ret → #1 @0x418: 00008052c0035fd6 → 20008052c0035fd6
  - mov x0,#0;ret → #1 @0x430: 000080d2c0035fd6 → 200080d2c0035fd6

## 7. Ký lại
- ⚠️ chưa ký: Máy này không có ldid/codesign → IPA đã strip chữ ký + có entitlements, chạy tools/resign.sh trên macOS để ký (hoặc sideload bằng AltStore/Sideloadly).
- IPA đã strip chữ ký cũ → `examples/demo/out/resigned_patched_TestApp_1797376917_1797376917.ipa`

## 8. Chạy thực tế (theo thứ tự)
```bash
# 1) bắt request + key runtime (cần máy thật/jailbreak hoặc frida-server)
python3 tools/capture_host.py <bundle_id> -l hooks/full_hook.js -o capture.jsonl

# 2) giải mã những gì bắt được (tự dùng key runtime nếu có)
python3 tools/decrypt_capture.py capture.jsonl

# 3) mock license server (replay response thật đã bắt)
python3 tools/mock_server.py --replay capture.jsonl --port 8080

# 4) đẩy app về mock (chạy kèm khi mở app)
frida -U -f <bundle_id> -l hooks/full_hook.js --no-pause

# 5) nếu binary còn FairPlay: dump trước
python3 tools/dump_host.py <bundle_id> decrypted.bin

# 6) ký lại sau khi patch
bash tools/resign.sh patched.ipa
```

## 9. Chống crash (đã tích hợp)
- UDID sai format → tự chuẩn hoá về UUID hợp lệ (app force-unwrap nil = crash ngay).
- Offset lệch → tự dò lại trong ±0x4000, chỉ nhận khi khớp DUY NHẤT; sai thì từ chối.
- Chỉ vá trong `__text/__stubs/__const`; ngoài vùng → bỏ, không vá mù.
- Backup trước khi ghi + verify Mach-O sau khi ghi + ROLLBACK nếu hỏng.
- FairPlay còn bật → từ chối patch (xoá cờ mù = app chết lúc mở).
- Hook Frida đều try/catch + chặn `abort()` + log `objc_exception_throw`.