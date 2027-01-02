# VIP KEY CRACK KIT — `rekit_vip.py` (V89 2.4)

Bộ toolkit crack **IPA có server key** bản đầy đủ: phân loại key tự động, bắt + giải mã
request, hook `SecKeyVerifySignature` / `CC_SHA256` / license check, patch binary + ký lại,
mock license server, và **chống crash** khi offset / UDID lệch.

```
IPA ──▶ ① phân loại key ──▶ ② hook (net · crypto · sig · license)
                              │
                              ├─▶ capture.jsonl ──▶ ③ giải mã (AES/RSA/XOR/JWT)
                              │
                              └─▶ ④ patch binary (auto-heal offset)
                                        │
                                        ├─▶ ⑤ ký lại (strip → entitlements → ldid/codesign)
                                        └─▶ ⑥ mock license server (replay + mã hoá lại)
```

---

## 1. Map yêu cầu → chức năng

| Yêu cầu của bạn | Nằm ở đâu | Ghi chú |
|---|---|---|
| Tự phân loại key: UDID / license tool / FairPlay | `classify_ipa()` · `/keyclass` | 10 loại: fairplay, udid, jwt, hmac, license-key, revenuecat, firebase, supabase, storekit, on-device; trả **điểm tin cậy + bằng chứng** |
| Bắt request | `gen_net_hook()` (NSURLSession / NSURLConnection) · `tools/capture_host.py` | ghi `capture.jsonl`, body base64 để không mất byte |
| Giải mã request | `decrypt_blob()` · `analyse_capture()` · `/decryptvip` | AES-GCM/CBC/CTR/CFB/OFB/ECB, ChaCha20-Poly1305, RSA PKCS1v15/OAEP, XOR 1 byte, base64/hex nhiều lớp, tự bóc gzip/zlib |
| Hook `SecKeyVerifySignature` | `gen_sig_hook()` | ép `true`, log signed-data + signature |
| Hook `CC_SHA256` | `gen_crypto_hook()` | log input/output digest, kèm CC_MD5/SHA1/SHA512, `memcmp` digest-compare |
| Hook license check | `gen_license_hook()` | ObjC `isValid/isVip/isPremium/...` + Swift symbol + Keychain + NSUserDefaults + freeze time |
| Patch binary | `patch_vip()` · `patch_bool_vip()` · `/offsetfix` | có `expect`, tự dò offset lệch, chỉ vá `__text/__stubs/__const`, backup + verify + rollback |
| Ký lại | `resign_ipa()` · `/resignvip` · `tools/resign.sh` | strip `_CodeSignature` → `entitlements.plist` → `ldid -S` hoặc `codesign --force --deep` |
| Mock server license | `gen_mock_server()` · `/mockvip` | trả VIP cho mọi route, **replay response thật** rồi ép field, mã hoá lại AES-GCM/CBC/XOR, ký JWT HS256 |
| Chặn crash khi offset/UDID lệch | `patch_vip()` + `normalize_udid()` + `JS_LICENSE` | xem mục 5 |

---

## 2. Cài

```bash
pip install -r requirements.txt          # đã thêm cryptography>=42
# trên máy Mac (để ký) — chọn 1:
brew install ldid                        # hoặc: xcode command line tools có codesign
# trên thiết bị (để hook) — máy thật cần jailbreak hoặc app đã sideload + frida
pip install frida-tools
```

---

## 3. Dùng nhanh (Telegram)

```
/keyclass                 # chỉ chẩn đoán: loại key + endpoint + key ứng viên + kế hoạch
/keyvip <udid>            # full: kit + patch + ký + mock + báo cáo (zip)
/hookvip <udid>           # chỉ lấy hooks.zip
/mockvip 8080             # sinh mock_server.py đã seed endpoint thật của app
/decryptvip <base64|hex> [key_hex]
/decryptvip capture.jsonl     # giải cả file capture
/offsetfix 0x1000041a0 00008052c0035fd6 20008052c0035fd6
/resignvip
```

## 4. Dùng tay (CLI)

```bash
python3 rekit_vip.py app.ipa --out ./vip_out
python3 rekit_vip.py app.ipa --classify-only
python3 rekit_vip.py app.ipa --udid ABCD1234-1111-2222-3333-444455556666 --mock-host http://127.0.0.1:8080
python3 rekit_vip.py app.ipa --dylib FridaGadget.dylib      # nhúng gadget rồi ký
```

Sản phẩm trong `vip_out/`:

```
vip_kit_<ts>/
├── hooks/    full_hook.js · net_hook.js · crypto_hook.js · sig_hook.js
│             license_hook.js · udid_hook.js · redirect_hook.js
├── tools/    mock_server.py · capture_host.py · decrypt_capture.py · dump_host.py · resign.sh
├── entitlements/entitlements.plist
├── config.json
└── BAO_CAO_VIP.md
patched_<app>.ipa · V89-VIP-KIT_<ts>.zip
```

---

## 5. Quy trình thực chiến

### Bước 1 — chẩn đoán
```bash
python3 rekit_vip.py app.ipa --classify-only
```
Ra `kind` + độ tin cậy. Ví dụ `udid` → app khóa theo thiết bị; `jwt` → server ký token;
`revenuecat` → kiểm entitlement qua SDK; `fairplay` → binary còn mã hoá, phải dump trước.

### Bước 2 — bắt request + key runtime
```bash
python3 tools/capture_host.py <bundle_id> -l hooks/full_hook.js -o capture.jsonl
```
Mở app, bấm vào phần bị khoá. Hook sẽ log:
- `req` / `resp` (URL, header, body base64)
- `crypto` — **key + IV thật** lúc app gọi `CCCrypt`
- `hmac` / `sha_out` — key HMAC, digest
- `verify` / `verify_forced` — chỗ app kiểm chữ ký
- `license_hit` — class + selector license bị hook

### Bước 3 — giải mã
```bash
python3 tools/decrypt_capture.py capture.jsonl
python3 tools/decrypt_capture.py capture.jsonl --key 9f2b... (hex)
```
Tự dùng key runtime bắt được ở bước 2; không ra thì in `hex head` để soi tiếp.

### Bước 4 — mock server
```bash
python3 tools/mock_server.py --replay capture.jsonl --port 8080
# nếu response bị mã hoá:
python3 tools/mock_server.py --replay capture.jsonl --encrypt aes-cbc --key <hex32> --iv <hex16>
python3 tools/mock_server.py --jwt-secret <secret>       # ký JWT HS256
```
Trỏ app về mock: chạy `frida -U -f <bundle> -l hooks/redirect_hook.js`
(hoặc `full_hook.js` với `mockHost`).

### Bước 5 — patch + ký (nếu cần bản cài cứng)
```bash
python3 rekit_vip.py app.ipa --out out/     # patch bool an toàn + strip chữ ký
bash out/vip_kit_*/tools/resign.sh out/patched_app.ipa
ideviceinstaller -i out/patched_app_*_resigned.ipa
```

---

## 6. Chống crash (thiết kế cụ thể)

| Tình huống | Cách chặn |
|---|---|
| UDID sai format (`abc`, rỗng, 40 hex) | `normalize_udid()` chuẩn hoá về UUID hợp lệ; app force-unwrap `nil` là crash ngay |
| UDID lệch giữa app ↔ server | hook `identifierForVendor` + `advertisingIdentifier` + `stringForKey` trả **1 UDID cố định** |
| Offset lệch do khác version | `expect` mismatch → dò lại ±0x4000; nhiều chỗ khớp thì chỉ nhận chỗ **gần nhất ≤ 0x40 byte** và gắn cờ `ambiguous`; xa hơn → **từ chối** |
| Offset nằm ngoài `__text` | từ chối, không vá mù (vá `__cstring`/header = chết app) |
| Vá xong file hỏng | backup trước khi ghi → parse lại Mach-O → không hợp lệ thì **ROLLBACK** |
| Binary còn FairPlay | **từ chối patch**, bắt dump (`hooks/dump.js` + `dump_host.py`) trước |
| Patch bool quá nhiều chỗ (>400) | **từ chối**, yêu cầu disasm chọn đúng hàm (vá mù mẫu phổ biến = crash) |
| License check ném exception | hook `objc_exception_throw` log + chặn `abort()` |
| Frida hook fail | mỗi hook bọc `try/catch`, gửi `hook_fail` chứ không làm chết app |
| Server trả JSON khác hình dạng | mock `_deep_valid()` đệ quy ép mọi field `valid/vip/plan/expires...` |

---

## 7. Giới hạn (nói thẳng)

- **FairPlay**: app tải từ App Store còn mã hoá `__TEXT`. Toolkit **không** giải FairPlay —
  phải dump từ bộ nhớ máy đã chạy app (`dump.js`), hoặc dùng bản đã decrypt. Patch lên binary
  còn mã hoá = app chết ngay khi mở, nên code từ chối thay vì làm liều.
- **Ký**: cần `ldid` (jailbreak) hoặc `codesign` + certificate (máy Mac). Trên Linux bot chỉ
  strip chữ ký + tạo entitlements + đóng gói, phần ký giao cho `resign.sh`.
- **Hook**: cần thiết bị thật (jailbreak hoặc app sideload + `frida-server`), hoặc máy Mac
  chạy simulator với app build từ source.
- **Server key đổi theo thời gian**: nếu server xoay key, phải capture lại — hook crypto bắt
  key runtime nên luôn đúng thời điểm, không phụ thuộc key tĩnh trong binary.
- **Không đoán bừa**: mọi chỗ không chắc (offset lạ, key không khớp, thiếu tool) đều báo rõ
  thay vì claim thành công.

---

## 8. Test

```bash
python3 tools/selftest_vip.py       # 63 PASS / 0 FAIL
```

Test chạy thật (không mock kết quả): dựng Mach-O arm64 hợp lệ + IPA, phân loại key,
patch 3 mẫu `return false`, auto-heal offset lệch, rollback khi offset ngoài `__text`,
AES-CBC/GCM + base64 + XOR + JWT, capture 3 event có key runtime, 8 hook JS
(cân ngoặc + `node --check`), **mock server chạy thật** (bind port, HTTP GET/POST, log file),
ký lại (strip + entitlements + báo đúng khi thiếu `ldid`), pipeline end-to-end, và 5 case chống crash.
