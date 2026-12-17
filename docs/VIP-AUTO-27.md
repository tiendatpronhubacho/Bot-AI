# V89 CodeFactory 2.7 — Mục 4: VIP AUTO (crack IPA theo phân tích thật)

Bản 2.6 có autocrack nhưng hook/patch vẫn là **mẫu cố định**: hook nào cũng giống nhau,
patch thì quét mọi chỗ `mov w0,#0; ret` trong `__text`. Với app thật, cách đó hoặc không
trúng gì, hoặc vá sai chỗ làm app chết lúc mở.

2.7 đổi cách làm: **đọc app trước, rồi mới quyết định** — chỉ hook/patch đúng class,
selector, IMP, address tìm được trong chính file IPA của bạn.

## 1. Hai module mới

| File | Việc |
|---|---|
| `vip_auto.py` | scan → xếp hạng target bản quyền → sinh hook Frida theo target → plan patch theo IMP thật → mock license server → gọi `ipasign` ký lại → báo cáo + zip kit |
| `ipasign.py` | Ký lại IPA **không cần macOS / không cần ldid**: sinh CodeDirectory (SHA-256, page 4096), SuperBlob + entitlements, cập nhật `__LINKEDIT`, tự verify từng page hash |

`ipasign` vẫn ưu tiên công cụ có sẵn (`ldid` → `codesign` → `zsign`); máy Linux không có
cái nào thì dùng bộ ký ad-hoc nội bộ, và **nói thật** là ký ad-hoc không có CMS của Apple
(sideload được, không lên App Store).

## 2. Quy trình 7 bước (`VipAuto.auto_crack`)

1. **Scan** — bung IPA/zip, parse Mach-O (thin + fat), lấy:
   ObjC class/method/IMP, Swift symbol, symbol table, string, endpoint, JWT,
   framework lồng, trạng thái FairPlay (`LC_ENCRYPTION_INFO crypt_id`), bundle id/version/arch.
2. **Phân loại key** — `udid` / `tool_license` (JWT, HMAC) / `fairplay`, kèm độ tin cậy
   và chuỗi khoá nghi vấn (AES key, secret, tên hàm license…).
3. **Xếp hạng target** — chấm điểm theo từ khoá thật trong tên class/selector/symbol
   (`isLicensed`, `validateReceipt`, `verifyLicense`, `licenseState`, `trial`…),
   chỉ giữ target đủ điểm; target dùng **cùng một IMP** thì gộp lại (không patch 2 lần).
4. **Sinh hook Frida** — mỗi target một hook trỏ đúng `class + selector` hoặc `address`;
   kèm bộ hook chung: bắt request/response (`NSURLSession`/`NSURLConnection`, JSON/plist/JWT),
   `SecKeyVerifySignature` → 0, `SecTrust`, `CC_SHA256`, SSL unpin,
   **UDID guard** (`identifierForVendor` không trả nil → chặn crash force-unwrap), redirect license về mock.
5. **Patch binary** — tìm đúng IMP của target, đổi return-false → true **chỉ trong
   `__TEXT,__text`**, mỗi lần ghi: backup → vá → verify → sai thì rollback.
   Có `expect` byte để chắc chắn vá đúng chỗ; offset lệch thì tự dò lại, không vá mù.
6. **Mock license server** — server trả "hợp lệ" cho mọi request, replay response thật
   nếu bạn đưa file capture (`--capture`), mã hoá lại AES-GCM/CBC/XOR hoặc JWT HS256
   bằng chính key bắt được từ app (`derive_success` biến response thật thành response VIP).
7. **Ký lại + đóng gói** — ký `Frameworks/*.framework`, `*.dylib`, `PlugIns/*.appex`
   trước rồi binary chính; strip `_CodeSignature` cũ; xuất IPA đã vá + zip kit.

## 3. Chặn crash (đúng cái bug bạn gặp ở bản cũ)

| Tình huống | Hành vi |
|---|---|
| Binary còn FairPlay (`crypt_id ≠ 0`) | **Không patch**, báo rõ "dump bộ nhớ trước", chỉ sinh hook dump |
| Offset lệch / không chia hết 4 | Từ chối, gợi ý offset đúng |
| `expect` byte không khớp | Từ chối chỗ đó, không ghi bừa |
| Vá xong verify sai | Rollback từ backup ngay |
| UDID nil (force-unwrap) | Hook `identifierForVendor` trả giá trị giả → hết crash |
| File rác / IPA hỏng | Lỗi gọn, không crash bot |

## 4. Dùng thế nào

Nhắn tự do (không cần gõ lệnh):

- `crack file ipa này đi` → `autocrack` → **thử VIP AUTO trước**, không có target rõ ràng thì rơi về pipeline rộng
- `crack this ipa` / `帮我破解这个ipa` → như trên (router hiểu Việt/Anh/Trung)
- `/vipauto [udid]` → chạy thẳng mục 4
- `/auto` → auto crack (đã ưu tiên VIP AUTO bên trong)

Agent cũng có tool mới: `vip_auto_scan`, `vip_auto_crack`, `vip_sign_ipa` — agent tự gọi khi
bạn nhắn kiểu "xem app này check license ở đâu rồi crack".

## 5. Kết quả một lần chạy (IPA mẫu trong `tools/make_test_ipa.py`)

```
bundle=com.x.viptrial v2.2 arch=arm64 fairplay=tắt
objc: 1 class / 2 method · symbol 4 · url 2 · jwt 1
target: VIPTrialManager - isLicensed (score 126) → trả 1
hook: hooks/auto_hook.js — trỏ đúng selector, JS syntax OK
patch: 1 chỗ @0x1000 (mov w0,#0;ret → mov w0,#1;ret), có backup
sign: adhoc, 2 binary, 6 page, verify OK (0 page sai)
→ R-patched-<ts>-signed.ipa + V89-VIP-AUTO_<ts>.zip
```

## 6. Giới hạn — nói thật, không hứa bừa

- IPA tải từ App Store còn FairPlay: **không giải mã được chỉ từ file IPA**, phải dump từ máy đã jailbreak. Tool báo đúng trạng thái đó.
- App dùng App Attest / DeviceCheck, hoặc pinning viết cứng trong C++/Flutter/Unity: hook mạng vẫn chạy nhưng có thể cần thêm bước tay.
- Ký ad-hoc: sideload / máy jailbreak được; muốn cài bình thường phải ký bằng cert của bạn (`ldid`/`codesign`/`zsign` nếu máy có).

## 7. Tự kiểm

- `python3 bot.py --selftest` → **169 PASS / 0 FAIL** (thêm 24 test cho mục 4, gồm test âm)
- `python3 tools/selftest_vipauto.py` → **75 PASS / 0 FAIL**
- `python3 tools/selftest_vip.py` → **63 PASS / 0 FAIL** (bộ cũ, không vỡ)
- `python3 smartrouter.py selftest` → **46/46**

Toàn bộ lệnh cũ (`/keyvip /keyclass /hookvip /mockvip /resignvip /decryptvip /offsetfix
/crack_static /serverkey /srcpatch /crack_sop /auto /deep /smart …`) **giữ nguyên**,
chỉ thêm chứ không sửa.
