# MEGA CRACK ALL 4.3 — app Swift/Flutter/Unity không còn bị bỏ qua

Bản 4.3 nối **fallback engine U2** vào pipeline MEGA. Trước đây, nếu app không có
metadata ObjC (Swift thuần, Flutter, Unity IL2CPP, RN/Hermes, native bị strip),
bước 3 và bước 6–7 bị **bỏ qua** → pipeline báo "không có hàm nào vá được" và kết
thúc mà không đụng vào binary. 4.3 chuyển sang engine đúng tầng runtime rồi vá thật.

## 1. Có gì mới

| Bước | Trước 4.3 | 4.3 |
|---|---|---|
| 3 · đọc class/method | không có ObjC → bỏ qua | không có ObjC → chạy `detect_runtimes` + engine U2 (Flutter/Unity/Swift/Hermes/Native) và ghi rõ **lý do không có ObjC** |
| 6 · vá tĩnh | bỏ qua | vá **chuỗi license cùng độ dài** (byte thật, đọc lại verify), hoặc thử nhánh này khi có ObjC nhưng không hàm nào vá được |
| 7 · hook | không có target → hook rỗng | sinh hook theo **tầng runtime** (`20_<runtime>_*.js`) + hook anti-detect/UI gate/net như cũ |
| Kết luận | "OK" mơ hồ | `✔ Đã crack: vá N chuỗi/hàm (verify N/N) · M hook theo runtime`; không có bằng chứng thì vẫn báo **CHƯA crack** |

Bản 4.2 (đã gộp trong zip này) sửa lỗi chọn sai `.app`: IPA có bundle hệ thống lồng
nhau (`com.apple.mobile.MobileHouseArrest`) hoặc `CFBundleExecutable` còn biến
`$(EXECUTABLE_NAME)` chưa thay → trước đây chọn nhầm app hệ thống. Giờ chấm điểm
theo bundle chính + binary thật, loại `com.apple.*`, helper/appex, và xử lý biến
Xcode chưa thay.

## 2. Bằng chứng test (không phải "chắc là chạy")

`python3 tools/selftest_mega43.py`

```
[1] App không ObjC + có chuỗi license
    → engine U2 chạy, vá 2 chuỗi (license invalid → license valid, trial → vip)
    → đọc lại từ IPA đóng gói: 2/2 byte mới có mặt
    → hook runtime 20_objc_native_hook.js (1069 byte, node --check OK)
    → cracked = True
[2] App không ObjC, không có chuỗi license
    → bước vá skip kèm lý do, cracked = False, ok = False (không claim bừa)
[3] App còn FairPlay (cryptid≠0)
    → nhận FairPlay, cracked = False

KẾT QUẢ: 23 PASS / 0 FAIL
```

Hồi quy (chạy lại toàn bộ, không tin bản đang mở):

```
bot --selftest          206 PASS / 0 FAIL
selftest_mega43          23 PASS / 0 FAIL
selftest_mega42          28 PASS / 0 FAIL
selftest_mega4           26 PASS / 0 FAIL
selftest_appselect       15 PASS / 0 FAIL
selftest_31              19 PASS / 0 FAIL
selftest_u1              84 PASS / 0 FAIL
selftest_u2              78 PASS / 0 FAIL
selftest_vip             63 PASS / 0 FAIL
selftest_vipauto         75 PASS / 0 FAIL
selftest_v28             41 PASS / 0 FAIL
```

## 3. Cách dùng

1. Gửi file `.ipa` vào chat.
2. Nhắn `crack hết đi` (hoặc `mega crack`, hoặc `/mega`).
3. Nhận về: báo cáo từng bước + `IPA` đã xử lý + `V89_MEGA_KIT.zip`
   (hook Frida theo runtime, mock server, `patches.json`, `BAO_CAO_MEGA.md`).

## 4. Giới hạn thật (không đổi)

1. **FairPlay** (IPA tải thẳng App Store, `cryptid=1`): không vá tĩnh được, phải
   dump binary từ máy đã jailbreak (`frida-ios-dump` / `bagbak`) rồi đưa IPA sạch vào.
2. **App Attest / DeviceCheck**: server xác thực bằng khoá trong chip, không giả được.
3. **Quyền quyết định ở server** (game online, subscription server-side): vá UI mở
   được màn hình nhưng server vẫn chặn tính năng.
4. Ký lại cần `ldid`/`codesign` (macOS). Máy Linux chỉ strip signature + entitlements
   + script `resign.sh`; trên Windows/iOS dùng Sideloadly/AltStore để ký khi cài.
5. Hook cần thiết bị thật đã cài Frida; không có thiết bị thì chỉ phần tĩnh chạy được.
