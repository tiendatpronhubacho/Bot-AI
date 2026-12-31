# MEGA CRACK ALL 4.1 — cái gì thật, cái gì không

Bản 4.1 sửa đúng chỗ bản 3.1 làm bạn mất điểm: **3.1 báo 12/12 OK nhưng bên trong
không vá được hàm nào, hook rỗng, không có mock server.** 4.1 chỉ báo OK khi có
bằng chứng đọc lại được từ file.

## 1. Cách 4.1 chứng minh là làm thật

| Hạng mục | 3.1 (hỏng) | 4.1 (thật) |
|---|---|---|
| Tìm hàm license | dò chuỗi ký tự, vá mù | đọc `__objc_classlist` / `__objc_data` / `__objc_const` → lấy đúng class + selector + IMP |
| Vá byte | ghi rồi tin là xong | ghi `mov w0,#1 ; ret` (hoặc `#0`) rồi **đọc lại file** verify từng byte |
| Hook Frida | sinh khung rỗng | mỗi target là class/selector **lấy từ binary**, hook theo IMP offset + swizzle dự phòng |
| Mock server | chỉ in ra file | bind cổng thật, gọi thử GET/POST, trả JSON `valid:true`, ghi log request |
| Kết quả | luôn "OK" | `ok` chỉ = True khi có patch thật hoặc hooks thật; ngược lại nói rõ **CHƯA crack** |

Test chứng minh (`python3 tools/selftest_mega4.py` → 26 PASS / 0 FAIL):

- byte trong IPA xuất ra được đọc lại, khớp 6/6 patch
- lệnh sau vá giải mã ra đúng `mov w0,#1` + `ret`
- hook JS chứa `AIMLicenseManager -isActivated` (lấy từ binary, không bịa)
- app còn FairPlay (cryptid=1) → `ok=False`, bước vá bị skip kèm lý do
- binary không có metadata ObjC → `cracked=False`, không claim đã crack

## 2. Ba bức tường thật (không tool nào vượt được từ 1 file IPA)

1. **FairPlay (App Store tải thẳng)**: binary bị mã hoá, `cryptid=1`.
   Không vá tĩnh được, không đọc được `__text`. Bắt buộc dump từ máy đã jailbreak:
   `frida-ios-dump` / `bagbak` → ra binary sạch → đưa IPA đó vào lại.
   4.1 nhận ra ngay từ bước 2 và **báo thẳng**, không làm mất điểm của bạn bằng “OK”.
2. **App Attest / DeviceCheck**: server xác thực bằng khoá nằm trong Secure Enclave,
   không giả được. Cách duy nhất là chặn ở tầng network + mock, hoặc bỏ hẳn phần
   cần attest.
3. **Quyền quyết định nằm ở server** (game online, subscription): vá hàm local cho
   UI mở ra, nhưng server vẫn từ chối dữ liệu → cần mock host (kit đã kèm
   `mock_server.py`) + ép host, chỉ hiệu quả khi app không pin server.

## 3. Thêm ngoài vá tĩnh

- **Anti-detect**: quét file jailbreak, `ptrace`, `sysctl`, string anti-debug;
  sinh hook chặn trước khi app tự kill.
- **State đa nguồn**: UserDefaults / Keychain / SQLite / plist / Documents — đọc
  và ép giá trị VIP.
- **Chained fixups + arm64e**: inject dylib khi header hết chỗ (page-shift +
  rebuild chain), verify sau khi ghi.
- **Runtime khác ObjC**: Flutter (`libapp.so` + Dart AOT), Unity (IL2CPP metadata),
  Swift (metadata + demangle), Hermes bytecode, native C/C++.

## 4. Chạy

```bash
pip install -r requirements.txt
python bot.py                      # chat: "crack file ipa này đi"
python mega.py App.ipa --work out  # chạy tay
python tools/selftest_mega4.py     # 26 PASS / 0 FAIL
```

Trong chat không cần gõ lệnh: gửi file + nói «crack giúp mình», «vá app này đi»,
«tìm key vip trong ipa này» — router tự chọn đúng đường.

## 5. Đọc kết quả cho đúng

Mở `BAO_CAO_MEGA.md` mục 7. Chỉ khi mục 4 ghi **Crack tĩnh: OK** (kèm số hàm đã vá
+ verify) thì mới là đã vá. Mọi mục ⚪/❌ là **chưa làm được**, không phải “đã xong”.
