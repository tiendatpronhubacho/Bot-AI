# licensecrack — engine vá license đa chiến lược (S1–S11)

Bản 4.4. Mục tiêu: **một engine chạy được cho mọi IPA có license key**, không phụ thuộc
runtime (ObjC / Swift / Flutter / Unity / RN / native stripped), không cần metadata class.

Trước đây MEGA chỉ vá được app ObjC có metadata class → app Swift thuần hoặc binary bị
strip thì bỏ qua bước 6/7 và báo "chưa crack". Giờ engine này thay thế và có 11 chiến lược
chạy song song, mỗi bản vá đều **verify bằng cách đọc lại byte trong file**.

## 11 chiến lược

| Mã | Tên | Làm gì |
|---|---|---|
| S1 | import stub | Vá stub của `_SecKeyVerifySignature`, `_SecTrustEvaluate`… → luôn trả true/OK |
| S2 | bool getter | Method trả `BOOL` tên `is*`/`has*`/`activated`… → `mov w0,#1; ret` |
| S3 | gate void | `show*WithConfig:`, `present*`, `alert*` mở màn khoá → `ret` ngay |
| S4 | string license | `invalid`→`premium`, `expired`→`premium`, `trial`→`vip` (cùng độ dài) |
| S5 | pinning | `_SecTrustEvaluateWithError`, BoringSSL `SSL_CTX_set_verify` → ép pass |
| S6 | symbol | Vá theo tên symbol (khi binary còn symtab, chưa strip) |
| S7 | string file | `.strings` / plist trong bundle: đổi chuỗi trạng thái theo ngôn ngữ |
| S8 | anti-debug | `_ptrace`, `_sysctl` (P_TRACED), `_getppid`, `_isatty` → vô hiệu |
| S9 | signature | `_SecStaticCodeCheckValidity`, `_SecCodeCheckValidity` → ép true |
| S10 | gate surface | Chặn touch blocker / `isHidden` / `isUserInteractionEnabled` của màn khoá |
| S11 | xref ngược | Từ chuỗi license → tìm `adrp/add` trỏ tới chuỗi → lùi về đầu hàm → vá |

S11 là chiến lược quan trọng nhất cho app lạ: không cần biết tên class/method, chỉ cần
binary có chuỗi trạng thái license. Cách làm:

1. Tìm chuỗi (`invalid`, `expired`, `unlicensed`, `please activate`…) trong `__cstring`/`__const`
2. Quét `__text` tìm cặp `ADRP+ADD` trỏ đúng địa chỉ chuỗi đó
3. Từ vị trí tham chiếu, lùi về đầu hàm (prologue `sub sp`, `stp x29`…) → vá `mov w0,#1; ret`
4. Chỉ vá hàm có ≥1 tham chiếu tới chuỗi trạng thái; hàm UI/log chỉ báo cáo, không vá

## Thứ tự chạy

S1 → S2 → S3 → S10 → S11 → S4 → S5 → S6 → S7 → S8 → S9

S4 (đổi chuỗi) chạy **sau** S11/S6 vì nếu đổi chuỗi trước thì `invalid` đã thành `premium`,
các bước sau đọc lại sẽ không còn dấu để tìm. Đây là bug thật đã bắt được và sửa.

## An toàn: không phá binary

- Mọi bản vá chỉ ghi trong `__TEXT` (`__text`, `__stubs`, `__cstring`, `__const`)
- Ghi xong đọc lại từng byte, so với byte mong đợi → `verified`
- So sánh file trước/sau: **ngoài vùng vá phải bằng 0 byte đổi**, size không đổi
- Có `LC_CODE_SIGNATURE` thì gỡ (patch làm chữ ký sai), không có thì thôi
- Không tìm được điểm vá → trả `ok=False`, `verdict=CHƯA crack`, không claim bừa

## Kết quả thật trên IPA thật (AimIPA.app, 3.87 MB binary)

```
bundle      com.aim... · binary AimIPA (3.865.704 bytes)
segment     5 · section 46 · import 2.080 · chained_fixups=True
cryptid     0 → đã giải mã, vá tĩnh được
framework   tserver · khớp 4 class
class/method 34 class · 588 method

S1 import        2   _SecKeyVerifySignature, _SecTrustEvaluate
S2 bool          5   isCurrent, isTerminal, isActivationInFlight, activated…
S3 gate         13   showNeedKey / showExpired / showRevoked / showDeviceMismatch…
S10 surface      6   touch blocker + isHidden của màn khoá
S11 xref         6   hàm tham chiếu chuỗi license (64 chuỗi license, 25 xref)
S4 string       14   invalid→premium, expired→premium
S8 anti-debug    3
S9 signature     2
────────────────────────────────
TỔNG            51 bản vá · 51/51 verify · 524 byte
```

Kiểm độc lập (script so byte, không tin báo cáo):

```
vùng đổi      56 (51 patch, có patch liền nhau gộp thành 1 vùng)
tổng byte     524
size file     không đổi (3.865.704 → 3.865.704)
ngoài __TEXT  0
mã máy sau vá mov w0,#1;ret ×18 · ret;nop ×13 · mov w0,#0;ret ×6
```

## Dùng trong bot

Chat thường (không cần gõ lệnh):

```
crack file ipa này đi
crack hết đi
mega crack
bẻ khoá app này hết cách đi
lấy key vip của ipa này
```

Lệnh: `/mega` (reply file IPA), `/crack`, `/keyvip`, `/u1crack`

Tool cho agent: `u1_crack`, `mega_crack`, `license_crack`

## Giới hạn thật (không giấu)

| Tình huống | Kết quả |
|---|---|
| IPA tải App Store còn FairPlay (`cryptid=1`) | **Không vá được** — phải dump binary từ máy đã jailbreak, kèm hướng dẫn |
| License quyết định 100% ở server (trả 403 khi dùng tính năng) | UI mở được, tính năng server-side vẫn chặn |
| App Attest / DeviceCheck | Không giả được (khoá trong chip) |
| Binary arm64e có PAC, hàm cần vá nằm trong vùng authenticated pointer | Vá được nhưng phải ký lại bằng ldid có entitlement đúng |
| Ký lại | Cần `ldid` (macOS/Linux) hoặc Sideloadly/AltStore trên máy — kit có `resign.sh` + entitlements |

Không có tool nào crack được 3 ca đầu chỉ từ 1 file IPA — kể cả tool thương mại.
Engine trả lời thẳng chứ không báo "OK" giả.

## Test

```bash
python3 tools/selftest_licensecrack.py   # 23 PASS / 0 FAIL
python3 tools/selftest_mega43.py         # 23 PASS / 0 FAIL
python3 tools/selftest_mega42.py         # 28 PASS / 0 FAIL
python3 tools/selftest_mega4.py          # 26 PASS / 0 FAIL
python3 bot.py --selftest                # 206 PASS / 0 FAIL
```

Fixture tự sinh Mach-O arm64 hợp lệ (`tools/make_lc_fixture.py`) gồm cả ca âm:
- binary không có chuỗi license → phải báo chưa crack
- binary FairPlay `cryptid=1` → phải từ chối vá
- offset ngoài `__TEXT` → phải từ chối
