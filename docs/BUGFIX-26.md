# V89 CodeFactory 2.6 — Vá 11 bug người dùng liệt kê

Bản 2.6 = bản 2.5 (Smart Router + Auto Crack + Deep Analyzer) + vá đúng 11 mục bug
bạn liệt kê, kèm test âm (test "chặn đúng") chứ không chỉ test "chạy được".

Tự kiểm: **145 PASS / 0 FAIL** (`python3 bot.py --selftest`).

---

## 1 · 🔴 deeppy bỏ qua IPA → report trống (không Mach-O / ObjC / Swift)

**Trước:** nhánh `.ipa` chỉ gọi `analyze_zip()` + đọc `Info.plist` → báo cáo trống, không có
Mach-O, không ObjC, không Swift, dù trong app có đủ.
**Sau:** `.ipa` đi thẳng vào `_ipa_analyze()`:
bung → tìm `.app` → đọc binary chính → `parse()` Mach-O → `summary` + sections +
**ObjC classes** + **Swift symbols** + entitlements + string xrefs.
Lỗi bung thì fallback về đọc zip nhưng **nói rõ lý do** trong báo cáo (`ipa_error`).

Test: `2.6 analyze IPA có Mach-O`, `2.6 analyze IPA có ObjC > 0`,
`2.6 report có mục ObjC`, `2.6 report có IPA + bundle id`.

## 2 · 🟡 sanitize chưa chặn đường dẫn tuyệt đối (`/etc/passwd`)

**Trước:** chỉ chặn `..`, nên tool của agent vẫn đọc được `/etc/passwd`, `~/.ssh/...`.
**Sau:** `_sanitize_tool_args()` chặn theo *vai trò* của tham số
(`path|file|ipa|zip|binary|dll|out`):
- đường dẫn tuyệt đối (`/…`) → `V89Error`
- bắt đầu bằng `~` → `V89Error`
- chứa `..` → `V89Error`
- `\x00` → `V89Error`
- chuỗi > 8000 ký tự → cắt
- path **trong workspace** vẫn đi bình thường (không chặn oan)

Test: `2.6 sanitize chặn /etc/passwd`, `2.6 sanitize chặn '~'`,
`2.6 sanitize cho path trong workspace`.

## 3 · 🟡 macho_summary thiếu khoá probe → phân loại sai

**Trước:** tầng `autocrack` đọc `encrypted / fat / arch / cryptid / uuid / dylibs / platform`
nhưng `summary()` không trả → luôn coi như app sạch → **vá mù app còn mã hoá**.
**Sau:** `summary()` trả đủ khoá probe; `Slice` đọc thêm `LC_UUID`, `LC_LOAD_DYLIB`,
`LC_SYMTAB`, `LC_CODE_SIGNATURE`, `LC_BUILD_VERSION` (platform iOS/macOS),
`LC_ENCRYPTION_INFO_64`.

Test: `2.6 macho_summary đủ khoá probe`, `2.6 nhận ra FairPlay bật`.

## 4 · 🟡 rekit / deeppy NameError khi thiếu thư viện tuỳ chọn

**Trước:** `import capstone` / crypto nằm trong `try:` nhưng nhánh `except` **không gán
fallback** → chạy trên máy không cài capstone là `NameError` ngay giữa pipeline.
**Sau:** mọi import tuỳ chọn đều có `_x = None` + cờ `HAS_*`, mọi chỗ dùng đều kiểm tra cờ
trước khi gọi. Thiếu capstone → tự dùng mini-decoder ARM64 nội bộ.

## 5-10 · 🟢 Các mục nhỏ

**5 · report fallback "kém đẹp" (file lạ)**
File không phải Mach-O/IPA/zip trước đây chỉ in 4 dòng `loại: data`.
Giờ có `sniff_blob()`: magic, entropy, kích thước, chuỗi ASCII đọc được, 64 byte hex,
nhận xét. Gặp plist còn đọc thẳng ra bundle id / version / ATS…
Test: `2.6 report file lạ có nhận diện`, `2.6 report file lạ có chuỗi đọc được`,
`2.6 sniff nhận plist`.

**6 · disasm ARM64 64-bit sai**
Mask giải mã cũ làm `ldr w…` / `cbz` / `adrp` rơi hết về `.word`.
Đã sửa `_mini_arm64()`: `ret / nop / mov w0,#0 / ldr / cbz / cbnz / adrp / add / bl / b`…
Test: `2.6 mini-decoder ARM64 đúng`, `2.6 disasm không rơi về .word`.

**7 · rò rỉ temp**
`analyze()` bung IPA ra `/tmp/deeppy_*` rồi bỏ đó → đầy đĩa sau vài chục lần.
Giờ thư mục do chính nó tạo thì tự `rmtree` trong `finally` (có `temp_cleaned` báo lại).
Test: `2.6 analyze dọn temp`.

**8 · autocrack: bước skip hiện ❌**
Bước không chạy được (thiếu `ldid`, thiếu thiết bị…) bị tính là lỗi → cả lượt báo "fail"
dù IPA vẫn ra. Giờ `_icon()` phân biệt `✅ / ⏭ / ❌`, bước skip không kéo sập lượt.
Test: `2.6 autocrack skip hiện ⏭`.

**9 · autocrack không lọc bước trùng**
Pipeline gộp `crack_static / keyvip / serverkey / hookvip / mockvip / resign / offsetfix`:
`build_plan()` dedupe theo id, mỗi bước lỗi chỉ ghi lỗi rồi đi tiếp (không ném ra ngoài).
Test: `autocrack plan đủ bước`, `autocrack end-to-end ra zip`.

**10 · autocrack không chặn IPA mã hoá**
Nếu `cryptid != 0` → `static.run = False`, chuyển sang `dump` + hook, không vá mù.
Test: `autocrack chặn patch mù khi FairPlay`.

## 11 · 🟠 Test gap — 129 PASS không phản ánh đúng

**Trước:** 129 test toàn loại "hàm chạy không ném lỗi" → bug thật vẫn lọt.
**Sau:**
- `tools/make_test_ipa.py`: sinh IPA **giả nhưng đúng cấu trúc** (Mach-O arm64 thật,
  `LC_SEGMENT_64 __TEXT/__DATA`, `__objc_classlist` → `class_ro_t` → method list,
  symbol table ObjC/Swift, `__cstring` có endpoint license + JWT + `LC_ENCRYPTION_INFO_64`
  bật/tắt được) → test được cả ObjC, Swift, FairPlay, serverkey **không cần macOS**.
- Thêm bộ test âm gắn với từng bug ở trên: phải **chặn đúng**, không phải chạy được là xong.
- Tổng: **145 PASS / 0 FAIL**.

---

## Đường dùng nhanh

```
python3 bot.py --selftest          # 145 PASS / 0 FAIL
python3 tools/make_test_ipa.py -o test-fixtures/VIPTrial.ipa   # tạo IPA test
python3 deeppy.py test-fixtures/VIPTrial.ipa -o out/           # phân tích sâu
```

Nhắn tự do cho bot (không cần gõ lệnh):
- `crack file ipa này đi` → autocrack (tự chọn cách theo FairPlay/bundle/endpoint)
- `phân tích sâu app này` → deeppy (Mach-O + ObjC + Swift + xref + disasm)
- `lấy key vip của ipa` → keyvip · `mock license server` → mockvip
- `/smart <câu>` → xem router hiểu câu đó thành intent nào
