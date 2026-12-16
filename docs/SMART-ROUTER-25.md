# V89 CodeFactory 2.5 — Smart Router · Auto Crack · Deep Analyzer

Bản 2.5 gộp 77 lệnh rời thành **một tầng hiểu ý**. Người dùng nhắn câu tự do,
bot tự chọn việc — không cần gõ đúng lệnh.

## 1. Có gì mới

| Mục | File | Việc |
|---|---|---|
| A · Smart Router | `smartrouter.py` | câu tự do (Việt/Anh/Trung) → intent + tham số; không khớp → agent |
| B · Auto detect | `autocrack.py` (probe + plan) | quét FairPlay/bundle/framework/endpoint/JWT → chọn cách crack phù hợp |
| C · Một pipeline | `autocrack.py` (run) | gộp crack_static + keyvip + serverkey + hookvip + mockvip + resign + offsetfix |
| D · Deep analyze | `deeppy.py` | Mach-O/ObjC/Swift/xref/disasm/zip/IPA + diff + report |
| E · Đóng gói | — | 1 lần giao = **1 file zip** (source + báo cáo + diff) |

## 2. Lệnh mới

- `/auto [udid] [full]` — auto crack IPA (mặc định `auto`; `full` = chạy thêm đường legacy để đối chiếu)
- `/deep` — phân tích / dịch ngược sâu file đang giữ (ra zip gồm `BAO_CAO_PHAN_TICH.md` + `analysis.json`)
- `/smart` — xem bảng ý định; `/smart <câu>` — xem bot hiểu câu đó thành gì rồi chạy luôn

Tất cả lệnh cũ **vẫn chạy y như trước** (không phá gì): `/keyvip /keyclass /hookvip /mockvip
/resignvip /decryptvip /offsetfix /crack_static /serverkey /srcpatch /crack_sop …`

## 3. Nhắn tự do — ví dụ

| Câu nhắn | Bot hiểu |
|---|---|
| crack file ipa này đi | `autocrack` (tự chọn cách) |
| bẻ khoá app này hết cách đi | `autocrack` |
| crack static file này | `crack_static` |
| lấy key vip của ipa này | `keyvip` |
| bắt server key app này | `serverkey` |
| phân loại key giúp mình | `keyclass` |
| sinh hook frida cho app | `hookvip` |
| mock license server đi | `mockvip` |
| ký lại ipa này | `resignvip` |
| fix offset 0x100004A20 | `offsetfix` |
| phân tích sâu binary này | `deeppy` |
| trích api endpoint | `extract_api` |
| 帮我破解这个 ipa | `autocrack` |
| crack this ipa please | `autocrack` |
| hôm nay trời đẹp nhỉ | → agent (không bí) |

Thiếu tham số → hỏi **đúng 1 câu** (thiếu file / offset / byte / udid), trả lời xong chạy tiếp.

## 4. Auto crack hoạt động thế nào

1. **PROBE** — bung IPA, đọc Info.plist, Mach-O, `LC_ENCRYPTION_INFO` (cryptid), framework,
   dylib, chữ ký, provisioning, endpoint, JWT, từ khoá bản quyền.
2. **PLAN** — chọn bước theo dữ kiện thật:
   - binary **còn FairPlay** → **không vá tĩnh** (đó chính là crash cũ), chỉ sinh hook dump + hook pack;
   - binary **đã sạch** → vá tĩnh `return false → true` trong `__TEXT,__text` (có backup + verify);
   - có endpoint/JWT/UDID → chạy SOP server-key + mock license;
   - luôn có: hook pack Frida, phân tích sâu, ký lại (nếu có ldid/codesign), đóng gói.
3. **RUN** — mỗi bước độc lập, bước lỗi không kéo sập pipeline; bước trùng được bỏ qua.
4. **XUẤT** — 1 zip: `00-BAO-CAO-AUTO.md`, `steps.json`, `analysis/`, `02-kit/`,
   `03-patched/`, `04-serverkey/`.

## 5. An toàn (những lỗi cũ đã chặn)

- Không xoá cờ FairPlay khi binary còn mã hoá (trước đây xoá mù = app chết ngay khi mở).
- Không vá offset lệch alignment / `expect_hex` sai — từ chối + gợi ý offset đúng.
- Không vá thẳng lên file `.ipa/.zip` — luôn bung, vá binary, đóng gói lại.
- Mọi lần ghi đều có backup; patch chỉ trong `__TEXT,__text`.
- `_sanitize_tool_args` được định nghĩa lại (trước đây bị gọi mà không có → mọi tool call
  của agent ném `NameError`, agent chết im lặng).

## 6. Tự kiểm

```bash
python3 bot.py --selftest      # 129 PASS / 0 FAIL
python3 smartrouter.py         # 46/46 case router
python3 autocrack.py run app.ipa --work out
python3 deeppy.py analyze app.ipa
```
