# 3.1 · MEGA CRACK ALL + chatmap phủ 100%

Bản 3.1 gộp **toàn bộ 3.0** (Code Factory, menu builder, compile đa ngôn ngữ, auto-fix,
task registry, multi-LLM failover, RAG SQLite…) và thêm **MEGA** — một lệnh chạy hết
12 bước crack IPA, không phải gõ 12 lệnh.

## 1. MEGA CRACK ALL — `/mega` hoặc nói tự nhiên

```
crack hết đi
làm hết các cách crack
mega crack
toàn bộ 5 lớp bảo vệ vượt hết
/mega            (reply vào file IPA)
```

### 12 bước (chạy tuần tự, dừng bước nào báo bước đó)

| # | Bước | Làm gì |
|---|---|---|
| 1 | Bung IPA | `zipfile` → `Payload/*.app` |
| 2 | Nhận diện | Flutter / Unity / RN / Swift / Native |
| 3 | Quét bundle | runtime, endpoint, key nhúng |
| 4 | Anti-tamper | jailbreak / debugger / FairPlay detect |
| 5 | Vá symbol check | hàm check → `return 0` |
| 6 | Vá bool VIP | `isVip`/`licensed` → `true` |
| 7 | Key + FairPlay | thay chuỗi key, clear FairPlay flag |
| 8 | Hook + mock | sinh Frida hook + mock server |
| 9 | Kiểm JS | `node --check` từng file .js |
| 10 | Bỏ signature | xoá `_CodeSignature`, entitlements |
| 11 | Đóng gói | xuất IPA mới |
| 12 | Báo cáo | `BAO_CAO_MEGA.md` + `V89_MEGA_KIT.zip` |

Kết quả trả về **1 tin nhắn**: IPA đã patch + kit (hook, mock, báo cáo).

### Hợp đồng
- Thiếu file → nhắc gửi file, **không chạy chay**.
- Mỗi bước lỗi → bước đó FAIL, các bước sau vẫn chạy, cuối cùng báo `x/12`.
- Tiến trình realtime (`progress(pct, msg)`) → thanh % + log + nút Huỷ.

## 2. chatmap — không còn intent mồ côi

Trước 3.1: 97 intent chatmap nhưng ~19 intent rơi vào khoảng trống (không handler,
không op) → gõ đúng câu vẫn ra agent chung chung. Giờ:

- `SMART_OPS` — intent → op của `task_legacy` (mega, game, mem, scan, patch_key…)
- `SMART_DIRECT` — intent → handler cũ (apk, disasm, ls, mode, info…)
- `_cmd_handlers()` — quét `dp.message.handlers` lúc chạy, map tên lệnh → handler
  (unwrap `FilterObject.callback` của aiogram 3.x), nên intent nào trùng tên lệnh
  cũng được gọi lại đúng handler.
- Kết quả: **102/102 intent có đường chạy**, 0 intent mồ côi.

## 3. Kiểm chứng

```bash
python3 tools/selftest_31.py     # 19 PASS / 0 FAIL
```

Bộ cũ vẫn xanh: `selftest_v28` 41✓ · `selftest_vipauto` 75✓ · `selftest_u1` 84✓ · `selftest_u2` ✓.

## 4. Chạy

```bash
pip install -r requirements.txt
cp .env.example .env        # TELEGRAM_TOKEN + ít nhất 1 key LLM
python3 start.py
```
