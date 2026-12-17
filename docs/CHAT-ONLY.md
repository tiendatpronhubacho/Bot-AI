# CHAT-ONLY · Nhắn tự nhiên, không cần gõ lệnh

Mục tiêu: **97 lệnh của bot gộp thành một ô chat duy nhất**. Bạn nhắn "làm cái này",
bot tự biết phải chạy module nào — đúng kiểu chat với một agent, không phải tra bảng lệnh.

Không có lệnh nào bị bỏ: mỗi lệnh `/x` đều có một **intent** tương ứng trong router,
nên câu nói tự nhiên và lệnh gõ tay đi **cùng một đường xử lý**.

---

## 1. Cách hoạt động

```
tin nhắn của bạn
      │
      ├─ bắt đầu bằng "/"  → chạy lệnh như cũ (tương thích 100% bản 2.8)
      │
      └─ text tự do → smartrouter.route()
                        ├─ chuẩn hoá tiếng Việt / tiếng Trung (bỏ dấu, mở rộng từ đồng nghĩa)
                        ├─ chấm điểm 95 intent
                        ├─ bóc tham số (file, udid, offset, byte, url, port, class, game, process…)
                        ├─ thiếu tham số → hỏi lại đúng 1 câu
                        └─ đủ → dispatch tới module thật
```

Điểm tin cậy thấp hoặc hoà giữa 2 intent → bot **hỏi lại một câu** thay vì đoán bừa.
Không khớp intent nào → chuyển sang **agent tự chọn tool** (53 tool), không báo "không hiểu".

---

## 2. Ví dụ thật

| Bạn nhắn | Bot chạy |
|---|---|
| `crack file ipa này đi` | AUTO CRACK (pipeline đầy đủ) |
| `soi cái ipa này bằng u2` | U2 runtime engines (Flutter/Unity/Swift/Hermes/Native) |
| `bóc metadata unity` | U2 Unity IL2CPP engine |
| `hook swift trong app này` | U2 Swift engine |
| `check hermes bundle` | U2 Hermes engine |
| `quét xref string native` | U2 Native engine |
| `bypass jailbreak detect` | U1 bypass detect (anti-debug, self-integrity) |
| `hook mạng 7 tầng` | U1 network hook |
| `lấy key vip` | KEY VIP (server key) |
| `mock license server` | Mock license server |
| `làm esp cho game PUBG Mobile` | Game mod framework (ESP/trainer/Lua) |
| `tạo menu có nút aimbot` | Menu builder (InlineKeyboard thật) |
| `viết giúp tôi tool check license` | Code factory |
| `làm cho tôi cái web bán hàng` | Project scaffolder |
| `hủy task đi` | Cancel task |
| `xóa hội thoại` | Clear history |
| `帮我破解这个 ipa` | AUTO CRACK (hiểu tiếng Trung) |

---

## 3. Lệnh điều khiển

```
/smart            # xem bảng intent + ví dụ
/smart <câu>      # xem bot hiểu câu đó thành gì (intent + confidence + tham số), rồi chạy luôn
```

`/smart` in ra:

```
Ý hiểu: u2 (92%)
Tham số: {"file": "App.ipa"}
```

Dùng khi bạn muốn biết **tại sao** bot chọn việc đó.

---

## 4. Hỏi lại đúng 1 câu (không đoán bừa)

Nếu câu thiếu tham số bắt buộc, bot hỏi — và **nhớ ngữ cảnh** câu trước:

```
Bạn: crack file ipa này đi
Bot: 📎 Bạn gửi file .ipa giúp mình nhé (hoặc /upload).
Bạn: App.ipa
Bot:  → chạy AUTO CRACK với App.ipa
```

Câu trả lời ngắn (`App.ipa`, `0x100004A20`, `com.app.vip`) được **ghép vào câu trước**,
nên không phải nói lại từ đầu.

---

## 5. Phủ lệnh — kiểm bằng test, không nói suông

`bot.py --selftest` có 2 test chống hồi quy:

1. `chat-only: câu tự do → đúng intent` — 11 câu mẫu phải ra đúng intent.
2. `chat-only: mọi lệnh có intent` — quét **toàn bộ** `Command(...)` trong `bot.py`,
   lệnh nào không có intent/alias là **FAIL**.

Hiện tại: **97 lệnh / 95 intent / 0 lệnh mồ côi** (alias: `auto→autocrack`,
`get_strings→strings`, `runtime→u1`, `universal→u1`, `deepan→deeppy`).

---

## 6. Thứ tự ưu tiên (không tranh chỗ)

Router xử lý theo thứ tự cố định, không để pattern ngắn "cướp" việc của pattern dài:

1. Câu nêu rõ **engine U2** (`u2`, `u2unity`, `u2swift`…) → U2 thắng `soi/phân tích` chung.
2. **`tạo menu có nút …`** → menu builder thắng `game` (vì `aimbot`/`esp` cũng khớp game).
3. Câu **hack game** (`esp`, `aimbot`, `trainer`, `mod menu`) → game mod.
4. Câu **nêu tên runtime** (`flutter`, `unity`/`il2cpp`, `swift`, `hermes`) + có file
   → đi đúng engine U2 (`u2flutter` / `u2unity` / `u2swift` / `u2hermes`),
   **không** bị `crack … đi` kéo về auto crack chung (auto crack không bóc được engine).
5. `crack … đi` không nêu cách cụ thể → AUTO CRACK.
6. Còn lại: điểm cao nhất; hoà hoặc < ngưỡng → **hỏi lại**.

---

## 7. Tắt chế độ này

Nếu bạn muốn bot **chỉ** nhận lệnh, không tự đoán:

```bash
SMART_ROUTER=0   # trong .env
```

Khi đó text tự do sẽ đi thẳng LLM chat thường, không dispatch module nào.
