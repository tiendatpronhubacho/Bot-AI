# V89 CodeFactory 4.4

Bot Telegram đa năng: agent RE + code factory + build toolchain.

## 🔥 4.4 — engine licensecrack S1–S11: vá được mọi IPA có license key

Bản 4.4 thay lõi vá tĩnh bằng engine **licensecrack** 11 chiến lược, chạy cho mọi runtime
(ObjC / Swift / Flutter / Unity / RN / native stripped), không cần metadata class:

| Mã | Làm gì |
|---|---|
| S1 | vá stub import (`SecKeyVerifySignature`, `SecTrustEvaluate`…) |
| S2 | method trả `BOOL` (`isCurrent`, `activated`…) → `mov w0,#1; ret` |
| S3 | `show*WithConfig:` mở màn khoá → `ret` |
| S4 | chuỗi license `invalid`→`premium`, `expired`→`premium` (cùng độ dài) |
| S5 | pinning (`SecTrustEvaluateWithError`, BoringSSL) |
| S6 | theo symbol (khi còn symtab) |
| S7 | `.strings` / plist đa ngữ |
| S8 | anti-debug (`ptrace`, `sysctl`, `getppid`) |
| S9 | self-integrity (`SecStaticCodeCheckValidity`) |
| S10 | gate surface (touch blocker, `isHidden`) |
| S11 | **xref ngược**: từ chuỗi license → tìm `adrp/add` → lùi về đầu hàm → vá |

Kết quả thật trên IPA thật (AimIPA.app, binary 3.87 MB, framework Tserver):

```
S1 2 · S2 5 · S3 13 · S10 6 · S11 6 · S4 14 · S8 3 · S9 2
= 51 bản vá · 51/51 verify · 524 byte · ngoài __TEXT 0 byte · size không đổi
```

Kiểm độc lập bằng script so byte (không tin báo cáo): 56 vùng đổi, 524 byte,
chỉ file `AimIPA` đổi, mọi vùng nằm trong `__TEXT`.

Chi tiết: [`docs/LICENSE-CRACK-44.md`](docs/LICENSE-CRACK-44.md)


## 🔥 MEGA CRACK ALL 4.3 — app Swift / Flutter / Unity không còn bị bỏ qua

Bản 4.3 nối **fallback engine U2** vào MEGA: app không có metadata ObjC (Swift thuần,
Flutter, Unity IL2CPP, Hermes, native stripped) sẽ được nhận runtime rồi **vá chuỗi
license thật** (cùng độ dài, có verify đọc lại) và **sinh hook theo tầng runtime**,
thay vì bỏ qua bước 3/6/7 như 4.1.

Bản 4.2 (gộp trong zip) sửa lỗi chọn nhầm `.app` hệ thống
(`com.apple.mobile.MobileHouseArrest`) khi IPA có bundle lồng nhau.

```
crack hết đi            → 12 bước, fallback U2 tự động
soi app này viết bằng gì → detect runtime
```

Báo cáo giờ ghi bằng chứng: `✔ Đã crack: vá 2 chuỗi/hàm (verify 2/2) · 1 hook runtime`.
Không có bằng chứng thì vẫn báo **CHƯA crack**, không claim bừa.

Chi tiết: [`docs/MEGA-43.md`](docs/MEGA-43.md) · test: `python3 tools/selftest_mega43.py`


## 💥 MEGA CRACK ALL — 1 lệnh chạy hết 12 bước (mới 3.1)

Nhắn `crack hết đi` (kèm file IPA) hoặc `/mega`:

```
12/12 bước OK — bung IPA → nhận diện → quét bundle → anti-tamper →
vá symbol check → vá bool VIP → thay key + FairPlay → sinh hook + mock →
kiểm JS → bỏ signature → đóng gói IPA → báo cáo
```

Trả về: **IPA đã patch + V89_MEGA_KIT.zip** (hook Frida, mock server, báo cáo md).
Chi tiết: [`docs/MEGA-31.md`](docs/MEGA-31.md)

## 🧬 CHAT-ONLY — nhắn tự nhiên, không cần gõ lệnh (mới)

**97 lệnh gộp thành một ô chat.** Bạn nhắn "làm cái này", bot tự chọn module —
không phải tra bảng lệnh. Gõ `/lệnh` vẫn chạy như cũ (tương thích 100% bản 2.8).

| Bạn nhắn | Bot chạy |
|---|---|
| `crack file ipa này đi` | AUTO CRACK |
| `soi cái ipa này bằng u2` | U2 runtime engines |
| `bóc metadata unity` | U2 Unity IL2CPP |
| `hook swift trong app này` | U2 Swift |
| `bypass jailbreak detect` | U1 bypass detect |
| `lấy key vip` | KEY VIP |
| `làm esp cho game PUBG Mobile` | Game mod framework |
| `tạo menu có nút aimbot` | Menu builder |
| `viết giúp tôi tool check license` | Code factory |
| `làm cho tôi cái web bán hàng` | Project scaffolder |

- Thiếu tham số → hỏi lại **đúng 1 câu**, nhớ ngữ cảnh câu trước.
- Không khớp intent nào → **agent tự chọn tool** (53 tool), không báo "không hiểu".
- `/smart <câu>` → xem bot hiểu câu đó thành gì (intent + % + tham số).
- Tắt bằng `SMART_ROUTER=0` trong `.env`.

Chi tiết: [`docs/CHAT-ONLY.md`](docs/CHAT-ONLY.md)

## U2 · RUNTIME ENGINES (mới)

Hook theo **từng runtime** — chỗ U1 không làm được vì hook ObjC dùng chung là vô nghĩa:

- **Flutter** → bóc `App.framework/App` + `libapp.so`, đọc Dart AOT snapshot, patch string license, hook tầng C++
- **Unity IL2CPP** → đọc `global-metadata.dat` (magic `0xFAB11BAF`), class/method/string, hook `il2cpp_class_from_name → methodPointer`
- **Swift** → đọc `__swift5_types`, demangle `$s…`, hook 2 đường (ObjC bridge `_TtC…` + Swift Interceptor)
- **Hermes / React Native** → đọc bytecode (`C6 1F BC 03`), string table, hook tầng JS
- **Native (C/C++/Go)** → symtab + string + quét xref `adrp`/`add` arm64

Thuần stdlib (struct/re/zipfile) — không cần lief/capstone.

Lệnh: `/u2` `/u2flutter` `/u2unity` `/u2swift` `/u2hermes` `/u2native`
Tool: `u2_scan` `u2_engines`
Sinh ra: `BAO_CAO_U2.md` · `findings.json` · `patches.json` · `hooks/*.js` · `u2_hooks.zip` · `mock_server.py`

Chi tiết: [`docs/UNIVERSAL-U2.md`](docs/UNIVERSAL-U2.md)

Test: `python3 tools/selftest_u2.py` → 78 PASS / 0 FAIL · `python3 bot.py --selftest` → **206 PASS / 0 FAIL**

## U1 · UNIVERSAL ENGINE

Lõi không phụ thuộc runtime — xem `docs/UNIVERSAL-U1.md`.

- Chèn dylib 3 đường: header còn chỗ → chèn thẳng; hết chỗ → **page-shift + rebuild chained fixups
  + relocate pointer (arm64e/PAC)**; không được → repoint dylib có sẵn; cuối cùng là no-inject (`frida -f`).
- Hook mạng 7 tầng: NSURLSession → NSURLProtocol → CFNetwork → libcurl → gRPC → WebSocket → **BSD socket**,
  kèm unpin Security/BoringSSL/OpenSSL.
- State đa nguồn: UserDefaults / Keychain / SQLite / plist / Documents / CoreData.
- Bypass jailbreak detect + anti-debug + self-integrity.
- Nhận runtime ObjC/Swift/Flutter/Unity(IL2CPP)/ReactNative(Hermes)/C++/Go + ma trận chiến lược có fallback.

Lệnh: `/u1` `/runtime` `/u1net` `/u1state` `/u1anti` `/u1inject`
Tool: `u1_scan` `u1_crack` `u1_hooks` `u1_inject`

Test: `python3 tools/selftest_u1.py` → 84 PASS / 0 FAIL

## Chạy

```bash
pip install -r requirements.txt
cp .env.example .env      # điền TELEGRAM_TOKEN + ít nhất 1 LLM key
python start.py           # hoặc: python bot.py  (cùng một bot)
```

2.2 đã nạp `.env` tự động — không cần `export` tay, không cần python-dotenv.


## 2.8 — VƯỢT Ô NHẬP KEY + CHÈN GADGET THẬT · `keybypass.py` + `dylibinject.py`

Chi tiết: [`docs/KEYBYPASS-28.md`](docs/KEYBYPASS-28.md)

Sửa 3 lỗi làm bản 2.7 "crack xong vẫn còn ô nhập key":

1. **Gadget chưa từng được chèn** → hook không chạy. Giờ `dylibinject.py` chèn
   `FridaGadget.dylib` + `LC_LOAD_DYLIB` + `FridaGadget.config` (mode script → tự nạp
   `auto_hook.js` khi mở app, **không cần jailbreak, không cần cắm máy**).
2. **Hook chỉ đánh theo tên hàm** → app có ô key quyết định ở response server.
   `keybypass.py` làm **4 tầng**: RESPONSE (server trả invalid → ép hợp lệ) · STATE
   (NSUserDefaults/Keychain) · UI (tự điền key + tự bấm) · FORMAT (sinh key đúng mẫu app
   bắt nhập, vd `AIM-1D-XXXXXX-XXXXXXX`, bỏ check local) + TARGET ObjC nếu có.
   Chạy được cả khi app **không có** selector ObjC nào (Swift/Flutter/Unity).
3. **Thiếu `CodeResources` sau khi ký lại** → iOS từ chối cài. `ipasign.py` giờ dựng đủ
   `files/files2/rules/rules2`, hash cả gadget + js.

```bash
python3 tools/selftest_v28.py       # 51 PASS / 0 FAIL
python3 bot.py --selftest           # 186 PASS / 0 FAIL
python3 vip_auto.py app.ipa --out ./vip_out   # giờ tự chèn gadget + hook 4 tầng
```

- Lệnh `/vipauto` (và câu tự do "crack file ipa này đi") chạy luôn 2.8 —
  không cần thêm lệnh mới.
- Báo cáo có mục **"Gadget đã vào app chưa?"** + bảng soi log `[RESP]/[STATE]/[UI]/[FMT]/[TGT]`.
- Cài xong **phải gỡ app cũ rồi cài lại IPA mới** (IPA đã chứa gadget + hook).

## 2.7 — MỤC 4: VIP AUTO (crack theo phân tích) · `vip_auto.py` + `ipasign.py`

Chi tiết: [`docs/VIP-AUTO-27.md`](docs/VIP-AUTO-27.md)

Khác 2.6: hook/patch **không còn là mẫu cố định** — bot đọc app trước (ObjC class/method/IMP,
symbol, endpoint, JWT, FairPlay) rồi mới sinh hook trỏ đúng selector/address và vá đúng IMP.

```bash
python3 vip_auto.py app.ipa --out ./vip_out          # scan → rank → hook → patch → mock → ký
python3 vip_auto.py app.ipa --scan-only              # chỉ soi + xếp hạng target
python3 vip_auto.py app.ipa --capture traffic.json   # mock license server replay response thật
python3 ipasign.py app.ipa --out ./signed            # ký lại IPA, không cần macOS/ldid
python3 tools/selftest_vipauto.py                    # 75 PASS / 0 FAIL
```

- `vip_auto.py`: scan → phân loại key (UDID / JWT / FairPlay) → xếp hạng target bản quyền →
  hook Frida đúng đích (+ UDID guard, SSL unpin, bắt request) → patch `__TEXT,__text`
  (backup + verify + rollback, FairPlay thì **không patch mù**) → mock license server → ký → zip kit
- `ipasign.py`: ký lại IPA thuần Python (CodeDirectory SHA-256/4096, SuperBlob, entitlements),
  ưu tiên `ldid`/`codesign`/`zsign` nếu có; tự verify từng page hash
- Nhắn tự do `crack file ipa này đi` → `autocrack` → **VIP AUTO chạy trước**, không có target thì rơi về pipeline rộng
- Lệnh mới: `/vipauto [udid]` · tool mới cho agent: `vip_auto_scan`, `vip_auto_crack`, `vip_sign_ipa`
- Test: 169 PASS / 0 FAIL (`python3 bot.py --selftest`, gồm test âm: FairPlay chặn patch, sửa 1 byte → verify fail)

## 2.4 — VIP KEY CRACK KIT · `rekit_vip.py`

Bản đầy đủ của crack IPA có server key (chi tiết: [`docs/KEYVIP.md`](docs/KEYVIP.md)).

```bash
python3 rekit_vip.py app.ipa --out ./vip_out      # full pipeline
python3 rekit_vip.py app.ipa --classify-only     # chỉ chẩn đoán
python3 tools/selftest_vip.py                    # 63 PASS / 0 FAIL
```

| Mới | Làm gì |
|---|---|
| `/keyvip` `/keyclass` | phân loại key 10 loại (UDID/JWT/HMAC/license-key/RevenueCat/Firebase/Supabase/StoreKit/FairPlay/on-device) + điểm tin cậy + endpoint + key ứng viên + kế hoạch |
| `/hookvip` | hook `SecKeyVerifySignature`, `SecKeyRawVerify`, `CC_SHA256/MD5/SHA1/SHA512`, `CCCrypt`, `CCCryptor*`, `CCHmac`, `CCKeyDerivationPBKDF`, license check ObjC+Swift, Keychain, UDID pin, SSL unpin, redirect mock |
| `/decryptvip` | giải mã AES-GCM/CBC/CTR/CFB/OFB/ECB, ChaCha20, RSA PKCS1/OAEP, XOR, base64/hex nhiều lớp; giải cả `capture.jsonl` bằng key runtime |
| `/mockvip` | mock license server: replay response thật + ép field VIP, mã hoá lại AES-GCM/CBC/XOR, JWT HS256 |
| `/resignvip` | strip `_CodeSignature` → entitlements → `ldid`/`codesign` → đóng gói IPA |
| `/offsetfix` | vá 1 chỗ, tự dò offset lệch, chỉ vá `__text`, backup + verify + rollback |

**Chống crash**: UDID sai format → chuẩn hoá; offset lệch → dò lại (±0x4000, chỉ nhận
chỗ gần nhất ≤0x40B, gắn cờ `ambiguous`); ngoài `__text` → từ chối; verify Mach-O sau khi
ghi → hỏng thì ROLLBACK; FairPlay còn bật → **từ chối patch** (bắt dump trước);
hook Frida bọc try/catch + chặn `abort()`.

**8 tool agent mới**: `vip_key_scan`, `vip_key_pipeline`, `vip_frida_hooks`,
`vip_decrypt_blob`, `vip_decrypt_capture`, `vip_mock_server`, `vip_patch_safe`, `vip_resign_ipa`.

## 2.3 sửa gì

### M1 — Crack IPA + server key (chống crash) · `rekit.py`
- **Parser Mach-O thuần Python** (không cần lief): map vaddr ↔ file offset, đọc
  segment/section, `LC_ENCRYPTION_INFO(_64)`, fat binary.
- **Patch byte AN TOÀN** (`patch_file`/`patch_bytes`):
  - offset ARM64 trong `__TEXT,__text` không chia hết 4 → **từ chối** (lệch
    instruction = app panic ngay);
  - `expect_hex` không khớp → **từ chối + gợi ý offset đúng** trong ±0x400;
  - tự backup, ghi atomic, đọc lại xác nhận.
- **KHÔNG xoá cờ FairPlay khi binary còn mã hoá** (2.2 xoá mù → app chết lúc mở);
  bản 2.3 chỉ báo cần dump/decrypt.
- **Patch bool-return chỉ trong `__TEXT,__text`** (2.2 quét cả file, vá trúng data).
- **`patch_key` hết O(n²)`** (2.2 copy toàn buffer mỗi vòng → treo/RAM).
- **Phân loại server key**: `udid` / `tool_license` (JWT/HMAC) / `fairplay` +
  bóc endpoint, JWT, chuỗi key nghi vấn.
- **Frida hook pack**: bắt request/response (`NSURLSession`/`NSURLConnection`/
  `setHTTPBody`/`NSJSONSerialization`), hook integrity (`SecKeyVerifySignature`
  → 0, `SecTrustEvaluateWithError` → true, `CC_SHA256/1/MD5/512` log + cờ digest
  giả), **UDID guard** (`identifierForVendor` trả UUID hợp lệ → chặn force-unwrap
  nil crash), SSL unpin.
- **Mock license server** trả VIP mọi route; SOP `serverkey_sop` xuất báo cáo +
  artifact zip + IPA vá tĩnh.
- `ensure_frida_gadget` sửa lỗi `follow_redirects` + fallback requests + kiểm tra gzip.

### M2 — Nâng tư duy bot (`agent_run_multi`)
- **VERIFIER** (system prompt riêng, chấm `score 0–100` + `issues` + `hint`) chạy
  sau Reviewer, trước khi chốt `final`; dưới `AGENT_VERIFY_MIN` (70) → trả lại
  Executor kèm việc cần làm (không chốt non).
- **Tự sửa khi tool trả ❌**: `_tool_failed` + `_tool_error_hint` đưa lỗi + gợi ý
  cụ thể vào transcript; **chặn gọi lại y hệt quá 2 lần**.
- **Nhớ ngữ cảnh dài**: `_compact_transcript` giữ nhiệm vụ + kế hoạch + digest
  các bước cũ + đuôi gần nhất (không mất dữ kiện, không nổ token).
- Kết thúc có tổng kết số bước / lần tool lỗi / vòng review-verify.

### M3 — Sửa source đa ngôn ngữ trong zip · `srcpatch.py`
- Nhận diện ngôn ngữ theo đuôi: C / `.m` / `.h` / `.mm` / Swift / Python / JS / TS /
  Java / Go / Rust / JSON / plist / strings / XML ...
- **Đọc cấu trúc**: liệt kê hàm / method / class + số dòng (`srcpatch_list`).
- **Patch an toàn**: `find/replace` hoặc `regex` (+ `all`/`count`), backup bản
  gốc, **validate cú pháp** (Python `compile()`, JSON/plist/XML parser, C-like/
  Swift cân bằng ngoặc) — FAIL thì **ROLLBACK** file đó, không ghi bản hỏng.
- **Xuất diff unified từng file** + zip mới + thư mục backup.

### Lệnh / tool mới
- `/serverkey` — SOP crack IPA + server key (an toàn)
- `/srcpatch` — xem cấu trúc zip; `/srcpatch <yêu cầu>` — AI đề xuất + patch
- tool: `serverkey_scan`, `serverkey_crack`, `request_capture_script`,
  `udid_guard_script`, `integrity_hooks_script`, `srcpatch_list`, `srcpatch_zip`
- selftest: 71 → 98 test

## 2.2 sửa gì (P3-1 / P3-2 / P3-3)

### P3-1 — chuẩn hoá entrypoint, bỏ regex đập source
Bản 4.1 để `start.py` đọc `bot.py` thành chuỗi, regex-thay prompt rồi `exec`.
Hệ quả thật:
- regex thay system chat bằng `prod_extras.CHAT_SYSTEM`, mà `bot.py` không import
  `prod_extras` → **mọi tin nhắn chat thường chết `NameError`**;
- pattern `Dict[...]` không khớp `Dict[int, Dict[str, Any]]` → UPLOADS / LAST_RESULT
  không persist, restart là mất;
- `python bot.py` và `python start.py` ra 2 con bot khác nhau.

2.2:
- prompt → `prompts.py` (`PROMPT_CORE`, `CODEFACTORY_PART`, `CHAT_SYSTEM`, `AGENT_SYSTEM`)
- `UPLOADS` / `LAST_RESULT` → `PersistentDict` (SQLite) ngay trong `bot.py`
- `start.py` chỉ còn: bootstrap → `import bot` → register tools → bypass → `main()`
- `prod_extras.load_dotenv()` đọc `.env` (không ghi đè biến môi trường thật)

Sửa prompt = sửa `prompts.py`. Không đụng `bot.py` / `start.py`.

### P3-2 — `/status` toàn số thật
Gọi `GET /models` của từng provider (rẻ, không tốn token completion):
- 🟢 provider sống / 🔴 HTTP code + lỗi, model có tồn tại trong `/models` không
- probe 1 lần lúc boot + cache `HEALTH_TTL` giây (mặc định 300)
- `/status probe` = kiểm tra lại ngay
- còn có: RAG backend + số chunk, task đang chạy, quota hôm nay, đĩa còn trống,
  dung lượng workspace, toolchain có sẵn, build gần nhất

### P3-3 — quota theo user + nút Hủy hoạt động thật
- `DAILY_QUOTA_PER_USER` (mặc định 30, `0` = không giới hạn) — reset 0h giờ máy
- `MAX_HEAVY_PER_USER` (mặc định 1) — số task nặng chạy song song mỗi user
- `/quota` xem chi tiết theo loại task
- cổng chặn đặt trong `start_task()` → bấm "Thử lại" cũng không lách được
- **Hủy**: dùng `contextvars` + `await_cancellable()` → bấm ✖️ là cắt cả lúc
  đang **chờ LLM** hoặc **chờ subprocess** (4.1 chỉ cắt được giữa 2 bước)

## Biến môi trường

Xem `.env.example`. Nhóm chính:

| Nhóm | Biến |
|---|---|
| Bắt buộc | `TELEGRAM_TOKEN` (hoặc `BOT_TOKEN`) |
| LLM | `GEMINI_API_KEY` / `GROQ_API_KEY` / `DEEPSEEK_KEY` / `OPENROUTER_KEY` / `LLM_API_KEY` / `LLM_BASE_URL` / `LLM_MODEL` |
| Agent | `AGENT_MODE` (`multi` = Planner→Executor→Reviewer, `single` = kiểu 4.1), `MAX_AGENT_STEPS`, `CONTEXT_TOKEN_LIMIT`, `CONTEXT_KEEP_MESSAGES` |
| Quota (2.2) | `QUOTA_ENABLED`, `DAILY_QUOTA_PER_USER`, `MAX_HEAVY_PER_USER` |
| Status (2.2) | `HEALTH_TTL` |
| Self-mod | `SELFMOD_ENABLED`, `ADMIN_IDS`, `SELFMOD_MAX_RESTARTS`, `SELFMOD_RESTART_WINDOW` |
| Khác | `ALLOWED_USERS`, `WORKSPACE`, `CHROMA_DIR`, `LOG_LEVEL`, `PORT`, `LLM_TIMEOUT` |

## Lệnh

`/status` `/quota` `/cancel` `/agent` `/code` `/doc` `/frida` `/apk` `/build`
`/selfadd` `/selfmods` `/selfrm` `/selfrestart` + menu inline.

## Test

```bash
python bot.py --selftest          # 71 test, không cần token/mạng
python bot.py --selftest --build  # thêm test biên dịch template (cần mingw)
```
