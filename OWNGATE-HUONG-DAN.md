# OWNGATE — gate license riêng, cắm vào V89 CodeFactory

Bản này là **nguyên bộ V89 CodeFactory 4.4 của bạn** + phần gate riêng.
Không có bot mới, không có bản rút gọn: `bot.py` vẫn là bot của bạn, chỉ thêm
một nhánh xử lý mới và một module rời `owngate_engine.py`.

## Đã thêm gì

| File | Việc |
|---|---|
| `owngate_engine.py` | Engine thật: chèn dylib vào IPA → ghi config vào bundle → ký ad-hoc thuần Python → verify. Không cần ldid, không cần macOS. |
| `owngate/OWNGate.m` | Source dylib gate (ObjC, iOS 13+, arm64). 779 dòng. |
| `owngate/OWNGateConfig.example.json` | Config mẫu — sửa domain/key/hạn mức ở đây, **không phải vá binary**. |
| `.github/workflows/build-owngate.yml` | Build dylib trên runner macOS → artifact `OWNGATE.zip`. |
| `tests/` | 143 test chạy thật (Mach-O, chained fixups, ký, gate). |
| `tools/e2e_19mb.py` | E2E trên Mach-O ~19.8MB, 200 dylib. |
| `tools/e2e_owngate_bot.py` | E2E đi đúng đường bot dùng (`ipa_owngate_inject`). |
| `worker-v1.1.js` | Worker của bạn + route công khai `GET /api/v1/pubkey` (để bot tự lấy pubkey). |
| `tools/owngate_check.py` | Kiểm tra server license y hệt dylib (gửi validate + verify chữ ký). |

Trong `bot.py` chỉ thêm 360 dòng và sửa **1 dòng** (bảng map intent, thêm `owngate`).
`chatmap.py` thêm 2 mục route, `smartrouter.py` thêm 1 alias. Không xoá command nào.

## Dùng trong bot

```
/owngate                       # chạy với cấu hình đã lưu
/owngate help                  # hợp đồng server + hướng dẫn
/owngate key=IPA-XXXX          # nhúng sẵn key license vào config (dev_key)
/owngate app_id=com.x.y prefix=ABC mode=audit nosign=1
/gatecfg                       # xem cấu hình hiện tại
/gatecfg endpoint=https://vippro.dat1888haizz.workers.dev
/gatecfg pubkey=<base64 32 byte raw của worker> alg=Ed25519
/gatecfg mode=audit            # enforce = chặn, audit = chỉ log
```

Gõ tự nhiên cũng vào: “gắn gate”, “gate license”, “chèn gate”, “tạo key riêng”…

Luồng: gửi `.ipa` → gõ `/owngate` → bot chèn `LC_LOAD_DYLIB`, nhúng
`OWNGATE.dylib`, ghi `OWNGateConfig.json`, ký lại toàn bundle, verify, trả IPA.

**Lưu ý:** chưa có `OWNGATE.dylib` thật thì bot báo rõ và không tự bịa.
Gửi file `OWNGATE.dylib` vào chat, bot tự lưu vào thư mục user và dùng lại.

## Build dylib (máy không có iOS SDK)

1. Push repo lên GitHub.
2. Tab **Actions** → workflow `build-owngate` → **Run workflow**.
3. Tải artifact `OWNGATE.zip` → giải nén được `OWNGATE.dylib`.
4. Gửi `.dylib` đó vào chat cho bot.

## Hợp đồng server (worker v1.0/v1.1 — Ed25519)

Chuỗi cần ký:

```
OWNGATEv1\n{app_id}\n{device_id}\n{issued_at}\n{expires_at}\n{nonce}
```

Response:

```json
{ "approved": true, "issued_at": 1730000000, "expires_at": 1760000000,
  "nonce": "<trả lại đúng nonce client gửi>", "signature": "<base64>", "code": "OK" }
```

Worker v1.0 ký **Ed25519** (64 byte, base64). Public key trong config là
**32 byte raw** dạng base64 (đúng cái `public_key_b64` trang admin trả về):

```
/gatecfg endpoint=https://vippro.dat1888haizz.workers.dev alg=Ed25519 pubkey=<public_key_b64>
```

Bản `worker-v1.1.js` kèm theo thêm route công khai `GET /api/v1/pubkey`
→ bot tự lấy pubkey khi chưa cấu hình (`/owngate` tự điền, khỏi copy tay).
Deploy bản 1.1 rồi thì không cần dán pubkey nữa.

Client vẫn verify được cả **ES256** (raw r||s) nếu sau này đổi thuật toán —
chỉ cần set `alg=ES256` + public key SPKI.

Mã lỗi client hiểu sẵn: `KEY_NOT_FOUND`, `LICENSE_EXPIRED`, `LICENSE_REVOKED`,
`DEVICE_LIMIT`, `BAD_REQUEST`.

## Nhúng sẵn key vào IPA (app tự kích hoạt)

`/owngate key=IPA-XXXX` ghi `dev_key` vào `OWNGateConfig.json`; dylib thấy
`dev_key` sẽ tự validate, người dùng không phải nhập key. Key vẫn do server
quản (block / hết hạn / giới hạn thiết bị y như thường).

Kiểm tra server trước khi build IPA (verify chữ ký y hệt dylib):

```
python3 tools/owngate_check.py --endpoint https://vippro.dat1888haizz.workers.dev \
    --app-id com.x.y --key IPA-XXXX --pubkey <public_key_b64>
```

## Mặc định (đổi được, không cần build lại)

`prefix = IPA` · `alg = Ed25519` · `mode = enforce` · cache session để mở app offline.
Key, số thiết bị, hạn dùng do server bạn quản — client chỉ đọc config.

## Kiểm chứng đã chạy thật

- `python bot.py --selftest` → **207 PASS / 0 FAIL**
- `python -m unittest discover -s tests` → **143+ test OK** (thêm `test_worker_contract.py`:
  IPA → config Ed25519 + dev_key → gọi validate → verify chữ ký)
- `tools/e2e_19mb.py` (nhánh không ký + nhánh ký) → `E2E_OK`,
  chữ ký 4849 page hash ok, chained fixups 8/8, `__text` không lệch byte.
- `tools/e2e_owngate_bot.py` → `E2E OWNGATE: PASS` (dylib nhúng + config + verify OK).
- `tests/test_worker_contract.py` → 6 test OK (Ed25519, dev_key, verify chữ ký, KEY_NOT_FOUND /
  LICENSE_EXPIRED / LICENSE_REVOKED / DEVICE_LIMIT / BAD_REQUEST).
- `tools/e2e_worker_bot.py` → `E2E WORKER BOT: PASS` (bot → IPA → config → validate → verify).

---

# ZyrexGate.dylib (RSA) — v3

`ZyrexGate.dylib` là **dylib khác hẳn** `OWNGATE.dylib`: nó không đọc
`OWNGateConfig.json`, mà đọc `ZyrexLicense.json` + `ZyrexIntegrity.json`, và
verify chữ ký bằng **RSA PKCS#1 v1.5 / SHA-256** (SecKeyVerifySignature +
public key RSA nhúng trong dylib). Engine tự nhận diện dylib (`is_zyrex_dylib`)
và chuyển sang profile `zyrex`.

## Hợp đồng server cho ZyrexGate

```
POST {validate_url}   {"app_id","release_id","protocol":2,"key","device_id","nonce"}
POST {challenge_url}  {"app_id","release_id","nonce"}
```

Server trả:

```json
{"payload": "<JSON string>", "signature": "<base64 RSA PKCS#1 v1.5 / SHA-256>"}
```

`payload` (validate): `issued_at, expires_at, app_id, release_id, nonce,
protocol=2, valid=true, device_id`.
`payload` (challenge): `issued_at, expires_at, app_id, release_id, nonce,
protocol=2, type="availability"`.
Dylib bắt: `issued_at>=1`, `1 <= expires_at-issued_at <= 15` (dùng TTL=10),
app_id/release_id/nonce phải khớp request.
Lỗi: `{"code":"KEY_NOT_FOUND|LICENSE_EXPIRED|LICENSE_REVOKED|DEVICE_LIMIT","message":"..."}`.

`release_id` = `sha256_hex(payload ZyrexIntegrity.json)`.

## Worker v1.2 (đã kèm RSA key)

`worker-v1.2.js` giữ nguyên toàn bộ admin panel + bảng D1 cũ
(`owngate_licenses`, `owngate_devices`, `owngate_keys`) nên license cũ vẫn dùng
được, và:

- `/api/v1/validate`: nếu body có `release_id`/`protocol=2` → ký **RSA** trả
  `{payload, signature}` đúng hợp đồng ZyrexGate; không có thì chạy đường cũ
  OWNGATE Ed25519 (tương thích ngược).
- `/api/v2/challenge`: trả payload `type=availability` đã ký RSA.
- Public key RSA (PKCS#1 base64) = `zyrex/rsa_public_pkcs1.b64`, private key
  PKCS#8 nằm trong `worker-v1.2.js` (và `zyrex/zyrex_rsa_private.pem`).

**Cách deploy:** Cloudflare dashboard → Workers & Pages → worker của bạn →
Edit code → dán toàn bộ `worker-v1.2.js` → Deploy. Không cần thêm binding/secret
mới (vẫn dùng `DB` + `ADMIN_TOKEN` như cũ).

## Vá dylib (tự động trong bot)

Với dylib ZyrexGate, bot `/owngate` tự:
1. thay RSA pubkey nhúng trong dylib bằng key của bạn (cùng độ dài 360 ký tự);
2. đổi `validate_url`/`challenge_url` nhúng trong dylib (CFString trong
   `__DATA_CONST.__cfstring`) về endpoint của bạn;
3. ghi `ZyrexLicense.json` (app_id, validate_url, public_key_der, telegram_url);
4. ký `ZyrexIntegrity.json` bằng RSA private key (PKCS#1 v1.5/SHA-256);
5. ký ad-hoc lại toàn bundle → verify → đóng gói IPA.

Kiểm tra server (mô phỏng đúng dylib: gửi validate + challenge, verify chữ ký RSA
+ kiểm tra TTL/field):

```
python3 tools/zyrex_check.py --ipa app_gate.ipa --key IPA-XXXX
# hoặc: --config ZyrexLicense.json --endpoint https://... --key IPA-XXXX --release-id <hex>
```

Kết quả đúng: `✅ SERVER KHỚP HỢP ĐỒNG ZyrexGate`.

## File trong `zyrex/`

| File | Việc |
|---|---|
| `ZyrexGate.dylib` | dylib đã vá pubkey RSA + URL → `https://vippro.dat1888haizz.workers.dev/api/v1/validate` |
| `rsa_public_pkcs1.b64` | public key PKCS#1 (base64) — trùng với `public_key_der` trong config |
| `zyrex_rsa_private.pem` | private key RSA (PKCS#8) — dùng ký `ZyrexIntegrity.json` + worker ký response |
| `test_gate.ipa` | IPA fixture đã inject gate (để test pipeline, không phải app thật để cài) |
| `zyrex_check.py` | script kiểm server y hệt dylib |

## Kiểm chứng v3

- `python -m unittest discover -s tests` → **153 test OK** (thêm `tests/test_zyrex_gate.py`:
  đọc CFString URL, vá URL roundtrip, verify chữ ký RSA integrity).
- `python bot.py --selftest` → **207 PASS / 0 FAIL**.
- E2E local: `worker-v1.2.js` (D1 shim + node) + `test_gate.ipa` →
  validate + challenge đều `✅ chữ ký RSA OK`, TTL 10s, echo đúng
  app_id/release_id/nonce, `zyrex_check.py` → `✅ SERVER KHỚP HỢP ĐỒNG ZyrexGate`.
- Worker thật `vippro.dat1888haizz.workers.dev` đang chạy **v1.1 (Ed25519,
  `{approved,...}`)** → dylib báo "chữ ký không hợp lệ" cho tới khi deploy v1.2.
