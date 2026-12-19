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

Trong `bot.py` chỉ thêm 360 dòng và sửa **1 dòng** (bảng map intent, thêm `owngate`).
`chatmap.py` thêm 2 mục route, `smartrouter.py` thêm 1 alias. Không xoá command nào.

## Dùng trong bot

```
/owngate                       # chạy với cấu hình đã lưu
/owngate help                  # hợp đồng server + hướng dẫn
/owngate app_id=com.x.y prefix=ABC mode=audit nosign=1
/gatecfg                       # xem cấu hình hiện tại
/gatecfg endpoint=https://ipa-device-server.dat1888haizz.workers.dev
/gatecfg pubkey=<base64 hoặc @/duong/dan/file>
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

## Hợp đồng server (client verify y hệt)

Chuỗi cần ký:

```
OWNGATEv1\n{app_id}\n{device_id}\n{issued_at}\n{expires_at}\n{nonce}
```

Response:

```json
{ "approved": true, "issued_at": 1730000000, "expires_at": 1760000000,
  "nonce": "<trả lại đúng nonce client gửi>", "signature": "<base64>", "code": "OK" }
```

Ký ES256 (ECDSA P-256 + SHA-256), chữ ký **raw r||s** (WebCrypto trả đúng dạng này):

```js
const msg = `OWNGATEv1\n${app_id}\n${device_id}\n${issued_at}\n${expires_at}\n${nonce}`;
const k = await crypto.subtle.importKey("jwk", PRIV_JWK,
  { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" },
  k, new TextEncoder().encode(msg));
const signature = btoa(String.fromCharCode(...new Uint8Array(sig)));
```

Public key cho config (dán vào `OWNGateConfig.json` hoặc `/gatecfg pubkey=`):

```js
btoa(String.fromCharCode(...new Uint8Array(
  await crypto.subtle.exportKey("spki", pubKey))))
```

Mã lỗi client hiểu sẵn: `KEY_NOT_FOUND`, `LICENSE_EXPIRED`, `LICENSE_REVOKED`,
`DEVICE_LIMIT`, `BAD_REQUEST`.

## Mặc định (đổi được, không cần build lại)

`prefix = IPA` · `alg = ES256` · `mode = enforce` · cache session để mở app offline.
Key, số thiết bị, hạn dùng do server bạn quản — client chỉ đọc config.

## Kiểm chứng đã chạy thật

- `python bot.py --selftest` → **207 PASS / 0 FAIL**
- `python -m unittest discover -s tests` → **143 test OK**
- `tools/e2e_19mb.py` (nhánh không ký + nhánh ký) → `E2E_OK`,
  chữ ký 4849 page hash ok, chained fixups 8/8, `__text` không lệch byte.
- `tools/e2e_owngate_bot.py` → `E2E OWNGATE: PASS` (dylib nhúng + config + verify OK).
