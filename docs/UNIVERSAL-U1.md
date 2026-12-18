# U1 — UNIVERSAL ENGINE (lõi không phụ thuộc runtime)

Bản 2.8 chỉ ăn được app kiểu **ObjC còn header room**. U1 đổi từ "tool cho 1 app"
sang **engine chọn chiến lược**, xử lý đúng 6 chỗ 2.8 thiếu.

Module: `universal.py` (~1.900 dòng, không cần lief/capstone — parse + patch bằng `struct` thuần).

---

## 1. Mach-O engine (chained fixups + arm64e/PAC)

`universal.MachO` parse: header64/32, `LC_SEGMENT_64` + section, dylib, `LC_DYLD_INFO`,
`LC_DYLD_CHAINED_FIXUPS`, `LC_ENCRYPTION_INFO_64`, `LC_CODE_SIGNATURE`, `LC_MAIN`, `LC_SYMTAB`.

Hỗ trợ pointer format: `PTR_64`, `PTR_64_OFFSET`, `ARM64E`, `ARM64E_USERLAND(24)`,
`ARM64E_KERNEL/FIRMWARE`, `PTR_32*`. Với arm64e đọc đúng cả **auth rebase** (bit 63, key/diversity).

### Inject 3 đường (`inject_auto`)

| đường | khi nào | làm gì |
|---|---|---|
| (a) `inject_direct` | header còn chỗ (`header_room >= lc_size`) | chèn `LC_LOAD_DYLIB` vào padding, **không dịch 1 byte** |
| (b) `inject_rebuild` | hết header room | dịch page + **rebuild chained fixups** + relocate pointer |
| (c) `repoint_existing_dylib` | không chèn được | ghi đè path của `LC_LOAD_DYLIB` có sẵn (path mới ≤ path cũ) |
| fallback | cả 3 fail | **no-inject**: `frida -U -f <bundle> -l u1_all.js` |

### Toán của đường (b) — tại sao không làm app chết

Dịch toàn bộ dữ liệu sau load command xuống `delta` (bội số `PAGE = 0x4000`):

```
__TEXT        : fileoff 0, vmaddr 0 (giữ), filesize += delta, vmsize += delta
segment khác  : fileoff += delta, vmaddr += delta
section       : addr += delta, offset += delta   → (addr-vmaddr) == (offset-fileoff) giữ nguyên
LC_MAIN.entryoff, LC_SYMTAB, LC_DYLD_INFO, LC_CODE_SIGNATURE, LC_FUNCTION_STARTS,
LC_DYLD_CHAINED_FIXUPS.dataoff, LC_DYSYMTAB (chỉ các *offset*, không đụng *count*), LC_NOTE → +delta
chained_starts_in_segment.segment_offset → +delta (segment ≠ __TEXT)
pointer rebase:
    · target nằm trong __TEXT (vm offset < old_text_vmsize) → KHÔNG đổi
    · target nằm trong segment đã dịch → +delta
    · PTR_64 (absolute) / PTR_64_OFFSET (vm offset) / arm64e unauth (43-bit) / arm64e auth (32-bit)
chữ ký cũ → strip (hash __TEXT đã đổi), ký lại sau
```

Sau khi ghi, `verify_injection()` parse **lại từ đầu** và kiểm:
`LC_LOAD_DYLIB` có mặt · `fileoff ≡ vmaddr (mod PAGE)` · `addr-vmaddr == offset-fileoff` ·
section không vượt file · `sizeofcmds < section đầu` · chain target không trỏ ra ngoài image.
Sai bất kỳ điều nào → `ok=False`, **không trả binary hỏng**.

Fat binary: xử lý từng slice rồi dựng lại container (`inject_binary_file`).

---

## 2. Hook mạng 7 tầng (`hook_net.js`)

| tầng | hook |
|---|---|
| 1 | `-[NSURLSession dataTaskWithRequest:completionHandler:]` (+ URL, upload, download) — **wrap block** để đọc/sửa body |
| 2 | `-[NSURLProtocol startLoading]` + `NSURLProtocolClient` (`hookProto`, vì là protocol không phải class) |
| 3 | `CFHTTPMessageCreateRequest`, `CFReadStreamRead` |
| 4 | `curl_easy_setopt` (URL/POSTFIELDS), `curl_easy_perform` |
| 5 | `grpc_call_start_batch` |
| 6 | `-[NSURLSession webSocketTaskWithURL:]`, `-[SRWebSocket send:]` |
| 7 | **BSD socket** `connect/send/recv` — cứu Flutter (Dart AOT), Unity, gRPC, mọi thứ không đi qua NSURLSession |

**Unpin**: `SecTrustEvaluate` (+ `WithError`, `AsyncWithError`), `SSL_get_verify_result`,
`SSL_CTX_set_verify`, `SSL_CTX_set_custom_verify` (BoringSSL), `SSL_set_verify`, `X509_verify_cert`.

**Rewrite**: nếu `CFG.rewrite` có field (`vip`, `premium`, `expires`…) → parse JSON, ép field
ở mọi depth ≤ 4, trả `NSData` mới cho completion handler.

---

## 3. State đa nguồn (`hook_state.js`)

`NSUserDefaults` (`objectForKey/bool/integer/string/double`) · **Keychain** (`SecItemAdd/Update/CopyMatching`) ·
**SQLite** (`sqlite3_prepare_v2` → map stmt→SQL, rồi `sqlite3_column_int/text` trả giá trị VIP nếu SQL chạm bản quyền) ·
**File** (`NSData dataWithContentsOfFile:`, `NSFileManager contentsAtPath:`) · **CoreData** (`NSManagedObject valueForKey:`) ·
`NSJSONSerialization`.

Quét tĩnh trong IPA (`analyze_bundle.storage`): plist (kể cả `Library/Preferences`), json,
`.sqlite/.db/.realm` — đọc key chạm `license/vip/pro/premium/subscri/entitle/unlock/trial/expire`.

---

## 4. Bypass detect (`hook_antidetect.js`)

- **Jailbreak**: `NSFileManager fileExistsAtPath:`, `access/stat/lstat/fopen/opendir`, `UIApplication canOpenURL:`,
  `_dyld_image_count` / `_dyld_get_image_name` (ẩn frida/substrate/ellekit), path Cydia/Sileo/`/var/jb`.
- **Anti-debug**: `fork` → -1, `ptrace(PT_DENY_ATTACH)` → 0, `sysctl` (CTL_KERN/KERN_PROC) → -1,
  `getppid` → 1, `isatty` → 0.
- **Self-integrity**: `SecStaticCodeCheckValidity(WithErrors)`, `SecCodeCheckValidity(WithErrors)`,
  `SecStaticCodeCreateWithPath` → 0; `memcmp` với size 16/20/32/48/64 (digest) → 0.
- Tuỳ chọn `prevent_kill`: chặn `abort`/`exit` (app "vá xong tự thoát" hay rơi vào đây).

---

## 5. Nhận runtime (`analyze_bundle` → `primary_runtime`)

| runtime | tín hiệu |
|---|---|
| objc | `__objc_classlist/methname/selrefs`, `libobjc`, `_objc_msgSend` |
| swift | `__swift5_types/proto/typeref`, `libswiftCore`, `_$s` |
| flutter | `Frameworks/App.framework/App`, `Flutter.framework`, `flutter::` |
| unity | `UnityFramework`, `Data/Managed/Metadata/global-metadata.dat`, `il2cpp_` |
| reactnative | `main.jsbundle` (magic Hermes `c61fbc03`), `hermes`, `_RCT` |
| cpp / go / dotnet / cordova | `_Z` / `__gopclntab` / Mono / `www/index.html` |

Hook theo runtime: `hook_objc.js` (quét `$ownMethods` theo regex bản quyền → BOOL → true),
`hook_unity.js` (**il2cpp API**: `class_from_name` → `class_get_methods` → `MethodInfo->methodPointer`
ở offset 0 → `Interceptor.attach`), `hook_flutter.js` (export Dart/Flutter + tầng socket),
`hook_rn.js` (Hermes runtime).

---

## 6. Ma trận chiến lược + fallback (`plan_strategies`)

Thứ tự theo runtime, mỗi bước có `ok` / `skip` + lý do:
`runtime-specific` → `net_hook` → `state_hook` → `antidetect` → `inject_gadget` → `mock_server` → `no_inject`.

Điều kiện skip thật: FairPlay bật → không inject; không có dấu hiệu detect → bỏ antidetect;
không có `__objc_classlist` → bỏ objc_license; il2cpp không thấy → ghi chú "có thể Mono".

---

## Lệnh & tool trong bot

| lệnh | việc |
|---|---|
| `/u1` | pipeline đầy đủ: scan → chiến lược → hook → inject → mock → báo cáo + zip hook + IPA vá |
| `/runtime` | chỉ nhận runtime + chained + header room |
| `/u1net` | gửi `hook_net.js` (7 tầng + unpin) |
| `/u1state` | gửi `hook_state.js` |
| `/u1anti` | gửi `hook_antidetect.js` |
| `/u1inject` | chèn dylib (tự chọn đường) |

Tool cho agent: `u1_scan`, `u1_crack`, `u1_hooks`, `u1_inject`.

CLI:

```
python3 universal.py scan  App.ipa
python3 universal.py hooks App.ipa --work w1
python3 universal.py inject binary --dylib @executable_path/Frameworks/FridaGadget.dylib
python3 universal.py crack  App.ipa --work w1
python3 universal.py mock   --port 8080
```

---

## Test (thật, không PASS rỗng)

```
python3 tools/selftest_u1.py     → 84 PASS / 0 FAIL
python3 bot.py --selftest        → 192 PASS / 0 FAIL
```

Fixture sinh bằng `tools/make_chained_fixture.py` (Mach-O arm64/arm64e **có chained fixups thật**,
có biến thể tight/room/encrypted/dylib/full_lc) và `tools/make_app_fixture.py` (IPA ObjC/Unity/Flutter/RN).

Test đáng chú ý:
- chèn thẳng không dịch byte · rebuild relocate đúng pointer (`0x4000` giữ, `0x8000`→`0xC000`)
- arm64e auth pointer +delta
- `LC_DYSYMTAB`: offset +delta nhưng **count không đổi** (bắt được lỗi ghi tràn field)
- verify **bắt được** binary bị phá (test âm)
- fat binary 2/2 slice
- mock server bind port thật, GET/POST trả VIP
- pipeline end-to-end: IPA vá mở lại được, binary có `LC_LOAD_DYLIB`, chained vẫn parse

---

## Giới hạn thật

1. **FairPlay còn bật** (`cryptid=1`) → không patch được, phải dump từ máy đã jailbreak.
2. **App Attest / DeviceCheck** → server xác thực bằng phần cứng, không giả được.
3. **Quyền quyết định server-side** (game online) → bypass UI không mở được tính năng.
4. **arm64e/PAC**: đã xử lý auth rebase, **chưa test trên thiết bị thật**.
5. **Flutter/Unity strip symbol** → hook theo symbol không ăn, phải dựa tầng socket + state.
6. Rebuild dịch cả file → **chữ ký cũ mất**, phải ký lại (`ldid -S` / `codesign`).
