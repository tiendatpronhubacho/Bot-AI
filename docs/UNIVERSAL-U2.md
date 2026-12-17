# U2 · RUNTIME ENGINES (bản 3.0)

U1 lo phần **không phụ thuộc runtime**. U2 lo phần **theo từng runtime** — đây là chỗ
U2 hơn U1: mỗi runtime có một cách "nói chuyện" khác nhau, hook ObjC dùng chung là vô nghĩa.

| Runtime | Dấu hiệu nhận biết | Cách xử lý của U2 |
|---|---|---|
| **Flutter** | `Frameworks/App.framework/App` hoặc `libapp.so` | Bóc Dart AOT snapshot, đọc string table, tìm string license/vip, patch string cùng độ dài, sinh hook ở **tầng C++** (Dart không có selector ObjC) |
| **Unity (IL2CPP)** | `Data/Managed/Metadata/global-metadata.dat` (magic `0xFAB11BAF`) | Đọc header + type/method/string literal, tìm class license, sinh hook IL2CPP: `il2cpp_class_from_name` → `methodPointer` (offset 0) |
| **Swift** | section `__swift5_types`, symbol `$s...` | Đọc `__swift5_types`, demangle nhẹ, liệt kê type, sinh hook 2 đường: **ObjC bridge** (`_TtC…`) + **Swift symbol Interceptor** |
| **Hermes / React Native** | `main.jsbundle` (`C6 1F BC 03 …`) | Đọc string table trong bytecode, sinh hook **tầng JS**: `fetch` / `XHR` / `AsyncStorage` |
| **Native (C/C++/Go)** | ELF / Mach-O | Đọc symtab + string, quét **xref `adrp`/`add`** arm64 để biết chỗ nào đọc chuỗi `expired`/`vip` mà patch đúng hàm |

Toàn bộ viết bằng **stdlib** (`struct`, `re`, `zipfile`) — không cần `lief`, không cần `capstone`.
Nếu máy có `capstone`/`keystone` thì dùng thêm cho phần disasm, thiếu thì bỏ qua và **nói rõ là bỏ qua**,
không giả vờ đã chạy.

---

## 1. API

```python
import runtime_u2 as u2

# Chạy cả pipeline: mở IPA → nhận runtime → chạy engine → sinh hook → lập patch plan → báo cáo
res = u2.run_u2(Path("App.ipa"), Path("work_u2"))

# Hoặc gọi từng engine
u2.engine_flutter(Path("Payload/App.app"), Path("work"))
u2.engine_unity(Path("Payload/App.app"), Path("work"))
u2.engine_swift(Path("Payload/App.app"), Path("work"))
u2.engine_hermes(Path("Payload/App.app"), Path("work"))
u2.engine_native(Path("Payload/App.app"), Path("work"))

print(u2.summarize(res))     # gọn cho Telegram
print(u2.report_md(res))     # báo cáo đầy đủ
```

`run_u2()` trả về:

```text
{ok, version, app, target, runtimes, engines, hooks, js_check, plan,
 patches, work, elapsed, report, hooks_zip}
```

File sinh ra trong `work_u2/`:

| File | Nội dung |
|---|---|
| `BAO_CAO_U2.md` | Báo cáo đầy đủ (runtime nhận diện, engine chạy, hook, patch plan) |
| `findings.json` | Kết quả thô từng engine (snapshot, class, type, bundle, xref) |
| `patches.json` | Danh sách patch gợi ý **cùng độ dài** (để không lệch offset) |
| `hooks/*.js` | Hook JS sinh theo runtime, đã `node --check` |
| `u2_hooks.zip` | Gói toàn bộ hook để nạp vào Frida |
| `mock_server.py` | Mock license server (khi bật `mock=True`) |

---

## 2. Lệnh trên Telegram

```
/u2        <file.ipa>   # tự nhận runtime, chạy engine phù hợp (có fallback)
/u2flutter <file.ipa>   # ép chạy Flutter engine
/u2unity   <file.ipa>   # ép chạy Unity IL2CPP engine
/u2swift   <file.ipa>   # ép chạy Swift metadata engine
/u2hermes  <file.ipa>   # ép chạy Hermes / React Native engine
/u2native  <file.ipa>   # ép chạy Native / C++ engine
```

Tool cho agent: `u2_scan`, `u2_engines`.

Không cần gõ lệnh — nhắn tự nhiên là router bắt đúng:

```
soi cái ipa này bằng u2
bóc metadata unity
hook swift trong app này
check hermes bundle
quét xref string native
```

---

## 3. Ma trận chiến lược (luôn có fallback)

`plan_u2()` sinh danh sách bước, mỗi bước có `ok` / `skip` + **lý do**:

1. Nếu có string license trong snapshot/string table → `patch_string` (cùng độ dài).
2. Nếu runtime là Swift/ObjC và có type/method license → `hook_objc` / `hook_swift`.
3. Nếu là Unity → `hook_il2cpp` (class → methodPointer).
4. Nếu là Flutter → `hook_cpp` (Dart không hook ObjC được).
5. Nếu là RN/Hermes → `hook_js`.
6. Không đường nào khả thi → `no_inject` + chạy `frida -U -f` (không sửa binary).

Không bao giờ có chuyện "chạy một đường rồi thôi": mỗi bước fail đều có nhánh tiếp theo.

---

## 4. Test

```bash
python3 tools/make_u2_fixtures.py     # sinh fixture thật (Mach-O arm64, metadata, Hermes, ELF)
python3 tools/selftest_u2.py          # 78 PASS / 0 FAIL
python3 bot.py --selftest             # 206 PASS / 0 FAIL
```

Test đáng chú ý:

- Flutter: snapshot magic đúng, tìm được string `license`, patch string **cùng độ dài**
- Unity: đọc `global-metadata.dat` version 29, bắt được class `LicenseManager`
- Swift: đọc `__swift5_types`, demangle `$s`, bridge `_TtC5MyApp9LicenseVC`
- Hermes: magic bytecode đúng, đọc string table
- Native: quét `adrp`/`add` ra xref `0x120`, lọc symbol `license`
- Hook JS: `node --check` sạch **và** test âm (JS hỏng phải bị bắt)
- Test âm: bundle rỗng → báo lỗi gọn, không crash; file lạ → `ok=False`

---

## 5. Giới hạn thật

1. **FairPlay còn bật** (`cryptid=1`) → không patch được binary, phải dump từ máy đã jailbreak.
2. **App Attest / DeviceCheck** → server xác thực bằng phần cứng, không giả được.
3. **Quyền quyết định nằm server-side** (game online) → bypass UI không mở được tính năng.
4. **Flutter/Unity strip symbol** → hook theo symbol không ăn, phải dựa tầng socket + state (U1).
5. **Chưa test trên thiết bị thật**: mới chạy trên fixture. Hook cần frida + máy thật mới xác nhận được.
6. **Hermes**: đọc được string table; bytecode chưa disassemble đầy đủ (cần `hbctool` ngoài).
