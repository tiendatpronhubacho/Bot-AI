# srcpatch.py — 2.3 · SỬA SOURCE ĐA NGÔN NGỮ TRONG ZIP
# ---------------------------------------------------------------------------
# Mục 3 của 2.3:
#   • nhận diện file theo đuôi: C / .m / .h / .mm / Swift / Python / JS / Java /
#     Go / Rust / JSON / plist / strings ...
#   • đọc cấu trúc: liệt kê hàm / class / method + số dòng
#   • patch an toàn: có BACKUP, VALIDATE cú pháp sau khi sửa, lỗi thì ROLLBACK
#     (không ghi file hỏng), xuất DIFF unified từng file
#   • gói gọn: list_structure(), patch_zip() — chạy thuần Python, không cần
#     compiler bên ngoài (Python dùng compile(), JSON/plist dùng parser chuẩn,
#     C-like/Swift kiểm tra cân bằng ngoặc + chuỗi/comment)
# ---------------------------------------------------------------------------
from __future__ import annotations

import ast as _ast
import difflib
import fnmatch
import json
import plistlib
import re
import shutil
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

VERSION = "2.3"

LANG_BY_EXT: Dict[str, str] = {
    ".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp", ".hpp": "cpp",
    ".m": "objc", ".mm": "objc", ".swift": "swift", ".py": "python",
    ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".java": "java", ".kt": "kotlin", ".go": "go", ".rs": "rust",
    ".json": "json", ".plist": "plist", ".strings": "strings",
    ".xml": "xml", ".yaml": "yaml", ".yml": "yaml", ".sh": "shell", ".bash": "shell",
    ".rb": "ruby", ".php": "php", ".lua": "lua", ".cs": "csharp",
}
BRACE_LANGS = {"c", "cpp", "objc", "swift", "javascript", "typescript", "java", "kotlin",
               "go", "rust", "csharp", "php", "lua"}
SRC_LANGS = {"c", "cpp", "objc", "swift", "python", "javascript", "typescript",
             "java", "kotlin", "go", "rust", "csharp", "php", "lua", "ruby"}
TEXT_LANGS = SRC_LANGS | {"json", "plist", "strings", "xml", "yaml", "shell"}


def detect_language(path: str) -> str:
    p = str(path).lower()
    if p.endswith("project.pbxproj"):
        return "openstep"
    ext = Path(p).suffix
    return LANG_BY_EXT.get(ext, "text")


def is_text_source(path: str) -> bool:
    return detect_language(path) in TEXT_LANGS


# ── đọc cấu trúc ────────────────────────────────────────────────────────────
_PY_DEF_RE = re.compile(r"^\s*(?:async\s+)?def\s+(\w+)\s*\(", re.M)
_PY_CLS_RE = re.compile(r"^\s*class\s+(\w+)\s*[\(:]", re.M)
_OBJC_METHOD_RE = re.compile(
    r"^\s*([-+])\s*\(([^)]*)\)\s*([A-Za-z_]\w*)", re.M)
_C_FUNC_RE = re.compile(
    r"^(?!\s*(?:if|for|while|switch|return|else|do|@interface|@implementation|@protocol)\b)"
    r"[\w\s\*<>:,&]*?\b(\w+)\s*\([^;{}]*\)\s*\{", re.M)
_SWIFT_DECL_RE = re.compile(
    r"^\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:public\s+|private\s+|internal\s+|fileprivate\s+|open\s+|"
    r"final\s+|static\s+|class\s+|override\s+|mutating\s+|@objc\s+)*"
    r"(func|class|struct|enum|protocol|extension|actor)\s+([A-Za-z_]\w*(?:\.\w+)?)", re.M)
_JS_FUNC_RE = re.compile(
    r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+(\w+)\s*\(|"
    r"^\s*(?:export\s+)?(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?\([^)]*\)\s*=>", re.M)
_CLASS_RE = re.compile(r"^\s*(?:export\s+)?(?:public\s+|abstract\s+|final\s+|open\s+)*"
                       r"(class|struct|interface|enum|protocol|object)\s+([A-Za-z_]\w*)", re.M)
_JAVA_METHOD_RE = re.compile(
    r"^\s*(?:public|private|protected|static|final|synchronized|abstract|\s)+"
    r"[\w<>\[\].,\s]+\s+(\w+)\s*\([^;]*\)\s*(?:throws[^{]+)?\{", re.M)
_GO_FUNC_RE = re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?(\w+)\s*\(", re.M)
_RUST_FN_RE = re.compile(r"^\s*(?:pub\s+)?(?:async\s+)?(?:unsafe\s+)?fn\s+(\w+)", re.M)


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def parse_structure(text: str, lang: str) -> List[Dict[str, Any]]:
    """Liệt kê ký hiệu (hàm/class/method) kèm dòng. Không bao giờ ném lỗi."""
    out: List[Dict[str, Any]] = []
    try:
        if lang == "python":
            try:
                tree = _ast.parse(text)
                for node in _ast.walk(tree):
                    if isinstance(node, (_ast.FunctionDef, _ast.AsyncFunctionDef)):
                        out.append({"kind": "def", "name": node.name,
                                    "line": getattr(node, "lineno", 0),
                                    "end": getattr(node, "end_lineno", 0) or None})
                    elif isinstance(node, _ast.ClassDef):
                        out.append({"kind": "class", "name": node.name,
                                    "line": getattr(node, "lineno", 0),
                                    "end": getattr(node, "end_lineno", 0) or None})
            except SyntaxError as exc:
                out.append({"kind": "syntax_error", "name": str(exc.msg),
                            "line": exc.lineno or 0})
            return out
        if lang == "objc":
            for m in _OBJC_METHOD_RE.finditer(text):
                out.append({"kind": "objc_method", "name": m.group(3),
                            "sign": m.group(1), "line": _line_of(text, m.start())})
            for m in _C_FUNC_RE.finditer(text):
                nm = m.group(1)
                if nm in ("if", "for", "while", "switch", "return"):
                    continue
                out.append({"kind": "c_func", "name": nm, "line": _line_of(text, m.start())})
            m2 = re.finditer(r"^\s*@(interface|implementation)\s+(\w+)", text, re.M)
            for m in m2:
                out.append({"kind": "@" + m.group(1), "name": m.group(2),
                            "line": _line_of(text, m.start())})
            return out
        if lang in ("c", "cpp"):
            for m in _C_FUNC_RE.finditer(text):
                nm = m.group(1)
                if nm in ("if", "for", "while", "switch", "return"):
                    continue
                out.append({"kind": "func", "name": nm, "line": _line_of(text, m.start())})
            for m in re.finditer(r"^\s*(?:struct|class|enum|union)\s+(\w+)", text, re.M):
                out.append({"kind": "type", "name": m.group(1),
                            "line": _line_of(text, m.start())})
            return out
        if lang == "swift":
            for m in _SWIFT_DECL_RE.finditer(text):
                out.append({"kind": m.group(1), "name": m.group(2),
                            "line": _line_of(text, m.start())})
            return out
        if lang in ("javascript", "typescript"):
            for m in _JS_FUNC_RE.finditer(text):
                out.append({"kind": "function", "name": m.group(1) or m.group(2),
                            "line": _line_of(text, m.start())})
            for m in _CLASS_RE.finditer(text):
                out.append({"kind": m.group(1), "name": m.group(2),
                            "line": _line_of(text, m.start())})
            return out
        if lang == "java":
            for m in _CLASS_RE.finditer(text):
                out.append({"kind": m.group(1), "name": m.group(2),
                            "line": _line_of(text, m.start())})
            for m in _JAVA_METHOD_RE.finditer(text):
                out.append({"kind": "method", "name": m.group(1),
                            "line": _line_of(text, m.start())})
            return out
        if lang == "go":
            for m in _GO_FUNC_RE.finditer(text):
                out.append({"kind": "func", "name": m.group(1),
                            "line": _line_of(text, m.start())})
            for m in re.finditer(r"^\s*type\s+(\w+)\s+(struct|interface)", text, re.M):
                out.append({"kind": m.group(2), "name": m.group(1),
                            "line": _line_of(text, m.start())})
            return out
        if lang == "rust":
            for m in _RUST_FN_RE.finditer(text):
                out.append({"kind": "fn", "name": m.group(1),
                            "line": _line_of(text, m.start())})
            for m in re.finditer(r"^\s*(?:pub\s+)?(struct|enum|trait|impl)\s+([\w<>:]+)",
                                 text, re.M):
                out.append({"kind": m.group(1), "name": m.group(2),
                            "line": _line_of(text, m.start())})
            return out
        if lang == "json":
            obj = json.loads(text)
            if isinstance(obj, dict):
                for k in list(obj.keys())[:40]:
                    out.append({"kind": "key", "name": str(k), "line": 1})
            return out
        if lang == "plist":
            try:
                obj = plistlib.loads(text.encode("utf-8", "replace"))
                if isinstance(obj, dict):
                    for k in list(obj.keys())[:40]:
                        out.append({"kind": "key", "name": str(k), "line": 1})
            except Exception:
                pass
            return out
        # lang khác: class/def đơn giản
        for m in _CLASS_RE.finditer(text):
            out.append({"kind": m.group(1), "name": m.group(2),
                        "line": _line_of(text, m.start())})
    except Exception as exc:  # noqa: BLE001
        out.append({"kind": "error", "name": str(exc), "line": 0})
    return out


# ── validate cú pháp ────────────────────────────────────────────────────────
def _strip_comments_and_strings(text: str, lang: str) -> str:
    out: List[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == "/" and nxt == "*":
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            out.append(" ")
            continue
        if c in ("'", '"', "`"):
            q = c
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == q:
                    i += 1
                    break
                i += 1
            out.append("\"\"")
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _balanced(text: str, lang: str) -> Tuple[bool, str]:
    src = _strip_comments_and_strings(text, lang)
    pairs = {"}": "{", ")": "(", "]": "["}
    stack: List[str] = []
    for ch in src:
        if ch in "{([":
            stack.append(ch)
        elif ch in "})]":
            if not stack or stack[-1] != pairs[ch]:
                return False, f"ngoặc lệch tại ký tự '{ch}'"
            stack.pop()
    if stack:
        return False, f"thiếu {' '.join(stack[-4:])} đóng ở cuối file"
    return True, "ok"


def validate_text(text: str, lang: str, filename: str = "<src>") -> Tuple[bool, str]:
    try:
        if lang == "python":
            compile(text, filename, "exec")
            return True, "ok (python compile)"
        if lang == "json":
            json.loads(text)
            return True, "ok (json)"
        if lang == "plist":
            try:
                plistlib.loads(text.encode("utf-8"))
            except Exception:
                # xml plist lỗi → thử dạng text plist không bắt buộc
                if text.lstrip().startswith("<?xml"):
                    raise
            return True, "ok (plist)"
        if lang == "xml":
            import xml.etree.ElementTree as ET
            ET.fromstring(text)
            return True, "ok (xml)"
        if lang in BRACE_LANGS:
            ok, why = _balanced(text, lang)
            return ok, ("ok (cân bằng ngoặc)" if ok else why)
        if lang == "shell":
            ok, why = _balanced(text, "c")
            return ok, ("ok" if ok else why)
        return True, "ok (text)"
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {exc}"


# ── áp dụng edit ────────────────────────────────────────────────────────────
def apply_edits(text: str, edits: List[Dict[str, Any]]) -> Tuple[str, List[str], List[str]]:
    """Trả (text mới, notes, errors). Một edit:
      {"find": "...", "replace": "...", "all": false}          — thay chuỗi
      {"regex": "pattern", "replace": "...", "count": 1}       — thay regex
    """
    notes: List[str] = []
    errors: List[str] = []
    for i, ed in enumerate(edits, 1):
        if not isinstance(ed, dict):
            errors.append(f"edit#{i}: không phải object")
            continue
        if "regex" in ed:
            pat = str(ed.get("regex") or "")
            rep = str(ed.get("replace") or "")
            try:
                rx = re.compile(pat, re.M)
            except re.error as exc:
                errors.append(f"edit#{i}: regex lỗi: {exc}")
                continue
            matches = list(rx.finditer(text))
            if not matches:
                errors.append(f"edit#{i}: regex không khớp gì")
                continue
            cnt = ed.get("count")
            if cnt is None:
                cnt = 0  # 0 = all
            new_text, n = rx.subn(rep, text, count=int(cnt))
            notes.append(f"edit#{i}: regex thay {n} chỗ")
            text = new_text
        else:
            find = str(ed.get("find") or "")
            rep = str(ed.get("replace") or "")
            if not find:
                errors.append(f"edit#{i}: thiếu 'find'")
                continue
            count = text.count(find)
            if count == 0:
                errors.append(f"edit#{i}: không tìm thấy chuỗi cần thay ({find[:60]!r})")
                continue
            if count > 1 and not ed.get("all"):
                lines = [ln for ln, line in enumerate(text.splitlines(), 1) if find in line][:5]
                errors.append(f"edit#{i}: chuỗi khớp {count} chỗ (dòng {lines}) — "
                              "thêm \"all\": true nếu muốn thay hết")
                continue
            if ed.get("all"):
                text = text.replace(find, rep)
                n = count
            else:
                text = text.replace(find, rep, 1)
                n = 1
            notes.append(f"edit#{i}: thay {n} chỗ")
    return text, notes, errors


# ── zip helpers ─────────────────────────────────────────────────────────────
def list_zip_files(zip_path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = info.filename
            if name.startswith("__MACOSX/") or "/.__MACOSX" in name:
                continue
            lang = detect_language(name)
            rows.append({"path": name, "size": info.file_size, "lang": lang,
                         "text": is_text_source(name)})
    return rows


def read_zip_text(zf: zipfile.ZipFile, name: str) -> Optional[str]:
    try:
        raw = zf.read(name)
    except Exception:
        return None
    for enc in ("utf-8", "utf-8-sig", "latin-1"):
        try:
            return raw.decode(enc)
        except Exception:
            continue
    return None


def structure_summary(zip_path: Path, max_files: int = 80, max_symbols: int = 30) -> str:
    """Text gọn: file → ngôn ngữ → danh sách hàm/class."""
    lines: List[str] = []
    try:
        rows = list_zip_files(zip_path)
    except Exception as exc:  # noqa: BLE001
        return f"❌ không mở được zip: {exc}"
    lines.append(f"📦 {Path(zip_path).name} — {len(rows)} file")
    shown = 0
    with zipfile.ZipFile(zip_path) as zf:
        for row in rows:
            if not row["text"]:
                continue
            if shown >= max_files:
                lines.append(f"… còn {len(rows) - shown} file")
                break
            text = read_zip_text(zf, row["path"]) or ""
            syms = parse_structure(text, row["lang"])
            head = f"\n📄 {row['path']} · {row['lang']} · {text.count(chr(10)) + 1} dòng"
            lines.append(head)
            if row["lang"] in ("python", "json", "plist") or syms:
                for s in syms[:max_symbols]:
                    lines.append(f"   L{s.get('line', '?')} {s.get('kind', '?')} {s.get('name', '')}")
                if len(syms) > max_symbols:
                    lines.append(f"   … +{len(syms) - max_symbols} ký hiệu")
            shown += 1
    return "\n".join(lines)


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    tmp = path.with_suffix(path.suffix + ".v89tmp")
    tmp.write_bytes(data)
    tmp.replace(path)


def patch_zip(
    zip_path: Path,
    edits: List[Dict[str, Any]],
    out_zip: Optional[Path] = None,
    backup_dir: Optional[Path] = None,
    diff_path: Optional[Path] = None,
    validate: bool = True,
) -> Dict[str, Any]:
    """Sửa source trong zip AN TOÀN.

    edits = [{"file": "path_or_glob", "find": "...", "replace": "...", "all": false,
              "regex": "...", "count": 1}, ...]
    Mỗi file đổi được:
      1) backup bản gốc vào backup_dir (giữ nguyên mọi file, kể cả không đổi)
      2) apply edits
      3) validate cú pháp → FAIL thì ROLLBACK file đó (không ghi bản hỏng)
      4) xuất unified diff
    Trả {"ok", "changed": [...], "failed": [...], "diff": str, "out_zip", "backup_dir"}
    """
    zip_path = Path(zip_path)
    if not zip_path.exists() or not zipfile.is_zipfile(zip_path):
        return {"ok": False, "error": f"không phải zip hợp lệ: {zip_path}"}
    ts = time.strftime("%Y%m%d-%H%M%S")
    out_zip = Path(out_zip) if out_zip else zip_path.with_name(f"{zip_path.stem}_patched_{ts}.zip")
    backup_dir = Path(backup_dir) if backup_dir else zip_path.with_name(f"{zip_path.stem}_backup_{ts}")
    diff_path = Path(diff_path) if diff_path else out_zip.with_suffix(".diff")

    edits = [e for e in (edits or []) if isinstance(e, dict)]
    if not edits:
        return {"ok": False, "error": "không có edit nào (cần list {file, find/regex, replace})"}

    changed: List[Dict[str, Any]] = []
    failed: List[Dict[str, Any]] = []
    diff_chunks: List[str] = []
    backup_dir.mkdir(parents=True, exist_ok=True)
    new_contents: Dict[str, bytes] = {}
    handled: set = set()

    with zipfile.ZipFile(zip_path) as zf:
        infos = zf.infolist()
        # tìm file đích cho từng edit
        per_file: Dict[str, List[Tuple[int, Dict[str, Any]]]] = {}
        for idx, ed in enumerate(edits, 1):
            pattern = str(ed.get("file") or "*")
            targets = []
            for info in infos:
                if info.is_dir():
                    continue
                nm = info.filename
                if nm == pattern or fnmatch.fnmatch(nm, pattern) or nm.endswith("/" + pattern):
                    if is_text_source(nm):
                        targets.append(nm)
            if not targets:
                failed.append({"edit": idx, "file": pattern, "error": "không tìm thấy file khớp"})
                continue
            for t in targets:
                per_file.setdefault(t, []).append((idx, ed))

        for name, ed_list in per_file.items():
            if name in handled:
                continue
            handled.add(name)
            orig_text = read_zip_text(zf, name)
            if orig_text is None:
                failed.append({"file": name, "error": "không đọc được text"})
                continue
            lang = detect_language(name)
            text = orig_text
            notes: List[str] = []
            errs: List[str] = []
            for idx, ed in ed_list:
                text, n2, e2 = apply_edits(text, [ed])
                notes += n2
                errs += e2
            if errs and text == orig_text:
                failed.append({"file": name, "error": "; ".join(errs)})
                continue
            if validate:
                v_ok, v_why = validate_text(text, lang, filename=name)
                if not v_ok:
                    failed.append({"file": name,
                                   "error": f"validate FAIL → ROLLBACK: {v_why}",
                                   "notes": errs})
                    continue
            else:
                v_why = "skip"
            # backup
            bpath = backup_dir / name
            bpath.parent.mkdir(parents=True, exist_ok=True)
            _atomic_write_bytes(bpath, orig_text.encode("utf-8", "replace"))
            new_bytes = text.encode("utf-8")
            new_contents[name] = new_bytes
            changed.append({"file": name, "lang": lang, "notes": notes, "errors": errs,
                            "validate": v_why, "backup": str(bpath)})
            d = difflib.unified_diff(
                orig_text.splitlines(keepends=True), text.splitlines(keepends=True),
                fromfile=f"a/{name}", tofile=f"b/{name}")
            diff_chunks.append("".join(d) or f"(không đổi nội dung: {name})")

        # ghi zip mới giữ nguyên mọi entry
        out_zip.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(out_zip, "w") as zw:
            for info in infos:
                if info.is_dir():
                    continue
                data = new_contents.get(info.filename)
                if data is None:
                    data = zf.read(info.filename)
                new_info = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                new_info.compress_type = info.compress_type
                new_info.external_attr = info.external_attr
                zw.writestr(new_info, data)
        # backup toàn bộ zip gốc
        shutil.copy2(zip_path, backup_dir / (zip_path.name))

    diff_text = "\n".join(diff_chunks)
    diff_path.write_text(diff_text or "(không có thay đổi)\n", "utf-8")
    return {
        "ok": bool(changed),
        "changed": changed, "failed": failed,
        "out_zip": str(out_zip), "backup_dir": str(backup_dir),
        "diff_path": str(diff_path), "diff": diff_text[:8000],
    }
