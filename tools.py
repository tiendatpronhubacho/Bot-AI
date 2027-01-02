#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""[VIP-INTEGRATION] tools.py — allowlist skill + subprocess (shell=False, timeout 300s).

Hợp đồng công khai:
    TOOLS: dict name -> {entry, schema, description, kind, ...}
    tool_names() -> list[str]
    tool_schemas() -> list[dict]        # JSON schema function-calling
    execute(name, args: list[str]) -> str
    register_builtin(name, fn, description, params="")

Quét skills/:
    skills/<group>/<skill>/{SKILL.md, run.py|run.sh}
    skills/<skill>/{SKILL.md, run.py|run.sh}
+ các builtin của skills/_runner.py (iparev, keyhunt, macho, plist, strings, hex,
  base64, regex, ipa_info) — chạy in-process cho nhanh và test được.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import logging
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

log = logging.getLogger("vip.tools")

REPO_ROOT = Path(__file__).resolve().parent
SKILLS_DIR = REPO_ROOT / "skills"
# [VIP-INTEGRATION] repo cũ có thư mục scripts `tools/` (không __init__.py) và
# code cũ dùng `from tools.make_test_ipa import ...`. Module tools.py trùng tên
# nên phải tự khai __path__ để import submodule kiểu package vẫn chạy.
_LEGACY_TOOLS_DIR = REPO_ROOT / "tools"
if _LEGACY_TOOLS_DIR.is_dir():
    __path__ = [str(_LEGACY_TOOLS_DIR)]
TOOL_TIMEOUT = int(str(os.getenv("TOOL_TIMEOUT", "300")).strip() or 300)
MAX_OUTPUT = 12000
STDERR_CAP = 4000

# ký tự bị chặn trong args (theo yêu cầu tích hợp)
BANNED_CHARS = (";", "|", "&", ">", "<", "`", "$", "(", ")", "\n", "\r")

TOOLS: Dict[str, Dict[str, Any]] = {}

_RX_DOMAIN = re.compile(r"https?://([A-Za-z0-9.\-]+\.[A-Za-z]{2,})")


def workspace_dir() -> Path:
    raw = (os.getenv("WORKSPACE_DIR") or os.getenv("WORKSPACE") or "").strip()
    p = Path(raw).expanduser() if raw else Path.cwd() / "workspace"
    try:
        p.mkdir(parents=True, exist_ok=True)
    except Exception:  # noqa: BLE001
        p = Path.cwd() / "workspace"
        p.mkdir(parents=True, exist_ok=True)
    return p


# ── SKILL.md ─────────────────────────────────────────────────────────────────
def _read_skill_md(path: Path) -> Dict[str, str]:
    """Trả {'description','domains', 'raw'}; đọc frontmatter nếu có."""
    raw = ""
    try:
        raw = path.read_text("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return {"description": "", "domains": "", "raw": ""}
    desc = ""
    body = raw
    if raw.startswith("---"):
        parts = raw.split("---", 2)
        if len(parts) >= 3:
            front, body = parts[1], parts[2]
            m = re.search(r"^\s*description\s*:\s*(.+)$", front, re.M)
            if m:
                desc = m.group(1).strip().strip('"').strip("'")
    if not desc:
        for line in body.splitlines():
            s = line.strip().lstrip("#").strip()
            if s and not s.startswith("---"):
                desc = s
                break
    domains = ", ".join(sorted({d for d in _RX_DOMAIN.findall(raw)}))[:300]
    return {"description": desc[:600], "domains": domains, "raw": raw}


def _schema(name: str, description: str, params: str = "args: danh sách tham số dòng lệnh (list[str])") -> Dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": (description or f"skill {name}")[:900],
            "parameters": {
                "type": "object",
                "properties": {
                    "args": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": params,
                    }
                },
                "required": ["args"],
            },
        },
    }


# ── scan skills/ ─────────────────────────────────────────────────────────────
def _register_skill_dir(skill_dir: Path, group: str = "") -> bool:
    md_path = skill_dir / "SKILL.md"
    if not md_path.exists():
        return False
    entry = skill_dir / "run.py"
    if not entry.exists():
        entry = skill_dir / "run.sh"
    if not entry.exists():
        return False
    name = skill_dir.name
    key = name if name not in TOOLS else f"{group or 'g'}_{name}"
    meta = _read_skill_md(md_path)
    desc = meta["description"] or f"skill {name}"
    if meta.get("domains"):
        desc = f"{desc} [domains: {meta['domains']}]"
    TOOLS[key] = {
        "name": key,
        "entry": str(entry),            # đường dẫn tuyệt đối (đã kiểm nằm trong skills/)
        "kind": "subprocess",
        "description": desc,
        "schema": _schema(key, desc),
        "domains": meta.get("domains", ""),
        "group": group,
        "skill_dir": str(skill_dir),
    }
    return True


def scan_skills() -> Dict[str, Dict[str, Any]]:
    """Quét lại skills/ (gọi lúc import + khi test)."""
    for k in list(TOOLS.keys()):
        # giữ builtin, xoá entry subprocess cũ
        if TOOLS[k].get("kind") != "builtin":
            TOOLS.pop(k, None)

    if not SKILLS_DIR.exists():
        return TOOLS
    for child in sorted(SKILLS_DIR.iterdir()):
        if not child.is_dir() or child.name.startswith("_"):
            continue
        # depth 1: skills/<skill>/SKILL.md
        if (child / "SKILL.md").exists():
            _register_skill_dir(child, "")
            continue
        # depth 2: skills/<group>/<skill>/SKILL.md
        for sub in sorted(child.iterdir()):
            if sub.is_dir() and not sub.name.startswith("_"):
                _register_skill_dir(sub, child.name)
    return TOOLS


# ── builtins từ skills/_runner.py ────────────────────────────────────────────
BUILTIN_PARAMS = {
    "iparev": "args=[duong_dan_file_ipa_hoac_binary]",
    "keyhunt": "args=[duong_dan_file_ipa_hoac_binary]",
    "ipa_info": "args=[duong_dan_file_ipa]",
    "macho": "args=[duong_dan_binary]",
    "plist": "args=[duong_dan_plist] (tuy_chon: key)",
    "strings": "args=[duong_dan_file] (tuy_chon: minlen, filter)",
    "hex": "args=[duong_dan_file] (tuy_chon: offset, length)",
    "base64": "args=[encode|decode, text_hoac_@file]",
    "regex": "args=[pattern, text_hoac_@file] (tuy_chon: max)",
}


def register_builtin(name: str, fn: Callable[[List[str]], Any],
                     description: str = "", params: str = "") -> None:
    TOOLS[name] = {
        "name": name,
        "entry": f"builtin:{name}",
        "kind": "builtin",
        "fn": fn,
        "description": description or f"builtin {name}",
        "schema": _schema(name, description or f"builtin {name}", params or BUILTIN_PARAMS.get(name, "")),
        "domains": "",
    }


def _load_runner_builtins() -> int:
    """Nạp COMMANDS của skills/_runner.py → builtin tools."""
    runner = SKILLS_DIR / "_runner.py"
    if not runner.exists():
        return 0
    try:
        spec = importlib.util.spec_from_file_location("vip_skill_runner", str(runner))
        mod = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
        sys.modules.setdefault("vip_skill_runner", mod)
        spec.loader.exec_module(mod)  # type: ignore[union-attr]
    except Exception as exc:  # noqa: BLE001
        log.warning("không nạp được _runner.py: %s", exc)
        return 0
    n = 0
    for sub, fn in (getattr(mod, "COMMANDS", {}) or {}).items():
        if sub in TOOLS:      # skill dir trùng tên → giữ subprocess
            continue
        register_builtin(sub, fn, f"vip-re-toolkit: {sub} (xem skills/vip-re-toolkit/SKILL.md)",
                         BUILTIN_PARAMS.get(sub, ""))
        n += 1
    return n


# ── validation ───────────────────────────────────────────────────────────────
def _entry_ok(entry: str) -> bool:
    """entry phải nằm trong skills/, không '..', và tồn tại."""
    try:
        p = Path(entry).resolve()
        root = SKILLS_DIR.resolve()
        if root not in p.parents and p != root:
            return False
        if ".." in str(entry):
            return False
        return p.exists()
    except Exception:  # noqa: BLE001
        return False


def _args_ok(args: Any) -> str:
    if not isinstance(args, (list, tuple)):
        return "args phải là list[str]"
    for a in args:
        s = str(a)
        if any(c in s for c in BANNED_CHARS):
            return f"arg chứa ký tự bị chặn: {s[:60]!r}"
    return ""


def _clean_env() -> Dict[str, str]:
    """Env tối thiểu cho subprocess skill — KHÔNG mang secret của bot."""
    out = {
        "PATH": os.getenv("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.getenv("HOME", "/tmp"),
        "LANG": os.getenv("LANG", "C.UTF-8"),
        "PYTHONIOENCODING": "utf-8",
        "PYTHONPATH": str(REPO_ROOT),
        "WORKSPACE_DIR": str(workspace_dir()),
    }
    return out


# ── execute ──────────────────────────────────────────────────────────────────
def execute(name: str, args: Optional[Sequence[Any]] = None) -> str:
    """Chạy skill ∈ TOOLS. Trả stdout + stderr[:4000]. Không bao giờ log secret."""
    args = list(args or [])
    tool = TOOLS.get(str(name))
    if tool is None:
        return f"⛔ skill '{name}' không nằm trong allowlist TOOLS."

    bad = _args_ok(args)
    if bad:
        return f"⛔ từ chối: {bad}"

    # builtin: chạy in-process, bắt stdout (các cmd_* print ra rồi trả exit code)
    if tool.get("kind") == "builtin":
        t0 = time.time()
        buf = io.StringIO()
        code: Any = 0
        try:
            with contextlib.redirect_stdout(buf):
                res = tool["fn"]([str(a) for a in args])
            if isinstance(res, int) and res != 0:
                code = res
            elif res is not None and not isinstance(res, int):
                print(res)
        except SystemExit as exc:  # noqa: PERF203
            code = exc.code if isinstance(exc.code, int) else 1
        except Exception as exc:  # noqa: BLE001
            code = 1
            print(f"❌ {type(exc).__name__}: {exc}")
        dur = time.time() - t0
        out = buf.getvalue()
        log.info("tool=%s args=%d exit=%s dur=%.2fs", name, len(args), code, dur)
        text_out = out.strip() or ("(không có output)" if code == 0 else "❌ lỗi không rõ")
        if code not in (0, None) and code != 0:
            text_out = text_out if text_out.startswith("❌") else f"❌ exit {code}: {text_out}"
        return text_out[:MAX_OUTPUT]

    entry = tool.get("entry") or ""
    if not _entry_ok(entry):
        return f"⛔ entry không hợp lệ hoặc nằm ngoài skills/: {entry}"

    if tool.get("domains"):
        log.info("tool=%s domains=%s", name, tool["domains"])

    p = Path(entry)
    if p.suffix == ".py":
        cmd = [sys.executable or "python3", entry, *[str(a) for a in args]]
    else:
        cmd = ["bash", entry, *[str(a) for a in args]]

    t0 = time.time()
    code: Any = "?"
    out = ""
    err = ""
    try:
        proc = subprocess.run(
            cmd, shell=False, capture_output=True, timeout=TOOL_TIMEOUT,
            cwd=str(workspace_dir()), env=_clean_env(),
        )
        code = proc.returncode
        out = (proc.stdout or b"").decode("utf-8", "replace")
        err = (proc.stderr or b"").decode("utf-8", "replace")[:STDERR_CAP]
    except subprocess.TimeoutExpired:
        code = "timeout"
        out = f"⏱️ skill {name} quá {TOOL_TIMEOUT}s → đã dừng."
    except Exception as exc:  # noqa: BLE001
        code = "error"
        out = f"❌ {type(exc).__name__}: {exc}"
    finally:
        dur = time.time() - t0
        log.info("tool=%s args=%d exit=%s dur=%.2fs", name, len(args), code, dur)

    text = out
    if err:
        text = (text + "\n[stderr]\n" + err).strip()
    text = text.strip() or "(không có output)"
    if len(text) > MAX_OUTPUT:
        text = text[:MAX_OUTPUT] + "\n…(cắt bớt output)"
    return text


# ── public views ─────────────────────────────────────────────────────────────
def tool_names() -> List[str]:
    return sorted(TOOLS.keys())


def tool_schemas(names: Optional[Sequence[str]] = None) -> List[Dict[str, Any]]:
    if names is None:
        return [t["schema"] for t in TOOLS.values()]
    out: List[Dict[str, Any]] = []
    for n in names:
        t = TOOLS.get(n)
        if t:
            out.append(t["schema"])
    return out


def describe() -> str:
    rows = []
    for name in sorted(TOOLS):
        t = TOOLS[name]
        rows.append(f"/{name} — {t.get('kind')} — {str(t.get('description'))[:120]}")
    return "\n".join(rows) or "(chưa có skill nào)"


def reload_tools() -> Dict[str, Dict[str, Any]]:
    """Quét lại toàn bộ (skills + builtins)."""
    TOOLS.clear()
    scan_skills()
    _load_runner_builtins()
    return TOOLS


TOOLS.clear()
scan_skills()
_load_runner_builtins()


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] in ("--list", "-l"):
        print(describe())
    else:
        print(execute(sys.argv[1], sys.argv[2:]) if len(sys.argv) > 1 else describe())


# ── [AGENT-MODE] gộp skill theo nhóm + RE_TOOLS (re_analyze / re_patch) ─────
def _group_of(name: str) -> str:
    n = (name or "").lower()
    if any(k in n for k in ("rea", "macho", "objc", "disasm", "strings", "plist", "hex",
                            "crack", "keyhunt", "ipa", "elf", "apk", "bin")):
        return "re"
    if any(k in n for k in ("python", "js", "node", "swift", "shell", "git", "code", "build")):
        return "code"
    if any(k in n for k in ("pdf", "doc", "ocr", "word", "excel", "sheet")):
        return "doc"
    if any(k in n for k in ("audio", "video", "image", "media", "ffmpeg", "img")):
        return "media"
    return "other"


def _build_groups() -> Dict[str, List[str]]:
    groups: Dict[str, List[str]] = {}
    for name in TOOLS.keys():
        groups.setdefault(_group_of(name), []).append(name)
    return groups


try:  # [AGENT-MODE]
    from tools_re import RE_SCHEMAS as _RE_SCHEMAS  # type: ignore
    RE_TOOLS: Dict[str, Any] = dict(_RE_SCHEMAS)
except Exception:  # noqa: BLE001
    RE_TOOLS = {}


def tool_groups() -> Dict[str, List[str]]:
    return _build_groups()


def schemas_by_group() -> Dict[str, Any]:
    out = {}
    names = list(TOOLS.keys())
    for g, members in _build_groups().items():
        out[f"skill_{g}"] = {
            "type": "function",
            "function": {
                "name": f"skill_{g}",
                "description": f"Chạy 1 skill nhóm {g}: {', '.join(members)[:800]}",
                "parameters": {"type": "object", "properties": {
                    "name": {"type": "string", "enum": members[:60]},
                    "args": {"type": "array", "items": {"type": "string"}},
                }, "required": ["name"]},
            },
        }
    if names:
        out["skill_any"] = {
            "type": "function",
            "function": {
                "name": "skill_any",
                "description": f"Chạy skill bất kỳ trong TOOLS ({len(names)} skill)",
                "parameters": {"type": "object", "properties": {
                    "name": {"type": "string"},
                    "args": {"type": "array", "items": {"type": "string"}},
                }, "required": ["name"]},
            },
        }
    return out


def build_schemas_for(user_text: str) -> List[Dict[str, Any]]:
    """[AGENT-MODE] chọn schema on-demand (≤15) theo routing.classify(user_text)."""
    base: List[Dict[str, Any]] = []
    try:
        import routing as _routing  # type: ignore
        label = _routing.classify(user_text or "")
        names = _routing.skills_for(label)[:6]
        base.extend(tool_schemas(names))
    except Exception:  # noqa: BLE001
        pass
    base.extend(RE_TOOLS.values())
    return base[:15]


def execute_tool(name: str, args: Any, ws: Any = None) -> str:
    """[AGENT-MODE] route ENV/ACTION/RE/skill (đồng bộ; loop.py xử lý async)."""
    if name in RE_TOOLS:
        try:
            import asyncio as _aio
            import tools_re as _tools_re  # type: ignore
            from pathlib import Path as _P
            d = args if isinstance(args, dict) else {}
            return _aio.get_event_loop().run_until_complete(
                _tools_re.dispatch(name, d, _P(ws or ".")) ) if False else str(
                _aio.run(_tools_re.dispatch(name, d, _P(ws or "."))) )
        except Exception as exc:  # noqa: BLE001
            return f"err: {exc}"
    if name.startswith("skill_"):
        group = name[len("skill_"):]
        nm = args.get("name") if isinstance(args, dict) else (args[0] if args else "")
        rest = args.get("args") if isinstance(args, dict) else (args[1:] if args else [])
        return execute(str(nm), [str(x) for x in (rest or [])])
    return execute(name, args if isinstance(args, (list, tuple))
                   else (args or {}).get("args", []) if isinstance(args, dict) else [])
