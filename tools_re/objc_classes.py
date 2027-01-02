# -*- coding: utf-8 -*-
"""[AGENT-MODE] tools_re/objc_classes.py — class + selector ObjC từ Mach-O/IPA."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from ._macho import MachOImage


def find_app_binary(path: Path, work_dir: Optional[Path] = None) -> Optional[Path]:
    """Trả đường dẫn binary chính: nhận .ipa (tự giải nén tạm) hoặc binary trực tiếp."""
    p = Path(path)
    if p.suffix.lower() == ".ipa":
        out = Path(work_dir or p.parent) / "_extracted_ipa"
        app = out / "Payload"
        if not app.exists():
            app.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(p) as z:
                for name in z.namelist():
                    if name.startswith("Payload/") or name == "Payload":
                        z.extract(name, out)
        apps = sorted(app.glob("*.app"))
        if not apps:
            return None
        info_app = apps[0]
        exe = None
        try:
            import plistlib
            pl = plistlib.loads((info_app / "Info.plist").read_bytes())
            exe = pl.get("CFBundleExecutable")
        except Exception:  # noqa: BLE001
            exe = None
        cand = info_app / (exe or info_app.name)
        return cand if cand.exists() else None
    return p if p.exists() else None


def classes_of(path: str, work_dir: Optional[str] = None) -> List[Dict[str, Any]]:
    binp = find_app_binary(Path(path), Path(work_dir) if work_dir else None)
    if binp is None:
        return []
    try:
        img = MachOImage(str(binp))
        return img.classes()
    except Exception:  # noqa: BLE001
        return []


def main(args: Any) -> str:
    if isinstance(args, dict):
        path = str(args.get("path") or "")
        wd = args.get("work_dir")
    else:
        path = str(args[0]) if args else ""
        wd = args[1] if len(args) > 1 else None
    cs = classes_of(path, wd)
    slim = [{"class": c.get("name"), "addr": hex(c.get("addr") or 0),
             "methods": [m.get("name") for m in c.get("methods") or []]} for c in cs]
    return json.dumps(slim, ensure_ascii=False)[:8000]
