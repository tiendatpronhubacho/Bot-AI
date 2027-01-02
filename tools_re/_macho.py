# -*- coding: utf-8 -*-
"""[AGENT-MODE] tools_re/_macho.py — đọc Mach-O (kể cả chained fixups) cho ObjC metadata."""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    import lief  # type: ignore
except Exception:  # pragma: no cover
    lief = None  # type: ignore


class MachOImage:
    """Bọc 1 slice Mach-O: map vm→file offset + ObjC class/method parse."""

    def __init__(self, path: str, slice_index: int = 0) -> None:
        self.path = str(path)
        self.raw = Path(path).read_bytes()
        if lief is None:
            raise RuntimeError("thiếu lief")
        self.fat = lief.MachO.parse(self.path)
        self.bin = self.fat[slice_index] if slice_index < len(self.fat) else self.fat[0]
        self.slice_off = self._detect_slice_offset(slice_index)
        self.segs = [(s.virtual_address, s.virtual_size, s.file_offset, s.file_size, s.name)
                     for s in self.bin.segments]
        # __PAGEZERO đứng đầu (vmaddr 0) → base thật là __TEXT
        self.base = next((s[0] for s in self.segs if s[4] == '__TEXT'),
                         self.segs[0][0] if self.segs else 0)
        self._fix: Optional[Dict[int, Any]] = None

    # ── file/slice helpers ───────────────────────────────────────────────────
    def _detect_slice_offset(self, index: int) -> int:
        raw = self.raw
        if raw[:4] != b"\xca\xfe\xba\xbe":
            return 0
        try:
            n = struct.unpack_from(">I", raw, 4)[0]
            if n == 0 or n > 16:
                return 0
            archs = []
            for i in range(n):
                _cpu, _sub, off, _size, _al = struct.unpack_from(">iiIII", raw, 8 + 20 * i)
                archs.append(off)
            return archs[index] if index < len(archs) else 0
        except Exception:  # noqa: BLE001
            return 0

    def vm2off(self, addr: int) -> Optional[int]:
        for va, vs, fo, fs, _n in self.segs:
            if va <= addr < va + vs:
                o = self.slice_off + fo + (addr - va)
                if 0 <= o < len(self.raw):
                    return o
        return None

    def cstr(self, addr: int) -> str:
        off = self.vm2off(addr) if isinstance(addr, int) else None
        if off is None:
            return ""
        end = self.raw.find(b"\0", off)
        if end < 0:
            end = off + 200
        return self.raw[off:end].decode("utf-8", "replace")

    # ── chained fixups → pointer map ─────────────────────────────────────────
    def fixups(self) -> Dict[int, Any]:
        if self._fix is not None:
            return self._fix
        cur: Dict[int, Any] = {}
        try:
            self._fix = self._parse_fixups(cur)
        except Exception:  # noqa: BLE001
            self._fix = cur
        return self._fix

    def _parse_fixups(self, cur: Dict[int, Any]) -> Dict[int, Any]:
        raw = self.raw
        hdr = self.slice_off
        m, cpu, sub, ft, ncmds, szcmds, fl, res = struct.unpack_from("<IiiIIIII", raw, hdr)
        p = hdr + 32
        dataoff = 0
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from("<II", raw, p)
            if cmd == 0x80000034:
                dataoff, _datasize = struct.unpack_from("<II", raw, p + 8)
                break
            p += cmdsize
        if not dataoff:
            return cur
        base = self.slice_off + dataoff
        _fv, starts_off, imports_off, symbols_off, imports_count, imports_fmt, _sf = \
            struct.unpack_from("<IIIIIII", raw, base)
        imports: List[str] = []
        for i in range(imports_count):
            if imports_fmt == 1:
                v = struct.unpack_from("<I", raw, base + imports_off + 4 * i)[0]
            else:
                v = struct.unpack_from("<I", raw, base + imports_off + 8 * i)[0]
            imports.append(self._cstr_abs(base + symbols_off + (v >> 9)))
        starts = base + starts_off
        seg_count = struct.unpack_from("<I", raw, starts)[0]
        seg_infos = struct.unpack_from("<%dI" % seg_count, raw, starts + 4)
        for soff in seg_infos:
            if not soff:
                continue
            sb = starts + soff
            _size, page_size, ptrfmt, seg_off, _mv, page_count = \
                struct.unpack_from("<IHHQIH", raw, sb)
            page_starts = struct.unpack_from("<%dH" % page_count, raw, sb + 22)
            for pi, ps in enumerate(page_starts):
                if ps == 0xFFFF:
                    continue
                loc = self.base + seg_off + pi * page_size + ps * 4
                guard = 0
                while guard < 4096:
                    guard += 1
                    off = self.vm2off(loc)
                    if off is None:
                        break
                    v = struct.unpack_from("<Q", raw, off)[0]
                    if ptrfmt in (2, 6):
                        target = v & 0xFFFFFFFFF
                        nxt = (v >> 51) & 0xFFF
                        isbind = (v >> 63) & 1
                        if isbind:
                            ordinal = v & 0xFFFFFF
                            cur[loc] = ("bind", imports[ordinal] if ordinal < len(imports)
                                        else f"bind#{ordinal}", (v >> 24) & 0xFF)
                        else:
                            cur[loc] = self.base + target if ptrfmt == 6 else target
                    elif ptrfmt in (1, 7, 9, 10, 11, 12):
                        target = v & 0xFFFFFFFF
                        nxt = (v >> 51) & 0x7FF
                        isbind = (v >> 62) & 1
                        if isbind:
                            ordinal = v & 0xFFFFFF
                            cur[loc] = ("bind", imports[ordinal] if ordinal < len(imports)
                                        else f"bind#{ordinal}", 0)
                        else:
                            cur[loc] = target
                    else:
                        break
                    if nxt == 0:
                        break
                    loc += nxt * 4
        return cur

    def _cstr_abs(self, off: int) -> str:
        try:
            end = self.raw.find(b"\0", off)
            return self.raw[off:end].decode("utf-8", "replace")
        except Exception:  # noqa: BLE001
            return ""

    def ptr(self, addr: int) -> Any:
        fx = self.fixups()
        if addr in fx:
            return fx[addr]
        off = self.vm2off(addr)
        if off is None:
            return None
        return struct.unpack_from("<Q", self.raw, off)[0]

    def u32(self, addr: int) -> int:
        off = self.vm2off(addr)
        if off is None:
            return 0
        return struct.unpack_from("<I", self.raw, off)[0]

    # ── ObjC metadata ────────────────────────────────────────────────────────
    def classes(self) -> List[Dict[str, Any]]:
        sec = self.bin.get_section("__objc_classlist") if self.bin else None
        if sec is None:
            return []
        out = []
        for i in range(sec.size // 8):
            a = sec.virtual_address + i * 8
            cp = self.ptr(a)
            if not isinstance(cp, int):
                continue
            cls = self._parse_class(cp)
            if cls:
                out.append(cls)
        return out

    def _parse_class(self, cp: int) -> Optional[Dict[str, Any]]:
        co = self.vm2off(cp)
        if co is None:
            return None
        bits = self.ptr(cp + 32)
        if not isinstance(bits, int):
            return None
        ro_p = bits & 0x00007FFFFFFFFFF8
        if self.vm2off(ro_p) is None:
            return None
        namep = self.ptr(ro_p + 24)
        mp = self.ptr(ro_p + 32)
        cname = self.cstr(namep) if isinstance(namep, int) else ""
        methods = []
        if isinstance(mp, int) and self.vm2off(mp):
            mo = self.vm2off(mp)
            ef = self.u32(mp)
            cnt = self.u32(mp + 4)
            entsize = ef & 0xFFFF or 24
            rel = bool(ef & 0x80000000)
            for j in range(min(cnt, 4000)):
                if rel:
                    evm = mp + 8 + j * entsize
                    e = mo + 8 + j * entsize
                    try:
                        nrel, trel, prel = struct.unpack_from("<iii", self.raw, e)
                    except Exception:  # noqa: BLE001
                        break
                    selp = self.ptr(evm + nrel)
                    sname = self.cstr(selp) if isinstance(selp, int) else "?"
                    stype = self.cstr(evm + 4 + trel)
                    imp = (evm + 8 + prel) & 0xFFFFFFFFFFFFFFFF
                else:
                    evm = mp + 8 + j * entsize
                    e = mo + 8 + j * entsize
                    try:
                        sn, st, imp = struct.unpack_from("<QQQ", self.raw, e)
                    except Exception:  # noqa: BLE001
                        break
                    selp = self.ptr(evm) if isinstance(self.ptr(evm), int) else sn
                    sname = self.cstr(selp) if isinstance(selp, int) else "?"
                    stype = self.cstr(st) if st else ""
                methods.append({"name": sname, "types": stype, "imp": imp})
        return {"name": cname, "addr": cp, "methods": methods}

    def ivars(self, cp: int) -> List[Dict[str, Any]]:
        bits = self.ptr(cp + 32)
        if not isinstance(bits, int):
            return []
        ro = bits & 0x00007FFFFFFFFFF8
        ivp = self.ptr(ro + 48)
        if not isinstance(ivp, int):
            return []
        io = self.vm2off(ivp)
        if io is None:
            return []
        ef = self.u32(ivp)
        cnt = self.u32(ivp + 4)
        entsize = ef & 0xFFFF or 32
        out = []
        for i in range(min(cnt, 200)):
            evm = ivp + 8 + i * entsize
            np = self.ptr(evm + 8)
            tp = self.ptr(evm + 16)
            offp = self.ptr(evm)
            out.append({
                "name": self.cstr(np) if isinstance(np, int) else "",
                "type": self.cstr(tp) if isinstance(tp, int) else "",
                "offset_ptr": offp if isinstance(offp, int) else 0,
            })
        return out

    def sections(self) -> List[Dict[str, Any]]:
        try:
            return [{"name": s.name, "segment": s.segment_name, "addr": s.virtual_address,
                     "size": s.size} for s in self.bin.sections]
        except Exception:  # noqa: BLE001
            return []
