"""Describe a WebAssembly module: sections, imports, exports, custom sections. Pure Python, read-only."""

from __future__ import annotations

import mmap
import struct
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "wasm"

SECTIONS = {0: "custom", 1: "type", 2: "import", 3: "function", 4: "table", 5: "memory", 6: "global", 7: "export", 8: "start", 9: "element", 10: "code", 11: "data", 12: "datacount", 13: "tag"}
KINDS = {0: "func", 1: "table", 2: "memory", 3: "global", 4: "tag"}
LIMIT = "hanya struktur modul; isi fungsi tidak didekompilasi"


def available() -> bool:
    return True


def _leb(d, p: int) -> tuple[int, int]:
    result = shift = 0
    while True:
        b = d[p]
        p += 1
        result |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            return result, p


def _name(d, p: int) -> tuple[str, int]:
    n, p = _leb(d, p)
    return bytes(d[p : p + n]).decode("utf-8", "replace"), p + n


def _limits(d, p: int) -> int:
    flag = d[p]
    _, p = _leb(d, p + 1)
    if flag & 1:
        _, p = _leb(d, p)
    return p


def _imports(d, p: int) -> list[str]:
    n, p = _leb(d, p)
    out = []
    for _ in range(n):
        mod, p = _name(d, p)
        name, p = _name(d, p)
        kind = d[p]
        p += 1
        if kind == 0:
            _, p = _leb(d, p)
        elif kind == 1:
            p = _limits(d, p + 1)
        elif kind == 2:
            p = _limits(d, p)
        elif kind == 3:
            p += 2
        elif kind == 4:
            _, p = _leb(d, p + 1)
        else:
            break
        out.append(f"{mod}.{name} ({KINDS.get(kind, kind)})")
    return out


def _exports(d, p: int) -> list[str]:
    n, p = _leb(d, p)
    out = []
    for _ in range(n):
        name, p = _name(d, p)
        kind = d[p]
        _, p = _leb(d, p + 1)
        out.append(f"{name} ({KINDS.get(kind, kind)})")
    return out


def run(path: Path, report: Report) -> None:
    imports: list[str] = []
    exports: list[str] = []
    customs: list[str] = []
    secs: list[str] = []
    funcs = 0
    try:
        with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as d:
            if len(d) < 8 or d[:4] != b"\0asm":
                return
            version = struct.unpack_from("<I", d, 4)[0]
            p = 8
            while p < len(d):
                sid = d[p]
                size, q = _leb(d, p + 1)
                if q + size > len(d):
                    break
                secs.append(f"{SECTIONS.get(sid, sid)} {size:,} byte")
                if sid == 0:
                    customs.append(_name(d, q)[0])
                elif sid == 2:
                    imports = _imports(d, q)
                elif sid == 3:
                    funcs = _leb(d, q)[0]
                elif sid == 7:
                    exports = _exports(d, q)
                p = q + size
    except (OSError, ValueError, IndexError, struct.error) as exc:
        report.sections.append(Section("WebAssembly", summary=[f"Gagal membaca: {exc}"], source="struktur modul wasm", limit=LIMIT, finding="tidak diketahui"))
        return
    summary = [
        f"Versi {version}, {len(secs)} bagian, {funcs} fungsi didefinisikan",
        f"{len(imports)} import: " + (", ".join(imports[:15]) + (" ..." if len(imports) > 15 else "") if imports else "tidak ada"),
        f"{len(exports)} export: " + (", ".join(exports[:15]) + (" ..." if len(exports) > 15 else "") if exports else "tidak ada"),
    ]
    if customs:
        summary.append("Bagian custom: " + ", ".join(customs[:10]) + (" (ada \"name\": nama fungsi asli masih tersimpan)" if "name" in customs else ""))
    report.sections.append(
        Section(
            "WebAssembly", headline=f"WebAssembly: {len(imports)} import, {len(exports)} export, {funcs} fungsi", summary=summary,
            detail=[f"import {i}" for i in imports] + [f"export {e}" for e in exports] + [f"bagian {s}" for s in secs],
            source="bagian-bagian modul WebAssembly (import, function, export, custom)", limit=LIMIT, finding="pengamatan",
        )
    )