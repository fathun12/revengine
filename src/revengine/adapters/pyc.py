"""Read a compiled Python file (.pyc): version, header, imports and function names."""

from __future__ import annotations

import dis
import importlib.util
import marshal
import sys
import types
from datetime import datetime, timezone
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "pyc"
HEADER_SIZE = 16
MAX_DETAIL = 20000
VERSIONS = {3394: "3.7", 3413: "3.8", 3425: "3.9", 3439: "3.10", 3495: "3.11", 3531: "3.12", 3571: "3.13"}


def available() -> bool:
    return True


def _version(magic: bytes) -> tuple[str, bool]:
    """Return (version text, True if this project's Python can read the code inside)."""
    if magic == importlib.util.MAGIC_NUMBER:
        return f"{sys.version_info.major}.{sys.version_info.minor}", True
    number = int.from_bytes(magic[:2], "little")
    return VERSIONS.get(number, f"tidak dikenal (magic {number})"), False


def _preview(items: list[str], limit: int = 15) -> str:
    more = f" (+{len(items) - limit} lagi)" if len(items) > limit else ""
    return ", ".join(items[:limit]) + more


def _walk(code: types.CodeType, imports: dict, functions: dict, strings: dict) -> None:
    if not code.co_name.startswith("<"):
        functions[code.co_name] = None
    for ins in dis.get_instructions(code):
        if ins.opname == "IMPORT_NAME":
            imports[str(ins.argval)] = None
    for const in code.co_consts:
        if isinstance(const, str) and len(const) >= 4:
            strings[const] = None
        elif isinstance(const, types.CodeType):
            _walk(const, imports, functions, strings)


def _content(body: bytes) -> Section:
    try:
        code = marshal.loads(body)
    except (ValueError, EOFError, TypeError) as exc:
        code, note = None, f"Isi kode gagal dibaca: {exc}"
    else:
        note = "Isi file bukan objek kode Python"
    if not isinstance(code, types.CodeType):
        return Section("Isi kode", headline=note, summary=[note], finding="pengamatan")

    imports: dict[str, None] = {}
    functions: dict[str, None] = {}
    strings: dict[str, None] = {}
    _walk(code, imports, functions, strings)
    summary = []
    if imports:
        summary.append(f"Import ({len(imports)}): {_preview(list(imports))}")
    if functions:
        summary.append(f"Fungsi/class ({len(functions)}): {_preview(list(functions))}")
    summary.append(f"{len(strings)} string konstanta (lihat detail)")
    detail = ["== IMPORT ==", *imports, "", "== FUNGSI/CLASS ==", *functions, "", "== STRING =="]
    detail += list(strings)[:MAX_DETAIL]
    return Section(
        "Isi kode",
        headline=f"{len(functions)} fungsi, {len(imports)} import terbaca",
        source="objek kode hasil marshal; instruksi IMPORT_NAME dan konstanta string",
        limit="import dinamis (importlib, __import__) tidak terlihat; ini bukan dekompilasi ke kode sumber",
        finding="turunan",
        summary=summary,
        detail=detail,
    )


def run(path: Path, report: Report) -> None:
    data = path.read_bytes()
    version, readable = _version(data[:4])
    flags = int.from_bytes(data[4:8], "little")
    if flags & 1:
        origin = "Validasi berbasis hash (tanpa waktu sumber)"
    else:
        stamp = datetime.fromtimestamp(int.from_bytes(data[8:12], "little"), tz=timezone.utc)
        origin = f"Waktu sumber: {stamp:%Y-%m-%d}, ukuran sumber {int.from_bytes(data[12:16], 'little'):,} byte"
    summary = [f"Versi Python: {version}", origin]
    if not readable:
        summary.append(
            "Isi kode tidak dibaca karena versinya beda dari Python proyek ini. "
            "Untuk dekompilasi, pakai alat seperti pycdc yang sesuai versi"
        )
    report.sections.append(
        Section(
            "Header",
            headline=f"Python {version}",
            summary=summary,
            source="16 byte pertama file .pyc (magic number dan penanda)",
            limit="versi ditebak dari tabel magic number kami; waktu sumber bisa dipalsukan",
            finding="turunan",
        )
    )
    if readable:
        report.sections.append(_content(data[HEADER_SIZE:]))