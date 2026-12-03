"""Read Go build info (toolchain version, module path, dependencies, build flags) embedded in a binary. Pure Python, read-only."""

from __future__ import annotations

import mmap
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "go"

MAGIC = b"\xff Go buildinf:"
MAX_INFO = 1024 * 1024
LIMIT = "hanya info build yang tertanam; binary yang di-strip atau diubah bisa tanpa info ini; format sebelum Go 1.18 tidak dibaca"


def available() -> bool:
    return True


def _uvarint(d, p: int) -> tuple[int, int]:
    result = shift = 0
    while True:
        b = d[p]
        p += 1
        result |= (b & 0x7F) << shift
        shift += 7
        if not b & 0x80:
            return result, p


def run(path: Path, report: Report) -> None:
    try:
        with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as d:
            pos = d.find(MAGIC)
            if pos < 0:
                return
            if not d[pos + 15] & 2:
                report.sections.append(Section("Go build info", summary=["Program Go terdeteksi, tapi format info build lama (sebelum Go 1.18) tidak dibaca"], source="penanda buildinf", limit=LIMIT, finding="tidak diketahui"))
                return
            n, p = _uvarint(d, pos + 32)
            version = bytes(d[p : p + n]).decode("utf-8", "replace")
            m, p = _uvarint(d, p + n)
            if m > MAX_INFO:
                return
            info = bytes(d[p : p + m]).decode("utf-8", "replace")
    except (OSError, ValueError, IndexError) as exc:
        report.sections.append(Section("Go build info", summary=[f"Gagal membaca: {exc}"], source="penanda buildinf", limit=LIMIT, finding="tidak diketahui"))
        return
    lines = info[16:-16].splitlines() if len(info) > 32 else []
    main = next((ln.split("\t")[1] for ln in lines if ln.startswith("path\t") and "\t" in ln), "")
    deps = [" ".join(ln.split("\t")[1:3]) for ln in lines if ln.startswith("dep\t")]
    builds = [ln.split("\t", 1)[1] for ln in lines if ln.startswith("build\t")]
    summary = [f"Versi Go: {version}", f"Paket utama: {main or 'tidak tercatat'}", f"{len(deps)} dependensi: " + (", ".join(deps[:15]) + (" ..." if len(deps) > 15 else "") if deps else "tidak ada")]
    if builds:
        summary.append("Pengaturan build: " + "; ".join(builds[:12]))
    report.sections.append(
        Section(
            "Go build info", headline=f"Program Go {version}, {len(deps)} dependensi", summary=summary, detail=deps + builds,
            source="blok \\xff Go buildinf: (bagian .go.buildinfo)", limit=LIMIT, finding="pengamatan",
        )
    )