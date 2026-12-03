"""Detect a `deno compile` executable by its trailer marker and list the module specifiers embedded near the end. Pure Python, read-only."""

from __future__ import annotations

import mmap
import re
import struct
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "deno"

MAGIC = b"d3n0l4nd"
TAIL = 128
FALLBACK = 4 * 1024 * 1024
REGION_MAX = 16 * 1024 * 1024
SPEC = re.compile(rb"(?:file:///|https?://|npm:|jsr:|node:)[^\x00-\x20\"'<>\\`]{2,200}")
LIMIT1 = "hanya penanda dan angka mentah di trailer; tata letak trailer berbeda antar versi Deno; exe yang ditandatangani (tanda tangan di akhir berkas) tidak terdeteksi"
LIMIT2 = "wilayah dipilih dari tebakan angka trailer atau 4 MB terakhir; hanya teks yang terbaca langsung; isi kode tidak diekstrak"


def available() -> bool:
    return True


def _u64s(b: bytes) -> list[int]:
    n = len(b) // 8
    return list(struct.unpack(f"<{n}Q", b[: n * 8]))


def run(path: Path, report: Report) -> None:
    try:
        size = path.stat().st_size
        if size < 64:
            return
        with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as d:
            tail = bytes(d[max(0, size - TAIL) :])
            at = tail.rfind(MAGIC)
            if at < 0:
                return
            pos = size - len(tail) + at
            before = _u64s(bytes(d[max(0, pos - 40) : pos]))
            after = _u64s(bytes(d[pos + 8 : pos + 48]))
            cands = [v for v in before + after if 1_000_000 <= v < size]
            start = min(cands) if cands else max(0, size - FALLBACK)
            start = max(start, size - REGION_MAX, 0)
            specs = [m.group().decode("utf-8", "replace") for m in SPEC.finditer(bytes(d[start:pos]))]
    except (OSError, ValueError, struct.error):
        return
    specs = list(dict.fromkeys(specs))
    report.sections.append(
        Section(
            "Program Deno", headline=f"Program Deno (deno compile): penanda d3n0l4nd di byte {pos:,} dari {size:,}",
            summary=[
                f"Penanda {MAGIC.decode()} ditemukan di {TAIL} byte terakhir; deno compile menaruh kode di akhir program",
                "Angka mentah sebelum penanda: " + ", ".join(str(v) for v in before),
                "Angka mentah sesudah penanda: " + ", ".join(str(v) for v in after),
                "Angka tidak ditafsirkan (tata letak berbeda antar versi Deno)",
            ],
            source=f"{TAIL} byte terakhir berkas", limit=LIMIT1, finding="pengamatan",
        )
    )
    if specs:
        report.sections.append(
            Section(
                "Modul tertanam Deno", headline=f"{len(specs)} penunjuk modul terbaca di wilayah kode tertanam",
                summary=[f"{len(specs)} penunjuk modul unik (file://, https://, npm:, jsr:, node:)"] + specs[:25], detail=specs[:2000],
                source=f"teks di byte {start:,} sampai {pos:,}", limit=LIMIT2, finding="dugaan",
            )
        )