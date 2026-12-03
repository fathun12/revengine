"""Scan a firmware image for known signatures and map entropy per block. Pure Python, read-only."""

from __future__ import annotations

import math
from collections import Counter
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "firmware"

MAX_BYTES = 128 * 1024 * 1024
BLOCK = 64 * 1024
MAX_BLOCKS = 2048
HIGH, LOW = 7.5, 0.5
MAX_HITS = 20
SIGNATURES = [
    ("U-Boot uImage", b"\x27\x05\x19\x56"),
    ("SquashFS (little-endian)", b"hsqs"),
    ("SquashFS (big-endian)", b"sqsh"),
    ("UBI", b"UBI#"),
    ("Android boot image", b"ANDROID!"),
    ("CramFS", b"\x45\x3d\xcd\x28"),
    ("Device tree (FDT)", b"\xd0\x0d\xfe\xed"),
    ("XZ", b"\xfd7zXZ\x00"),
    ("LZMA (header umum)", b"\x5d\x00\x00\x80\x00"),
    ("gzip", b"\x1f\x8b\x08"),
    ("ELF", b"\x7fELF"),
    ("ZIP", b"PK\x03\x04"),
]


def available() -> bool:
    return True


def _entropy(block: bytes) -> float:
    total = len(block)
    return -sum(c / total * math.log2(c / total) for c in Counter(block).values()) if total else 0.0


def run(path: Path, report: Report) -> None:
    size = path.stat().st_size
    with path.open("rb") as f:
        data = f.read(MAX_BYTES)
    note = [f"Catatan: hanya {len(data) / 1024 / 1024:.0f} MB pertama dipindai (total {size / 1024 / 1024:.0f} MB)"] if size > len(data) else []

    hits: dict[str, list[int]] = {}
    for name, sig in SIGNATURES:
        at = data.find(sig)
        while at >= 0 and len(hits.setdefault(name, [])) < MAX_HITS:
            hits[name].append(at)
            at = data.find(sig, at + 1)
        if not hits.get(name):
            hits.pop(name, None)
    lines = [f"{name}: 0x{o:X}" for name, offsets in hits.items() for o in offsets]
    summary = [f"{name}: {len(o)} lokasi, pertama di 0x{o[0]:X}" + (" (dibatasi 20)" if len(o) >= MAX_HITS else "") for name, o in hits.items()]
    report.sections.append(
        Section(
            "Tanda tangan firmware",
            headline=f"{len(hits)} jenis tanda tangan ditemukan" if hits else "Tidak ada tanda tangan dikenal",
            summary=(summary or ["Tidak ada tanda tangan dikenal"]) + note,
            detail=lines,
            source="pencarian byte magic di seluruh isi file",
            limit="kecocokan 3-8 byte bisa positif palsu, terutama di data acak; struktur belum divalidasi dan tidak diekstrak",
            finding="pengamatan",
        )
    )

    block = max(BLOCK, -(-len(data) // MAX_BLOCKS))
    runs: list[list] = []  # start, end, label, entropy sum, blocks
    for start in range(0, len(data), block):
        chunk = data[start : start + block]
        e = _entropy(chunk)
        label = "kosong/padding" if e < LOW else "acak (terkompres/terenkripsi)" if e >= HIGH else "data atau kode"
        if runs and runs[-1][2] == label:
            runs[-1][1] = start + len(chunk)
            runs[-1][3] += e
            runs[-1][4] += 1
        else:
            runs.append([start, start + len(chunk), label, e, 1])
    rows = [f"0x{s:08X}-0x{e:08X} {label}, entropi rata-rata {tot / n:.2f}" for s, e, label, tot, n in runs]
    shown = rows[:15] + ([f"... (+{len(rows) - 15} wilayah lagi, lihat detail)"] if len(rows) > 15 else [])
    packed = sum(e - s for s, e, label, _t, _n in runs if label.startswith("acak"))
    report.sections.append(
        Section(
            "Peta entropi",
            headline=f"{packed * 100 // max(len(data), 1)}% isi berentropi tinggi" if packed else "",
            summary=[f"Ukuran blok {block // 1024} KB"] + shown,
            detail=rows,
            source="entropi Shannon per blok, wilayah berurutan digabung",
            limit="entropi tinggi hanya petunjuk (terkompres atau terenkripsi), bukan bukti; batas blok kasar",
            finding="turunan",
        )
    )