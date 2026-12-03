"""Describe LabVIEW files (VI, control, library): header and block names, plus LabVIEW runtime use in Windows programs. Pure Python, read-only."""

from __future__ import annotations

import mmap
import struct
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "labview"

LIMIT = "format ditulis dari ingatan, belum diuji pada berkas LabVIEW asli; hanya header dan nama blok, diagram tidak dibaca"
TYPES = {"LVIN": "VI (.vi)", "LVCC": "kontrol kustom (.ctl)", "LVAR": "arsip LabVIEW (.llb)"}
BLOCKS = {
    "LVSR": "versi dan pengaturan VI",
    "BDHb": "diagram blok",
    "FPHb": "panel depan",
    "CONP": "connector pane",
    "ICON": "ikon",
    "VCTP": "deskripsi tipe data",
    "LIBN": "nama pustaka",
    "LIvi": "tautan ke VI lain",
    "BDPW": "hash password diagram",
}


def available() -> bool:
    return True


def _vi(d, report: Report) -> None:
    version = struct.unpack_from(">H", d, 6)[0]
    typ = bytes(d[8:12]).decode("latin-1")
    info_off, info_size, data_off, data_size = struct.unpack_from(">4I", d, 16)
    size = len(d)
    sane = info_off >= 32 and info_size <= 1 << 20 and info_off + info_size <= size
    fits = data_off + data_size <= size
    region = bytes(d[info_off : info_off + info_size]) if sane else b""
    found = [n for n in BLOCKS if n.encode() in region]
    label = TYPES.get(typ, typ)
    data_note = "sesuai" if fits else "MELEBIHI"
    summary = [
        f"Jenis {label}, versi header {version}",
        f"Info: offset {info_off}, ukuran {info_size}. Data: offset {data_off}, ukuran {data_size} ({data_note} ukuran berkas)",
    ]
    if sane:
        summary.append(f"{len(found)} blok dikenali: " + ", ".join(f"{n} ({BLOCKS[n]})" for n in found))
        if "BDHb" not in found:
            summary.append("Tidak ada blok BDHb: diagram mungkin sudah dibuang (dugaan)")
        if "BDPW" in found:
            summary.append("Ada blok BDPW (hash password diagram); keberadaannya saja tidak membuktikan password diset")
    else:
        summary.append("Daftar blok tidak terbaca: offset info tidak masuk akal")
    report.sections.append(
        Section(
            "LabVIEW", headline=f"LabVIEW: {label}, {len(found)} blok dikenali", summary=summary,
            detail=[f"blok {n}: {BLOCKS[n]}" for n in found],
            source="header RSRC (32 byte pertama) dan nama blok di daerah info", limit=LIMIT, finding="dugaan",
        )
    )


def run(path: Path, report: Report) -> None:
    try:
        with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as d:
            if len(d) >= 32 and d[:6] == b"RSRC\r\n":
                _vi(d, report)
            elif d[:2] == b"MZ" and d.find(b"lvrt.dll") != -1:
                report.sections.append(
                    Section(
                        "LabVIEW", headline="LabVIEW: program memakai runtime LabVIEW",
                        summary=["Menyebut lvrt.dll (LabVIEW Run-Time Engine): program ini diduga dibuat dengan LabVIEW", "Logikanya diduga ada di VI tertanam, bukan kode native biasa"],
                        source="teks lvrt.dll di dalam berkas", limit="hanya penanda teks; VI tertanam tidak diekstrak", finding="dugaan",
                    )
                )
    except (OSError, ValueError, struct.error) as exc:
        report.sections.append(Section("LabVIEW", summary=[f"Gagal membaca: {exc}"], source="header RSRC", limit=LIMIT, finding="tidak diketahui"))