"""Read the directory of a Godot .pck game package (format v1 and v2). Pure Python, read-only."""

from __future__ import annotations

import mmap
import struct
from collections import Counter
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "godotpck"

MAGIC = b"GDPC"
MAX_FILES = 100000
LIMIT = "hanya direktori; isi berkas tidak diekstrak; format v3 (Godot 4.4 ke atas) hanya header; PCK yang tertanam di .exe tidak dicari"


def available() -> bool:
    return True


def run(path: Path, report: Report) -> None:
    names: list[str] = []
    note = ""
    try:
        with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as d:
            if len(d) < 32 or d[:4] != MAGIC:
                return
            fmt, major, minor, patch = struct.unpack_from("<4I", d, 4)
            engine = f"Godot {major}.{minor}.{patch} (pck v{fmt})"
            p, flags = 20, 0
            if fmt >= 2:
                flags, _base = struct.unpack_from("<IQ", d, p)
                p += 12
            if fmt >= 3:
                note = "Format pck v3 (Godot 4.4 ke atas): daftar berkas belum dibaca"
            elif flags & 1:
                note = "Direktori terenkripsi: daftar berkas tidak bisa dibaca tanpa kunci"
            else:
                p += 64
                count = struct.unpack_from("<I", d, p)[0]
                p += 4
                for _ in range(min(count, MAX_FILES)):
                    n = struct.unpack_from("<I", d, p)[0]
                    if n > 4096 or p + 4 + n + 24 > len(d):
                        note = f"Direktori terpotong atau rusak setelah {len(names)} berkas"
                        break
                    names.append(bytes(d[p + 4 : p + 4 + n]).split(b"\0", 1)[0].decode("utf-8", "replace"))
                    p += 4 + n + 8 + 8 + 16 + (4 if fmt >= 2 else 0)
    except (OSError, ValueError, struct.error) as exc:
        report.sections.append(Section("Paket Godot", summary=[f"Gagal membaca: {exc}"], source="header dan direktori PCK", limit=LIMIT, finding="tidak diketahui"))
        return
    exts = Counter(Path(n).suffix.lower() or "(tanpa ekstensi)" for n in names)
    text = [n for n in names if n.lower().endswith(".gd")]
    compiled = [n for n in names if n.lower().endswith((".gdc", ".gde"))]
    summary = [engine, f"{len(names):,} berkas di direktori"]
    if exts:
        summary.append("Ekstensi terbanyak: " + ", ".join(f"{e} x{c}" for e, c in exts.most_common(8)))
    if text or compiled:
        summary.append(f"Skrip: {len(text)} .gd (teks, terbaca setelah diekstrak), {len(compiled)} .gdc/.gde (terkompilasi atau terenkripsi)")
        summary.append("Contoh skrip: " + ", ".join((text + compiled)[:12]))
    if note:
        summary.append(note)
    report.sections.append(
        Section(
            "Paket Godot", headline=f"{engine}: {len(names):,} berkas, {len(text)} skrip .gd", summary=summary, detail=names,
            source="header dan direktori berkas PCK", limit=LIMIT, finding="pengamatan",
        )
    )