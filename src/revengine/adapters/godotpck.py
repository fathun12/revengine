"""Read the directory of a Godot .pck game package (v1-v3), also when appended to an .exe or ELF. Pure Python, read-only."""

from __future__ import annotations

import mmap
import struct
from collections import Counter
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "godotpck"

MAGIC = b"GDPC"
MAX_FILES = 100000
LIMIT = "hanya direktori; isi berkas tidak diekstrak; format v3 (Godot 4.4 ke atas) baru teruji data tiruan; PCK tertanam hanya dicari di akhir berkas (bukan sebagai section PE)"


def available() -> bool:
    return True


def _locate(d) -> tuple[int, bool]:
    """Return (start of the PCK, embedded) or (-1, False)."""
    if d[:4] == MAGIC:
        return 0, False
    n = len(d)
    if n >= 32 and d[n - 4 : n] == MAGIC:
        size = struct.unpack_from("<Q", d, n - 12)[0]
        start = n - 12 - size
        if 0 <= start <= n - 32 and d[start : start + 4] == MAGIC:
            return start, True
    return -1, False


def run(path: Path, report: Report) -> None:
    names: list[str] = []
    note = ""
    located = False
    try:
        if path.stat().st_size < 32:
            return
        with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as d:
            base, embedded = _locate(d)
            if base < 0:
                return
            located = True
            fmt, major, minor, patch = struct.unpack_from("<4I", d, base + 4)
            engine = f"Godot {major}.{minor}.{patch} (pck v{fmt})"
            p, flags = base + 20, 0
            if fmt >= 2:
                flags = struct.unpack_from("<I", d, p)[0]
                p += 12
            p = base + struct.unpack_from("<Q", d, base + 32)[0] if fmt >= 3 else p + 64
            if flags & 1:
                note = "Direktori terenkripsi: daftar berkas tidak bisa dibaca tanpa kunci"
            elif p + 4 > len(d):
                note = "Direktori berada di luar berkas: header rusak"
            else:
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
        if located:
            report.sections.append(Section("Paket Godot", summary=[f"Gagal membaca: {exc}"], source="header dan direktori PCK", limit=LIMIT, finding="tidak diketahui"))
        return
    exts = Counter(Path(n).suffix.lower() or "(tanpa ekstensi)" for n in names)
    text = [n for n in names if n.lower().endswith(".gd")]
    compiled = [n for n in names if n.lower().endswith((".gdc", ".gde"))]
    summary = [engine, f"{len(names):,} berkas di direktori"]
    if embedded:
        summary.append(f"PCK tertanam di akhir program, mulai di byte {base:,}")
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