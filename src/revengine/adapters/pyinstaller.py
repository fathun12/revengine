"""List the contents of a PyInstaller executable (CArchive table of contents) and optionally extract them. Pure Python, nothing is executed."""

from __future__ import annotations

import mmap
import re
import struct
import zlib
from collections import Counter
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "pyinstaller"

MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
COOKIE_FMT, COOKIE_SIZE = "!8sIIii64s", 88
SEARCH_TAIL = 8 * 1024 * 1024
MAX_ENTRIES = 20000
MAX_MEMBER = 200 * 1024 * 1024
TYPES = {
    "b": "binary", "x": "data", "z": "PYZ (modul Python terkompres)", "Z": "PYZ (modul Python terkompres)", "s": "skrip masuk",
    "m": "modul", "M": "paket", "d": "dependensi", "o": "opsi runtime", "l": "zipfile", "a": "arsip",
}
LIMIT = "hanya daftar isi dibaca; PyInstaller sebelum 2.1 tidak didukung; isi PYZ tidak dibongkar"


def available() -> bool:
    return True


def _version(code: int) -> str:
    return f"{code // 100}.{code % 100}" if code >= 100 else f"{code // 10}.{code % 10}"


def read_toc(data) -> tuple[int, str, list[tuple[str, str, int, int, int, int]], int] | None:
    """Return (python version code, library name, entries, package start) or None when this is not a PyInstaller file."""
    size = len(data)
    start = max(0, size - SEARCH_TAIL)
    pos = data.rfind(MAGIC, start, size)
    if pos < 0 or pos + COOKIE_SIZE > size:
        return None
    _m, pkg_len, toc_off, toc_len, pyver, pylib = struct.unpack_from(COOKIE_FMT, data, pos)
    if not (0 < pyver < 1000) or pkg_len > pos + COOKIE_SIZE or toc_len <= 0 or toc_len > 64 * 1024 * 1024:
        return None
    pkg_start = pos + COOKIE_SIZE - pkg_len
    entries = []
    at = pkg_start + toc_off
    end = at + toc_len
    while at + 18 <= end and len(entries) < MAX_ENTRIES:
        entry_len = struct.unpack_from("!I", data, at)[0]
        if entry_len < 19 or at + entry_len > end:
            break
        epos, csize, usize, flag, typ = struct.unpack_from("!IIIBc", data, at + 4)
        name = data[at + 18 : at + entry_len].split(b"\0", 1)[0].decode("utf-8", "replace")
        entries.append((name, typ.decode("latin-1"), epos, csize, usize, flag))
        at += entry_len
    return pyver, pylib.split(b"\0", 1)[0].decode("ascii", "replace"), entries, pkg_start


def run(path: Path, report: Report) -> None:
    try:
        if path.stat().st_size < COOKIE_SIZE:
            return
        with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
            toc = read_toc(data)
    except (OSError, ValueError, struct.error) as exc:
        report.sections.append(Section("PyInstaller", summary=[f"Gagal membaca: {exc}"], source="cookie di akhir file", limit=LIMIT, finding="tidak diketahui"))
        return
    if not toc:
        return
    pyver, pylib, entries, _start = toc
    counts = Counter(TYPES.get(t, f"jenis {t}") for _n, t, *_r in entries)
    scripts = [n for n, t, *_r in entries if t == "s"]
    summary = [
        f"Versi Python: {_version(pyver)} ({pylib or 'nama library tidak tercatat'})",
        f"{len(entries)} anggota: " + ", ".join(f"{c} {n}" for n, c in counts.most_common()),
        "Skrip masuk: " + (", ".join(scripts[:10]) or "tidak ada"),
        "Langkah berikut: ekstrak lalu baca skrip masuk dan isi PYZ (python -m revengine.cli.pyinstaller_cli extract <file>)",
    ]
    detail = [f"{t} {n} (disimpan {c:,} byte, asli {u:,} byte{', terkompres' if fl else ''})" for n, t, _p, c, u, fl in entries]
    report.sections.append(
        Section(
            "PyInstaller", headline=f"PyInstaller, Python {_version(pyver)}, {len(entries)} anggota", summary=summary, detail=detail,
            source="cookie MEI di akhir file dan tabel isi (TOC) CArchive", limit=LIMIT, finding="pengamatan",
        )
    )


def _safe_name(name: str) -> str:
    parts = [p for p in re.split(r"[\\/]+", name) if p not in ("", ".", "..")]
    return "/".join(re.sub(r'[<>:"|?*\x00-\x1f]', "_", p) for p in parts) or "unnamed"


def extract(path: Path, outdir: Path) -> list[str]:
    """Write every member (decompressed when flagged) under outdir. Names are sanitized so nothing escapes outdir."""
    with Path(path).open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        toc = read_toc(data)
        if not toc:
            raise ValueError("Bukan executable PyInstaller (versi 2.1 atau lebih baru)")
        _v, _l, entries, start = toc
        root = Path(outdir).resolve()
        root.mkdir(parents=True, exist_ok=True)
        written = []
        for name, typ, epos, csize, usize, flag in entries:
            if csize > MAX_MEMBER or usize > MAX_MEMBER:
                written.append(f"DILEWATI (terlalu besar): {name}")
                continue
            blob = data[start + epos : start + epos + csize]
            if flag:
                try:
                    blob = zlib.decompress(blob)
                except zlib.error:
                    written.append(f"GAGAL dekompresi: {name}")
                    continue
            safe = _safe_name(name) + (".pyc" if typ == "s" and "." not in Path(name).name else "")
            target = (root / safe).resolve()
            if root not in target.parents:
                written.append(f"DILEWATI (jalur tidak aman): {name}")
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(blob)
            written.append(safe)
        return written