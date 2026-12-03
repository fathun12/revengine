"""Read cargo-auditable dependency data (.dep-v0 section) from Rust binaries (PE and ELF). Pure Python, read-only."""

from __future__ import annotations

import json
import mmap
import struct
import zlib
from pathlib import Path

import pefile

from revengine.core.report import Report, Section

NAME = "rust"

SECTION = b".dep-v0"
LIMIT = "hanya ada bila dibangun dengan cargo-auditable; daftar dari saat build, tidak membuktikan kode crate benar-benar terpakai; Mach-O belum dibaca"


def available() -> bool:
    return True


def _elf(d) -> bytes | None:
    is64 = d[4] == 2
    o = "<" if d[5] == 1 else ">"
    if is64:
        shoff = struct.unpack_from(o + "Q", d, 40)[0]
        shentsize, shnum, shstrndx = struct.unpack_from(o + "HHH", d, 58)
        fmt = o + "IIQQQQ"
    else:
        shoff = struct.unpack_from(o + "I", d, 32)[0]
        shentsize, shnum, shstrndx = struct.unpack_from(o + "HHH", d, 46)
        fmt = o + "IIIIII"
    if not shoff or not 0 < shnum <= 4096 or shstrndx >= shnum:
        return None
    stroff = struct.unpack_from(fmt, d, shoff + shstrndx * shentsize)[4]
    for i in range(shnum):
        h = struct.unpack_from(fmt, d, shoff + i * shentsize)
        start = stroff + h[0]
        end = d.find(b"\0", start, start + 64)
        if end > start and bytes(d[start:end]) == SECTION:
            return bytes(d[h[4] : h[4] + h[5]])
    return None


def _find(path: Path) -> bytes | None:
    with path.open("rb") as f:
        head = f.read(4)
    if head == b"\x7fELF":
        with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as d:
            return _elf(d)
    if head[:2] == b"MZ":
        pe = pefile.PE(str(path), fast_load=True)
        try:
            for s in pe.sections:
                if s.Name.rstrip(b"\0") == SECTION:
                    return s.get_data()
        finally:
            pe.close()
    return None


def run(path: Path, report: Report) -> None:
    try:
        blob = _find(path)
        if not blob:
            return
        info = json.loads(zlib.decompressobj().decompress(blob, 64 * 1024 * 1024))
    except (OSError, ValueError, zlib.error, struct.error, pefile.PEFormatError) as exc:
        report.sections.append(Section("Rust dependensi", summary=[f"Gagal membaca: {exc}"], source="bagian .dep-v0", limit=LIMIT, finding="tidak diketahui"))
        return
    packages = info.get("packages", [])
    root = next((p.get("name", "?") for p in packages if p.get("root")), "tidak tercatat")
    runtime = [p for p in packages if p.get("kind", "runtime") == "runtime"]
    lines = [f"{p.get('name', '?')} {p.get('version', '')} ({p.get('source', '?')})" for p in packages]
    summary = [f"Paket utama: {root}", f"{len(packages)} paket ({len(runtime)} runtime)"] + lines[:25] + ([f"... (+{len(lines) - 25} lagi, lihat detail)"] if len(lines) > 25 else [])
    report.sections.append(
        Section(
            "Rust dependensi", headline=f"Program Rust {root}: {len(packages)} paket", summary=summary, detail=lines,
            source="bagian .dep-v0 (JSON terkompresi zlib dari cargo-auditable)", limit=LIMIT, finding="pengamatan",
        )
    )