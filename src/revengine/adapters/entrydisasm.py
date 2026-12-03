"""Disassemble the first instructions at the entry point (PE, ELF) and at PE exports with capstone. Pure Python, read-only."""

from __future__ import annotations

import importlib.util
import struct
from pathlib import Path

import pefile

from revengine.core import disasm
from revengine.core.report import Report, Section

NAME = "entrydisasm"

ENTRY_BYTES = 256
ENTRY_LINES = 40
EXPORT_BYTES = 64
EXPORT_LINES = 10
MAX_EXPORTS = 8
SHOWN = 12
LIMIT = "pembongkaran linear dari satu alamat: bisa salah bila byte itu bukan kode; bukan dekompilasi; program yang dipack hanya menampilkan kode pembuka; alamat ELF PIE belum ditambah basis muat"


def available() -> bool:
    return importlib.util.find_spec("capstone") is not None


def _pe(path: Path):
    pe = pefile.PE(str(path), fast_load=True)
    try:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
        arch = {0x8664: "x64", 0x14C: "x86"}.get(pe.FILE_HEADER.Machine)
        if not arch:
            return None
        base = pe.OPTIONAL_HEADER.ImageBase
        points = []
        entry = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        if entry:
            points.append(("entry point", entry, ENTRY_BYTES, ENTRY_LINES))
        table = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        exports = [s for s in (table.symbols if table else []) if s.address and not s.forwarder]
        for sym in exports[:MAX_EXPORTS]:
            name = sym.name.decode("ascii", "replace") if sym.name else f"ordinal_{sym.ordinal}"
            points.append((f"ekspor {name}", sym.address, EXPORT_BYTES, EXPORT_LINES))
        spots = []
        for label, rva, size, lines in points:
            data = pe.get_data(rva, size)
            if data:
                spots.append((label, base + rva, bytes(data), lines))
        return arch, spots
    finally:
        pe.close()


def _elf(path: Path):
    with path.open("rb") as f:
        head = f.read(64)
        if head[:4] != b"\x7fELF" or head[5] != 1 or head[4] not in (1, 2):
            return None
        is64 = head[4] == 2
        arch = {62: "x64", 3: "x86"}.get(struct.unpack_from("<H", head, 18)[0])
        if not arch:
            return None
        if is64:
            entry, phoff = struct.unpack_from("<QQ", head, 24)
            phentsize, phnum = struct.unpack_from("<HH", head, 54)
            fmt = "<IIQQQQQQ"
        else:
            entry, phoff = struct.unpack_from("<II", head, 24)
            phentsize, phnum = struct.unpack_from("<HH", head, 42)
            fmt = "<IIIIIIII"
        for i in range(min(phnum, 64)):
            f.seek(phoff + i * phentsize)
            row = struct.unpack(fmt, f.read(struct.calcsize(fmt)))
            ptype, offset, vaddr, filesz = (row[0], row[2], row[3], row[5]) if is64 else (row[0], row[1], row[2], row[4])
            if ptype == 1 and vaddr <= entry < vaddr + filesz:
                f.seek(offset + entry - vaddr)
                data = f.read(min(ENTRY_BYTES, vaddr + filesz - entry))
                return (arch, [("entry point", entry, data, ENTRY_LINES)]) if data else None
    return None


def run(path: Path, report: Report) -> None:
    try:
        with path.open("rb") as f:
            head = f.read(4)
        found = _elf(path) if head == b"\x7fELF" else _pe(path) if head[:2] == b"MZ" else None
    except (OSError, ValueError, struct.error, pefile.PEFormatError):
        return
    if not found:
        return
    arch, spots = found
    summary: list[str] = []
    detail: list[str] = []
    done = 0
    for label, addr, data, max_lines in spots:
        try:
            lines = list(disasm.disassemble(data, addr, arch))[:max_lines]
        except ValueError:
            continue
        if not lines:
            continue
        done += 1
        block = [f"{label} @ 0x{addr:X}:"] + [f"  {line}" for line in lines]
        detail += block + [""]
        if done == 1:
            summary += block[: SHOWN + 1]
    if not done:
        return
    summary.append(f"{done} titik dibongkar ({arch}); semuanya ada di detail")
    report.sections.append(
        Section(
            "Instruksi titik masuk", headline=f"Instruksi awal dibongkar di {done} titik ({arch})", summary=summary, detail=detail,
            source="byte file pada entry point dan tabel export, dibongkar dengan capstone", limit=LIMIT, finding="turunan",
        )
    )