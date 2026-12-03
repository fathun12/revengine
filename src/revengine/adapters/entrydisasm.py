"""Disassemble the first instructions at the entry point and at exported functions with capstone (PE and ELF; x64, x86, ARM64, ARM). Pure Python, read-only."""

from __future__ import annotations

import importlib.util
import mmap
import struct
from pathlib import Path

import pefile

from revengine.adapters.kernelmod import _sections
from revengine.core import disasm
from revengine.core.report import Report, Section

NAME = "entrydisasm"

ENTRY_BYTES = 256
ENTRY_LINES = 40
EXPORT_BYTES = 64
EXPORT_LINES = 10
MAX_EXPORTS = 8
SHOWN = 12
SHT_DYNSYM = 11
ELF_ARCH = {62: "x64", 3: "x86", 183: "arm64", 40: "arm"}
PE_ARCH = {0x8664: "x64", 0x14C: "x86", 0xAA64: "arm64"}
LIMIT = "pembongkaran linear dari satu alamat: bisa salah bila byte itu bukan kode; bukan dekompilasi; program yang dipack hanya menampilkan kode pembuka; Thumb ditebak dari bit terakhir alamat; alamat ELF PIE belum ditambah basis muat; fungsi ekspor ELF hanya dari .dynsym"


def available() -> bool:
    return importlib.util.find_spec("capstone") is not None


def _thumb(addr: int, arch: str) -> tuple[str, int]:
    return ("thumb", addr & ~1) if arch == "arm" and addr & 1 else (arch, addr)


def _pe(path: Path):
    pe = pefile.PE(str(path), fast_load=True)
    try:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
        arch = PE_ARCH.get(pe.FILE_HEADER.Machine)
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
                spots.append((label, base + rva, bytes(data), lines, arch))
        return spots
    finally:
        pe.close()


def _elf(path: Path):
    with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as d:
        if d[:4] != b"\x7fELF" or d[5] != 1 or d[4] not in (1, 2):
            return None
        is64 = d[4] == 2
        arch = ELF_ARCH.get(struct.unpack_from("<H", d, 18)[0])
        if not arch:
            return None
        if is64:
            entry, phoff = struct.unpack_from("<QQ", d, 24)
            phentsize, phnum = struct.unpack_from("<HH", d, 54)
            pfmt = "<IIQQQQQQ"
        else:
            entry, phoff = struct.unpack_from("<II", d, 24)
            phentsize, phnum = struct.unpack_from("<HH", d, 42)
            pfmt = "<IIIIIIII"
        loads = []
        for i in range(min(phnum, 64)):
            row = struct.unpack_from(pfmt, d, phoff + i * phentsize)
            if row[0] == 1:
                loads.append((row[2], row[3], row[5]) if is64 else (row[1], row[2], row[4]))

        def read(addr: int, want: int) -> bytes:
            for off, va, size in loads:
                if va <= addr < va + size:
                    n = min(want, va + size - addr)
                    return bytes(d[off + addr - va : off + addr - va + n])
            return b""

        spots = []
        if entry:
            a, addr = _thumb(entry, arch)
            data = read(addr, ENTRY_BYTES)
            if data:
                spots.append(("entry point", addr, data, ENTRY_LINES, a))
        parsed = _sections(d)
        if parsed:
            _is64, secs, _names = parsed
            esz = 24 if is64 else 16
            for sec in secs:
                if sec[1] != SHT_DYNSYM or sec[6] >= len(secs):
                    continue
                funcs = []
                for k in range(min(sec[5] // esz, 100000)):
                    o = sec[4] + k * esz
                    if is64:
                        name_off, info, _other, shndx, value, _size = struct.unpack_from("<IBBHQQ", d, o)
                    else:
                        name_off, value, _size, info, _other, shndx = struct.unpack_from("<IIIBBH", d, o)
                    if shndx and value and name_off and info & 0xF == 2:
                        funcs.append((name_off, value))
                        if len(funcs) >= MAX_EXPORTS:
                            break
                st = secs[sec[6]]
                strtab = bytes(d[st[4] : st[4] + st[5]])
                for name_off, value in funcs:
                    end = strtab.find(b"\0", name_off)
                    name = strtab[name_off : end if end >= 0 else len(strtab)].decode("utf-8", "replace")
                    a, addr = _thumb(value, arch)
                    data = read(addr, EXPORT_BYTES)
                    if data:
                        spots.append((f"ekspor {name}", addr, data, EXPORT_LINES, a))
                break
        return spots


def run(path: Path, report: Report) -> None:
    try:
        with path.open("rb") as f:
            head = f.read(4)
        spots = _elf(path) if head == b"\x7fELF" else _pe(path) if head[:2] == b"MZ" else None
    except (OSError, ValueError, struct.error, pefile.PEFormatError):
        return
    if not spots:
        return
    summary: list[str] = []
    detail: list[str] = []
    archs: set[str] = set()
    done = 0
    for label, addr, data, max_lines, arch in spots:
        try:
            lines = disasm.disassemble(data, addr, arch)[:max_lines]
        except ValueError:
            continue
        if not lines or lines[0].startswith("Tidak ada instruksi"):
            continue
        done += 1
        archs.add(arch)
        block = [f"{label} @ 0x{addr:X}:"] + [f"  {line}" for line in lines]
        detail += block + [""]
        if done == 1:
            summary += block[: SHOWN + 1]
    if not done:
        return
    kinds = ", ".join(sorted(archs))
    summary.append(f"{done} titik dibongkar ({kinds}); semuanya ada di detail")
    report.sections.append(
        Section(
            "Instruksi titik masuk", headline=f"Instruksi awal dibongkar di {done} titik ({kinds})", summary=summary, detail=detail,
            source="byte file pada entry point dan fungsi ekspor, dibongkar dengan capstone", limit=LIMIT, finding="turunan",
        )
    )