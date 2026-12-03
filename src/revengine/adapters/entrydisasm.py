"""Disassemble the first instructions at the entry point and at exported functions with capstone (PE and ELF; x64, x86, ARM64, ARM). Pure Python, read-only."""

from __future__ import annotations

import importlib.util
import mmap
import struct
from pathlib import Path

import pefile

from revengine.adapters.kernelmod import _sections
from revengine.adapters.macho import BE_MAGIC, FAT_MAGIC, MACHO_MAGIC, MAX_SLICES
from revengine.adapters.macho import _slices as _macho_slices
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
LIMIT = "pembongkaran linear dari satu alamat: bisa salah bila byte itu bukan kode; bukan dekompilasi; program yang dipack hanya menampilkan kode pembuka; Thumb ditebak dari bit terakhir alamat; alamat ELF PIE (.so) adalah offset terhadap basis muat yang acak saat jalan; fungsi ekspor ELF hanya dari .dynsym; Mach-O: entry hanya dari LC_MAIN (LC_UNIXTHREAD tidak dibaca), ekspor dari simbol terdefinisi eksternal"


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
        pie = " (relatif basis muat)" if struct.unpack_from("<H", d, 16)[0] == 3 else ""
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
                spots.append((f"entry point{pie}", addr, data, ENTRY_LINES, a))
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
                        spots.append((f"ekspor {name[:60]}{'...' if len(name) > 60 else ''}{pie}", addr, data, EXPORT_LINES, a))
                break
        return spots


MACHO_ARCH = {0x01000007: "x64", 7: "x86", 0x0100000C: "arm64", 12: "arm"}
LC_SEGMENT, LC_SEGMENT_64, LC_SYMTAB, LC_MAIN = 0x1, 0x19, 0x2, 0x80000028


def _macho_slice(d, base: int, size: int, suffix: str) -> list:
    magic = bytes(d[base : base + 4])
    if magic not in MACHO_MAGIC:
        return []
    order = ">" if magic in BE_MAGIC else "<"
    is64 = magic in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")
    cputype, _sub, _ftype, ncmds = struct.unpack_from(order + "4I", d, base + 4)
    arch = MACHO_ARCH.get(cputype)
    if not arch:
        return []
    pos = base + (32 if is64 else 28)
    segs = []  # (name, vmaddr, fileoff, filesize, initprot)
    entry_off = symtab = None
    for _ in range(min(ncmds, 2000)):
        cmd, cmdsize = struct.unpack_from(order + "II", d, pos)
        if cmdsize < 8:
            break
        if cmd in (LC_SEGMENT, LC_SEGMENT_64):
            fmt = order + ("16sQQQQii" if cmd == LC_SEGMENT_64 else "16sIIIIii")
            name, vm, _vs, fo, fs, _mp, prot = struct.unpack_from(fmt, d, pos + 8)
            segs.append((name.split(b"\0", 1)[0], vm, fo, fs, prot))
        elif cmd == LC_MAIN:
            entry_off = struct.unpack_from(order + "Q", d, pos + 8)[0]
        elif cmd == LC_SYMTAB:
            symtab = struct.unpack_from(order + "IIII", d, pos + 8)
        pos += cmdsize

    def read(addr: int, want: int) -> bytes:
        for _n, vm, fo, fs, _p in segs:
            if fs and vm <= addr < vm + fs:
                start = base + fo + addr - vm
                return bytes(d[start : start + min(want, vm + fs - addr)])
        return b""

    spots = []
    text = next((s for s in segs if s[0] == b"__TEXT"), None)
    if entry_off is not None and text:
        a, addr = _thumb(text[1] + entry_off - text[2], arch)
        data = read(addr, ENTRY_BYTES)
        if data:
            spots.append((f"entry point{suffix}", addr, data, ENTRY_LINES, a))
    if symtab:
        symoff, nsyms, stroff, strsize = symtab
        sfmt = order + ("IBBHQ" if is64 else "IBBHI")
        step = struct.calcsize(sfmt)
        done = 0
        for i in range(min(nsyms, 200000)):
            at = base + symoff + i * step
            if at + step > base + size:
                break
            strx, ntype, sect, _desc, value = struct.unpack_from(sfmt, d, at)
            if ntype & 0xE0 or ntype & 0x0E != 0x0E or not ntype & 1 or not sect or not strx:
                continue
            if not any(s[4] & 4 and s[3] and s[1] <= value < s[1] + s[3] for s in segs):
                continue
            s0 = base + stroff + strx
            end = d.find(b"\0", s0, base + stroff + strsize)
            name = bytes(d[s0 : end if end >= 0 else base + stroff + strsize]).decode("utf-8", "replace")
            name = name[1:] if name.startswith("_") else name
            a, addr = _thumb(value, arch)
            data = read(addr, EXPORT_BYTES)
            if data:
                spots.append((f"ekspor {name[:60]}{'...' if len(name) > 60 else ''}{suffix}", addr, data, EXPORT_LINES, a))
                done += 1
                if done >= MAX_EXPORTS:
                    break
    return spots


def _macho(path: Path):
    with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as d:
        multi = bytes(d[:4]) in FAT_MAGIC
        spots = []
        for tag, off, size in _macho_slices(d)[:MAX_SLICES]:
            spots += _macho_slice(d, off, size, f" [{tag}]" if multi else "")
        return spots


def run(path: Path, report: Report) -> None:
    try:
        with path.open("rb") as f:
            head = f.read(4)
        spots = _elf(path) if head == b"\x7fELF" else _pe(path) if head[:2] == b"MZ" else _macho(path) if head in MACHO_MAGIC + FAT_MAGIC else None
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