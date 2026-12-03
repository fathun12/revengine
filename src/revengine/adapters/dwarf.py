"""Read DWARF debug info in ELF files: unit versions, compilers, source paths. Pure Python, read-only."""

from __future__ import annotations

import mmap
import struct
import zlib
from collections import Counter
from pathlib import Path

from revengine.adapters.kernelmod import _sections
from revengine.core.report import Report, Section

NAME = "dwarf"

LIMIT = "hanya header unit .debug_info dan teks .debug_str/.debug_line_str; tipe, fungsi, dan variabel tidak diurai; jalur sumber bisa saja sudah diubah"
PRODUCERS = ("GNU C", "GNU AS", "clang version", "rustc version", "Go cmd/compile", "zig ")
SOURCE_EXT = (".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".rs", ".go", ".zig", ".s")
MAX_BYTES = 64 * 1024 * 1024


def available() -> bool:
    return True


def _data(d, sec, is64: bool) -> bytes:
    raw = bytes(d[sec[4] : sec[4] + min(sec[5], MAX_BYTES)])
    if sec[2] & 0x800:  # SHF_COMPRESSED
        hdr = 24 if is64 else 12
        if len(raw) < hdr or struct.unpack_from("<I", raw)[0] != 1:
            return b""
        return zlib.decompressobj().decompress(raw[hdr:], MAX_BYTES)
    if raw[:4] == b"ZLIB":  # old .zdebug_* format
        return zlib.decompressobj().decompress(raw[12:], MAX_BYTES)
    return raw


def _units(info: bytes) -> Counter:
    versions: Counter = Counter()
    off = n = 0
    while off + 14 <= len(info) and n < 100000:
        length, hdr = struct.unpack_from("<I", info, off)[0], 4
        if length == 0xFFFFFFFF:
            length, hdr = struct.unpack_from("<Q", info, off + 4)[0], 12
        if length == 0 or length > len(info) - off - hdr:
            break
        versions[struct.unpack_from("<H", info, off + hdr)[0]] += 1
        off += hdr + length
        n += 1
    return versions


def _strings(blob: bytes) -> list[str]:
    return [s for s in (e.decode("utf-8", "replace") for e in blob.split(b"\0") if 2 < len(e) < 300) if s.isprintable()]


def run(path: Path, report: Report) -> None:
    found = False
    try:
        if path.stat().st_size < 64:
            return
        with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as d:
            parsed = _sections(d)
            if not parsed:
                return
            is64, secs, names = parsed
            dbg = {n.replace(".zdebug_", ".debug_"): s for n, s in zip(names, secs) if n.startswith((".debug_", ".zdebug_"))}
            if ".debug_info" not in dbg:
                return
            found = True
            info = _data(d, dbg[".debug_info"], is64)
            strs: list[str] = []
            for n in (".debug_str", ".debug_line_str"):
                if n in dbg:
                    strs += _strings(_data(d, dbg[n], is64))
            sizes = {n: s[5] for n, s in dbg.items()}
            versions = _units(info)
    except (OSError, ValueError, struct.error, IndexError, zlib.error) as exc:
        if found:
            report.sections.append(Section("Info debug DWARF", summary=[f"Gagal membaca: {exc}"], source=".debug_info", limit=LIMIT, finding="tidak diketahui"))
        return
    producers = list(dict.fromkeys(s for s in strs if any(m in s for m in PRODUCERS)))
    sources = list(dict.fromkeys(s for s in strs if s.lower().endswith(SOURCE_EXT)))
    units = sum(versions.values())
    ver = ", ".join(f"DWARF {v} x{n}" for v, n in sorted(versions.items()))
    summary = [f"{units} unit kompilasi ({ver})" if units else "Header .debug_info tidak terbaca"]
    summary.append("Bagian debug (byte di berkas): " + ", ".join(f"{n} {s}" for n, s in sizes.items()))
    if producers:
        summary.append("Pembuat: " + "; ".join(producers[:5]))
    summary.append(f"{len(sources)} nama berkas sumber" + (": " + ", ".join(sources[:10]) if sources else ""))
    report.sections.append(
        Section(
            "Info debug DWARF", headline=f"Info debug DWARF: {units} unit kompilasi, {len(sources)} berkas sumber", summary=summary, detail=sources[:2000],
            source=".debug_info, .debug_str, .debug_line_str", limit=LIMIT, finding="pengamatan" if units else "tidak diketahui",
        )
    )