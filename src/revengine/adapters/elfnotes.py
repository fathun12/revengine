"""Read ELF note tables (PT_NOTE and SHT_NOTE): build id, ABI tag, GNU properties, Android ident, FDO metadata, core dump notes. Pure Python, read-only."""

from __future__ import annotations

import json
import mmap
import struct
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "elfnotes"

LIMIT = "hanya membaca catatan; padding catatan mengikuti rumus fixture REA (dugaan); section note terkompresi dilewati; auxv hanya dihitung; dibaca dari implementasi REA, belum diuji berkas nyata"
MAX_ENTRIES = 256
MAX_TABLES = 1024
MAX_TABLE_BYTES = 16 << 20
PT_NOTE, SHT_NOTE, SHF_COMPRESSED = 4, 7, 0x800
TYPES = {1: "relocatable", 2: "executable", 3: "shared", 4: "core"}
MACHINES = {3: "x86", 62: "x86-64", 40: "ARM", 183: "ARM64", 8: "MIPS", 243: "RISC-V"}
OS_NAMES = {0: "Linux", 1: "Hurd", 2: "Solaris", 3: "FreeBSD"}
X86_FEATURES = {0: "IBT", 1: "SHSTK"}
ARM_FEATURES = {0: "BTI", 1: "PAC"}
FDO_PACKAGING, FDO_DLOPEN = 0xCAFE1A7E, 0x407C0C0A


def available() -> bool:
    return True


def _up(value: int, align: int) -> int:
    return (value + align - 1) // align * align


def _cstr(data: bytes) -> str:
    return data.split(b"\0", 1)[0].decode("latin-1")


def _tables(d, o: str, is64: bool) -> tuple[list[tuple], int, int, int]:
    """(tables, e_type, machine, count of skipped compressed sections); each table is (kind, index, name, offset, size, align)."""
    total = len(d)
    if is64:
        e_type, machine = struct.unpack_from(o + "HH", d, 16)
        phoff, shoff = struct.unpack_from(o + "QQ", d, 32)
        phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from(o + "HHHHH", d, 54)
        ph_min, sh_min = 56, 64
    else:
        e_type, machine = struct.unpack_from(o + "HH", d, 16)
        phoff, shoff = struct.unpack_from(o + "II", d, 28)
        phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from(o + "HHHHH", d, 42)
        ph_min, sh_min = 32, 40
    tables: list[tuple] = []
    skipped = 0
    if phoff and phentsize >= ph_min:
        for i in range(min(phnum, MAX_TABLES)):
            base = phoff + i * phentsize
            if base + phentsize > total:
                break
            if struct.unpack_from(o + "I", d, base)[0] != PT_NOTE:
                continue
            if is64:
                off = struct.unpack_from(o + "Q", d, base + 8)[0]
                size = struct.unpack_from(o + "Q", d, base + 32)[0]
                align = struct.unpack_from(o + "Q", d, base + 48)[0]
            else:
                off = struct.unpack_from(o + "I", d, base + 4)[0]
                size = struct.unpack_from(o + "I", d, base + 16)[0]
                align = struct.unpack_from(o + "I", d, base + 28)[0]
            tables.append(("program", i, "", off, size, align))
    if shoff and shentsize >= sh_min and shoff + shentsize <= total:
        if shnum == 0:
            shnum = struct.unpack_from(o + ("Q" if is64 else "I"), d, shoff + (32 if is64 else 20))[0]
        shnum = min(shnum, 100_000)
        names = b""
        if 0 < shstrndx < shnum:
            base = shoff + shstrndx * shentsize
            if base + shentsize <= total:
                noff = struct.unpack_from(o + ("Q" if is64 else "I"), d, base + (24 if is64 else 16))[0]
                nsize = struct.unpack_from(o + ("Q" if is64 else "I"), d, base + (32 if is64 else 20))[0]
                if noff + nsize <= total and nsize <= MAX_TABLE_BYTES:
                    names = bytes(d[noff : noff + nsize])
        word = o + ("Q" if is64 else "I")
        for i in range(shnum):
            base = shoff + i * shentsize
            if base + shentsize > total:
                break
            if struct.unpack_from(o + "I", d, base + 4)[0] != SHT_NOTE:
                continue
            flags = struct.unpack_from(word, d, base + 8)[0]
            if flags & SHF_COMPRESSED:
                skipped += 1
                continue
            off = struct.unpack_from(word, d, base + (24 if is64 else 16))[0]
            size = struct.unpack_from(word, d, base + (32 if is64 else 20))[0]
            align = struct.unpack_from(word, d, base + (48 if is64 else 32))[0]
            nidx = struct.unpack_from(o + "I", d, base)[0]
            name = _cstr(names[nidx : nidx + 256]) if nidx < len(names) else ""
            tables.append(("section", i, name, off, size, align))
    return tables, e_type, machine, skipped


def _gnu(typ: int, desc: bytes, o: str, machine: int, is64: bool) -> str:
    if typ == 3:
        return f"build-id {desc.hex()}"
    if typ == 1 and len(desc) >= 16:
        os_id, major, minor, sub = struct.unpack_from(o + "4I", desc, 0)
        return f"ABI tag {OS_NAMES.get(os_id, f'OS {os_id}')} {major}.{minor}.{sub}"
    if typ == 4:
        return f"versi gold {_cstr(desc)}"
    if typ == 5:
        props = []
        at = 0
        align = 8 if is64 else 4
        while at + 8 <= len(desc):
            ptype, size = struct.unpack_from(o + "II", desc, at)
            data = desc[at + 8 : at + 8 + size]
            label = f"0x{ptype:x}"
            if ptype in (0xC0000002, 0xC0000000) and len(data) >= 4:
                bits = struct.unpack_from(o + "I", data, 0)[0]
                names = ARM_FEATURES if machine == 183 else X86_FEATURES if machine in (3, 62) else {}
                flags = [n for b, n in names.items() if bits & (1 << b)]
                label += f" fitur={'+'.join(flags) if flags else hex(bits)}"
            else:
                label += f" data={data.hex()[:32]}"
            props.append(label)
            at += 8 + _up(size, align)
        return "GNU property: " + ("; ".join(props) if props else f"{len(desc)} byte")
    return f"GNU tipe {typ} ({len(desc)} byte)"


def _core(typ: int, desc: bytes, o: str, is64: bool) -> str:
    if typ == 3:
        if is64 and len(desc) >= 136:
            uid, gid = struct.unpack_from(o + "II", desc, 16)
            pid, ppid, pgrp, sid = struct.unpack_from(o + "4i", desc, 24)
            fname, psargs = _cstr(desc[40:56]), _cstr(desc[56:136])
        elif not is64 and len(desc) in (124, 128):
            wide = len(desc) == 128
            uid, gid = struct.unpack_from(o + ("II" if wide else "HH"), desc, 8)
            at = 8 + (8 if wide else 4)
            pid, ppid, pgrp, sid = struct.unpack_from(o + "4i", desc, at)
            fname, psargs = _cstr(desc[at + 16 : at + 32]), _cstr(desc[at + 32 : at + 112])
        else:
            return f"core prpsinfo ({len(desc)} byte, bentuk tidak dikenal)"
        return f"core prpsinfo: proses {fname!r} pid {pid} ppid {ppid} uid {uid} gid {gid}, args {psargs!r}"
    if typ == 0x46494C45:
        w = 8 if is64 else 4
        fmt = o + ("Q" if is64 else "I")
        if len(desc) < 2 * w:
            return "core NT_FILE terpotong"
        count = struct.unpack_from(fmt, desc, 0)[0]
        if count > 100_000 or 2 * w + count * 3 * w > len(desc):
            return f"core NT_FILE: {count} pemetaan menurut header, melewati ukuran catatan"
        paths = desc[2 * w + count * 3 * w :].split(b"\0")[:count]
        shown = ", ".join(p.decode("utf-8", "replace") for p in paths[:5])
        return f"core NT_FILE: {count} pemetaan berkas; contoh: {shown}"
    if typ == 0x53494749 and len(desc) >= 12:
        signo, errno, code = struct.unpack_from(o + "iii", desc, 0)
        return f"core siginfo: sinyal {signo}, kode {code}, errno {errno}"
    if typ == 6:
        return f"core auxv: {len(desc) // (2 * (8 if is64 else 4))} entri"
    return f"core tipe {typ} ({len(desc)} byte)"


def _describe(owner: str, typ: int, desc: bytes, o: str, machine: int, is64: bool, e_type: int) -> str:
    if owner == "GNU":
        return _gnu(typ, desc, o, machine, is64)
    if owner == "CORE" and e_type == 4:
        return _core(typ, desc, o, is64)
    if owner == "Android" and typ == 1 and len(desc) >= 4:
        api = struct.unpack_from(o + "I", desc, 0)[0]
        text = f"Android ident: API {api}"
        if len(desc) >= 132:
            text += f", NDK {_cstr(desc[4:68])}, build {_cstr(desc[68:132])}"
        return text
    if owner == "FDO" and typ in (FDO_PACKAGING, FDO_DLOPEN):
        label = "packaging" if typ == FDO_PACKAGING else "dlopen"
        try:
            doc = json.loads(desc.rstrip(b"\0").decode("utf-8"))
            return f"FDO {label} metadata: {json.dumps(doc, ensure_ascii=False)[:300]}"
        except ValueError:
            return f"FDO {label} metadata: bukan JSON valid ({len(desc)} byte)"
    return f"{owner or '(tanpa pemilik)'} tipe {typ} ({len(desc)} byte)"


def _entries(d, table: tuple, o: str, machine: int, is64: bool, e_type: int, budget: int, notes: list[str]) -> list[str]:
    kind, index, name, off, size, align = table
    label = f"{kind} #{index}" + (f" {name}" if name else "")
    if size > MAX_TABLE_BYTES:
        notes.append(f"{label}: {size} byte terlalu besar, dilewati")
        return []
    if off + size > len(d):
        notes.append(f"{label}: melewati ukuran berkas, dilewati")
        return []
    pad = 8 if align == 8 else 4
    end, at = off + size, off
    out: list[str] = []
    while at + 12 <= end:
        if len(out) >= budget:
            notes.append(f"{label}: dipotong di batas {MAX_ENTRIES} catatan")
            break
        namesz, descsz, typ = struct.unpack_from(o + "III", d, at)
        desc_at = at + _up(12 + namesz, pad)
        if at + 12 + namesz > end or desc_at + descsz > end:
            notes.append(f"{label}: catatan di offset {at} terpotong")
            break
        owner = _cstr(bytes(d[at + 12 : at + 12 + namesz]))
        out.append(_describe(owner, typ, bytes(d[desc_at : desc_at + descsz]), o, machine, is64, e_type))
        at = at + _up(desc_at - at + descsz, pad)
    return out


def run(path: Path, report: Report) -> None:
    try:
        with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as d:
            if d[:4] != b"\x7fELF" or len(d) < 64 or d[4] not in (1, 2) or d[5] not in (1, 2):
                return
            is64 = d[4] == 2
            o = "<" if d[5] == 1 else ">"
            tables, e_type, machine, skipped = _tables(d, o, is64)
            if not tables and not skipped:
                return
            notes: list[str] = []
            seen: dict[tuple[int, int], int] = {}
            lines: list[str] = []
            total = 0
            for table in tables:
                key = (table[3], table[4])
                if key in seen:
                    continue
                seen[key] = len(seen)
                rows = _entries(d, table, o, machine, is64, e_type, MAX_ENTRIES - total, notes)
                total += len(rows)
                lines += rows
    except (OSError, ValueError, struct.error) as exc:
        report.sections.append(Section("Catatan ELF", summary=[f"Gagal membaca: {exc}"], source="tabel PT_NOTE dan SHT_NOTE", limit=LIMIT, finding="tidak diketahui"))
        return
    if skipped:
        notes.append(f"{skipped} section note terkompresi dilewati")
    if not lines and not notes:
        return
    summary = [f"ELF {TYPES.get(e_type, e_type)} untuk {MACHINES.get(machine, machine)}: {len(seen)} tabel catatan, {len(lines)} catatan"]
    summary += lines[:25]
    if len(lines) > 25:
        summary.append(f"... (+{len(lines) - 25} catatan lagi, lihat detail)")
    summary += [f"Peringatan: {n}" for n in notes]
    report.sections.append(
        Section(
            "Catatan ELF", headline=f"ELF: {len(lines)} catatan", summary=summary, detail=lines,
            source="tabel program PT_NOTE dan section SHT_NOTE", limit=LIMIT, finding="pengamatan",
        )
    )