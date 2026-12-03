"""Read a Linux/Android ELF file (.so): header, sections, imports, exports. Pure Python."""

from __future__ import annotations

import math
import struct
from collections import Counter
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "elf"

TYPES = {1: "relocatable", 2: "program", 3: "library (.so)", 4: "core dump"}
MACHINES = {3: "x86 (32-bit)", 62: "x64 (64-bit)", 40: "ARM (32-bit)", 183: "ARM64", 8: "MIPS"}
SUSPICIOUS = {
    "Anti-debug": {"ptrace"},
    "Memori proses": {"process_vm_readv", "process_vm_writev", "mprotect"},
    "Jalankan program": {"system", "popen", "execve", "execv", "execl", "execvp", "fork"},
    "Muat library": {"dlopen", "dlsym"},
    "Jaringan": {
        "socket", "connect", "send", "sendto", "recv", "recvfrom", "getaddrinfo", "gethostbyname",
    },
    "Enkripsi": {"EVP_EncryptInit_ex", "EVP_DecryptInit_ex", "AES_encrypt", "AES_decrypt"},
}
LOOKUP = {fn: cat for cat, fns in SUSPICIOUS.items() for fn in fns}

HIGH_ENTROPY = 7.0
HASH_SECTIONS = {".gnu.hash", ".hash"}  # hash tables look random without being packed
MAX_SECTION_ROWS = 25
SHT_NOBITS, SHT_DYNSYM = 8, 11
SHF_WRITE, SHF_EXEC = 0x1, 0x4
# struct formats per ELF class (True = 64-bit): file header, section header, symbol
FORMATS = {
    True: ("HHIQQQIHHHHHH", "IIQQQQIIQQ", "IBBHQQ"),
    False: ("HHIIIIIHHHHHH", "IIIIIIIIII", "IIIBBH"),
}


def available() -> bool:
    return True


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total = len(data)
    return -sum(c / total * math.log2(c / total) for c in Counter(data).values())


def _cstr(table: bytes, offset: int) -> str:
    end = table.find(b"\0", offset)
    return table[offset : end if end >= 0 else len(table)].decode("ascii", "replace")


def run(path: Path, report: Report) -> None:
    data = path.read_bytes()
    is64 = data[4] == 2
    order = "<" if data[5] == 1 else ">"
    file_fmt, sec_fmt, sym_fmt = (order + f for f in FORMATS[is64])
    kind, machine, _v, entry, _ph, sh_off, _fl, _eh, _phs, _phn, sh_size, sh_num, str_idx = (
        struct.unpack_from(file_fmt, data, 16)
    )
    rows = [struct.unpack_from(sec_fmt, data, sh_off + i * sh_size) for i in range(sh_num)] if sh_off else []
    table = b""
    if str_idx < len(rows):
        table = data[rows[str_idx][4] : rows[str_idx][4] + rows[str_idx][5]]
    names = [_cstr(table, row[0]) for row in rows]

    imports, exports = _symbols(data, rows, is64, sym_fmt)
    found = [
        _header(is64, order, kind, machine, entry, len(rows)),
        _sections(data, rows, names),
        _imports(list(dict.fromkeys(imports))),
        _exports(list(dict.fromkeys(exports))),
    ]
    report.sections += [s for s in found if s]


def _symbols(data: bytes, rows: list[tuple], is64: bool, sym_fmt: str) -> tuple[list[str], list[str]]:
    imports: list[str] = []
    exports: list[str] = []
    size = struct.calcsize(sym_fmt)
    for sec in rows:
        if sec[1] != SHT_DYNSYM or sec[6] >= len(rows):
            continue
        strtab = rows[sec[6]]
        table = data[strtab[4] : strtab[4] + strtab[5]]
        for offset in range(sec[4], sec[4] + sec[5] - size + 1, size):
            sym = struct.unpack_from(sym_fmt, data, offset)
            name_offset, shndx = (sym[0], sym[3]) if is64 else (sym[0], sym[5])
            name = _cstr(table, name_offset)
            if name:
                (imports if shndx == 0 else exports).append(name)
    return imports, exports


def _header(is64: bool, order: str, kind: int, machine: int, entry: int, sections: int) -> Section:
    summary = [
        f"Arsitektur: {MACHINES.get(machine, machine)}",
        f"Kelas: {'64-bit' if is64 else '32-bit'}, {'little' if order == '<' else 'big'}-endian",
        f"Jenis: {TYPES.get(kind, kind)}",
        f"Entry point: 0x{entry:X}",
        f"Jumlah bagian file: {sections}",
    ]
    headline = ""
    if sections == 0:
        headline = "Tidak ada tabel bagian (kemungkinan di-strip atau dipack)"
        summary.append("Tanpa tabel bagian, import dan export tidak terbaca")
    return Section(
        "Header",
        headline=headline,
        summary=summary,
        source="header ELF, dibaca langsung dari byte file",
        limit="tanpa tabel bagian (di-strip), bagian lain tidak bisa dibaca",
        finding="pengamatan",
    )


def _sections(data: bytes, rows: list[tuple], names: list[str]) -> Section | None:
    lines: list[str] = []
    high = 0
    writable_exec: list[str] = []
    for row, name in zip(rows, names):
        kind, flags, offset, size = row[1], row[2], row[4], row[5]
        if kind == 0:
            continue
        entropy = 0.0 if kind == SHT_NOBITS else _entropy(data[offset : offset + size])
        can_exec, can_write = bool(flags & SHF_EXEC), bool(flags & SHF_WRITE)
        lines.append(
            f"{name:<16} entropi {entropy:.2f}, ukuran {size:,} byte, "
            f"izin {'X' if can_exec else '-'}{'W' if can_write else '-'}"
        )
        if entropy >= HIGH_ENTROPY and size > 0 and name not in HASH_SECTIONS:
            high += 1
        if can_exec and can_write:
            writable_exec.append(name)
    if not lines:
        return None
    summary = lines[:MAX_SECTION_ROWS]
    if len(lines) > MAX_SECTION_ROWS:
        summary.append(f"... (+{len(lines) - MAX_SECTION_ROWS} bagian lagi, lihat detail)")
    if high:
        summary.append("Entropi 7.0 ke atas berarti isi terlihat acak: biasanya terkompres, terenkripsi, atau dipack")
    if writable_exec:
        summary.append("Bagian yang bisa ditulis sekaligus dijalankan (W+X): " + ", ".join(writable_exec))
    headline = f"{high} bagian file berentropi tinggi (kemungkinan terkompres/dipack)" if high else ""
    return Section(
        "Bagian file",
        headline=headline,
        summary=summary,
        detail=lines,
        source="tabel bagian ELF; entropi dihitung dari isi tiap bagian",
        limit="entropi tinggi hanya petunjuk, bukan bukti file dipack",
        finding="turunan",
    )


def _imports(names: list[str]) -> Section | None:
    if not names:
        return None
    by_category: dict[str, list[str]] = {}
    for name in names:
        if name in LOOKUP:
            by_category.setdefault(LOOKUP[name], []).append(name)
    hits = [fn for fns in by_category.values() for fn in fns]
    summary = [f"Total {len(names)} import"]
    summary += [f"{category}: {', '.join(fns)}" for category, fns in by_category.items()]
    if hits:
        extra = ", ..." if len(hits) > 3 else ""
        headline = f"{len(hits)} import perlu diperhatikan ({', '.join(hits[:3])}{extra})"
    else:
        headline = "Tidak ada import yang mencolok"
    return Section(
        "Import",
        headline=headline,
        summary=summary,
        detail=names,
        source="tabel simbol dinamis (.dynsym), simbol tak terdefinisi",
        limit="hanya fungsi yang bisa dipanggil, bukan yang pasti dipakai; kategori berdasar nama",
        finding="turunan",
    )


def _exports(names: list[str]) -> Section | None:
    if not names:
        return None
    jni = [n for n in names if n.startswith("Java_") or n == "JNI_OnLoad"]
    more = " ..." if len(names) > 10 else ""
    summary = [f"{len(names)} fungsi diekspor: {', '.join(names[:10])}{more}"]
    if jni:
        extra = " ..." if len(jni) > 10 else ""
        summary.append(f"Fungsi JNI ({len(jni)}, dipanggil dari kode Java): {', '.join(jni[:10])}{extra}")
    if any(n.startswith("il2cpp_") for n in names):
        summary.append("Unity IL2CPP terdeteksi: nama class/method game ada di global-metadata.dat, Il2CppDumper cocok dipakai")
    headline = f"{len(jni)} fungsi JNI diekspor" if jni else ""
    return Section(
        "Export",
        headline=headline,
        summary=summary,
        detail=names,
        source="tabel simbol dinamis (.dynsym), simbol terdefinisi",
        limit="nama export tidak menjelaskan isinya; deteksi JNI dan IL2CPP hanya dari awalan nama",
        finding="turunan",
    )