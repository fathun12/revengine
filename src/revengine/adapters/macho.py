"""Read a macOS Mach-O file (thin or universal): header, segments, libraries, symbols. Pure Python, read-only."""

from __future__ import annotations

import struct
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "macho"

MAX_SLICES = 4
MAX_ROWS = 25
BE_MAGIC = (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf")
MACHO_MAGIC = BE_MAGIC + (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")
FAT_MAGIC = (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")
CPUS = {7: "x86 (32-bit)", 0x01000007: "x64 (64-bit)", 12: "ARM (32-bit)", 0x0100000C: "ARM64", 18: "PowerPC", 0x01000012: "PowerPC64"}
SHORT = {7: "x86", 0x01000007: "x64", 12: "arm", 0x0100000C: "arm64", 18: "ppc", 0x01000012: "ppc64"}
FILETYPES = {1: "object", 2: "program", 3: "fvmlib", 4: "core dump", 5: "preload", 6: "library (dylib)", 7: "dylinker", 8: "bundle", 9: "dylib stub", 10: "dSYM", 11: "kext"}
LC_SEGMENT, LC_SEGMENT_64, LC_SYMTAB, LC_UUID, LC_CODE_SIGNATURE = 0x1, 0x19, 0x2, 0x1B, 0x1D
LC_MAIN, LC_RPATH = 0x80000028, 0x8000001C
LC_DYLIBS = {0xC: "", 0x80000018: " (weak)", 0x8000001F: " (re-export)", 0x20: " (lazy)"}
LC_ENCRYPTION = (0x21, 0x2C)
SUSPICIOUS = {
    "Anti-debug": {"ptrace"},
    "Info sistem": {"sysctl", "sysctlbyname"},
    "Memori proses": {"task_for_pid", "mach_vm_write", "mach_vm_read", "mach_vm_protect", "vm_protect", "mprotect"},
    "Jalankan program": {"system", "popen", "execve", "execv", "posix_spawn", "fork"},
    "Muat library": {"dlopen", "dlsym"},
    "Jaringan": {"socket", "connect", "send", "sendto", "recv", "recvfrom", "getaddrinfo", "gethostbyname"},
    "Enkripsi": {"CCCrypt", "CCCryptorCreate", "CC_SHA256"},
}
LOOKUP = {fn: cat for cat, fns in SUSPICIOUS.items() for fn in fns}


def available() -> bool:
    return True


def _cstr(raw: bytes) -> str:
    return raw.split(b"\0", 1)[0].decode("utf-8", "replace")


def _name(table: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(table):
        return ""
    end = table.find(b"\0", offset)
    return table[offset : end if end >= 0 else len(table)].decode("utf-8", "replace")


def run(path: Path, report: Report) -> None:
    data = path.read_bytes()
    try:
        slices = _slices(data)
    except (struct.error, ValueError) as exc:
        report.sections.append(_failed("Header", exc))
        return
    multi = data[:4] in FAT_MAGIC
    for tag, offset, size in slices[:MAX_SLICES]:
        try:
            report.sections += _slice(data[offset : offset + size], tag if multi else "")
        except (struct.error, ValueError, IndexError) as exc:
            report.sections.append(_failed(f"Header {tag}".strip(), exc))
    if len(slices) > MAX_SLICES:
        report.sections.append(
            Section("Catatan arsitektur", summary=[f"Hanya {MAX_SLICES} dari {len(slices)} arsitektur yang dibaca"], source="header universal (fat)", finding="pengamatan")
        )


def _failed(name: str, exc: Exception) -> Section:
    return Section(
        name,
        summary=[f"Gagal membaca struktur Mach-O: {exc}"],
        source="byte file",
        limit="file rusak, terpotong, atau bukan Mach-O utuh",
        finding="tidak diketahui",
    )


def _slices(data: bytes) -> list[tuple[str, int, int]]:
    if data[:4] not in FAT_MAGIC:
        return [("", 0, len(data))]
    count = struct.unpack_from(">I", data, 4)[0]
    wide = data[:4] == b"\xca\xfe\xba\xbf"
    fmt, step = (">IIQQII", 32) if wide else (">IIIII", 20)
    out = []
    for i in range(min(count, 30)):
        row = struct.unpack_from(fmt, data, 8 + i * step)
        out.append((SHORT.get(row[0], f"cpu{row[0]:x}"), row[2], row[3]))
    return out


def _slice(buf: bytes, tag: str) -> list[Section]:
    magic = buf[:4]
    if magic not in MACHO_MAGIC:
        raise ValueError("bukan header Mach-O")
    order = ">" if magic in BE_MAGIC else "<"
    is64 = magic in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")
    cputype, _sub, filetype, ncmds, _sizecmds, flags = struct.unpack_from(order + "6I", buf, 4)
    pos = 32 if is64 else 28
    suffix = f" {tag}" if tag else ""

    lines: list[str] = []
    writable_exec: list[str] = []
    libs: list[str] = []
    rpaths: list[str] = []
    symtab = None
    entry = uuid = None
    signed = encrypted = False
    for _ in range(min(ncmds, 2000)):
        cmd, cmdsize = struct.unpack_from(order + "II", buf, pos)
        if cmdsize < 8:
            raise ValueError("load command rusak")
        if cmd in (LC_SEGMENT, LC_SEGMENT_64):
            wide = cmd == LC_SEGMENT_64
            seg_fmt = order + ("16sQQQQiiII" if wide else "16sIIIIiiII")
            segname, vmaddr, vmsize, _fo, _fs, _mp, initprot, nsects, _f = struct.unpack_from(seg_fmt, buf, pos + 8)
            seg = _cstr(segname)
            perms = ("r" if initprot & 1 else "-") + ("w" if initprot & 2 else "-") + ("x" if initprot & 4 else "-")
            lines.append(f"{seg:<12} vm 0x{vmaddr:X}, ukuran {vmsize:,} byte, izin {perms}")
            if initprot & 2 and initprot & 4:
                writable_exec.append(seg)
            sec_fmt = order + (("16s16sQQ" + "I" * 8) if wide else ("16s16sII" + "I" * 7))
            at = pos + 8 + struct.calcsize(seg_fmt)
            for _i in range(min(nsects, 200)):
                s = struct.unpack_from(sec_fmt, buf, at)
                lines.append(f"  {_cstr(s[1])}/{_cstr(s[0])}: ukuran {s[3]:,} byte, offset file 0x{s[4]:X}")
                at += struct.calcsize(sec_fmt)
        elif cmd in LC_DYLIBS:
            off = struct.unpack_from(order + "I", buf, pos + 8)[0]
            libs.append(_cstr(buf[pos + off : pos + cmdsize]) + LC_DYLIBS[cmd])
        elif cmd == LC_RPATH:
            off = struct.unpack_from(order + "I", buf, pos + 8)[0]
            rpaths.append(_cstr(buf[pos + off : pos + cmdsize]))
        elif cmd == LC_SYMTAB:
            symtab = struct.unpack_from(order + "IIII", buf, pos + 8)
        elif cmd == LC_MAIN:
            entry = struct.unpack_from(order + "Q", buf, pos + 8)[0]
        elif cmd == LC_UUID:
            uuid = buf[pos + 8 : pos + 24].hex()
        elif cmd == LC_CODE_SIGNATURE:
            signed = True
        elif cmd in LC_ENCRYPTION:
            encrypted = encrypted or struct.unpack_from(order + "III", buf, pos + 8)[2] != 0
        pos += cmdsize

    imports, exports = _symbols(buf, order, is64, symtab)
    summary = [
        f"Arsitektur: {CPUS.get(cputype, hex(cputype))}",
        f"Jenis: {FILETYPES.get(filetype, filetype)}",
        f"Kelas: {'64-bit' if is64 else '32-bit'}, {'big' if order == '>' else 'little'}-endian",
        f"Jumlah load command: {ncmds}",
        f"Flags: 0x{flags:X}",
    ]
    if entry is not None:
        summary.append(f"Entry point (offset file dari LC_MAIN): 0x{entry:X}")
    if uuid:
        summary.append(f"UUID: {uuid}")
    summary.append("Tanda tangan kode: ada (tidak diverifikasi)" if signed else "Tanda tangan kode: tidak ada")
    headline = ""
    if encrypted:
        headline = "Segmen terenkripsi (cryptid=1): isi kode tidak terbaca tanpa dekripsi"
        summary.append(headline)
    found = [
        Section(
            f"Header{suffix}", headline=headline, summary=summary,
            source="header Mach-O dan load command, dibaca langsung dari byte file",
            limit="tanda tangan hanya dideteksi ada atau tidak; kebenarannya tidak diperiksa", finding="pengamatan",
        )
    ]
    if lines:
        shown = lines[:MAX_ROWS] + ([f"... (+{len(lines) - MAX_ROWS} baris lagi, lihat detail)"] if len(lines) > MAX_ROWS else [])
        if writable_exec:
            shown.append("Segmen W+X (bisa ditulis sekaligus dijalankan): " + ", ".join(writable_exec))
        found.append(
            Section(
                f"Segmen dan bagian{suffix}", headline=f"Segmen W+X: {', '.join(writable_exec)}" if writable_exec else "",
                summary=shown, detail=lines, source="load command LC_SEGMENT/LC_SEGMENT_64 dan tabel bagian",
                limit="ukuran dan izin menurut header, bukan isi nyata", finding="pengamatan",
            )
        )
    if libs or rpaths:
        summary = [f"{len(libs)} library: " + ", ".join(libs[:15]) + (" ..." if len(libs) > 15 else "")]
        if rpaths:
            summary.append("RPATH: " + ", ".join(rpaths[:5]))
        found.append(
            Section(
                f"Library{suffix}", summary=summary, detail=libs + rpaths, source="load command LC_LOAD_DYLIB dan sejenisnya",
                limit="library yang dimuat saat jalan lewat dlopen tidak terlihat", finding="pengamatan",
            )
        )
    imports = list(dict.fromkeys(imports))
    exports = list(dict.fromkeys(exports))
    if imports:
        by_cat: dict[str, list[str]] = {}
        for n in imports:
            if n.lstrip("_") in LOOKUP:
                by_cat.setdefault(LOOKUP[n.lstrip("_")], []).append(n.lstrip("_"))
        hits = [fn for fns in by_cat.values() for fn in fns]
        summary = [f"Total {len(imports)} import"] + [f"{cat}: {', '.join(fns)}" for cat, fns in by_cat.items()]
        headline = f"{len(hits)} import perlu diperhatikan ({', '.join(hits[:3])}{', ...' if len(hits) > 3 else ''})" if hits else "Tidak ada import yang mencolok"
        found.append(
            Section(
                f"Import{suffix}", headline=headline, summary=summary, detail=imports,
                source="tabel simbol (LC_SYMTAB), simbol tak terdefinisi",
                limit="hanya fungsi yang bisa dipanggil, bukan yang pasti dipakai; kategori berdasar nama", finding="turunan",
            )
        )
    if exports:
        more = " ..." if len(exports) > 10 else ""
        found.append(
            Section(
                f"Export{suffix}", summary=[f"{len(exports)} simbol diekspor: {', '.join(n.lstrip('_') for n in exports[:10])}{more}"],
                detail=exports, source="tabel simbol (LC_SYMTAB), simbol terdefinisi dan eksternal",
                limit="nama simbol tidak menjelaskan isinya; binary yang di-strip hampir tanpa simbol", finding="turunan",
            )
        )
    return found


def _symbols(buf: bytes, order: str, is64: bool, symtab) -> tuple[list[str], list[str]]:
    if not symtab:
        return [], []
    symoff, nsyms, stroff, strsize = symtab
    fmt = order + ("IBBHQ" if is64 else "IBBHI")
    step = struct.calcsize(fmt)
    nsyms = max(0, min(nsyms, 200000, (len(buf) - symoff) // step))
    table = buf[stroff : stroff + strsize]
    imports: list[str] = []
    exports: list[str] = []
    for i in range(nsyms):
        strx, ntype, _sect, _desc, _value = struct.unpack_from(fmt, buf, symoff + i * step)
        if ntype & 0xE0:
            continue  # debugging (STAB) entry
        kind, external = ntype & 0x0E, ntype & 1
        name = _name(table, strx)
        if not name or not external:
            continue
        if kind == 0:
            imports.append(name)
        elif kind == 0x0E:
            exports.append(name)
    return imports, exports