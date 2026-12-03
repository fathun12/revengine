"""Read exploit-mitigation flags from PE, ELF and Mach-O headers (ASLR, DEP/NX, RELRO, CFG, PIE) and ELF dependencies. Pure Python, read-only."""

from __future__ import annotations

import mmap
import struct
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "hardening"

PT_LOAD, PT_DYNAMIC, PT_GNU_STACK, PT_GNU_RELRO = 1, 2, 0x6474E551, 0x6474E552
DT_NEEDED, DT_STRTAB, DT_STRSZ, DT_SONAME, DT_RPATH, DT_BIND_NOW, DT_RUNPATH, DT_FLAGS, DT_FLAGS_1 = 1, 5, 10, 14, 15, 24, 29, 30, 0x6FFFFFFB
FAT_MAGIC = (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")
MACHO_MAGIC = {b"\xfe\xed\xfa\xce": ">", b"\xfe\xed\xfa\xcf": ">", b"\xce\xfa\xed\xfe": "<", b"\xcf\xfa\xed\xfe": "<"}
MACHO_CPU = {7: "x86", 0x01000007: "x64", 12: "arm", 0x0100000C: "arm64"}
LIMIT = "hanya bendera di header; tidak membuktikan perlindungan benar-benar aktif saat program jalan"


def available() -> bool:
    return True


def _yes(flag: bool) -> str:
    return "ya" if flag else "tidak"


def run(path: Path, report: Report) -> None:
    try:
        size = path.stat().st_size
        if size < 64:
            return
        with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
            head = data[:4]
            if head[:2] == b"MZ":
                found = [_pe(data)]
            elif head == b"\x7fELF":
                found = _elf(data)
            elif head in MACHO_MAGIC or head in FAT_MAGIC:
                found = [_macho(data)]
            else:
                return
    except (OSError, ValueError, struct.error, IndexError) as exc:
        report.sections.append(
            Section("Hardening", summary=[f"Gagal membaca header: {exc}"], source="header file", limit="file rusak atau terpotong", finding="tidak diketahui")
        )
        return
    report.sections += [s for s in found if s]


def _pe(data) -> Section | None:
    off = int.from_bytes(data[0x3C:0x40], "little")
    if data[off : off + 4] != b"PE\0\0":
        return None
    relocs_stripped = bool(struct.unpack_from("<H", data, off + 22)[0] & 0x1)
    opt = off + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic not in (0x10B, 0x20B):
        return None
    plus = magic == 0x20B
    flags = struct.unpack_from("<H", data, opt + 70)[0]
    dd = opt + (112 if plus else 96)
    sig_size = struct.unpack_from("<II", data, dd + 32)[1]
    aslr = bool(flags & 0x40)
    rows = [
        f"Format: {'PE32+ (64-bit)' if plus else 'PE32 (32-bit)'}",
        f"ASLR (DYNAMIC_BASE): {_yes(aslr)}" + (" (tapi relokasi dibuang, ASLR tidak efektif)" if aslr and relocs_stripped else ""),
        f"ASLR 64-bit penuh (HIGH_ENTROPY_VA): {_yes(bool(flags & 0x20))}",
        f"DEP (NX_COMPAT): {_yes(bool(flags & 0x100))}",
        f"Control Flow Guard (GUARD_CF): {_yes(bool(flags & 0x4000))}",
        f"Tanpa SEH (NO_SEH): {_yes(bool(flags & 0x400))}",
        f"Cek integritas kode (FORCE_INTEGRITY): {_yes(bool(flags & 0x80))}",
        "Tanda tangan Authenticode: " + ("ada (tidak diverifikasi)" if sig_size else "tidak ada"),
    ]
    off_list = [n for n, ok in (("ASLR", aslr), ("DEP", bool(flags & 0x100))) if not ok]
    return Section(
        "Hardening", headline=("Tidak aktif: " + ", ".join(off_list)) if off_list else "", summary=rows,
        source="DllCharacteristics dan data directory di header PE", limit=LIMIT, finding="pengamatan",
    )


def _elf(data) -> list[Section]:
    is64 = data[4] == 2
    order = "<" if data[5] == 1 else ">"
    etype = struct.unpack_from(order + "H", data, 16)[0]
    if is64:
        phoff, phsize, phnum = struct.unpack_from(order + "Q", data, 32)[0], *struct.unpack_from(order + "HH", data, 54)
        pfmt = order + "IIQQQQQQ"
    else:
        phoff, phsize, phnum = struct.unpack_from(order + "I", data, 28)[0], *struct.unpack_from(order + "HH", data, 42)
        pfmt = order + "IIIIIIII"
    phnum = min(phnum, 256)
    segs = []
    for i in range(phnum):
        v = struct.unpack_from(pfmt, data, phoff + i * phsize)
        segs.append((v[0], v[1], v[2], v[3], v[5]) if is64 else (v[0], v[6], v[1], v[2], v[4]))  # type, flags, offset, vaddr, filesz
    stack = next((s for s in segs if s[0] == PT_GNU_STACK), None)
    has_relro = any(s[0] == PT_GNU_RELRO for s in segs)
    dyn = next((s for s in segs if s[0] == PT_DYNAMIC), None)
    needed: list[str] = []
    soname = rpath = None
    bind_now = False
    if dyn:
        entry = 16 if is64 else 8
        tags: dict[int, list[int]] = {}
        for pos in range(dyn[2], min(dyn[2] + dyn[4], len(data)) - entry + 1, entry):
            tag, val = struct.unpack_from(order + ("qQ" if is64 else "iI"), data, pos)
            if tag == 0:
                break
            tags.setdefault(tag, []).append(val)
        bind_now = DT_BIND_NOW in tags or bool(tags.get(DT_FLAGS, [0])[0] & 8) or bool(tags.get(DT_FLAGS_1, [0])[0] & 1)
        strtab = tags.get(DT_STRTAB, [None])[0]
        if strtab is not None:
            base = next((s[2] + (strtab - s[3]) for s in segs if s[0] == PT_LOAD and s[3] <= strtab < s[3] + max(s[4], 1)), None)
            if base is not None:
                def name(off: int) -> str:
                    start = base + off
                    end = data.find(b"\0", start, start + 4096)
                    return data[start : end if end >= 0 else start + 4096].decode("utf-8", "replace")
                needed = [name(v) for v in tags.get(DT_NEEDED, [])]
                soname = name(tags[DT_SONAME][0]) if DT_SONAME in tags else None
                rp = tags.get(DT_RUNPATH, []) or tags.get(DT_RPATH, [])
                rpath = name(rp[0]) if rp else None
    pie = etype == 3
    nx = None if stack is None else not (stack[1] & 1)
    relro = "penuh" if has_relro and bind_now else "sebagian" if has_relro else "tidak ada"
    canary = data.find(b"__stack_chk_fail") != -1
    rows = [
        f"PIE/ET_DYN: {_yes(pie)} (untuk program berarti ASLR; library selalu ET_DYN)" if pie else "PIE/ET_DYN: tidak (ET_EXEC, alamat tetap)",
        "NX (stack tidak bisa dijalankan): " + ("tidak diketahui (tanpa PT_GNU_STACK)" if nx is None else _yes(nx)),
        f"RELRO: {relro}",
        "Stack canary: ada (simbol __stack_chk_fail muncul di file)" if canary else "Stack canary: tidak terlihat",
    ]
    weak = [t for t, ok in (("NX", nx is not False), ("RELRO", has_relro)) if not ok]
    found = [
        Section(
            "Hardening", headline=("Lemah: " + ", ".join(weak)) if weak else "", summary=rows,
            source="program header ELF (PT_GNU_STACK, PT_GNU_RELRO, PT_DYNAMIC) dan pencarian nama simbol",
            limit=LIMIT + "; canary hanya dari keberadaan nama simbol", finding="pengamatan",
        )
    ]
    if needed or soname or rpath:
        summary = [f"{len(needed)} library dibutuhkan: " + ", ".join(needed[:20]) + (" ..." if len(needed) > 20 else "")]
        if soname:
            summary.append(f"SONAME: {soname}")
        if rpath:
            summary.append(f"RPATH/RUNPATH: {rpath}")
        found.append(
            Section(
                "Dependensi ELF", summary=summary, detail=needed, source="entri DT_NEEDED, DT_SONAME, DT_RUNPATH di bagian dynamic",
                limit="library yang dimuat saat jalan lewat dlopen tidak terlihat", finding="pengamatan",
            )
        )
    return found


def _macho(data) -> Section | None:
    slices = []
    if data[:4] in FAT_MAGIC:
        count = struct.unpack_from(">I", data, 4)[0]
        wide = data[:4] == b"\xca\xfe\xba\xbf"
        for i in range(min(count, 8)):
            row = struct.unpack_from(">IIQQII" if wide else ">IIIII", data, 8 + i * (32 if wide else 20))
            slices.append((MACHO_CPU.get(row[0], f"cpu{row[0]:x}"), row[2]))
    else:
        slices.append(("", 0))
    rows = []
    for tag, offset in slices:
        order = MACHO_MAGIC.get(data[offset : offset + 4])
        if not order:
            continue
        flags = struct.unpack_from(order + "I", data, offset + 24)[0]
        prefix = f"[{tag}] " if tag else ""
        rows += [
            f"{prefix}PIE (ASLR): {_yes(bool(flags & 0x200000))}",
            f"{prefix}Heap tidak bisa dijalankan (NO_HEAP_EXECUTION): {_yes(bool(flags & 0x1000000))}",
            f"{prefix}Stack boleh dijalankan (ALLOW_STACK_EXECUTION): {_yes(bool(flags & 0x20000))}",
        ]
    if not rows:
        return None
    return Section("Hardening", summary=rows, source="field flags di header Mach-O", limit=LIMIT, finding="pengamatan")