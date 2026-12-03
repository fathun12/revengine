"""Read a Windows PE file (.exe/.dll): header, sections, imports, exports."""

from __future__ import annotations

import math
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import pefile

from revengine.core.report import Report, Section

NAME = "pe"

SUSPICIOUS = {
    "Memori proses": {
        "ReadProcessMemory", "WriteProcessMemory", "VirtualAllocEx", "VirtualProtectEx",
        "NtReadVirtualMemory", "NtWriteVirtualMemory", "OpenProcess",
    },
    "Cari proses/modul": {
        "CreateToolhelp32Snapshot", "Process32First", "Process32FirstW", "Process32Next",
        "Process32NextW", "Module32First", "Module32FirstW", "Module32Next", "Module32NextW",
        "EnumProcesses", "EnumProcessModules",
    },
    "Injeksi/hook": {
        "CreateRemoteThread", "NtCreateThreadEx", "QueueUserAPC", "SetThreadContext",
        "SetWindowsHookExA", "SetWindowsHookExW",
    },
    "Anti-debug": {
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
        "NtSetInformationThread",
    },
    "Jaringan": {
        "InternetOpenA", "InternetOpenW", "InternetOpenUrlA", "InternetOpenUrlW",
        "InternetConnectA", "InternetConnectW", "HttpSendRequestA", "HttpSendRequestW",
        "URLDownloadToFileA", "URLDownloadToFileW", "WinHttpOpen", "WinHttpConnect",
        "WinHttpSendRequest", "WSAStartup", "connect", "send", "recv",
    },
    "Enkripsi": {
        "CryptEncrypt", "CryptDecrypt", "CryptAcquireContextA", "CryptAcquireContextW",
        "CryptCreateHash", "BCryptEncrypt", "BCryptDecrypt",
    },
    "Jalankan program": {
        "CreateProcessA", "CreateProcessW", "ShellExecuteA", "ShellExecuteW",
        "ShellExecuteExA", "ShellExecuteExW", "WinExec",
    },
    "Registri": {"RegSetValueExA", "RegSetValueExW"},
}
LOOKUP = {fn: cat for cat, fns in SUSPICIOUS.items() for fn in fns}

MACHINES = {0x14C: "x86 (32-bit)", 0x8664: "x64 (64-bit)", 0x1C0: "ARM", 0xAA64: "ARM64"}
SUBSYSTEMS = {1: "Native", 2: "GUI (jendela)", 3: "Console"}
HIGH_ENTROPY = 7.0
OVERLAY_SAMPLE = 4 * 1024 * 1024
OVERLAY_BIG = 1024 * 1024
EXEC_FLAG = 0x20000000
WRITE_FLAG = 0x80000000


def available() -> bool:
    return True


def run(path: Path, report: Report) -> None:
    pe = pefile.PE(str(path), fast_load=True)
    try:
        pe.parse_data_directories(
            directories=[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            ]
        )
        found = [_header(pe), _sections(pe, report), _imports(pe), _exports(pe)]
        report.sections += [s for s in found if s]
    finally:
        pe.close()


def _header(pe: pefile.PE) -> Section:
    fh, oh = pe.FILE_HEADER, pe.OPTIONAL_HEADER
    compiled = datetime.fromtimestamp(fh.TimeDateStamp, tz=timezone.utc).strftime("%Y-%m-%d")
    dotnet = len(oh.DATA_DIRECTORY) > 14 and oh.DATA_DIRECTORY[14].VirtualAddress != 0
    summary = [
        f"Arsitektur: {MACHINES.get(fh.Machine, hex(fh.Machine))}",
        f"Subsystem: {SUBSYSTEMS.get(oh.Subsystem, oh.Subsystem)}",
        f"Entry point: 0x{oh.AddressOfEntryPoint:X}",
        f"Waktu kompilasi: {compiled} (bisa dipalsukan)",
        f"Jumlah bagian file: {fh.NumberOfSections}",
    ]
    headline = ""
    if dotnet:
        summary.append("Program .NET (CLR) terdeteksi: dekompiler .NET seperti ILSpy lebih cocok daripada Ghidra")
        headline = "Program .NET terdeteksi (bukan kode native biasa)"
    return Section(
        "Header",
        headline=headline,
        summary=summary,
        source="header PE (FILE_HEADER dan OPTIONAL_HEADER), dibaca dengan pefile",
        limit="waktu kompilasi bisa dipalsukan; deteksi .NET hanya dari direktori CLR",
        finding="pengamatan",
    )


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total = len(data)
    return -sum(c / total * math.log2(c / total) for c in Counter(data).values())


def _sections(pe: pefile.PE, report: Report) -> Section:
    rows: list[str] = []
    high = 0
    writable_exec: list[str] = []
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("ascii", "replace")
        entropy = s.get_entropy()
        can_exec = bool(s.Characteristics & EXEC_FLAG)
        can_write = bool(s.Characteristics & WRITE_FLAG)
        flags = ("X" if can_exec else "-") + ("W" if can_write else "-")
        rows.append(f"{name:<8} entropi {entropy:.2f}, ukuran {s.SizeOfRawData:,} byte, izin {flags}")
        if entropy >= HIGH_ENTROPY and s.SizeOfRawData >= 65536:
            high += 1
        if can_exec and can_write:
            writable_exec.append(name)
    summary = rows
    if high:
        summary.append(
            "Entropi 7.0 ke atas berarti isi terlihat acak: biasanya terkompres, terenkripsi, "
            "atau dipack, sehingga import dan string bisa tidak lengkap"
        )
    if writable_exec:
        summary.append("Bagian yang bisa ditulis sekaligus dijalankan (W+X): " + ", ".join(writable_exec))
    parts = []
    if high:
        parts.append(f"{high} bagian file berentropi tinggi (kemungkinan terkompres/dipack)")
    offset = pe.get_overlay_data_start_offset()
    if offset:
        data = pe.__data__
        size = len(data) - offset
        entropy = _entropy(bytes(data[offset : offset + OVERLAY_SAMPLE]))
        summary.append(
            f"Overlay (data setelah bagian terakhir): {size:,} byte, entropi {entropy:.2f} "
            "(dari 4 MB pertama). Biasanya data installer atau tanda tangan digital; "
            "entropi tinggi berarti terkompres atau terenkripsi"
        )
        if size >= OVERLAY_BIG and entropy >= HIGH_ENTROPY:
            parts.append(f"overlay {size:,} byte berentropi tinggi (kemungkinan installer/data terkompres)")
            report.scan_limit = offset
    return Section(
        "Bagian file",
        headline="; ".join(parts),
        summary=summary,
        source="tabel bagian PE dan data setelah bagian terakhir (overlay); entropi dihitung dari isi file",
        limit="entropi tinggi hanya petunjuk, bukan bukti file dipack; overlay diukur dari 4 MB pertama",
        finding="turunan",
    )


def _imports(pe: pefile.PE) -> Section:
    entries = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
    detail: list[str] = []
    hits: list[tuple[str, str]] = []
    for entry in entries:
        dll = entry.dll.decode("ascii", "replace")
        for imp in entry.imports:
            fn = imp.name.decode("ascii", "replace") if imp.name else f"ordinal_{imp.ordinal}"
            detail.append(f"{dll}: {fn}")
            if fn in LOOKUP:
                hits.append((LOOKUP[fn], fn))

    if not detail:
        note = "Tidak ada import terbaca (mungkin dipack)"
        return Section(
            "Import",
            headline=note,
            summary=[note],
            source="tabel import PE (kosong atau tidak terbaca)",
            limit="program yang dipack sering memuat import saat berjalan, jadi daftar ini bisa kosong padahal ada",
            finding="pengamatan",
        )

    by_category: dict[str, list[str]] = {}
    for category, fn in hits:
        by_category.setdefault(category, []).append(fn)
    summary = [f"Total {len(detail)} import dari {len(entries)} DLL"]
    summary += [f"{category}: {', '.join(fns)}" for category, fns in by_category.items()]

    if hits:
        names = [fn for _, fn in hits]
        extra = ", ..." if len(names) > 3 else ""
        headline = f"{len(hits)} import perlu diperhatikan ({', '.join(names[:3])}{extra})"
    else:
        headline = "Tidak ada import yang mencolok"
    return Section(
        "Import",
        headline=headline,
        summary=summary,
        detail=detail,
        source="tabel import PE; daftar lengkap di detail\\import.txt",
        limit="import hanya menunjukkan fungsi yang bisa dipanggil, bukan yang pasti dipakai; kategori mencurigakan berdasar nama saja",
        finding="turunan",
    )


def _exports(pe: pefile.PE) -> Section | None:
    table = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
    if not table:
        return None
    names = [
        sym.name.decode("ascii", "replace") if sym.name else f"ordinal_{sym.ordinal}"
        for sym in table.symbols
    ]
    if not names:
        return None
    more = " ..." if len(names) > 10 else ""
    summary = [f"{len(names)} fungsi diekspor: {', '.join(names[:10])}{more}"]
    return Section(
        "Export",
        summary=summary,
        detail=names,
        source="tabel export PE; daftar lengkap di detail\\export.txt",
        limit="nama export tidak menjelaskan isi atau fungsi sebenarnya",
        finding="pengamatan",
    )