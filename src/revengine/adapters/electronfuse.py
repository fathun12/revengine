"""Read Electron fuses and version strings from an Electron executable (PE, ELF, Mach-O). Pure Python, read-only."""

from __future__ import annotations

import mmap
import re
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "electronfuse"

SENTINEL = b"dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX"
MIN_SIZE = 1024 * 1024
VERSION = re.compile(rb"(?:Electron|Chrome)/(\d+(?:\.\d+){2,3})")
LIMIT = "urutan dan nama fuse ditulis dari ingatan, bukan sumber resmi; hanya exe utama dibaca (di macOS fuse ada di Electron Framework); keadaan fuse tidak membuktikan aplikasi bisa dieksploitasi"
FUSES = (
    "RunAsNode",
    "EnableCookieEncryption",
    "EnableNodeOptionsEnvironmentVariable",
    "EnableNodeCliInspectArguments",
    "EnableEmbeddedAsarIntegrityValidation",
    "OnlyLoadAppFromAsar",
    "LoadBrowserProcessSpecificV8Snapshot",
    "GrantFileProtocolExtraPrivileges",
)
STATE = {0x30: "nonaktif", 0x31: "aktif", 0x72: "dihapus"}
RISKY = {
    "RunAsNode": ("aktif", "exe bisa dijalankan sebagai Node biasa lewat ELECTRON_RUN_AS_NODE"),
    "EnableNodeOptionsEnvironmentVariable": ("aktif", "variabel NODE_OPTIONS dari lingkungan dipakai"),
    "EnableNodeCliInspectArguments": ("aktif", "debugger bisa dipasang lewat --inspect"),
    "EnableEmbeddedAsarIntegrityValidation": ("nonaktif", "isi app.asar bisa diganti tanpa terdeteksi"),
    "OnlyLoadAppFromAsar": ("nonaktif", "aplikasi bisa dimuat dari folder app biasa"),
}


def available() -> bool:
    return True


def _version(d, marker: bytes) -> str | None:
    pos = d.find(marker)
    for _ in range(50):
        if pos < 0:
            return None
        m = VERSION.match(d[pos : pos + 40])
        if m:
            return m.group(1).decode()
        pos = d.find(marker, pos + 1)
    return None


def _fuses(d) -> list[int] | None:
    pos = d.find(SENTINEL)
    for _ in range(10):
        if pos < 0:
            return None
        at = pos + len(SENTINEL)
        wire, count = d[at], d[at + 1]
        states = d[at + 2 : at + 2 + count]
        if wire == 1 and 0 < count <= 32 and len(states) == count and all(b in STATE for b in states):
            return list(states)
        pos = d.find(SENTINEL, pos + 1)
    return None


def run(path: Path, report: Report) -> None:
    try:
        if path.stat().st_size < MIN_SIZE:
            return
        with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as d:
            states = _fuses(d)
            electron, chrome = _version(d, b"Electron/"), _version(d, b"Chrome/")
    except (OSError, ValueError, IndexError):
        return
    if states is None and not (electron and chrome):
        return
    summary = []
    if electron:
        summary.append(f"Versi Electron: {electron}")
    if chrome:
        summary.append(f"Versi Chromium: {chrome}")
    risky: list[str] = []
    if states:
        rows = []
        for i, b in enumerate(states):
            name = FUSES[i] if i < len(FUSES) else f"fuse ke-{i}"
            rows.append(f"{name}: {STATE[b]}")
            if name in RISKY and STATE[b] == RISKY[name][0]:
                risky.append(f"{name} {STATE[b]}: {RISKY[name][1]}")
        summary += ["Fuse (pengaman bawaan Electron):"] + rows
        if risky:
            summary += ["Perlu diperhatikan:"] + risky
    else:
        summary.append("Penanda fuse tidak ditemukan atau tidak terbaca")
    headline = f"Electron {electron or '?'}: " + (f"{len(risky)} fuse perlu diperhatikan" if states else "fuse tidak terbaca")
    report.sections.append(
        Section(
            "Electron fuse", headline=headline, summary=summary,
            source="penanda fuse (sentinel) dan teks versi di dalam exe", limit=LIMIT, finding="dugaan" if states else "pengamatan",
        )
    )