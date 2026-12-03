"""Read a Windows shortcut (.lnk): target, arguments, working folder, flags. Pure Python, read-only; the shortcut is never opened."""

from __future__ import annotations

import re
import struct
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "lnk"

CLSID = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
SHOW = {1: "normal", 3: "maksimal", 7: "diminimalkan"}
SUSPICIOUS = re.compile(r"-e(nc|ncodedcommand)\b|powershell|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|https?://|-w(indowstyle)?\s+hidden", re.I)
LIMIT = "hanya isi pintasan; tidak membuktikan niat jahat; bagian ID list (shell item) tidak diurai"


def available() -> bool:
    return True


def run(path: Path, report: Report) -> None:
    try:
        with path.open("rb") as f:
            d = f.read(1_000_000)
        if len(d) < 76 or d[:4] != b"L\x00\x00\x00" or d[4:20] != CLSID:
            return
        flags = struct.unpack_from("<I", d, 20)[0]
        size = struct.unpack_from("<I", d, 52)[0]
        show = struct.unpack_from("<I", d, 60)[0]
        p = 76
        if flags & 0x01:
            p += 2 + struct.unpack_from("<H", d, p)[0]
        target = ""
        if flags & 0x02:
            li_size = struct.unpack_from("<I", d, p)[0]
            li_flags = struct.unpack_from("<I", d, p + 8)[0]
            if li_flags & 1:
                start = p + struct.unpack_from("<I", d, p + 16)[0]
                target = d[start : d.index(b"\0", start)].decode("latin-1")
            p += li_size
        unicode = bool(flags & 0x80)
        strings: dict[str, str] = {}
        for bit, label in ((0x04, "Nama"), (0x08, "Jalur relatif"), (0x10, "Folder kerja"), (0x20, "Argumen"), (0x40, "Ikon")):
            if flags & bit:
                n = struct.unpack_from("<H", d, p)[0]
                p += 2
                if unicode:
                    strings[label] = d[p : p + 2 * n].decode("utf-16-le", "replace")
                    p += 2 * n
                else:
                    strings[label] = d[p : p + n].decode("latin-1")
                    p += n
    except (OSError, ValueError, struct.error, IndexError) as exc:
        report.sections.append(Section("Pintasan LNK", summary=[f"Gagal membaca: {exc}"], source="header LNK", limit=LIMIT, finding="tidak diketahui"))
        return
    summary = [f"Target: {target or strings.get('Jalur relatif', 'tidak tercatat')}", f"Ukuran target tercatat: {size:,} byte", f"Jendela: {SHOW.get(show, show)}"]
    summary += [f"{k}: {v[:300]}" for k, v in strings.items()]
    flagged = bool(SUSPICIOUS.search(target + " " + strings.get("Argumen", "")))
    if flagged:
        summary.append("Argumen atau target memuat pola yang sering dipakai untuk menjalankan perintah tersembunyi atau mengunduh")
    report.sections.append(
        Section(
            "Pintasan LNK", headline="Pintasan LNK mencurigakan: " + (target or "?") if flagged else "Pintasan LNK: " + (target or "?"), summary=summary,
            source="header ShellLink, LinkInfo, dan StringData", limit=LIMIT, finding="pengamatan",
        )
    )