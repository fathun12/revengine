"""PE signature blob (Authenticode) and import hash. Pure Python with pefile, read-only; signatures are NOT verified."""

from __future__ import annotations

import hashlib
import re
import struct
from pathlib import Path

import pefile

from revengine.core.report import Report, Section

NAME = "pecert"

NAME_PATTERN = re.compile(rb"\x55\x04([\x03\x0a])[\x0c\x13]([\x01-\x7f])", re.S)
LIMIT = "tanda tangan tidak diverifikasi; nama diambil dari pola byte, bukan parse sertifikat penuh"


def available() -> bool:
    return True


def run(path: Path, report: Report) -> None:
    try:
        pe = pefile.PE(str(path), fast_load=True)
    except (pefile.PEFormatError, OSError):
        return
    try:
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        data = pe.__data__
        dirs = pe.OPTIONAL_HEADER.DATA_DIRECTORY
        off, size = (dirs[4].VirtualAddress, dirs[4].Size) if len(dirs) > 4 else (0, 0)
        found = []
        if size and off + size <= len(data) and size >= 8:
            raw = bytes(data[off : off + size])
            length, revision, ctype = struct.unpack_from("<IHH", raw, 0)
            body = raw[8 : min(length, len(raw))]
            names, seen = [], set()
            for m in NAME_PATTERN.finditer(body):
                text = body[m.end() : m.end() + m.group(2)[0]].decode("utf-8", "replace")
                tag = "CN" if m.group(1) == b"\x03" else "O"
                label = f"{tag}={text}"
                if label not in seen:
                    seen.add(label)
                    names.append(label)
            kind = "PKCS#7 (Authenticode)" if ctype == 2 else f"jenis 0x{ctype:x}"
            summary = [f"Blok tanda tangan: ada, {size:,} byte, {kind}, revisi 0x{revision:x}", f"SHA-256 blok tanda tangan: {hashlib.sha256(body).hexdigest()}"]
            if names:
                summary.append("Nama dalam sertifikat: " + ", ".join(names[:12]))
            found.append(Section("Tanda tangan PE", headline=f"Bertanda tangan ({', '.join(names[:2]) or 'nama tidak terbaca'})", summary=summary, source="data directory Security di header PE", limit=LIMIT, finding="turunan"))
        else:
            found.append(Section("Tanda tangan PE", summary=["Tidak ada blok tanda tangan Authenticode"], source="data directory Security di header PE", limit="tanda tangan bisa saja ada di katalog Windows terpisah", finding="pengamatan"))
        try:
            imphash = pe.get_imphash()
        except (AttributeError, ValueError):
            imphash = ""
        if imphash:
            found.append(Section("Import hash", summary=[f"imphash (MD5 dari urutan import, seperti VirusTotal): {imphash}"], source="tabel import PE", limit="sama untuk program dari keluarga kompilasi yang mirip; bukan bukti file sama", finding="turunan"))
        report.sections += found
    finally:
        pe.close()