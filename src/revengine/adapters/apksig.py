"""Describe how an APK is signed: v1 (META-INF), v2/v3/v3.1 (APK Signing Block). Pure Python, read-only; certificates are not verified."""

from __future__ import annotations

import re
import struct
import zipfile
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "apksig"

BLOCK_MAGIC = b"APK Sig Block 42"
IDS = {0x7109871A: "v2", 0xF05368C0: "v3", 0x1B93AD61: "v3.1"}
LIMIT = "hanya keberadaan tanda tangan; sertifikat dan keabsahannya tidak diperiksa"


def available() -> bool:
    return True


def _block_ids(path: Path) -> list[int]:
    with path.open("rb") as f:
        size = f.seek(0, 2)
        f.seek(max(0, size - 65557))
        tail = f.read()
        eocd = tail.rfind(b"PK\x05\x06")
        if eocd < 0:
            return []
        cd_off = struct.unpack_from("<I", tail, eocd + 16)[0]
        if cd_off < 32:
            return []
        f.seek(cd_off - 24)
        end = f.read(24)
        if end[8:] != BLOCK_MAGIC:
            return []
        total = struct.unpack("<Q", end[:8])[0]
        if total < 24 or total > cd_off - 8:
            return []
        f.seek(cd_off - total - 8 + 8)
        region = f.read(total - 24)
    ids, p = [], 0
    while p + 12 <= len(region):
        length = struct.unpack_from("<Q", region, p)[0]
        if length < 4:
            break
        ids.append(struct.unpack_from("<I", region, p + 8)[0])
        p += 8 + length
    return ids


def run(path: Path, report: Report) -> None:
    try:
        with zipfile.ZipFile(path) as z:
            v1 = [n for n in z.namelist() if re.match(r"META-INF/[^/]+\.(RSA|DSA|EC)$", n, re.I)]
        ids = _block_ids(path)
    except (OSError, zipfile.BadZipFile, struct.error) as exc:
        report.sections.append(Section("Tanda tangan APK", summary=[f"Gagal membaca: {exc}"], source="arsip APK", limit=LIMIT, finding="tidak diketahui"))
        return
    schemes = (["v1"] if v1 else []) + [IDS[i] for i in ids if i in IDS]
    others = [f"0x{i:08x}" for i in ids if i not in IDS]
    summary = ["Skema tanda tangan: " + (", ".join(schemes) if schemes else "tidak ada")]
    if v1:
        summary.append("Berkas tanda tangan v1: " + ", ".join(v1))
    if others:
        summary.append("Blok tambahan di signing block: " + ", ".join(others))
    if not schemes:
        summary.append("APK tidak ditandatangani: Android tidak akan memasangnya")
    elif schemes == ["v1"]:
        summary.append("Hanya v1: rentan manipulasi isi (masalah Janus pada Android lama) dan tidak diterima untuk targetSdk 30 ke atas")
    report.sections.append(
        Section(
            "Tanda tangan APK", headline="Tanda tangan: " + (", ".join(schemes) if schemes else "TIDAK ADA"), summary=summary,
            source="entri META-INF/*.RSA|DSA|EC dan APK Signing Block sebelum central directory", limit=LIMIT, finding="pengamatan",
        )
    )