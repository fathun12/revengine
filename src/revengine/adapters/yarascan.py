"""Scan a file with YARA rules: built-in ones (packers, crypto constants, keys, miners) plus your own in the rules folder. Read-only."""

from __future__ import annotations

import functools
import importlib.util
from pathlib import Path

from revengine.core.config import PROJECT_ROOT
from revengine.core.report import Report, Section

NAME = "yarascan"

RULES_DIR = PROJECT_ROOT / "rules"
MAX_BYTES = 1 << 30
TIMEOUT = 60
SHOWN = 12
LIMIT = (
    "aturan bawaan ditulis dari ingatan dan baru teruji data tiruan; cocok berarti pola ada di berkas, bukan bukti fungsinya; "
    "sering positif palsu pada pustaka (kripto, kunci PEM); nama bagian packer bisa dipalsukan; berkas di atas 1 GB dilewati"
)

SECTION_PACKERS = {
    "Packer_Themida": ("Themida/WinLicense", [".themida", ".winlice"]),
    "Packer_VMProtect": ("VMProtect", [".vmp0", ".vmp1"]),
    "Packer_ASPack": ("ASPack", [".aspack", ".adata"]),
    "Packer_MPRESS": ("MPRESS", [".MPRESS1", ".MPRESS2"]),
    "Packer_Enigma": ("Enigma Protector", [".enigma1", ".enigma2"]),
    "Packer_PECompact": ("PECompact", ["PECompact2"]),
    "Packer_Petite": ("Petite", [".petite"]),
    "Packer_NsPack": ("NsPack", [".nsp0", ".nsp1"]),
}

FIXED = """
rule Packer_UPX {
    meta:
        category = "packer"
        description = "UPX (bagian UPX0/UPX1 atau penanda UPX!)"
    strings:
        $a = "UPX0"
        $b = "UPX1"
        $c = "UPX!"
    condition:
        ($a and $b) or $c
}

rule Konstanta_AES {
    meta:
        category = "kripto"
        description = "tabel S-box AES: kode diduga memakai AES (bisa dari pustaka bawaan)"
    strings:
        $a = { 63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76 }
    condition:
        $a
}

rule Konstanta_SHA256 {
    meta:
        category = "kripto"
        description = "konstanta awal SHA-256: kode diduga menghitung SHA-256"
    strings:
        $a = { 98 2F 8A 42 91 44 37 71 CF FB C0 B5 A5 DB B5 E9 }
    condition:
        $a
}

rule Konstanta_MD5 {
    meta:
        category = "kripto"
        description = "tabel konstanta MD5: kode diduga menghitung MD5"
    strings:
        $a = { 78 A4 6A D7 56 B7 C7 E8 }
    condition:
        $a
}

rule Konstanta_CRC32 {
    meta:
        category = "kripto"
        description = "tabel CRC-32: kode diduga menghitung CRC-32"
    strings:
        $a = { 00 00 00 00 96 30 07 77 2C 61 0E EE }
    condition:
        $a
}

rule Kunci_Privat_Tertanam {
    meta:
        category = "rahasia"
        description = "teks penanda kunci privat PEM (bisa hanya pengurai PEM milik pustaka)"
    strings:
        $a = "-----BEGIN RSA PRIVATE KEY-----"
        $b = "-----BEGIN PRIVATE KEY-----"
        $c = "-----BEGIN OPENSSH PRIVATE KEY-----"
        $d = "-----BEGIN EC PRIVATE KEY-----"
    condition:
        any of them
}

rule Penambang_Kripto {
    meta:
        category = "perilaku"
        description = "alamat kolam penambangan atau nama penambang dikenal"
    strings:
        $a = "stratum+tcp://" ascii wide
        $b = "stratum+ssl://" ascii wide
        $c = "xmrig" nocase
    condition:
        any of them
}
"""


def available() -> bool:
    return importlib.util.find_spec("yara") is not None


def _source() -> str:
    parts = [FIXED]
    for rule, (label, names) in SECTION_PACKERS.items():
        strs = "\n".join(f'        $s{i} = "{n}"' for i, n in enumerate(names))
        parts.append(
            f'rule {rule} {{\n    meta:\n        category = "packer"\n        description = "{label} (nama bagian PE)"\n'
            f"    strings:\n{strs}\n    condition:\n        uint16(0) == 0x5A4D and any of them\n}}\n"
        )
    return "\n".join(parts)


@functools.lru_cache(maxsize=1)
def _builtin():
    import yara

    return yara.compile(source=_source())


def _user(folder: Path) -> tuple[list, list[str]]:
    import yara

    files = sorted([*folder.glob("*.yar"), *folder.glob("*.yara")]) if folder.is_dir() else []
    compiled: list = []
    errors: list[str] = []
    for p in files:
        try:
            compiled.append(yara.compile(filepath=str(p)))
        except yara.Error as exc:
            errors.append(f"{p.name}: {exc}")
    return compiled, errors


def run(path: Path, report: Report) -> None:
    import yara

    try:
        size = path.stat().st_size
    except OSError:
        return
    source = "pemindaian YARA (yara-python) dengan aturan bawaan dan folder rules"
    if size > MAX_BYTES:
        report.sections.append(
            Section("Aturan YARA", summary=[f"Dilewati: berkas {size:,} byte melebihi batas {MAX_BYTES:,} byte"], source=source, limit=LIMIT, finding="tidak diketahui")
        )
        return
    user, errors = _user(RULES_DIR)
    notes = [f"Aturan pengguna gagal dikompilasi: {e}" for e in errors]
    hits = []
    for origin, rules in [("bawaan", _builtin())] + [("pengguna", r) for r in user]:
        try:
            hits += [(origin, m) for m in rules.match(filepath=str(path), timeout=TIMEOUT)]
        except (yara.Error, OSError) as exc:
            notes.append(f"Pemindaian aturan {origin} gagal: {exc}")
    if not hits and not notes:
        return
    lines = []
    for origin, m in hits:
        desc = m.meta.get("description", "")
        spots = [f"{s.identifier}@0x{s.instances[0].offset:X}" for s in m.strings[:3] if s.instances]
        lines.append(f"[{origin}] {m.rule}" + (f": {desc}" if desc else "") + (f" ({', '.join(spots)})" if spots else ""))
    headline = ""
    if hits:
        names = ", ".join(m.rule for _o, m in hits[:3])
        headline = f"YARA: {len(hits)} aturan cocok ({names}{', ...' if len(hits) > 3 else ''})"
    summary = lines[:SHOWN] + ([f"... (+{len(lines) - SHOWN} lagi, lihat detail)"] if len(lines) > SHOWN else []) + notes
    report.sections.append(
        Section(
            "Aturan YARA", headline=headline, summary=summary, detail=lines + notes,
            source=source, limit=LIMIT, finding="dugaan" if hits else "tidak diketahui",
        )
    )