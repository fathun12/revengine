"""Read Unity IL2CPP global-metadata.dat: identifier names and string literals. Pure Python, read-only."""

from __future__ import annotations

import mmap
import re
import struct
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "il2cpp"

MAGIC = b"\xaf\x1b\xb1\xfa"
MAX_LITERALS = 50000
KEYS = {
    "hp", "health", "gold", "money", "coin", "coins", "cash", "exp", "xp", "gem", "gems", "currency", "damage", "ammo", "stamina",
    "mana", "energy", "score", "diamond", "inventory", "level", "lives",
}
TOKEN = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+")
WORTH = re.compile(r"https?://|password|secret|token|apikey|api_key", re.I)
LIMIT = "nama dan string saja; tanpa GameAssembly.dll atau libil2cpp.so tidak terhubung ke alamat kode, dan nama bisa saja tidak dipakai"


def available() -> bool:
    return True


def run(path: Path, report: Report) -> None:
    try:
        with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as d:
            if len(d) < 32 or d[:4] != MAGIC:
                return
            _s, version, lit_off, lit_size, dat_off, dat_size, str_off, str_size = struct.unpack_from("<I7i", d, 0)
            if not 0 < version < 100 or min(lit_off, lit_size, dat_off, dat_size, str_off, str_size) < 0 or max(lit_off + lit_size, dat_off + dat_size, str_off + str_size) > len(d):
                report.sections.append(Section("IL2CPP metadata", summary=[f"Header tidak masuk akal (versi {version}); format ini mungkin belum didukung"], source="header global-metadata.dat", limit=LIMIT, finding="tidak diketahui"))
                return
            names = [s.decode("utf-8", "replace") for s in bytes(d[str_off : str_off + str_size]).split(b"\0") if s]
            literals = []
            for i in range(min(lit_size // 8, MAX_LITERALS)):
                length, index = struct.unpack_from("<II", d, lit_off + i * 8)
                if index + length <= dat_size:
                    literals.append(bytes(d[dat_off + index : dat_off + index + length]).decode("utf-8", "replace"))
    except (OSError, ValueError, struct.error) as exc:
        report.sections.append(Section("IL2CPP metadata", summary=[f"Gagal membaca: {exc}"], source="global-metadata.dat", limit=LIMIT, finding="tidak diketahui"))
        return
    unique = sorted(set(names), key=lambda n: (len(n), n))
    hits = [n for n in unique if any(t.lower() in KEYS for t in TOKEN.findall(n))]
    worth = [s[:160] for s in literals if WORTH.search(s)]
    summary = [
        f"Metadata IL2CPP versi {version}: {len(unique):,} nama unik, {len(literals):,} string literal",
        f"{len(hits)} nama berbau trainer (HP, gold, money, exp, dan sejenisnya): " + ", ".join(hits[:40]) + (" ..." if len(hits) > 40 else ""),
    ]
    if worth:
        summary.append(f"{len(worth)} string literal menarik (URL, kata kunci rahasia): " + " | ".join(worth[:8]))
    summary.append("Langkah berikut: minta daftar nama lengkap dari detail, lalu cocokkan dengan kode lewat GameAssembly.dll atau libil2cpp.so di Ghidra")
    report.sections.append(
        Section(
            "IL2CPP metadata", headline=f"Unity IL2CPP v{version}: {len(hits)} nama berbau trainer", summary=summary,
            detail=[f"nama {n}" for n in hits] + [f"literal {s}" for s in worth] + [f"semua {n}" for n in unique[:20000]],
            source="tabel string dan string literal di global-metadata.dat", limit=LIMIT, finding="turunan",
        )
    )