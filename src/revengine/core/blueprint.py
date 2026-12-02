"""Blueprint builder: one pasteable markdown file per feature (flow, evidence, rebuild instructions)."""

from __future__ import annotations

import re
from pathlib import Path

from revengine.core import flow
from revengine.core.config import WORKSPACE

MAX_EVIDENCE = 120

INSTRUCTIONS = [
    "Kamu akan membantuku membuat fitur serupa di proyekku sendiri. Aku belum berpengalaman menulis kode,",
    "jadi pakai bahasa Indonesia sederhana dan pandu aku langkah demi langkah.",
    "",
    "1. Jelaskan dulu cara kerja fitur ini dalam beberapa kalimat, hanya berdasarkan bukti di atas.",
    "   Tandai mana yang pasti (ada buktinya) dan mana yang masih dugaan.",
    "2. Tanyakan bahasa dan framework proyekku sebelum menulis kode.",
    "3. Tulis ulang dari nol dengan gayamu sendiri. Jangan menyalin kode di atas.",
    "4. Kalau butuh berkas atau bagian lain dari laporan, sebutkan namanya dan alasannya.",
    "",
    "Catatan: hanya untuk perangkat lunak milikku sendiri atau yang boleh dianalisis.",
]


def build(root: Path, term: str) -> str:
    feature, trace = flow.feature_sections(Path(root), term)
    lines = [
        f"# Cetak biru: {term}",
        f"Sumber: {Path(root).name}",
        "",
        "## Ringkasan",
        f"- {feature.headline}",
        f"- {trace.headline}",
        "",
        "## Alur pemanggilan",
        *trace.summary,
        "",
        "## Berkas dan kode bukti",
        *feature.summary,
        "",
        *feature.detail[:MAX_EVIDENCE],
        "",
        "## Bukti dan batasan",
        f"- Bukti berkas: {feature.source}",
        f"- Batasan berkas: {feature.limit}",
        f"- Bukti alur: {trace.source}",
        f"- Batasan alur: {trace.limit}",
        "",
        "## Instruksi untuk AI",
        *INSTRUCTIONS,
    ]
    return "\n".join(lines) + "\n"


def write(root: Path, term: str) -> Path:
    out_dir = WORKSPACE / "blueprints"
    out_dir.mkdir(parents=True, exist_ok=True)
    slug = re.sub(r"[^\w-]+", "-", f"{Path(root).name}-{term}").strip("-").lower()
    path = out_dir / f"{slug}.md"
    path.write_text(build(root, term), encoding="utf-8")
    return path