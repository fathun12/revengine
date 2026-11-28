"""Compact Markdown report (Level 1). Details are listed, not included."""

from __future__ import annotations

from revengine.core.report import Report


def render(report: Report) -> str:
    out = [
        f"# Laporan revengine: {report.file}",
        f"- Jenis: {report.kind.value}",
        f"- Ukuran: {report.size:,} byte",
        f"- SHA-256: {report.sha256}",
    ]
    for section in report.sections:
        out += ["", f"## {section.name}", *[f"- {line}" for line in section.summary]]

    with_detail = [s for s in report.sections if s.detail]
    if with_detail:
        out += ["", "## Detail yang tersedia (belum disertakan, minta bagian yang perlu)"]
        out += [f"- {s.slug}: {len(s.detail)} baris (file detail\\{s.slug}.txt)" for s in with_detail]
    return "\n".join(out) + "\n"