"""Uniform report model. Every analyzer fills Sections; renderers read them."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path

from revengine.core.detect import Kind
from revengine.core.walk import iter_files


FINDINGS = ("pengamatan", "turunan", "dugaan", "tidak diketahui")


@dataclass
class Section:
    name: str
    summary: list[str] = field(default_factory=list)  # Level 1: short, goes in the main report
    detail: list[str] = field(default_factory=list)  # Level 2: saved separately, asked on demand
    headline: str = ""  # one-line takeaway shown on the CLI result screen
    source: str = ""  # evidence: where in the file or tool output this came from
    limit: str = ""  # what this finding does NOT prove
    finding: str = ""  # one of FINDINGS, or "" when not marked yet

    def __post_init__(self) -> None:
        if self.finding and self.finding not in FINDINGS:
            raise ValueError(f"finding must be one of {FINDINGS}, got {self.finding!r}")

    @property
    def slug(self) -> str:
        return self.name.lower().replace(" ", "-")


@dataclass
class Report:
    file: str
    kind: Kind
    size: int
    sha256: str
    sections: list[Section] = field(default_factory=list)
    workdir: Path | None = None  # folder where this analysis writes its files
    scan_limit: int | None = None  # set by an analyzer: only this many bytes are worth scanning for strings
    source_url: str = ""  # set by the web UI reader: the page address that was read
    markdown: str = ""  # set by the web UI reader: the page content as Markdown (Firecrawl style)
    ui_md: str = ""  # set by the web UI reader: element tree with layout, colors, transitions and animations

    @property
    def report_id(self) -> str:
        return f"{self.file}-{self.sha256[:8]}"

    @classmethod
    def for_file(cls, path: str | Path, kind: Kind) -> Report:
        path = Path(path)
        digest = hashlib.sha256()
        size = 0
        if path.is_dir():
            for p in iter_files(path):
                n = p.stat().st_size
                size += n
                digest.update(f"{p.relative_to(path).as_posix()}:{n}\n".encode())
        else:
            size = path.stat().st_size
            with path.open("rb") as f:
                for chunk in iter(lambda: f.read(1024 * 1024), b""):
                    digest.update(chunk)
        return cls(
            file=path.name,
            kind=kind,
            size=size,
            sha256=digest.hexdigest(),
        )

    def to_dict(self, with_detail: bool = False) -> dict:
        return {
            "report_id": self.report_id,
            "file": self.file,
            "kind": self.kind.name,
            "label": self.kind.value,
            "size": self.size,
            "sha256": self.sha256,
            "sections": [
                {
                    "id": f"{self.report_id}/{s.slug}",
                    "name": s.name,
                    "headline": s.headline,
                    "summary": s.summary,
                    "source": s.source,
                    "limit": s.limit,
                    "finding": s.finding,
                    **({"detail": s.detail} if with_detail else {}),
                }
                for s in self.sections
            ],
        }