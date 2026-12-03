"""Pull printable strings out of any file and keep the interesting ones."""

from __future__ import annotations

import re
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "strings"
MAX_BYTES = 64 * 1024 * 1024
MAX_DETAIL = 20000

ASCII_RE = re.compile(rb"[\x20-\x7e]{5,}")
UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")

# group name -> (pattern, keep the whole string instead of just the match)
PATTERNS = {
    "URL": (re.compile(r"https?://[^\s\"'<>]+"), False),
    "IP": (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), False),
    "PATH": (re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:\\(?:[\w.$~-]+\\)+[\w.$~-]*|(?<![A-Za-z0-9])[A-Za-z]:\\[\w.$~-]+\.\w{1,5}\b"), False),
    "REGISTRY": (re.compile(r"(?:HKEY_[A-Z_]+|HKLM|HKCU)\\[^\"<>]*"), False),
    "DLL": (re.compile(r"\b[\w.-]+\.dll\b", re.I), False),
    "KEYWORD": (
        re.compile(r"(?<![A-Za-z])(?:password|passwd|token|secret|api[_-]?key|license|serial|cmd\.exe|powershell)(?![A-Za-z])", re.I),
        True,
    ),
}


def available() -> bool:
    return True


def _valid_ip(text: str) -> bool:
    parts = [int(p) for p in text.split(".")]
    looks_like_version = parts[3] == 0
    return all(p <= 255 for p in parts) and parts[0] != 0 and not looks_like_version


def _extract(data: bytes) -> list[str]:
    found = [m.decode("ascii") for m in ASCII_RE.findall(data)]
    found += [m.decode("utf-16le") for m in UTF16_RE.findall(data)]
    return list(dict.fromkeys(found))


def _classify(strings: list[str]) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = {name: [] for name in PATTERNS}
    for text in strings:
        for name, (pattern, whole) in PATTERNS.items():
            match = pattern.search(text)
            if not match:
                continue
            value = text[:120] if whole else match.group(0)
            if name == "IP" and not _valid_ip(value):
                continue
            if name == "KEYWORD" and ("SPDX-License-Identifier" in text or "Copyright" in text or text.startswith("License")):
                continue
            if name == "PATH" and (".cargo\\registry" in value or "\\rustc\\" in value):
                continue
            if name == "URL" and any(c in value for c in "${}`"):
                continue
            groups[name].append(value)
    return {name: list(dict.fromkeys(values)) for name, values in groups.items() if values}


def run(path: Path, report: Report) -> None:
    limit = min(MAX_BYTES, report.scan_limit or MAX_BYTES)
    with path.open("rb") as f:
        data = f.read(limit)
    strings = _extract(data)
    groups = _classify(strings)
    total = sum(len(values) for values in groups.values())

    summary = [f"{len(strings)} string unik ditemukan"]
    if path.stat().st_size > limit:
        summary.append(f"Catatan: hanya {limit / 1024 / 1024:.1f} MB pertama yang dibaca (sisanya overlay terkompres atau terlalu besar)")
    for name, values in groups.items():
        shown = " | ".join(v[:100] for v in values[:5])
        more = f" (+{len(values) - 5} lagi)" if len(values) > 5 else ""
        summary.append(f"{name} ({len(values)}): {shown}{more}")

    detail: list[str] = []
    for name, values in groups.items():
        detail += [f"== {name} ==", *values, ""]
    detail += ["== SEMUA STRING ==", *strings[:MAX_DETAIL]]
    if len(strings) > MAX_DETAIL:
        detail.append(f"... dipotong, total {len(strings)} string")

    counts = ", ".join(f"{len(values)} {name}" for name, values in groups.items())
    headline = f"{total} string menarik ({counts})" if total else "Tidak ada string menarik"
    report.sections.append(
        Section(
            "Strings",
            headline=headline,
            summary=summary,
            detail=detail,
            source="teks ASCII dan UTF-16 (minimal 5 karakter) dari isi file, dikelompokkan dengan regex",
            limit="string terenkripsi atau dibangun saat berjalan tidak terlihat; sebagian derau disaring, jadi ada yang mungkin ikut terbuang",
            finding="turunan",
        )
    )