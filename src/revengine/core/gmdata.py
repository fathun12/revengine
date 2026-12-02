"""Read-only helpers for GameMaker data.win (FORM container): chunk list and script names."""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path
from struct import unpack
from typing import BinaryIO

SCRIPT_RX = re.compile(rb"gml_Script_[A-Za-z0-9_.:]{2,80}")
MAX_STRG = 64 * 1024 * 1024


def _chunks(f: BinaryIO) -> Iterator[tuple[str, int, int]]:
    """Yield (chunk id, data start, data size) for every top-level chunk."""
    head = f.read(8)
    if len(head) < 8 or head[:4] != b"FORM":
        return
    end = 8 + unpack("<I", head[4:])[0]
    pos = 8
    while pos + 8 <= end:
        f.seek(pos)
        h = f.read(8)
        if len(h) < 8:
            return
        size = unpack("<I", h[4:])[0]
        yield h[:4].decode("ascii", "replace"), pos + 8, size
        pos += 8 + size


def chunk_ids(path: Path) -> list[str]:
    try:
        with Path(path).open("rb") as f:
            return [cid for cid, _, _ in _chunks(f)]
    except OSError:
        return []


def string_chunk(path: Path) -> bytes:
    try:
        with Path(path).open("rb") as f:
            for cid, start, size in _chunks(f):
                if cid == "STRG":
                    f.seek(start)
                    return f.read(min(size, MAX_STRG))
    except OSError:
        pass
    return b""


def script_names(path: Path) -> list[str]:
    """Full script names as written in data.win, for example gml_Script_budget_money_change."""
    found = {m.decode("ascii") for m in SCRIPT_RX.findall(string_chunk(path))}
    return sorted(found)


def pick(names: list[str], keywords: list[str], limit: int = 300) -> list[str]:
    if not keywords:
        return []
    rx = re.compile("|".join(re.escape(k) for k in keywords), re.I)
    return [n for n in names if rx.search(n)][:limit]