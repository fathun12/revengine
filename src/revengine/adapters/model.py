"""Describe AI model files (GGUF metadata, safetensors header) without loading any weights. Pure Python, read-only."""

from __future__ import annotations

import json
import struct
from collections import Counter
from math import prod
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "model"

FIXED = {0: ("B", 1), 1: ("b", 1), 2: ("H", 2), 3: ("h", 2), 4: ("I", 4), 5: ("i", 4), 6: ("f", 4), 7: ("?", 1), 10: ("Q", 8), 11: ("q", 8), 12: ("d", 8)}
MAX_KV = 10000
MAX_HEADER = 100_000_000
KEY_HINTS = ("general.architecture", "general.name", "general.file_type", "general.quantization_version", "tokenizer.ggml.model")
KEY_SUFFIX = (".context_length", ".embedding_length", ".block_count", ".attention.head_count", ".vocab_size")


def available() -> bool:
    return True


def _value(d: bytes, p: int, t: int) -> tuple[object, int]:
    if t in FIXED:
        fmt, size = FIXED[t]
        return struct.unpack_from("<" + fmt, d, p)[0], p + size
    if t == 8:
        n = struct.unpack_from("<Q", d, p)[0]
        return d[p + 8 : p + 8 + n].decode("utf-8", "replace"), p + 8 + n
    if t == 9:
        et, n = struct.unpack_from("<IQ", d, p)
        p += 12
        if et in FIXED:
            return f"[{n} nilai]", p + FIXED[et][1] * n
        for _ in range(n):
            _, p = _value(d, p, et)
        return f"[{n} nilai]", p
    raise ValueError(f"tipe nilai GGUF tidak dikenal: {t}")


def _gguf(path: Path) -> Section:
    limit = "hanya metadata; bobot tidak dibaca; daftar tensor tidak dirinci"
    with path.open("rb") as f:
        d = f.read(64 * 1024 * 1024)
    version, tensors, kvs = struct.unpack_from("<IQQ", d, 4)
    if version < 2:
        return Section("Model GGUF", summary=[f"GGUF versi {version} tidak didukung (minimal 2)"], source="header GGUF", limit=limit, finding="tidak diketahui")
    p = 24
    pairs: list[tuple[str, object]] = []
    note = ""
    try:
        for _ in range(min(kvs, MAX_KV)):
            n = struct.unpack_from("<Q", d, p)[0]
            key = d[p + 8 : p + 8 + n].decode("utf-8", "replace")
            p += 8 + n
            t = struct.unpack_from("<I", d, p)[0]
            val, p = _value(d, p + 4, t)
            pairs.append((key, val))
    except (struct.error, ValueError) as exc:
        note = f"Metadata terpotong atau tidak terbaca setelah {len(pairs)} entri ({exc})"
    key_rows = [f"{k}: {str(v)[:120]}" for k, v in pairs if k in KEY_HINTS or k.endswith(KEY_SUFFIX)]
    summary = [f"GGUF versi {version}, {tensors:,} tensor, {kvs} entri metadata"] + key_rows
    if note:
        summary.append(note)
    arch = next((v for k, v in pairs if k == "general.architecture"), "?")
    return Section(
        "Model GGUF", headline=f"Model GGUF, arsitektur {arch}, {tensors:,} tensor", summary=summary,
        detail=[f"{k}: {str(v)[:200]}" for k, v in pairs], source="header dan pasangan kunci-nilai metadata GGUF", limit=limit, finding="pengamatan",
    )


def _safetensors(path: Path) -> Section | None:
    limit = "hanya header JSON; bobot tidak dibaca; isi metadata tidak diverifikasi"
    with path.open("rb") as f:
        n = int.from_bytes(f.read(8), "little")
        if not 2 <= n <= MAX_HEADER:
            return None
        raw = f.read(n)
    try:
        header = json.loads(raw)
    except ValueError:
        return Section("Model safetensors", summary=["Header JSON tidak terbaca"], source="8 byte pertama dan header JSON", limit=limit, finding="tidak diketahui")
    meta = header.pop("__metadata__", {})
    tensors = {k: v for k, v in header.items() if isinstance(v, dict)}
    dtypes = Counter(v.get("dtype", "?") for v in tensors.values())
    params = sum(prod(v.get("shape", [0])) for v in tensors.values())
    lines = [f"{k} {v.get('dtype', '?')} {v.get('shape')}" for k, v in tensors.items()]
    summary = [
        f"safetensors: {len(tensors):,} tensor, {params:,} parameter",
        "Tipe data: " + ", ".join(f"{k} x{c}" for k, c in dtypes.most_common()),
    ]
    if meta:
        summary.append("Metadata: " + str(meta)[:300])
    summary += lines[:10] + ([f"... (+{len(lines) - 10} tensor lagi, lihat detail)"] if len(lines) > 10 else [])
    return Section(
        "Model safetensors", headline=f"safetensors, {len(tensors):,} tensor, {params:,} parameter", summary=summary,
        detail=lines[:5000], source="header JSON safetensors", limit=limit, finding="pengamatan",
    )


def run(path: Path, report: Report) -> None:
    try:
        with path.open("rb") as f:
            head = f.read(4)
        section = _gguf(path) if head == b"GGUF" else _safetensors(path)
    except (OSError, struct.error, ValueError) as exc:
        section = Section("Model AI", summary=[f"Gagal membaca: {exc}"], source="header file", limit="file rusak atau terpotong", finding="tidak diketahui")
    if section:
        report.sections.append(section)