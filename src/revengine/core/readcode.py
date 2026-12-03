"""Summarize one TS/JS file: exports, doc comments, interface/type shapes, local imports. Read-only."""

from __future__ import annotations

import re
from pathlib import Path

from revengine.core import readcode_native

SUFFIXES = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}
MAX_BYTES = 2_000_000
MAX_EXPORTS = 60
BODY_LINES = 40
SIG_LINES = 10
SIG_CHARS = 300
MAX_MEMBERS = 30
EXPORT_RX = re.compile(r"^export\s+(?:default\s+)?(?:declare\s+)?(?:abstract\s+)?(async\s+function|function\*?|class|interface|type|enum|const|let)\s+(\w+)")
IMPORT_RX = re.compile(r"""from\s+['"](\.[^'"]+)['"]""")
MEMBER_RX = re.compile(r"^ {2}(?:(?:public|private|protected|static|async|readonly|override|get|set)\s+)*(#?\w+)\s*[(<]")
NOT_MEMBERS = {"if", "for", "while", "switch", "catch", "return", "await", "super"}


def _doc_before(lines: list[str], i: int) -> str:
    end = i - 1
    if end < 0 or not lines[end].strip().endswith("*/"):
        return ""
    start = end
    while start >= 0 and "/**" not in lines[start]:
        start -= 1
    if start < 0:
        return ""
    text = " ".join(re.sub(r"^\s*(/\*\*|\*/|\*)\s?", "", ln).strip() for ln in lines[start:end + 1])
    return " ".join(text.replace("*/", "").split())[:220]


def _signature(lines: list[str], i: int) -> str:
    text = ""
    for ln in lines[i:i + SIG_LINES]:
        text = f"{text} {ln.strip()}".strip()
        if text.count("(") <= text.count(")") and text.endswith(("{", "=>", ";", "=")):
            break
    return text[:SIG_CHARS]


def _block(lines: list[str], i: int, stop) -> list[str]:
    out: list[str] = []
    for ln in lines[i:i + BODY_LINES]:
        out.append(ln.rstrip())
        if stop(ln.rstrip()):
            return out
    return out + ["..."]


def _shape(lines: list[str], i: int, kind: str) -> list[str]:
    first = lines[i].rstrip()
    if kind in ("interface", "enum"):
        return [first] if first.endswith("}") else _block(lines, i, lambda s: s == "}")
    if kind == "type":
        return _block(lines, i, lambda s: s.endswith(";"))
    if kind == "class":
        members: list[str] = []
        for ln in lines[i + 1:]:
            if ln.rstrip() == "}":
                break
            m = MEMBER_RX.match(ln)
            if m and m.group(1) not in NOT_MEMBERS:
                members.append(m.group(1))
        names = list(dict.fromkeys(members))[:MAX_MEMBERS]
        return [_signature(lines, i), "metode: " + (", ".join(names) or "-")]
    return [_signature(lines, i)]


def summarize(path: Path) -> list[str]:
    path = Path(path)
    if path.suffix.lower() in readcode_native.SUFFIXES:
        return readcode_native.summarize(path)
    if path.suffix.lower() not in SUFFIXES:
        raise ValueError(f"Only TS/JS files are supported, got '{path.suffix}'")
    if path.stat().st_size > MAX_BYTES:
        raise ValueError(f"File is larger than {MAX_BYTES} bytes")
    lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
    deps = list(dict.fromkeys(IMPORT_RX.findall("\n".join(lines))))
    hits = [(i, m) for i, ln in enumerate(lines) if (m := EXPORT_RX.match(ln))]
    out = [f"File: {path.name} ({len(lines)} baris, {len(hits)} export)", "Impor lokal: " + (", ".join(deps) or "-")]
    for i, m in hits[:MAX_EXPORTS]:
        out.append(f"[{i + 1}] {m.group(1)} {m.group(2)}")
        doc = _doc_before(lines, i)
        if doc:
            out.append(f"    doc: {doc}")
        out += [f"    {ln}" for ln in _shape(lines, i, m.group(1).split()[-1])]
    if len(hits) > MAX_EXPORTS:
        out.append(f"... {len(hits) - MAX_EXPORTS} export lagi tidak ditampilkan")
    out += [
        f"Bukti: isi berkas {path}",
        "Batasan: dibaca dengan regex, bukan parser; hanya baris export di awal baris; re-export (export { } from) dan anggota class berbentuk properti tidak tampil; isi fungsi tidak dibaca",
    ]
    return out