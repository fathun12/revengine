"""Call-flow tracer for source projects: who calls a feature, and what it calls."""

from __future__ import annotations

import ast
import builtins
import re
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from revengine.adapters import source
from revengine.core.report import Section
from revengine.core.walk import iter_files

MAX_BYTES = 1_000_000
AMBIGUOUS = 4  # a name defined this often is too vague to follow
MAX_SEEDS = 6
MAX_SUMMARY = 60
UP_DEPTH, DOWN_DEPTH = 2, 3
BUILTINS = set(dir(builtins))
DEFINERS = {"function", "def", "fn", "func"}

KEYWORDS = {
    "if", "for", "while", "switch", "catch", "return", "else", "new", "sizeof", "typeof",
    "function", "def", "fn", "func", "elif", "with", "assert", "print", "await", "throw",
    "super", "this", "self", "match", "case", "using", "lock", "foreach", "do", "try",
}
DEF_RX = re.compile(
    r"^\s*(?:(?:export|public|private|protected|static|async|pub|default|final|override|virtual|inline)\s+)*"
    r"(?:(?:def|function|fn|func)\s+(\w+)"
    r"|(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s*)?(?:function\b|\([^)]*\)\s*=>|\w+\s*=>)"
    r"|(?:[\w<>\[\],*&:.]+\s+)+(\w+)\s*\([^;]*\)\s*(?:const\s*)?\{?\s*$)"
)
CALL_RX = re.compile(r"\b([A-Za-z_]\w*)\s*\(")


@dataclass
class Def:
    name: str
    rel: str
    line: int
    calls: set[str]

    @property
    def ext(self) -> str:
        return self.rel.rsplit(".", 1)[-1].lower()

    @property
    def where(self) -> str:
        return f"{self.name} ({self.rel}:{self.line})"


def _py_defs(rel: str, text: str) -> list[Def]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return []
    out = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            calls = set()
            for c in ast.walk(node):
                if isinstance(c, ast.Call):
                    f = c.func
                    name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None
                    if name:
                        calls.add(name)
            calls.discard(node.name)
            calls -= BUILTINS
            out.append(Def(node.name, rel, node.lineno, calls))
    return out


def _rx_defs(rel: str, text: str) -> list[Def]:
    lines = text.splitlines()
    starts = []
    for i, ln in enumerate(lines):
        m = DEF_RX.match(ln)
        if not m:
            continue
        name = next(g for g in m.groups() if g)
        first = ln.split()[0]
        if name not in KEYWORDS and (first in DEFINERS or first not in KEYWORDS):
            starts.append((i, name))
    out = []
    for k, (i, name) in enumerate(starts):
        end = starts[k + 1][0] if k + 1 < len(starts) else len(lines)
        body = "\n".join(lines[i + 1 : end])
        calls = {c for c in CALL_RX.findall(body) if c not in KEYWORDS}
        calls.discard(name)
        out.append(Def(name, rel, i + 1, calls))
    return out


def _collect(root: Path) -> tuple[list[Def], int]:
    defs, files = [], 0
    for p in iter_files(root):
        ext = p.suffix.lower()
        if ext not in source.LANG:
            continue
        try:
            if p.stat().st_size > MAX_BYTES:
                continue
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        files += 1
        rel = p.relative_to(root).as_posix()
        defs += _py_defs(rel, text) if ext == ".py" else _rx_defs(rel, text)
    return defs, files


def _norm(s: str) -> str:
    return re.sub(r"[\W_]+", "", s).lower()


def flow_section(root: Path, term: str) -> Section:
    defs, files = _collect(Path(root))
    by_name: dict[str, list[Def]] = defaultdict(list)
    callers: dict[str, list[Def]] = defaultdict(list)
    for d in defs:
        by_name[d.name].append(d)
        for c in d.calls:
            callers[c].append(d)

    key = _norm(term)
    seeds = [d for d in defs if key and key in _norm(d.name)]
    seeds.sort(key=lambda d: (-len(callers[d.name]), d.rel, d.line))
    seeds = seeds[:MAX_SEEDS]

    out: list[str] = []

    def up(d: Def, depth: int, seen: set, pad: str) -> None:
        if depth == 0 or len(by_name[d.name]) >= AMBIGUOUS:
            return
        same = [c for c in callers[d.name] if c.ext == d.ext]
        for c in sorted(same, key=lambda x: (x.rel, x.line))[:5]:
            if (c.rel, c.line) in seen:
                continue
            seen.add((c.rel, c.line))
            out.append(f"{pad}dipanggil oleh {c.where}")
            up(c, depth - 1, seen, pad + "  ")

    def down(d: Def, depth: int, seen: set, pad: str) -> None:
        if depth == 0:
            return
        for name in sorted(d.calls):
            targets = [t for t in by_name.get(name, []) if t.ext == d.ext]
            if not targets or len(targets) >= AMBIGUOUS:
                continue
            for t in targets[:2]:
                if (t.rel, t.line) in seen:
                    continue
                seen.add((t.rel, t.line))
                out.append(f"{pad}memanggil {t.where}")
                down(t, depth - 1, seen, pad + "  ")

    for d in seeds:
        out.append(f"[inti] {d.where}")
        up(d, UP_DEPTH, {(d.rel, d.line)}, "    ")
        down(d, DOWN_DEPTH, {(d.rel, d.line)}, "    ")
        out.append("")

    if not seeds:
        out = [f"Tidak ada fungsi bernama mirip '{term}'. Coba sinonim, atau lihat bagian Fitur {term}."]
    return Section(
        f"Alur {term}",
        summary=out[:MAX_SUMMARY],
        detail=out,
        headline=f"{len(seeds)} fungsi inti, alur dilacak" if seeds else f"tidak ada fungsi bernama mirip '{term}'",
        source=f"Definisi dan panggilan fungsi dari {files} berkas kode (Python: AST; bahasa lain: regex)",
        limit=(
            "Panggilan dicocokkan lewat NAMA, bukan tipe: fungsi bernama sama di berkas lain bisa tertukar "
            "(nama yang didefinisikan 4 kali atau lebih diabaikan). Callback, event, refleksi, dan panggilan "
            "dinamis tidak terlihat. Titik awal hanya fungsi yang namanya memuat kata kunci."
        ),
        finding="dugaan",
    )


def feature_sections(root: Path, term: str) -> list[Section]:
    return [source.feature_section(root, term), flow_section(root, term)]