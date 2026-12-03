"""Read C/C++ source text: functions, includes, call graph, API name tables, build hints. Pure Python, regex based, read-only; nothing is compiled or run."""

from __future__ import annotations

import re
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from revengine.core.walk import iter_files

CPP_EXT = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp"}
THIRD_PARTY = {"third_party", "thirdparty", "3rdparty", "vendor", "external", "extern", "deps"}
BUILD_NAMES = {"CMakeLists.txt", "Makefile", "makefile", "meson.build"}
MAX_FILE = 2 << 20
MAX_FILES = 4000
MAX_CALLS = 300
KEYWORDS = {
    "if", "for", "while", "switch", "catch", "return", "sizeof", "alignas", "alignof", "decltype", "static_assert",
    "__attribute__", "__declspec", "defined", "asm", "__asm__", "typeof", "_Static_assert", "else", "do", "new",
    "delete", "throw", "case", "offsetof", "typedef", "operator",
}

_NOISE = re.compile(
    r"""//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|^[ \t]*#(?:[^\n]*\\\n)*[^\n]*""",
    re.S | re.M,
)
_INCLUDE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*([<"])([^>"\n]+)[>"]', re.M)
_API = re.compile(r'"(sce[A-Z][A-Za-z0-9_]{2,})"')
_CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
_BRACE = re.compile(r"[{};]")
_NS = re.compile(r"^(?:inline\s+)?(?:namespace\b[^(){}=]*|extern)$")
_TYPE = re.compile(r"^(?:typedef\s+)?(?:template\s*<.*>\s*)?(?:class|struct|union|enum)\b")
_TYPE_NAME = re.compile(r"\b(?:class|struct|union|enum)\s+(?:class\s+|struct\s+)?([A-Za-z_]\w*)")
_INIT = re.compile(r"\)\s*(?:(?:const|noexcept|override|final)\s*)*:(?!:)")
_NAME_BEFORE = re.compile(r"(operator\s*(?:\(\s*\)|\[\s*\]|[^\s\w(]+)|~?[A-Za-z_]\w*(?:\s*::\s*~?[A-Za-z_]\w*)*)\s*$")
_SCE = re.compile(r"^(sce[A-Z][a-z0-9]+)")
_CMAKE = re.compile(r"(?im)^\s*(project|add_executable|add_library|find_package|add_subdirectory)\s*\(([^)]*)\)")
_IDENT = re.compile(r"[A-Za-z_]\w*")
_MACRO_LEAD = re.compile(r"^(?:[A-Z][A-Z0-9_]{2,}\s*\([^()]*\)\s*)+")
MAX_REG = 5000


def short(name: str) -> str:
    return name.rsplit("::", 1)[-1]


@dataclass
class Func:
    name: str
    file: str
    line: int
    lines: int
    calls: set[str] = field(default_factory=set)

    @property
    def key(self) -> str:
        return f"{self.file}:{self.name}"

    @property
    def short(self) -> str:
        return short(self.name)


@dataclass
class SourceFile:
    path: str
    lines: int
    includes: list[tuple[bool, str]] = field(default_factory=list)  # (quoted, target)
    funcs: list[Func] = field(default_factory=list)
    types: list[str] = field(default_factory=list)
    apis: list[str] = field(default_factory=list)
    reg: list[tuple[str, int, list[str]]] = field(default_factory=list)  # (API name, line, identifiers written after it)


@dataclass
class Project:
    root: Path
    files: dict[str, SourceFile] = field(default_factory=dict)
    third: int = 0
    third_dirs: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    build_files: list[str] = field(default_factory=list)
    ext_counts: Counter = field(default_factory=Counter)
    notes: list[str] = field(default_factory=list)


def _blank(m: re.Match) -> str:
    return re.sub(r"[^\n]", " ", m.group())


def strip_code(text: str) -> str:
    """Blank comments, string and char literals and preprocessor lines; newlines stay so line numbers hold."""
    return _NOISE.sub(_blank, text)


def _func_name(h: str) -> str:
    cut = _INIT.search(h)
    if cut:
        h = h[: cut.start() + 1]
    depth = 0
    start = 0
    groups: list[tuple[int, int]] = []
    for i, ch in enumerate(h):
        if ch == "(":
            if depth == 0:
                start = i
            depth += 1
        elif ch == ")" and depth:
            depth -= 1
            if depth == 0:
                groups.append((start, i))
    for open_, close in reversed(groups):
        n = _NAME_BEFORE.search(h[:open_])
        if n is None:
            continue
        name = re.sub(r"\s+", "", n.group(1))
        if short(name) in KEYWORDS:
            continue
        if "=" in h[close + 1 :] or "=" in h[: n.start()]:
            return ""
        return name
    return ""


def _reg_idents(rows: list[str], i: int, start: int, end: int) -> list[str]:
    """Identifiers after an API name string: on its own line, else on the next line when the string opens a table row."""
    row = rows[i]
    ids = _IDENT.findall(row[end:])
    if ids or row[end:].strip() not in ("", ","):
        return ids
    if row[:start].rstrip()[-1:] not in ("", "{", "("):
        return ids
    out: list[str] = []
    for j in (i + 1, i + 2):
        if j >= len(rows) or _API.search(rows[j]):
            break
        out = _IDENT.findall(rows[j][:200])
        if out:
            break
    return out


def _classify(head: str) -> tuple[str, str]:
    h = _MACRO_LEAD.sub("", " ".join(head.split())).strip()
    if not h:
        return "block", ""
    if _NS.match(h):
        return "ns", ""
    if "(" not in h:
        if _TYPE.match(h):
            t = _TYPE_NAME.search(h)
            return "type", t.group(1) if t else ""
        return "block", ""
    name = _func_name(h)
    return ("func", name) if name else ("block", "")


def parse_file(rel: str, text: str) -> SourceFile:
    includes = [(d == '"', t.strip()) for d, t in _INCLUDE.findall(text)]
    reg: list[tuple[str, int, list[str]]] = []
    if "sce" in text:
        rows = text.split("\n")
        for i, row in enumerate(rows):
            for m in _API.finditer(row):
                if len(reg) < MAX_REG:
                    reg.append((m.group(1), i + 1, _reg_idents(rows, i, m.start(), m.end())))
    clean = strip_code(text)
    newlines = [m.start() for m in re.finditer("\n", clean)]

    def line_at(pos: int) -> int:
        return bisect_right(newlines, pos) + 1

    funcs: list[Func] = []
    types: list[str] = []
    ns = body = start = 0
    cur: tuple[str, str, int, int] | None = None  # kind, name, head start, body start
    for m in _BRACE.finditer(clean):
        ch = m.group()
        if body == 0:
            if ch == "{":
                kind, name = _classify(clean[start : m.start()])
                if kind == "ns":
                    ns += 1
                    start = m.end()
                else:
                    body = 1
                    cur = (kind, name, start, m.end())
            else:
                if ch == "}" and ns:
                    ns -= 1
                start = m.end()
        elif ch == "{":
            body += 1
        elif ch == "}":
            body -= 1
            if body == 0 and cur is not None:
                kind, name, head_start, body_start = cur
                if kind == "type" and name:
                    types.append(name)
                elif kind == "func":
                    head = clean[head_start : body_start - 1]
                    line = line_at(head_start + max(head.rfind(short(name)), 0))
                    calls = {c for c in _CALL.findall(clean[body_start : m.start()]) if c not in KEYWORDS}
                    if len(calls) > MAX_CALLS:
                        calls = set(sorted(calls)[:MAX_CALLS])
                    funcs.append(Func(name, rel, line, line_at(m.start()) - line + 1, calls))
                cur = None
                start = m.end()
    return SourceFile(rel, text.count("\n") + 1, includes, funcs, types, sorted(set(_API.findall(text)))[:3000], reg)


def load(root: Path) -> Project:
    root = Path(root)
    proj = Project(root)
    third: set[str] = set()
    parsed = 0
    for p in iter_files(root):
        rel = p.relative_to(root).as_posix()
        parts = rel.split("/")
        suffix = p.suffix.lower()
        hit = next((d for d in parts[:-1] if d.lower() in THIRD_PARTY), None)
        if hit is not None:
            if suffix in CPP_EXT:
                proj.third += 1
                third.add("/".join(parts[: parts.index(hit) + 1]))
            continue
        proj.ext_counts[suffix or "(tanpa ekstensi)"] += 1
        if p.name in BUILD_NAMES or (suffix == ".sh" and len(parts) <= 2):
            proj.build_files.append(rel)
        if suffix not in CPP_EXT:
            continue
        if parsed >= MAX_FILES:
            if not proj.notes:
                proj.notes.append(f"Berkas C/C++ dibaca hanya sampai {MAX_FILES}, sisanya dilewati")
            continue
        try:
            size = p.stat().st_size
            if size > MAX_FILE:
                proj.skipped.append(f"{rel} ({size:,} byte)")
                continue
            text = p.read_bytes().decode("utf-8", "replace")
        except OSError:
            continue
        parsed += 1
        proj.files[rel] = parse_file(rel, text)
    proj.third_dirs = sorted(third)
    return proj


def graph(proj: Project) -> tuple[dict[str, list[Func]], dict[str, set[str]]]:
    """(definitions by short name, callers by short name as 'file:function' keys)."""
    defs: dict[str, list[Func]] = {}
    for sf in proj.files.values():
        for f in sf.funcs:
            defs.setdefault(f.short, []).append(f)
    callers: dict[str, set[str]] = {}
    for sf in proj.files.values():
        for f in sf.funcs:
            for c in f.calls:
                if c in defs and c != f.short:
                    callers.setdefault(c, set()).add(f.key)
    return defs, callers


@dataclass
class Reg:
    api: str
    file: str
    line: int
    handler: Func | None


def is_test(rel: str) -> bool:
    return any(p in ("tests", "test") for p in rel.split("/")[:-1])


def registrations(proj: Project, defs: dict[str, list[Func]]) -> list[Reg]:
    """API name strings paired with the first project function written right after them (a table row or a register call)."""
    out: list[Reg] = []
    for sf in proj.files.values():
        for api, line, idents in sf.reg:
            handler = None
            if not is_test(sf.path):
                for i in idents:
                    if i != api and i in defs:
                        handler = defs[i][0]
                        break
            out.append(Reg(api, sf.path, line, handler))
    return out


def _dir(rel: str) -> str:
    return rel.rsplit("/", 1)[0] if "/" in rel else ""


def include_links(proj: Project) -> tuple[dict[str, list[str]], Counter, Counter]:
    """(project includes per file, system headers, quoted includes with no file in the project)."""
    by_base: dict[str, list[str]] = {}
    for rel in proj.files:
        by_base.setdefault(rel.rsplit("/", 1)[-1], []).append(rel)
    links: dict[str, list[str]] = {}
    system: Counter = Counter()
    missing: Counter = Counter()
    for rel, sf in proj.files.items():
        out: list[str] = []
        for quoted, target in sf.includes:
            cands = by_base.get(target.rsplit("/", 1)[-1], [])
            if "/" in target:
                cands = [c for c in cands if c == target or c.endswith("/" + target)]
            cands = [c for c in cands if c != rel]
            if cands:
                pick = next((c for c in cands if _dir(c) == _dir(rel)), cands[0])
                if pick not in out:
                    out.append(pick)
            elif quoted:
                missing[target] += 1
            else:
                system[target] += 1
        links[rel] = out
    return links, system, missing


def family(name: str) -> str:
    """Group key for a function name: sceKernel, Vec, helper ..."""
    base = short(name)
    m = _SCE.match(base)
    if m:
        return m.group(1)
    trimmed = base.strip("_")
    if "_" in trimmed:
        head = trimmed.split("_", 1)[0]
        if len(head) >= 2:
            return head
    m = re.match(r"^[a-z]+|^[A-Z][a-z0-9]+", base)
    return m.group() if m else base


def build_info(proj: Project) -> list[str]:
    lines: list[str] = []
    for rel in proj.build_files[:15]:
        try:
            raw = (proj.root / rel).read_bytes()[: 512 * 1024].decode("utf-8", "replace")
        except OSError:
            continue
        if rel.endswith("CMakeLists.txt"):
            for cmd, args in _CMAKE.findall(raw)[:25]:
                lines.append(f"{rel}: {cmd}({' '.join(args.split())[:120]})")
            continue
        text = "\n".join(ln for ln in raw.splitlines() if not ln.lstrip().startswith("#"))
        libs = sorted(set(re.findall(r"(?<![\w-])-l([A-Za-z0-9_+.-]+)", text)))[:25]
        defs = sorted(set(re.findall(r"-D([A-Za-z_]\w*(?:=[^\s\"']+)?)", text)))[:25]
        std = sorted(set(re.findall(r"-std=([\w+:]+)", text)))
        outs = sorted(set(re.findall(r"\s-o\s+([^\s\"']+)", text)))[:10]
        tools = [
            t
            for t in ("clang++", "clang", "g++", "gcc", "cmake", "ninja", "make", "glslang", "glslangValidator", "pyinstaller", "python")
            if re.search(r"(?<![\w.+-])" + re.escape(t) + r"(?![\w+-])", text)
        ]
        parts = []
        if tools:
            parts.append("alat: " + ", ".join(tools))
        if std:
            parts.append("standar: " + ", ".join(std))
        if libs:
            parts.append("pustaka -l: " + ", ".join(libs))
        if defs:
            parts.append("define: " + ", ".join(defs))
        if outs:
            parts.append("keluaran -o: " + ", ".join(outs))
        if parts:
            lines.append(f"{rel}: " + "; ".join(parts))
    return lines[:40]


def _tree(defs: dict[str, list[Func]], root: Func, depth: int, cap: int = 80) -> list[str]:
    out: list[str] = []
    seen = {root.short}

    def walk(f: Func, level: int) -> None:
        for c in sorted(f.calls):
            if len(out) >= cap:
                return
            if c not in defs or c in seen:
                continue
            seen.add(c)
            d = defs[c][0]
            extra = f" (+{len(defs[c]) - 1} definisi lain)" if len(defs[c]) > 1 else ""
            out.append("  " * level + f"{c}  {d.file}:{d.line}{extra}")
            if level < depth:
                walk(d, level + 1)

    walk(root, 1)
    if not out:
        out.append("  (tidak memanggil fungsi lain di proyek)")
    return out


def trace(proj: Project, term: str, depth: int = 3, limit: int = 25) -> str:
    """Where functions matching `term` are defined, who calls them, what they call."""
    defs, callers = graph(proj)
    t = term.lower()
    hits = [f for fs in defs.values() for f in fs if t in f.short.lower()]
    regs = [r for r in registrations(proj, defs) if t in r.api.lower()]
    direct = len(hits)
    for r in regs:
        if r.handler is not None and all(h is not r.handler for h in hits):
            hits.append(r.handler)
    hits.sort(key=lambda f: (-len(callers.get(f.short, ())), f.file, f.line))
    out = [f'Pencarian "{term}": {direct} fungsi cocok lewat nama, {len(hits) - direct} lagi lewat tabel nama API, di {len(proj.files)} berkas C/C++']
    if regs:
        linked = sum(1 for r in regs if r.handler is not None)
        out.append(f"Nama API sebagai teks: {len(regs)} kemunculan, {linked} terhubung ke fungsi (dugaan: fungsi pertama yang ditulis tepat setelah nama)")
        out += [
            f"  {r.api} ({r.file}:{r.line}) -> " + (f"{r.handler.name} ({r.handler.file}:{r.handler.line})" if r.handler else "tidak terhubung")
            for r in regs[:60]
        ]
        if len(regs) > 60:
            out.append(f"  ... (+{len(regs) - 60} kemunculan lagi)")
    if not hits:
        files = [p for p in proj.files if t in p.lower()][:20]
        apis = sorted({a for sf in proj.files.values() for a in sf.apis if t in a.lower()})[:40]
        if files:
            out.append("Berkas dengan nama cocok: " + ", ".join(files))
        if apis:
            out.append("Nama API sebagai teks: " + ", ".join(apis))
        if not files and not apis:
            out.append("Tidak ada yang cocok. Coba kata kunci lain (nama fungsi, potongan nama berkas, atau nama API sce).")
        return "\n".join(out)
    for f in hits[:limit]:
        who = sorted(callers.get(f.short, ()))
        out.append("")
        out.append(f"== {f.name} ({f.file}:{f.line}, {f.lines} baris)")
        if who:
            out.append(f"Dipanggil oleh ({len(who)}): " + ", ".join(who[:15]) + (" ..." if len(who) > 15 else ""))
        else:
            out.append("Tidak dipanggil dari proyek (titik masuk, handler lewat tabel, atau dipanggil dari kode tamu)")
        callees = sorted(c for c in f.calls if c in defs and c != f.short)
        listed = ", ".join(f"{c} {defs[c][0].file}:{defs[c][0].line}" for c in callees[:25])
        out.append(f"Memanggil ({len(callees)}): " + listed + (" ..." if len(callees) > 25 else ""))
        out.append("Alur:")
        out += _tree(defs, f, depth)
    if len(hits) > limit:
        out.append("")
        out.append(f"... (+{len(hits) - limit} fungsi lain cocok)")
    return "\n".join(out)