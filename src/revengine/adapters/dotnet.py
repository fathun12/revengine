"""Read a .NET assembly (Unity Mono, WPF, ...): classes, fields, methods, trainer-like names."""

from __future__ import annotations

import importlib.util
import re
from collections import Counter
from pathlib import Path

import pefile

from revengine.core.report import Report, Section

NAME = "dotnet"

KEYWORDS = {
    "health", "hp", "mp", "mana", "money", "gold", "coin", "cash", "gem", "diamond",
    "currency", "exp", "xp", "stamina", "energy", "score", "level", "ammo", "life", "damage",
}
TOKEN = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
BACKING = re.compile(r"<(.+)>k__BackingField")
TOP = 10
ACTIVE_TARGETS = 40

Types = dict[str, tuple[list[str], list[str]]]


def available() -> bool:
    return importlib.util.find_spec("dnfile") is not None


def run(path: Path, report: Report) -> None:
    try:
        probe = pefile.PE(str(path), fast_load=True)
        clr = len(probe.OPTIONAL_HEADER.DATA_DIRECTORY) > 14 and probe.OPTIONAL_HEADER.DATA_DIRECTORY[14].VirtualAddress != 0
        probe.close()
    except Exception:
        clr = True
    if not clr:
        return
    import dnfile

    try:
        pe = dnfile.dnPE(str(path))
    except Exception as exc:
        report.sections.append(
            Section("DotNet", headline="Struktur .NET gagal dibaca", summary=[f"dnfile gagal membaca file: {exc}"], finding="tidak diketahui")
        )
        return
    try:
        net = pe.net
        typedefs = getattr(getattr(net, "mdtables", None), "TypeDef", None)
        if typedefs is None:
            return
        types = _collect(typedefs)
    finally:
        pe.close()
    section = _build(types)
    written = _write_targets(types, report)
    if written:
        section.summary.append(f"Daftar target pencatat runtime: {written} (salin ke BepInEx\\config\\revengine.targets.txt)")
    report.sections.append(section)


def _text(item) -> str:
    value = getattr(item, "value", item)
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return str(value or "")


def _names(indexes) -> list[str]:
    out = []
    for ix in indexes or []:
        row = getattr(ix, "row", None)
        if row is not None:
            out.append(_text(row.Name))
    return out


def _collect(typedefs) -> Types:
    types: Types = {}
    for row in typedefs.rows:
        name = _text(row.TypeName)
        if not name or "<" in name:
            continue
        space = _text(row.TypeNamespace)
        fields, methods = types.setdefault(f"{space}.{name}" if space else name, ([], []))
        fields += _names(row.FieldList)
        methods += _names(row.MethodList)
    return types


def _targets(types: Types) -> list[str]:
    """Hookable members (Class::Member): auto-property names and trainer-like method names, best classes first."""
    found: dict[str, list[str]] = {}
    for cls, (fields, methods) in types.items():
        names: set[str] = set()
        for field in fields:
            match = BACKING.fullmatch(field)
            if match and _hit(match.group(1)):
                names.add(match.group(1))
        for method in methods:
            if method.startswith("set_") and _hit(method[4:]):
                names.add(method[4:])
            elif not method.startswith(("get_", ".")) and _hit(method):
                names.add(method)
        if names:
            found[cls] = sorted(names)
    ranked = sorted(found.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    return [f"{cls}::{name}" for cls, names in ranked for name in names]


def _write_targets(types: Types, report: Report) -> str:
    targets = _targets(types)
    if not targets:
        return ""
    folder = Path(report.workdir)
    folder.mkdir(parents=True, exist_ok=True)
    out = [
        "# revengine targets: satu baris = Class::Member (method atau properti).",
        "# Baris berawalan # diabaikan. Hapus tanda # untuk mengaktifkan target.",
        "# Nama hanyalah petunjuk, bukan bukti nilai di game.",
    ]
    out += [t if n < ACTIVE_TARGETS else f"# {t}" for n, t in enumerate(targets)]
    path = folder / "targets.txt"
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    return str(path)


def _clean(name: str) -> str:
    match = BACKING.fullmatch(name)
    if match:
        return match.group(1)
    return "" if "<" in name else name


def _hit(name: str) -> bool:
    for token in TOKEN.findall(name):
        token = token.lower()
        if token in KEYWORDS or (token.endswith("s") and token[:-1] in KEYWORDS):
            return True
    return False


def _matches(names: list[str]) -> list[str]:
    return sorted({c for c in map(_clean, names) if c and _hit(c)})


def _build(types: Types) -> Section:
    n_fields = sum(len(f) for f, _ in types.values())
    n_methods = sum(len(m) for _, m in types.values())
    spaces = Counter(k.rpartition(".")[0] or "(tanpa namespace)" for k in types)
    biggest = sorted(types, key=lambda k: len(types[k][0]) + len(types[k][1]), reverse=True)[:TOP]

    hits = {}
    for cls, (fields, methods) in types.items():
        f, m = _matches(fields), _matches(methods)
        if f or m:
            hits[cls] = (f, m)
    ranked = sorted(hits.items(), key=lambda kv: -(len(kv[1][0]) + len(kv[1][1])))
    total_f = sum(len(f) for f, _ in hits.values())
    total_m = sum(len(m) for _, m in hits.values())

    summary = [
        f"{len(types)} class, {n_fields} field, {n_methods} method",
        "Namespace terbanyak: " + ", ".join(f"{ns} ({c})" for ns, c in spaces.most_common(TOP)),
        "Class terbesar: " + ", ".join(f"{k} ({len(types[k][0])} field, {len(types[k][1])} method)" for k in biggest[:5]),
        f"{total_f} field dan {total_m} method berbau trainer di {len(hits)} class",
    ]
    for cls, (f, m) in ranked[:TOP]:
        names = f or m
        more = " ..." if len(names) > 6 else ""
        summary.append(f"  {cls} ({'field' if f else 'method'}): {', '.join(names[:6])}{more}")
    summary.append("Nama hanyalah petunjuk, bukan bukti nilai di game. Daftar lengkap ada di detail bagian 'dotnet'")

    detail = []
    for cls, (f, m) in ranked:
        detail.append(cls)
        if f:
            detail.append("  field: " + ", ".join(f))
        if m:
            detail.append("  method: " + ", ".join(m))

    headline = (
        f"{total_f} field berbau trainer (HP, uang, exp, dll.) di {len(hits)} class"
        if total_f
        else "Tidak ada field berbau trainer"
    )
    return Section(
        "DotNet",
        headline=headline,
        summary=summary,
        detail=detail,
        source="tabel metadata .NET (TypeDef, Field, Method), dibaca dengan dnfile",
        limit="kecocokan nama (hp, gold, dll.) hanya petunjuk; nilai asli di game belum terbukti. Class buatan compiler dibuang",
        finding="turunan",
    )