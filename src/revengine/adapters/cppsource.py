"""Describe a C/C++ source project: modules, functions, call graph, API name tables, includes and build hints. Pure Python, read-only."""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

from revengine.core import cppmap
from revengine.core.report import Report, Section

NAME = "cppsource"

LIMIT = (
    "dibaca dengan pola teks, bukan compiler: makro, template, metode inline di dalam kelas, konstruktor dengan daftar inisialisasi "
    "dan #if yang tidak seimbang bisa membuat fungsi terlewat atau salah nama; panggilan dicocokkan lewat nama pendek tanpa tipe, "
    "jadi overload dan nama sama di berkas lain bisa tercampur; folder pihak ketiga dilewati; baru teruji data tiruan"
)
SOURCE = "teks berkas .c/.cc/.cpp/.h/.hpp di folder proyek, dibaca dengan pola teks"


def available() -> bool:
    return True


def _top(rel: str) -> str:
    return rel.split("/", 1)[0] if "/" in rel else "(akar)"


def _overview(proj: cppmap.Project) -> Section:
    files = list(proj.files.values())
    lines = sum(f.lines for f in files)
    nfunc = sum(len(f.funcs) for f in files)
    by_dir: Counter = Counter()
    for f in files:
        by_dir[_top(f.path)] += f.lines
    summary = [f"{len(files)} berkas C/C++ dibaca ({lines:,} baris, {nfunc:,} fungsi)"]
    if proj.third:
        summary.append(f"Pihak ketiga dilewati: {proj.third} berkas di {', '.join(proj.third_dirs[:10])}")
    summary.append("Baris per folder: " + ", ".join(f"{k}={v:,}" for k, v in by_dir.most_common(8)))
    summary.append("Ekstensi berkas di proyek: " + ", ".join(f"{k} x{v}" for k, v in proj.ext_counts.most_common(10)))
    if proj.skipped:
        summary.append(f"Terlalu besar, dilewati ({len(proj.skipped)}): " + ", ".join(proj.skipped[:5]))
    summary += proj.notes
    return Section(
        "Cpp ringkasan", headline=f"C/C++: {len(files)} berkas, {nfunc:,} fungsi", summary=summary,
        source=SOURCE, limit=LIMIT, finding="pengamatan",
    )


def _modules(proj: cppmap.Project, fanin: Counter) -> Section:
    rows = sorted(proj.files.values(), key=lambda f: -f.lines)

    def row(f: cppmap.SourceFile) -> str:
        return f"{f.path}: {f.lines:,} baris, {len(f.funcs)} fungsi, dimasukkan oleh {fanin[f.path]} berkas"

    summary = [row(f) for f in rows[:30]]
    if len(rows) > 30:
        summary.append(f"... (+{len(rows) - 30} berkas lagi, lihat detail)")
    return Section(
        "Cpp modul", headline=f"Berkas terbesar: {rows[0].path}", summary=summary, detail=[row(f) for f in rows],
        source=SOURCE, limit=LIMIT, finding="turunan",
    )


def _functions(proj: cppmap.Project, defs: dict, callers: dict) -> Section | None:
    funcs = [f for sf in proj.files.values() for f in sf.funcs]
    if not funcs:
        return None
    by_size = sorted(funcs, key=lambda f: -f.lines)
    summary = ["Fungsi terbesar:"]
    summary += [f"  {f.name} ({f.lines} baris, {f.file}:{f.line})" for f in by_size[:12]]
    ranked = sorted(callers.items(), key=lambda kv: -len(kv[1]))[:12]
    if ranked:
        summary.append("Paling sering dipanggil:")
        summary += [f"  {n}: dari {len(who)} fungsi ({defs[n][0].file}:{defs[n][0].line})" for n, who in ranked]
    uncalled = [f for f in by_size if f.short not in callers]
    app = [f for f in uncalled if f.short != "main" and not cppmap.is_test(f.file)]
    mains = [f for f in funcs if f.short in ("main", "WinMain", "wWinMain", "DllMain") and not cppmap.is_test(f.file)]
    if mains:
        summary.append("Titik masuk program (bukan tes): " + ", ".join(f"{f.file}:{f.line}" for f in mains[:10]))
    summary.append(
        f"Tidak dipanggil dari proyek (bukan tes, bukan main): {len(app)} fungsi (handler lewat tabel, callback, atau kontrak yang dipanggil dari kode tamu). Terbesar:"
    )
    summary += [f"  {f.name} ({f.lines} baris, {f.file}:{f.line})" for f in app[:12]]
    fam = Counter(cppmap.family(f.name) for f in funcs)
    summary.append("Keluarga nama fungsi: " + ", ".join(f"{k} x{v}" for k, v in fam.most_common(20)))
    return Section(
        "Cpp fungsi", headline=f"{len(funcs):,} fungsi; {len(uncalled):,} tidak dipanggil dari proyek", summary=summary,
        detail=[f"{f.file}:{f.line} {f.name} ({f.lines} baris, memanggil {len(f.calls)})" for f in funcs],
        source=SOURCE, limit=LIMIT, finding="turunan",
    )


def _api(proj: cppmap.Project, defs: dict) -> Section | None:
    defined: dict[str, cppmap.Func] = {}
    texts: dict[str, list[str]] = {}
    for sf in proj.files.values():
        for f in sf.funcs:
            if re.match(r"^sce[A-Z]", f.short):
                defined[f.short] = f
        for a in sf.apis:
            texts.setdefault(a, []).append(sf.path)
    if not defined and not texts:
        return None
    only_text = sorted(set(texts) - set(defined))
    names = sorted(set(defined) | set(texts))
    fam = Counter(cppmap.family(n) for n in names)
    summary = [
        f"Fungsi sce* terdefinisi: {len(defined)}; nama sce* sebagai teks: {len(texts)}; hanya di teks (tanpa definisi): {len(only_text)}",
        "Keluarga API: " + ", ".join(f"{k} x{v}" for k, v in fam.most_common(20)),
    ]
    if only_text:
        summary.append("Hanya di teks (kemungkinan tabel impor atau dibuat lewat makro), contoh: " + ", ".join(only_text[:15]))
    regs = cppmap.registrations(proj, defs)
    linked = [r for r in regs if r.handler is not None]
    summary.append(f"Registrasi nama API ke fungsi (dugaan: fungsi pertama setelah nama): {len(linked)} dari {len(regs)} kemunculan terhubung")
    summary += [f"  {r.api} -> {r.handler.name} ({r.handler.file}:{r.handler.line})" for r in linked[:15]]
    where_fam: dict[str, Counter] = {}
    for n in names:
        for p in ([defined[n].file] if n in defined else []) + texts.get(n, [])[:1]:
            where_fam.setdefault(cppmap.family(n), Counter())[p] += 1
    summary.append("Peta keluarga API ke berkas:")
    for k, _ in fam.most_common(12):
        summary.append(f"  {k}: " + ", ".join(f"{p} x{c}" for p, c in where_fam[k].most_common(2)))
    detail = [f"registrasi {r.api} ({r.file}:{r.line}) -> {r.handler.name if r.handler else 'tidak terhubung'}" for r in regs]
    for n in names:
        where = f"definisi {defined[n].file}:{defined[n].line}" if n in defined else "tanpa definisi"
        mention = f"; teks di {', '.join(texts[n][:3])}" if n in texts else ""
        detail.append(f"{n}: {where}{mention}")
    return Section(
        "Cpp api", headline=f"{len(defined)} fungsi sce* terdefinisi, {len(only_text)} hanya sebagai teks", summary=summary,
        detail=detail, source=SOURCE + "; nama sce* diambil dari fungsi dan dari teks berkutip",
        limit=LIMIT + "; pasangan nama API dan fungsi hanya dugaan dari urutan tulisan", finding="dugaan",
    )


def _includes(links: dict, system: Counter, missing: Counter) -> Section | None:
    fanin = Counter(t for ts in links.values() for t in ts)
    summary: list[str] = []
    if fanin:
        summary.append("Header proyek paling sering dimasukkan: " + ", ".join(f"{k} x{v}" for k, v in fanin.most_common(12)))
    out = sorted(((rel, len(ts)) for rel, ts in links.items() if ts), key=lambda kv: -kv[1])[:8]
    if out:
        summary.append("Berkas dengan include proyek terbanyak: " + ", ".join(f"{k} ({v})" for k, v in out))
    edges = Counter((_top(a), _top(b)) for a, ts in links.items() for b in ts if _top(a) != _top(b))
    if edges:
        summary.append("Antar folder: " + ", ".join(f"{a} -> {b} x{n}" for (a, b), n in edges.most_common(12)))
    if system:
        summary.append("Header sistem atau pustaka: " + ", ".join(f"{k} x{v}" for k, v in system.most_common(20)))
    if missing:
        summary.append("Include berkutip tanpa berkas di proyek (pustaka luar atau folder yang dilewati): " + ", ".join(f"{k} x{v}" for k, v in missing.most_common(10)))
    if not summary:
        return None
    return Section(
        "Cpp include", headline=f"{len(fanin)} header proyek dipakai, {len(system)} header sistem", summary=summary,
        detail=[f"{rel} -> {', '.join(ts)}" for rel, ts in links.items() if ts],
        source="baris #include di tiap berkas, dicocokkan lewat nama berkas", limit=LIMIT, finding="turunan",
    )


def _build(proj: cppmap.Project) -> Section | None:
    lines = cppmap.build_info(proj)
    if not lines:
        return None
    return Section(
        "Cpp build", headline=f"{len(proj.build_files)} berkas build", summary=lines,
        source="CMakeLists.txt, Makefile, meson.build dan skrip .sh di akar atau satu folder dalam",
        limit="hanya teks perintah; variabel shell dan kondisi tidak dievaluasi, jadi bendera bisa kurang lengkap",
        finding="pengamatan",
    )


def run(path: Path, report: Report) -> None:
    if not path.is_dir():
        return
    try:
        proj = cppmap.load(path)
        if not proj.files:
            return
        defs, callers = cppmap.graph(proj)
        links, system, missing = cppmap.include_links(proj)
        fanin = Counter(t for ts in links.values() for t in ts)
        found = [_overview(proj), _modules(proj, fanin), _functions(proj, defs, callers), _api(proj, defs), _includes(links, system, missing), _build(proj)]
    except (OSError, ValueError) as exc:
        report.sections.append(Section("Cpp ringkasan", summary=[f"Gagal membaca: {exc}"], source=SOURCE, limit=LIMIT, finding="tidak diketahui"))
        return
    report.sections += [s for s in found if s]