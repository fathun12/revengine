"""Source-project analyzer: languages, dependencies, entry points, routes, embedded binaries, feature search."""

from __future__ import annotations

import json
import posixpath
import re
import tomllib
from collections import Counter
from pathlib import Path

from revengine.core.report import Report, Section
from revengine.core.walk import iter_files

NAME = "source"

LANG = {
    ".py": "Python", ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript",
    ".ts": "TypeScript", ".tsx": "TypeScript", ".java": "Java", ".kt": "Kotlin",
    ".cs": "C#", ".go": "Go", ".rs": "Rust", ".c": "C", ".h": "C/C++ header",
    ".cpp": "C++", ".cc": "C++", ".hpp": "C++ header", ".php": "PHP", ".rb": "Ruby",
    ".swift": "Swift", ".lua": "Lua", ".gd": "GDScript", ".vue": "Vue", ".svelte": "Svelte",
}
BINARY = {".exe", ".dll", ".so", ".apk", ".dex", ".jar", ".pyc", ".asar", ".dylib"}
MANIFESTS = {
    "package.json", "pyproject.toml", "requirements.txt", "Cargo.toml", "go.mod", "pom.xml",
    "build.gradle", "build.gradle.kts", "composer.json", "Gemfile", "tauri.conf.json", "project.godot",
}
ENTRY_NAMES = {
    "main.py", "app.py", "manage.py", "__main__.py", "server.py", "index.js", "main.js", "app.js",
    "server.js", "index.ts", "main.ts", "main.go", "main.rs", "lib.rs", "Program.cs", "Main.java",
    "Application.java", "main.cpp", "main.c",
}
FRAMEWORKS = {
    "react": "React", "vue": "Vue", "next": "Next.js", "express": "Express", "electron": "Electron",
    "@tauri-apps/api": "Tauri", "tauri": "Tauri", "flask": "Flask", "django": "Django",
    "fastapi": "FastAPI", "pygame": "Pygame", "pyqt5": "PyQt", "pyside6": "PySide",
    "tokio": "Tokio", "actix-web": "Actix", "axum": "Axum", "gin": "Gin",
}
SEARCHABLE = set(LANG) | {".html"}
MAX_BYTES = 1_000_000
TEST_DIRS = {"tests", "test", "__tests__", "fixtures", "examples", "example", "e2e", "conformance", "mocks", "__mocks__"}
TEST_NAME_RX = re.compile(r"(\.(test|spec)\.[jt]sx?$)|(^test_.*\.py$)|(_test\.(py|go)$)")
SOURCE_ROOTS = {"src", "lib", "app", "packages"}
IMPORT_RX = re.compile(r"""(?:\bfrom\s+|\bimport\s*\(?\s*|\brequire\(\s*)['"](\.[^'"]+)['"]""")
LINK_RX = re.compile(r"\[[^\]]*\]\([^)]*\)")

ROUTES = [
    re.compile(r"""\b(?:app|router|server|api)\.(get|post|put|delete|patch|all)\(\s*['"`]([^'"`]+)['"`]"""),
    re.compile(r"""@(?:\w+\.)?(route|get|post|put|delete|patch)\(\s*['"]([^'"]+)['"]"""),
    re.compile(r"""@(Get|Post|Put|Delete|Patch|Request)Mapping\(\s*(?:value\s*=\s*)?["']([^"']+)["']"""),
    re.compile(r"""\b(HandleFunc|Handle)\(\s*"([^"]+)\""""),
    re.compile(r"""\bipc(?:Main)?\.(handle|on)\(\s*['"]([^'"]+)['"]"""),
    re.compile(r"#\[tauri::command\][^\n]*\n\s*(?:pub\s+)?(?:async\s+)?fn\s+(\w+)"),
]
DEF_RX = re.compile(
    r"^\s*(?:(?:export|public|private|protected|static|async|pub|default)\s+)*"
    r"(?:(?:def|function|class|fn|func|interface|struct)\s+\w+|(?:const|let|var)\s+\w+\s*=\s*(?:async\s*)?(?:\(|function))"
)


def _is_test(rel: str) -> bool:
    parts = rel.split("/")
    return any(p in TEST_DIRS for p in parts[:-1]) or bool(TEST_NAME_RX.search(parts[-1]))


def _layer(rel: str) -> str:
    parts = rel.split("/")
    if len(parts) < 2:
        return "(akar)"
    if parts[0] in SOURCE_ROOTS and len(parts) > 2:
        return f"{parts[0]}/{parts[1]}"
    return parts[0]


def available() -> bool:
    return True


def _scan(root: Path) -> dict:
    langs, lines = Counter(), Counter()
    out = {"total": 0, "manifests": [], "entries": [], "binaries": [], "routes": [], "tests": 0, "root_files": []}
    layers: dict[str, list[int]] = {}
    edges: Counter = Counter()
    dirs: set[str] = set()
    for p in iter_files(root):
        rel = p.relative_to(root).as_posix()
        out["total"] += 1
        test = _is_test(rel)
        out["tests"] += int(test)
        parent = rel.rpartition("/")[0]
        if not parent:
            out["root_files"].append(rel)
        while parent and parent not in dirs:
            dirs.add(parent)
            parent = parent.rpartition("/")[0]
        if p.name in MANIFESTS:
            out["manifests"].append(rel)
        if p.name in ENTRY_NAMES and not test:
            out["entries"].append(rel)
        ext = p.suffix.lower()
        try:
            size = p.stat().st_size
            if ext in BINARY:
                out["binaries"].append((rel, size))
                continue
            lang = LANG.get(ext)
            if not lang or size > MAX_BYTES:
                continue
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        n_lines = text.count("\n") + 1
        langs[lang] += 1
        lines[lang] += n_lines
        stat = layers.setdefault(_layer(rel), [0, 0, 0])
        if test:
            stat[2] += 1
            continue
        stat[0] += 1
        stat[1] += n_lines
        if lang in ("JavaScript", "TypeScript"):
            base = posixpath.dirname(rel)
            for m in IMPORT_RX.finditer(text):
                target = posixpath.normpath(posixpath.join(base, m.group(1)))
                if not target.startswith(".."):
                    edges[(_layer(rel), target)] += 1
        for rx in ROUTES:
            for m in rx.finditer(text):
                verb = m.group(1) if rx.groups > 1 else "command"
                out["routes"].append((rel, text.count("\n", 0, m.start()) + 1, verb, m.group(rx.groups)))
    out["langs"], out["lines"] = langs, lines
    out["layers"], out["edges"], out["dirs"] = layers, edges, dirs
    return out


def _deps(root: Path, manifests: list[str]) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for rel in manifests:
        p = root / rel
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
            names: list[str] = []
            if p.name == "package.json":
                data = json.loads(text)
                names = [*data.get("dependencies", {}), *data.get("devDependencies", {})]
            elif p.name == "requirements.txt":
                names = [m.group(0).lower() for ln in text.splitlines() if not ln.strip().startswith(("-", "#", "\\")) and (m := re.match(r"[A-Za-z0-9_.\-]+", ln.strip()))]
            elif p.name == "pyproject.toml":
                data = tomllib.loads(text)
                names = [m.group(0).lower() for d in data.get("project", {}).get("dependencies", []) if (m := re.match(r"[A-Za-z0-9_.\-]+", d))]
                names += [k.lower() for k in data.get("tool", {}).get("poetry", {}).get("dependencies", {}) if k != "python"]
            elif p.name == "Cargo.toml":
                names = list(tomllib.loads(text).get("dependencies", {}))
            elif p.name == "go.mod":
                names = re.findall(r"^\s*(?:require\s+)?([\w.\-]+\.[\w.\-/]+)\s+v\d", text, re.M)
        except (ValueError, OSError):
            continue
        if names:
            result[rel] = names
    return result


def _readme(root: Path) -> list[str]:
    for name in ("README.md", "readme.md", "README.txt", "README"):
        p = root / name
        if p.is_file():
            lines = [ln.strip() for ln in p.read_text(encoding="utf-8", errors="ignore").splitlines() if ln.strip()]
            plain = [ln for ln in lines if not ln.startswith(("<", "![", "[![", "|", "```")) and len(LINK_RX.sub("", ln).strip(" ·|-*#")) >= 15]
            return plain[:4]
    return []


def run(path: Path, report: Report) -> None:
    root = Path(path)
    data = _scan(root)
    deps = _deps(root, data["manifests"])
    src = f"Pemindaian folder {root} (.git, node_modules, build, vendor dilewati)"

    top = data["langs"].most_common(8)
    all_deps = {n for names in deps.values() for n in names}
    frames = sorted({label for key, label in FRAMEWORKS.items() if any(n == key or n.endswith("/" + key) for n in all_deps)})
    summary = [f"Berkas dipindai: {data['total']}"]
    summary += [f"{lang}: {n} berkas, {data['lines'][lang]} baris" for lang, n in top]
    if frames:
        summary.append("Framework terdeteksi: " + ", ".join(frames))
    summary += [f"README: {ln[:140]}" for ln in _readme(root)]
    head = ", ".join(l for l, _ in top[:3]) or "tidak ada kode dikenali"
    report.sections.append(Section(
        "Proyek", summary=summary, headline=f"{data['total']} berkas; bahasa utama: {head}",
        source=src, limit="Baris dihitung kasar; berkas di atas 1 MB dilewati; framework ditebak dari daftar dependensi.",
        finding="turunan",
    ))

    layers = data["layers"]
    if layers:
        rows = sorted(layers.items(), key=lambda kv: -kv[1][1])
        layer_lines = [f"{name}: {f} berkas kode, {n} baris, {t} berkas tes" for name, (f, n, t) in rows]
        flow: Counter = Counter()
        for (src_layer, target), n in data["edges"].items():
            dst = _layer(target + "/x" if target in data["dirs"] else target)
            if dst != src_layer:
                flow[(src_layer, dst)] += n
        links = [f"{a} -> {b}: {n} impor" for (a, b), n in flow.most_common()]
        sm = [f"Berkas tes: {data['tests']} dari {data['total']}", "Lapisan (urut jumlah baris):"] + layer_lines[:15]
        sm += ["Arah impor antar lapisan (A -> B = A memakai B):"] + links[:20]
        if data["root_files"]:
            sm.append("Berkas di akar: " + ", ".join(data["root_files"][:25]))
        report.sections.append(Section(
            "Struktur", summary=sm, detail=layer_lines + [""] + links,
            headline=f"{len(layers)} lapisan, {len(links)} arah impor antar lapisan",
            source=src + "; baris import/from/require relatif di berkas TS/JS yang bukan tes",
            limit="Hanya impor relatif TS/JS (alias path, impor dinamis, dan bahasa lain tidak dihitung); berkas tes dan di atas 1 MB dilewati; lapisan = folder tingkat 1, atau tingkat 2 di bawah src/lib/app/packages.",
            finding="turunan",
        ))

    if deps:
        sm, dt = [], []
        for rel, names in deps.items():
            sm.append(f"{rel}: " + ", ".join(names[:15]) + (f" (+{len(names) - 15} lagi)" if len(names) > 15 else ""))
            dt += [f"{rel}: {n}" for n in names]
        report.sections.append(Section(
            "Dependensi", summary=sm, detail=dt, headline=f"{len(all_deps)} dependensi dari {len(deps)} berkas",
            source="Berkas manifest: " + ", ".join(deps), limit="Hanya nama paket, versi tidak dibaca.",
            finding="pengamatan",
        ))

    entries = list(data["entries"])
    for rel in data["manifests"]:
        if rel.endswith("package.json") and not _is_test(rel):
            try:
                pkg = json.loads((root / rel).read_text(encoding="utf-8", errors="ignore"))
            except (ValueError, OSError):
                continue
            if pkg.get("main"):
                entries.append(f"{rel} -> main = {pkg['main']}")
            bins = pkg.get("bin")
            if isinstance(bins, str):
                bins = {pkg.get("name", "bin"): bins}
            if isinstance(bins, dict):
                entries += [f"{rel} -> perintah {k}: {v}" for k, v in bins.items()]
            entries += [f"{rel} -> script {k}: {v}" for k, v in list(pkg.get("scripts", {}).items())[:8]]
    if entries:
        report.sections.append(Section(
            "Titik masuk", summary=entries[:30], headline=f"{len(entries)} kandidat titik masuk",
            source=src, limit="Berdasarkan nama berkas umum dan package.json; titik masuk sebenarnya perlu dipastikan di kode.",
            finding="dugaan",
        ))

    if data["routes"]:
        lines = [f"{verb.upper()} {route}  ({rel}:{no})" for rel, no, verb, route in data["routes"]]
        report.sections.append(Section(
            "Rute dan endpoint", summary=lines[:40], detail=lines, headline=f"{len(lines)} rute/endpoint/perintah ditemukan",
            source=src, limit="Dicari dengan regex, bukan parser: rute dinamis atau hasil pembangkitan kode bisa terlewat; berkas tes dilewati.",
            finding="turunan",
        ))

    if data["binaries"]:
        lines = [f"{rel} ({size // 1024} KB)" for rel, size in data["binaries"]]
        report.sections.append(Section(
            "Binary di proyek", summary=lines[:30], detail=lines, headline=f"{len(lines)} berkas biner (bisa dianalisis terpisah)",
            source=src, limit="Hanya didaftar. Analisis berkas itu satu per satu lewat menu revengine.",
            finding="pengamatan",
        ))


def feature_section(root: Path, term: str) -> Section:
    root, needle = Path(root), term.lower().strip()
    ranked = []
    scanned = 0
    for p in iter_files(root):
        if p.suffix.lower() not in SEARCHABLE:
            continue
        try:
            if p.stat().st_size > MAX_BYTES:
                continue
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        scanned += 1
        lines = text.splitlines()
        hits = [(i, ln) for i, ln in enumerate(lines) if needle in ln.lower()]
        in_name = needle in p.name.lower()
        if not hits and not in_name:
            continue
        defs = [(i, ln) for i, ln in hits if DEF_RX.match(ln)]
        score = len(hits) + 3 * len(defs) + (5 if in_name else 0)
        ranked.append((score, p.relative_to(root).as_posix(), lines, hits, defs))
    ranked.sort(key=lambda r: -r[0])
    summary, detail = [], []
    for score, rel, lines, hits, defs in ranked[:8]:
        summary.append(f"{rel} (skor {score}, {len(hits)} baris cocok)")
        summary += [f"    baris {i + 1}: {ln.strip()[:120]}" for i, ln in defs[:5]]
        detail.append(f"=== {rel} ===")
        for i, _ in hits[:6]:
            detail += [f"{n + 1}: {lines[n]}" for n in range(max(0, i - 4), min(len(lines), i + 5))] + ["---"]
    if not ranked:
        summary = [f"Tidak ada berkas yang cocok dengan '{term}'. Coba sinonim."]
    return Section(
        f"Fitur {term}", summary=summary, detail=detail,
        headline=f"{len(ranked)} berkas terkait '{term}'" if ranked else f"tidak ada hasil untuk '{term}'",
        source=f"Pencarian teks '{term}' di {scanned} berkas kode (skor: nama berkas, baris cocok, definisi fungsi/class)",
        limit="Pencarian kata kunci, bukan penelusuran alur panggilan. Fitur dengan nama lain bisa terlewat.",
        finding="turunan",
    )