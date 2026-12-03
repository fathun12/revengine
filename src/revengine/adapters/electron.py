"""Open an Electron app.asar: map the app structure and extract its code. Pure Python."""

from __future__ import annotations

import json
import re
import struct
from collections import Counter
from pathlib import Path

from revengine.core.detect import Kind
from revengine.core.report import Report, Section

NAME = "electron"
MAX_FILES = 5000
MAX_FILE = 50 * 1024 * 1024
MAX_SCAN = 2 * 1024 * 1024
MAX_DETAIL = 20000
SCANNED = (".js", ".mjs", ".cjs", ".html")
NOISE_HOSTS = {"www.w3.org", "www.apache.org", "schemas.microsoft.com"}
PATTERNS = {
    "ipc": re.compile(r"ipc(?:Main|Renderer)\.(?:handle|handleOnce|on|once|invoke|send)\(\s*[\"']([^\"']+)[\"']"),
    "expose": re.compile(r"exposeInMainWorld\(\s*[\"'](\w+)[\"']"),
    "setting": re.compile(r"\b((?:nodeIntegration|contextIsolation|sandbox|webSecurity)\s*:\s*(?:true|false))"),
    "load": re.compile(r"\.load(?:File|URL)\(\s*[\"']([^\"']+)[\"']"),
    "url": re.compile(r"(https?://[^\s\"'<>\\)]+)"),
}
LABELS = {
    "ipc": "Channel IPC (komunikasi tampilan dan proses utama)",
    "expose": "API yang dibuka ke tampilan lewat preload",
    "setting": "Pengaturan keamanan jendela",
    "load": "Halaman yang dimuat",
    "url": "URL",
}


def available() -> bool:
    return True


def _header(f) -> tuple[dict, int]:
    head = f.read(16)
    if len(head) < 16 or head[:4] != b"\x04\x00\x00\x00":
        raise ValueError("Bukan file .asar yang sah")
    size = struct.unpack_from("<I", head, 4)[0]
    length = struct.unpack_from("<I", head, 12)[0]
    return json.loads(f.read(length)), 8 + size


def _walk(node: dict, prefix: str = ""):
    for name, meta in node.get("files", {}).items():
        if "files" in meta:
            yield from _walk(meta, f"{prefix}{name}/")
        else:
            yield f"{prefix}{name}", meta


def _read(f, base: int, meta: dict) -> bytes:
    f.seek(base + int(meta["offset"]))
    return f.read(int(meta["size"]))


def _is_lib(path: str) -> bool:
    return "node_modules/" in path


def _packages(paths) -> list[str]:
    names = set()
    for p in paths:
        parts = p.split("/")
        if parts[0] == "node_modules" and len(parts) > 1:
            scoped = parts[1].startswith("@") and len(parts) > 2
            names.add("/".join(parts[1:3]) if scoped else parts[1])
    return sorted(names)


def _scan(text: str, found: dict) -> None:
    for key, pattern in PATTERNS.items():
        for match in pattern.finditer(text):
            value = match.group(1).strip()[:100]
            if key == "url":
                host = re.match(r"https?://([^/:?#]+)", value)
                if not host or "." not in host.group(1) or host.group(1).lower() in NOISE_HOSTS:
                    continue
            found[key][value] = None


def _preview(items, limit: int = 12) -> str:
    items = list(items)
    more = f" (+{len(items) - limit} lagi)" if len(items) > limit else ""
    return ", ".join(items[:limit]) + more


def run(path: Path, report: Report) -> None:
    asar = path if report.kind is Kind.ASAR else path.parent / "resources" / "app.asar"
    if not asar.is_file():
        if report.kind is not Kind.ASAR and (path.parent / "resources" / "app").is_dir():
            note = "Electron tanpa asar: kode aplikasi ada di folder resources\\app dan bisa dibaca langsung"
            report.sections.append(Section("Electron", headline=note, summary=[note], finding="pengamatan"))
        return

    out = (report.workdir or asar.parent) / "electron" / "app"
    found: dict[str, dict] = {key: {} for key in PATTERNS}
    written = skipped = 0
    with asar.open("rb") as f:
        tree, base = _header(f)
        files = {p: m for p, m in _walk(tree) if "size" in m}
        pkg: dict = {}
        if "package.json" in files:
            try:
                pkg = json.loads(_read(f, base, files["package.json"]))
            except ValueError:
                pkg = {}
        own = [p for p in files if not _is_lib(p)]
        for p in own:
            meta = files[p]
            target = out / p
            if meta.get("unpacked") or int(meta["size"]) > MAX_FILE or written >= MAX_FILES:
                skipped += 1
                continue
            if out.resolve() not in target.resolve().parents:
                skipped += 1
                continue
            content = _read(f, base, meta)
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(content)
            except OSError:
                skipped += 1
                continue
            written += 1
            if p.endswith(SCANNED) and len(content) <= MAX_SCAN:
                _scan(content.decode("utf-8", "ignore"), found)

    name, version = pkg.get("name", "?"), pkg.get("version", "?")
    deps = {**pkg.get("devDependencies", {}), **pkg.get("dependencies", {})}
    packages = _packages(files)
    natives = [p for p in files if p.endswith(".node")]
    folders = Counter(p.split("/")[0] if "/" in p else "(root)" for p in own)

    summary = [f"Aplikasi: {name} v{version}"]
    if pkg.get("description"):
        summary.append(f"Deskripsi: {str(pkg['description'])[:120]}")
    summary.append(f"Titik masuk (main): {pkg.get('main', '?')}")
    if "electron" in deps:
        summary.append(f"Versi Electron: {deps['electron']}")
    summary.append(
        f"{len(files)} berkas di asar: {len(own)} milik aplikasi ({written} diekstrak, {skipped} dilewati), "
        f"{len(packages)} paket node_modules (tidak diekstrak)"
    )
    summary.append("Folder utama: " + ", ".join(f"{k} ({n})" for k, n in folders.most_common(8)))
    if natives:
        summary.append(f"Modul native (.node) {len(natives)}: " + _preview(natives, 6))
    if pkg.get("dependencies"):
        summary.append(f"Dependency ({len(pkg['dependencies'])}): " + _preview(sorted(pkg["dependencies"])))
    for key, label in LABELS.items():
        if found[key]:
            summary.append(f"{label} ({len(found[key])}): {_preview(found[key])}")
    summary.append(f"Diekstrak ke: {out}")

    detail = ["== BERKAS APLIKASI =="]
    detail += [f"{int(files[p]['size']):>9,} {p}" for p in own][:MAX_DETAIL]
    detail += ["", "== PAKET NODE_MODULES =="] + packages[:MAX_DETAIL]
    detail += ["", "== DEPENDENCY (package.json) =="] + [f"{k} {v}" for k, v in sorted(deps.items())]
    headline = f"Electron: {name} v{version}, {len(own)} berkas app, {len(found['ipc'])} channel IPC"
    report.sections.append(
        Section(
            "Electron",
            headline=headline,
            summary=summary,
            detail=detail,
            source="header dan isi app.asar; pola IPC, URL, dan pengaturan dicari dengan regex di berkas .js/.html",
            limit="regex tidak melihat kode yang dibangun dinamis atau diacak; node_modules tidak diperiksa; berkas di atas 2 MB tidak dipindai",
            finding="turunan",
        )
    )