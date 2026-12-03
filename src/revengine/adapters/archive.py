"""List archives (zip, tar, ar/deb) and recognize NuGet, VSIX and Debian packages. Pure Python; nothing is written to disk."""

from __future__ import annotations

import io
import re
import struct
import tarfile
import zipfile
from collections import Counter
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "archive"

MAX_ENTRIES = 50000
MAX_MEMBER = 20 * 1024 * 1024
RUNNABLE = (".exe", ".dll", ".so", ".dylib", ".bat", ".cmd", ".ps1", ".sh", ".js", ".jar", ".msi", ".scr", ".vbs")
LIMIT = "hanya daftar isi dan manifest; isi berkas tidak dianalisis; ukuran dari header arsip bisa dipalsukan"


def available() -> bool:
    return True


def _unsafe(name: str) -> bool:
    n = name.replace("\\", "/")
    return n.startswith("/") or ".." in n.split("/") or re.match(r"^[A-Za-z]:", n) is not None


def _attrs(text: str) -> dict[str, str]:
    return dict(re.findall(r'(\w+)="([^"]*)"', text))


def _nuspec(text: str) -> list[str]:
    rows = []
    for tag, label in (("id", "Paket"), ("version", "Versi"), ("authors", "Penulis")):
        found = re.search(rf"<{tag}>(.*?)</{tag}>", text, re.I | re.S)
        if found:
            rows.append(f"{label}: {found.group(1).strip()[:120]}")
    deps = []
    for raw in re.findall(r"<dependency\b([^>]*)>", text, re.I):
        a = _attrs(raw)
        deps.append(f"{a.get('id', '?')} {a.get('version', '')}".strip())
    if deps:
        rows.append(f"{len(deps)} dependensi: " + ", ".join(deps[:15]))
    return rows


def _vsix(text: str) -> list[str]:
    found = re.search(r"<Identity\b([^>]*)>", text)
    a = _attrs(found.group(1)) if found else {}
    return [f"Ekstensi: {a.get('Id', '?')} {a.get('Version', '')} oleh {a.get('Publisher', '?')}"]


def _build(title: str, items: list[tuple[str, int]], extra: list[str], source: str, unsafe_extra: list[str] | None = None) -> Section:
    names = [n for n, _s in items]
    unsafe = [n for n in names if _unsafe(n)] + list(unsafe_extra or [])
    runnable = [n for n in names if n.lower().endswith(RUNNABLE)]
    exts = Counter(Path(n).suffix.lower() or "(tanpa ekstensi)" for n in names if not n.endswith("/"))
    summary = [f"{title}: {len(items):,} entri, {sum(s for _n, s in items):,} byte"] + extra
    if exts:
        summary.append("Ekstensi terbanyak: " + ", ".join(f"{e} x{c}" for e, c in exts.most_common(8)))
    if runnable:
        summary.append(f"{len(runnable)} berkas program atau skrip: " + ", ".join(runnable[:10]) + (" ..." if len(runnable) > 10 else ""))
    if unsafe:
        summary.append(f"PERINGATAN {len(unsafe)} jalur tidak aman (absolut, huruf drive, atau ..): " + ", ".join(unsafe[:5]))
    headline = f"{title}: {len(items):,} entri" + (f", {len(unsafe)} jalur tidak aman" if unsafe else "")
    return Section("Arsip", headline=headline, summary=summary, detail=[f"{n} ({s:,} byte)" for n, s in items], source=source, limit=LIMIT, finding="pengamatan")


def _read(z: zipfile.ZipFile, name: str) -> str:
    with z.open(name) as f:
        return f.read(200000).decode("utf-8", "replace")


def _zip(path: Path) -> Section:
    with zipfile.ZipFile(path) as z:
        items = [(i.filename, i.file_size) for i in z.infolist()[:MAX_ENTRIES]]
        names = [n for n, _s in items]
        nuspec = next((n for n in names if n.lower().endswith(".nuspec") and "/" not in n), None)
        title, extra = "ZIP", []
        if nuspec:
            title, extra = "Paket NuGet", _nuspec(_read(z, nuspec))
        elif "extension.vsixmanifest" in names:
            title, extra = "Ekstensi VSIX", _vsix(_read(z, "extension.vsixmanifest"))
    return _build(title, items, extra, "daftar entri ZIP dan manifest (nuspec atau vsixmanifest)")


def _tar(path: Path) -> Section:
    items: list[tuple[str, int]] = []
    bad: list[str] = []
    with tarfile.open(path, "r:") as t:
        for m in t:
            if len(items) >= MAX_ENTRIES:
                break
            items.append((m.name, m.size))
            if (m.issym() or m.islnk()) and _unsafe(m.linkname):
                bad.append(f"{m.name} -> {m.linkname}")
    return _build("TAR", items, [], "header tiap anggota TAR", bad)


def _control(blob: bytes) -> list[str]:
    try:
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as t:
            member = next((m for m in t if m.name.lstrip("./") == "control"), None)
            text = t.extractfile(member).read(100000).decode("utf-8", "replace") if member else ""
    except (tarfile.TarError, OSError, EOFError, ValueError):
        return ["control.tar tidak terbaca (mungkin zstd, belum didukung)"]
    rows = []
    for line in text.splitlines():
        key, _, val = line.partition(":")
        if key in ("Package", "Version", "Architecture", "Depends", "Maintainer"):
            rows.append(f"{key}: {val.strip()[:200]}")
    return rows


def _ar(path: Path) -> Section:
    items: list[tuple[str, int]] = []
    control = None
    with path.open("rb") as f:
        f.seek(8)
        while len(items) < MAX_ENTRIES:
            h = f.read(60)
            if len(h) < 60 or h[58:60] != b"`\n":
                break
            name = h[:16].decode("latin-1").strip().rstrip("/")
            size = int(h[48:58].decode("latin-1").strip() or 0)
            items.append((name, size))
            if name.startswith("control.tar") and size <= MAX_MEMBER:
                control = f.read(size)
                f.seek(size & 1, 1)
            else:
                f.seek(size + (size & 1), 1)
    if any(n == "debian-binary" for n, _s in items):
        return _build("Paket Debian", items, _control(control) if control else [], "anggota arsip AR dan berkas control di control.tar")
    return _build("AR", items, [], "header anggota arsip AR")


def run(path: Path, report: Report) -> None:
    try:
        with path.open("rb") as f:
            head = f.read(512)
        if head.startswith(b"!<arch>\n"):
            section = _ar(path)
        elif head[257:262] == b"ustar":
            section = _tar(path)
        elif zipfile.is_zipfile(path):
            section = _zip(path)
        else:
            return
    except (OSError, zipfile.BadZipFile, tarfile.TarError, struct.error, ValueError, EOFError) as exc:
        section = Section("Arsip", summary=[f"Gagal membaca: {exc}"], source="header arsip", limit=LIMIT, finding="tidak diketahui")
    report.sections.append(section)