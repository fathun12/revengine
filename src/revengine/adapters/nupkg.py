"""Describe NuGet packages (.nupkg): .nuspec identity, dependencies and folder layout. Pure Python, read-only; no restore, no network."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "nupkg"

LIMIT = "hanya membaca ZIP dan .nuspec; tanpa restore, tanpa feed NuGet; rentang versi dicatat apa adanya; peran folder berasal dari konvensi nama, bukan pemilihan aset saat restore; tanda tangan tidak diverifikasi; dibaca dari implementasi REA, belum diuji berkas .nupkg nyata"
MAX_ENTRIES = 100_000
MAX_XML = 2 << 20
MANIFEST_REL = "http://schemas.microsoft.com/packaging/2010/07/manifest"
BINARY_EXT = (".dll", ".exe", ".so", ".dylib", ".node")


def available() -> bool:
    return True


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _children(el: ET.Element, name: str) -> list[ET.Element]:
    return [c for c in el if _local(c.tag) == name]


def _read(z: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes:
    if info.flag_bits & 1:
        raise ValueError(f"{info.filename} terenkripsi")
    if info.file_size > limit:
        raise ValueError(f"{info.filename} melewati batas {limit} byte")
    with z.open(info) as f:
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{info.filename} mengembang melewati batas {limit} byte")
    return data


def _xml(data: bytes) -> ET.Element:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        raise ValueError("XML UTF-16 tidak didukung")
    if b"<!DOCTYPE" in data:
        raise ValueError("deklarasi DOCTYPE tidak didukung")
    try:
        return ET.fromstring(data)
    except ET.ParseError as exc:
        raise ValueError(f"XML tidak terbentuk baik: {exc}") from None


def _redact(url: str) -> str:
    return re.sub(r"(://)[^/@\s]+@", r"\1[disembunyikan]@", url)


def _select(z, files: dict[str, zipfile.ZipInfo], notes: list[str]) -> tuple[str, str, bool]:
    """(nuspec name, how it was chosen, ambiguous)."""
    targets: list[str] = []
    if "_rels/.rels" in files:
        try:
            root = _xml(_read(z, files["_rels/.rels"], MAX_XML))
            for rel in root.iter():
                if _local(rel.tag) != "Relationship" or rel.get("Type") != MANIFEST_REL or rel.get("TargetMode") == "External":
                    continue
                t = (rel.get("Target") or "").strip().replace("\\", "/").lstrip("/")
                if t and not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", t):
                    targets.append(t)
        except ValueError as exc:
            notes.append(f"_rels/.rels tidak terbaca: {exc}")
    for t in targets:
        if t in files:
            return t, "relasi OPC", False
    roots = [n for n in files if "/" not in n and n.lower().endswith(".nuspec")]
    if len(roots) == 1:
        return roots[0], "nuspec di akar", False
    if len(roots) > 1:
        notes.append("lebih dari satu .nuspec di akar: identitas tidak dibaca")
        return "", "", True
    return "", "", False


def _dep(el: ET.Element) -> tuple[str, str]:
    return (el.get("id") or "?").strip(), (el.get("version") or "").strip()


def _describe(z, files: dict[str, zipfile.ZipInfo], report: Report) -> None:
    notes: list[str] = []
    nuspec, how, ambiguous = _select(z, files, notes)
    if not nuspec and not ambiguous:
        return
    summary: list[str] = []
    identity = ("?", "?")
    if nuspec:
        try:
            root = _xml(_read(z, files[nuspec], MAX_XML))
            meta = next(iter(_children(root, "metadata")), None) if _local(root.tag) == "package" else None
            if meta is None:
                notes.append(".nuspec tidak punya elemen package/metadata")
            else:
                identity = _metadata(meta, summary, notes)
        except ValueError as exc:
            notes.append(f".nuspec tidak terbaca: {exc}")
    head = [f"Paket NuGet: {identity[0]} {identity[1]}"]
    if nuspec:
        head.append(f".nuspec dipilih dari {how}: {nuspec}")
    names = list(files)
    tops = Counter(n.split("/", 1)[0] if "/" in n else "(akar)" for n in names)
    layout = ", ".join(f"{k}={v}" for k, v in sorted(tops.items()))
    head.append(f"Isi: {len(names)} berkas; folder: {layout}")
    tfms = sorted({n.split("/")[1] for n in names if n.startswith("lib/") and n.count("/") >= 2})
    if tfms:
        head.append("Target framework di lib/: " + ", ".join(tfms))
    binaries = [n for n in names if n.lower().endswith(BINARY_EXT)]
    head.append(f"Berkas biner: {len(binaries)}")
    unsafe = [n for n in names if n.startswith(("/", "\\")) or ".." in n.replace("\\", "/").split("/")]
    if unsafe:
        head.append(f"Anggota dengan path keluar akar: {len(unsafe)} (tidak diekstrak)")
    head.append("Tanda tangan: " + ("ada .signature.p7s (tidak diverifikasi)" if ".signature.p7s" in files else "tidak ada"))
    summary = head[:1] + summary + head[1:] + [f"Peringatan: {n}" for n in notes]
    report.sections.append(
        Section(
            "NuGet", headline=f"NuGet: {identity[0]} {identity[1]}", summary=summary,
            detail=[f"{i.file_size} {n}" for n, i in list(files.items())[:500]],
            source="ZIP .nupkg dan .nuspec", limit=LIMIT, finding="pengamatan",
        )
    )


def _metadata(meta: ET.Element, summary: list[str], notes: list[str]) -> tuple[str, str]:
    def text(name: str) -> str:
        for c in meta:
            if _local(c.tag).lower() == name and len(c) == 0 and (c.text or "").strip():
                return c.text.strip()
        return ""

    if text("authors"):
        summary.append(f"Penulis: {text('authors')}")
    if text("description"):
        summary.append(f"Deskripsi: {text('description')[:200]}")
    lic = next(iter(_children(meta, "license")), None)
    if lic is not None:
        summary.append(f"Lisensi: {(lic.get('type') or '?').strip()} {(lic.text or '').strip()}".rstrip())
    repo = next(iter(_children(meta, "repository")), None)
    if repo is not None:
        bits = [repo.get(k) for k in ("type", "url", "branch", "commit")]
        summary.append("Repositori: " + " ".join(_redact(b) for b in bits if b))
    groups: list[tuple[str, list[tuple[str, str]]]] = []
    ungrouped: list[tuple[str, str]] = []
    for deps in _children(meta, "dependencies"):
        for c in deps:
            kind = _local(c.tag)
            if kind == "group":
                groups.append(((c.get("targetFramework") or "").strip(), [_dep(x) for x in _children(c, "dependency")]))
            elif kind == "dependency":
                ungrouped.append(_dep(c))
    if groups and ungrouped:
        notes.append(f"{len(ungrouped)} dependency tanpa grup di samping grup dilewati (restore NuGet hanya membaca grup)")
    if not groups and ungrouped:
        groups = [("", ungrouped)]
    for tfm, deps in groups[:30]:
        listed = "; ".join(f"{i} {v}".strip() for i, v in deps[:50]) or "(kosong)"
        more = f" (+{len(deps) - 50} lagi)" if len(deps) > 50 else ""
        summary.append(f"Dependensi {tfm or 'tanpa grup'}: {listed}{more}")
    return text("id") or "?", text("version") or "?"


def run(path: Path, report: Report) -> None:
    if not zipfile.is_zipfile(path):
        return
    try:
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
            if "_rels/.rels" not in names and not any("/" not in n and n.lower().endswith(".nuspec") for n in names):
                return
            infos = [i for i in z.infolist() if not i.is_dir()]
            if len(infos) > MAX_ENTRIES:
                raise ValueError(f"lebih dari {MAX_ENTRIES} anggota ZIP")
            files: dict[str, zipfile.ZipInfo] = {}
            for i in infos:
                files.setdefault(i.filename, i)
            _describe(z, files, report)
    except (OSError, ValueError, zipfile.BadZipFile, NotImplementedError) as exc:
        report.sections.append(Section("NuGet", summary=[f"Gagal membaca: {exc}"], source="ZIP .nupkg", limit=LIMIT, finding="tidak diketahui"))