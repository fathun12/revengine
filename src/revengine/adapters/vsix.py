"""Describe VS Code extensions (.vsix): manifests, entry points, activation, notable members. Pure Python, read-only; nothing is installed or run."""

from __future__ import annotations

import hashlib
import json
import posixpath
import zipfile
from pathlib import Path

from revengine.adapters.nupkg import _children, _local, _read, _xml
from revengine.core.report import Report, Section

NAME = "vsix"

LIMIT = "hanya membaca ZIP, extension.vsixmanifest dan extension/package.json; tanpa instalasi atau marketplace; tanda tangan tidak diverifikasi; resolusi main disederhanakan (package.json di folder main tidak diikuti); eager = '*' atau onStartupFinished adalah dugaan; dibaca dari implementasi REA, belum diuji berkas .vsix nyata"
MAX_ENTRIES = 100_000
MAX_MANIFEST = 2 << 20
MAX_MEMBER = 8 << 20
MAX_HASHED = 64 << 20
EAGER = ("*", "onStartupFinished")
MAIN_SUFFIXES = ("", ".js", ".json", ".node", "/index.js", "/index.json", "/index.node")


def available() -> bool:
    return True


def _s(value) -> str:
    return value.strip() if isinstance(value, str) else ""


def _ids(value) -> list[str]:
    items = value.split(",") if isinstance(value, str) else value
    if not isinstance(items, list):
        return []
    out: list[str] = []
    for item in items:
        if isinstance(item, str) and item.strip() and item.strip() not in out:
            out.append(item.strip())
    return out


def _kind(name: str, mode: int) -> str:
    ext = posixpath.splitext(name.lower())[1]
    if ext == ".node":
        return "native_addon"
    if ext == ".wasm":
        return "wasm"
    if ext in (".exe", ".dll", ".so", ".dylib"):
        return "executable"
    if ext in (".sh", ".ps1", ".bat", ".cmd"):
        return "shell_script"
    if ext in (".zip", ".vsix", ".tgz", ".gz", ".tar", ".7z"):
        return "nested_archive"
    if mode & 0o111 and (mode & 0o170000) in (0, 0o100000):
        return "executable"
    return ""


def _resolve(declared, suffixes, names: set[str]) -> tuple[str, bool] | None:
    if not isinstance(declared, str) or not declared:
        return None
    parts: list[str] = []
    for seg in declared.lstrip("/").split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if not parts:
                return f"extension/{declared}", False
            parts.pop()
            continue
        parts.append(seg)
    base = "extension/" + "/".join(parts) if parts else "extension"
    for s in suffixes:
        if base + s in names:
            return base + s, True
    return base, False


def _describe(z, files: dict[str, zipfile.ZipInfo], report: Report) -> None:
    notes: list[str] = []
    names = set(files)
    ident: dict[str, str] = {}
    display = ""
    props: dict[str, str] = {}
    assets: list[tuple[str, str]] = []
    try:
        root = _xml(_read(z, files["extension.vsixmanifest"], MAX_MANIFEST))
        if _local(root.tag) != "PackageManifest":
            notes.append("akar extension.vsixmanifest bukan PackageManifest")
        else:
            meta = next(iter(_children(root, "Metadata")), None)
            if meta is not None:
                idn = next(iter(_children(meta, "Identity")), None)
                if idn is not None:
                    ident = {k: (idn.get(k) or "").strip() for k in ("Id", "Version", "Publisher", "TargetPlatform")}
                dn = next(iter(_children(meta, "DisplayName")), None)
                display = (dn.text or "").strip() if dn is not None else ""
                for pr in _children(meta, "Properties"):
                    for p in _children(pr, "Property"):
                        k = (p.get("Id") or "").strip()
                        v = (p.get("Value") or "").strip()
                        if k and v:
                            props.setdefault(k, v)
            for a in _children(root, "Assets"):
                for x in _children(a, "Asset"):
                    assets.append(((x.get("Type") or "").strip(), (x.get("Path") or "").strip()))
    except ValueError as exc:
        notes.append(f"extension.vsixmanifest tidak terbaca: {exc}")

    pkg: dict = {}
    if "extension/package.json" in files:
        try:
            doc = json.loads(_read(z, files["extension/package.json"], MAX_MANIFEST).decode("utf-8-sig"))
            if isinstance(doc, dict):
                pkg = doc
            else:
                notes.append("extension/package.json bukan objek JSON")
        except ValueError as exc:
            notes.append(f"extension/package.json tidak terbaca: {exc}")
    else:
        notes.append("tidak ada extension/package.json")

    vid = ident.get("Id", "")
    pub = _s(pkg.get("publisher")) or ident.get("Publisher", "")
    name = _s(pkg.get("name")) or vid
    pid = f"{pub}.{name}" if pub and name else name or "?"
    version = _s(pkg.get("version")) or ident.get("Version", "") or "?"
    summary = [f"Ekstensi VS Code: {pid} {version}"]
    if display:
        summary.append(f"Nama tampilan: {display}")
    if ident.get("TargetPlatform"):
        summary.append(f"Platform target: {ident['TargetPlatform']}")
    engines = pkg.get("engines")
    engine = _s(engines.get("vscode")) if isinstance(engines, dict) else ""
    engine = engine or props.get("Microsoft.VisualStudio.Code.Engine", "")
    if engine:
        summary.append(f"Engine VS Code: {engine}")
    if vid and _s(pkg.get("name")) and vid not in (_s(pkg.get("name")), pid):
        summary.append(f"Selisih identitas: vsixmanifest Id={vid}, package.json={pid}")
    if ident.get("Version") and _s(pkg.get("version")) and ident["Version"] != _s(pkg.get("version")):
        summary.append(f"Selisih versi: vsixmanifest={ident['Version']}, package.json={_s(pkg.get('version'))}")

    main = _resolve(pkg.get("main"), MAIN_SUFFIXES, names)
    if main is not None:
        summary.append(f"Titik masuk main: {main[0]} ({'ada' if main[1] else 'TIDAK ADA'})")
    browser_decl = pkg.get("browser")
    browser_suffix = (".js",) if isinstance(browser_decl, str) and posixpath.splitext(browser_decl)[1] == "" else ("",)
    browser = _resolve(browser_decl, browser_suffix, names)
    if browser is not None:
        summary.append(f"Titik masuk browser: {browser[0]} ({'ada' if browser[1] else 'TIDAK ADA'})")

    events = [e for e in pkg.get("activationEvents", []) if isinstance(e, str) and e] if isinstance(pkg.get("activationEvents"), list) else []
    if events:
        eager = [e for e in events if e in EAGER]
        summary.append(f"Peristiwa aktivasi: {len(events)}")
        if eager:
            summary.append(f"Aktivasi eager (dugaan): {', '.join(eager)}")
    contributes = pkg.get("contributes")
    if isinstance(contributes, dict) and contributes:
        parts = []
        for k, v in contributes.items():
            if k:
                parts.append(f"{k}={len(v) if isinstance(v, (list, dict)) else 1}")
        summary.append("Kontribusi: " + ", ".join(parts))
        cmds = contributes.get("commands")
        rows = cmds if isinstance(cmds, list) else [cmds] if isinstance(cmds, dict) else []
        ids = [c["command"] for c in rows if isinstance(c, dict) and isinstance(c.get("command"), str)]
        if ids:
            more = f" (+{len(ids) - 30} lagi)" if len(ids) > 30 else ""
            summary.append(f"Perintah: {', '.join(ids[:30])}{more}")
    for label, key, prop in (("Bergantung pada ekstensi", "extensionDependencies", "Microsoft.VisualStudio.Code.ExtensionDependencies"), ("Paket ekstensi", "extensionPack", "Microsoft.VisualStudio.Code.ExtensionPack")):
        got = _ids(pkg.get(key)) or _ids(props.get(prop, ""))
        if got:
            summary.append(f"{label}: {', '.join(got)}")
    proposals = pkg.get("enabledApiProposals")
    if isinstance(proposals, list) and proposals:
        summary.append("API proposal aktif: " + ", ".join(p for p in proposals if isinstance(p, str)))
    if assets:
        missing = [p for _, p in assets if p.replace("\\", "/").lstrip("/") not in names]
        summary.append(f"Aset manifest: {len(assets)} ({len(missing)} tidak ada di paket)")
    sigs = [n for n in (".signature.manifest", "extension.signature.p7s") if n in names]
    summary.append("Tanda tangan: " + (f"ada ({', '.join(sigs)}), tidak diverifikasi" if sigs else "tidak ada"))
    unsafe = [n for n in names if n.startswith(("/", "\\")) or ".." in n.replace("\\", "/").split("/")]
    if unsafe:
        summary.append(f"Anggota dengan path keluar akar: {len(unsafe)} (tidak diekstrak)")

    hashed = 0
    notable: list[tuple[str, str, int, str]] = []
    for fname, info in files.items():
        mode = info.external_attr >> 16 if info.create_system == 3 else 0
        kind = _kind(fname, mode)
        if not kind:
            continue
        digest = ""
        if not info.flag_bits & 1 and info.file_size <= MAX_MEMBER and hashed + info.file_size <= MAX_HASHED:
            try:
                data = _read(z, info, MAX_MEMBER)
                hashed += len(data)
                digest = hashlib.sha256(data).hexdigest()
            except (ValueError, zipfile.BadZipFile, NotImplementedError, OSError):
                digest = ""
        notable.append((fname, kind, info.file_size, digest))
    for fname, kind, _, digest in notable[:15]:
        summary.append(f"Anggota mencolok: {fname} ({kind}{', sha256 ' + digest[:12] if digest else ', tanpa digest'})")
    if len(notable) > 15:
        summary.append(f"Anggota mencolok lain: {len(notable) - 15} (lihat detail)")
    summary += [f"Peringatan: {n}" for n in notes]
    detail = [f"mencolok {kind} {size} {fname} {digest}" for fname, kind, size, digest in notable]
    detail += [f"{i.file_size} {n}" for n, i in list(files.items())[:500]]
    report.sections.append(
        Section(
            "VS Code extension", headline=f"VS Code: {pid} {version}", summary=summary, detail=detail,
            source="ZIP .vsix, extension.vsixmanifest, extension/package.json", limit=LIMIT, finding="pengamatan",
        )
    )


def run(path: Path, report: Report) -> None:
    if not zipfile.is_zipfile(path):
        return
    try:
        with zipfile.ZipFile(path) as z:
            if "extension.vsixmanifest" not in set(z.namelist()):
                return
            infos = [i for i in z.infolist() if not i.is_dir()]
            if len(infos) > MAX_ENTRIES:
                raise ValueError(f"lebih dari {MAX_ENTRIES} anggota ZIP")
            files: dict[str, zipfile.ZipInfo] = {}
            for i in infos:
                files.setdefault(i.filename, i)
            _describe(z, files, report)
    except (OSError, ValueError, zipfile.BadZipFile, NotImplementedError) as exc:
        report.sections.append(Section("VS Code extension", summary=[f"Gagal membaca: {exc}"], source="ZIP .vsix", limit=LIMIT, finding="tidak diketahui"))