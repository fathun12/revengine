"""Detect a Flutter app (bundle files next to the program, or inside an .apk) and list its assets. Pure Python, read-only."""

from __future__ import annotations

import json
import zipfile
from collections import Counter
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "flutter"

MAX_MANIFEST = 5_000_000
MAX_NAMES = 3000
ENGINE = {"libflutter.so", "flutter_windows.dll", "libflutter_linux_gtk.so"}
AOT = {"libapp.so", "app.so"}
LIMIT = "hanya nama berkas di sekitar program atau di dalam apk; kode Dart tidak dibongkar; AssetManifest.bin (format baru) tidak dibaca"


def available() -> bool:
    return True


def _zip_info(path: Path) -> tuple[list[str], bytes]:
    with zipfile.ZipFile(path) as z:
        names = z.namelist()
        manifest = next((n for n in names if n.endswith("flutter_assets/AssetManifest.json")), None)
        raw = z.read(manifest) if manifest and z.getinfo(manifest).file_size <= MAX_MANIFEST else b""
    return names, raw


def _folder_info(path: Path) -> tuple[list[str], bytes]:
    root = path.parent
    names = [rel for rel in ("flutter_windows.dll", "data/app.so", "data/icudtl.dat", "lib/libapp.so", "lib/libflutter_linux_gtk.so") if (root / rel).is_file()]
    raw = b""
    assets = root / "data" / "flutter_assets"
    if assets.is_dir():
        for p in assets.rglob("*"):
            if p.is_file():
                names.append("data/flutter_assets/" + p.relative_to(assets).as_posix())
                if len(names) > MAX_NAMES:
                    break
        m = assets / "AssetManifest.json"
        if m.is_file() and m.stat().st_size <= MAX_MANIFEST:
            raw = m.read_bytes()
    return names, raw


def run(path: Path, report: Report) -> None:
    try:
        with path.open("rb") as f:
            head = f.read(4)
        names, raw = _zip_info(path) if head == b"PK\x03\x04" else _folder_info(path)
    except (OSError, ValueError, zipfile.BadZipFile):
        return
    base = [Path(n).name for n in names]
    engine = [n for n in names if Path(n).name in ENGINE]
    aot = [n for n in names if Path(n).name in AOT]
    jit = any(b == "kernel_blob.bin" for b in base)
    files = [n for n in names if "flutter_assets/" in n]
    if not (engine or aot or jit or files):
        return
    keys: list[str] = []
    try:
        manifest = json.loads(raw.decode("utf-8")) if raw else {}
        keys = list(manifest) if isinstance(manifest, dict) else []
    except (ValueError, UnicodeDecodeError):
        pass
    pkgs = sorted({k.split("/")[1] for k in keys if k.startswith("packages/") and k.count("/") >= 2})
    mode = "release AOT" if aot else "debug JIT" if jit else "mode tidak jelas"
    summary = [f"Mode: {mode}"]
    if aot:
        summary.append("Kode Dart sudah jadi kode mesin di " + ", ".join(aot[:3]) + " (tidak bisa dibaca sebagai teks)")
    if jit:
        summary.append("kernel_blob.bin ada: kode Dart belum jadi kode mesin (build debug)")
    if engine:
        summary.append("Mesin Flutter: " + ", ".join(engine[:3]))
    count = len(keys) or len(files)
    if keys:
        exts = Counter(Path(k).suffix.lower() or "(tanpa ekstensi)" for k in keys)
        summary.append(f"{len(keys)} aset terdaftar di AssetManifest.json: " + ", ".join(f"{e} x{c}" for e, c in exts.most_common(8)))
    else:
        summary.append(f"{len(files)} berkas di flutter_assets; AssetManifest.json tidak terbaca")
    if pkgs:
        summary.append("Paket Dart yang membawa aset: " + ", ".join(pkgs[:20]))
    report.sections.append(
        Section(
            "Flutter", headline=f"Aplikasi Flutter ({mode}): {count} aset", summary=summary, detail=(keys or names)[:MAX_NAMES],
            source="nama berkas pendamping dan AssetManifest.json", limit=LIMIT, finding="turunan",
        )
    )