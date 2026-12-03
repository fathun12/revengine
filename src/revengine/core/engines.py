"""Recognize the engine and mod framework of a game folder. Read-only: never writes anything."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from revengine.core import gmdata

LOGGER_STATUS = {
    "Unity Mono": "ada: RevengineLogger (BepInEx 5). Versi 0.2.0 terbukti di Let's School, 0.3.0 belum diuji",
    "Unity IL2CPP": "belum ada: butuh BepInEx 6, belum diteliti",
    "GameMaker": "ada: RevengineGM (Aurie + YYToolkit). Butuh YYToolkit yang cocok dengan runner game; gagal di Norland build Nov 2026",
    "Unreal Engine": "belum ada: belum diteliti",
    "Godot": "belum ada",
    "Electron": "belum ada: pakai analisis statis (app.asar)",
}
LOG_PATHS = ("BepInEx/revengine/runtime.log", "revengine/runtime.log")
PLUGIN_PATTERNS = ("BepInEx/plugins/**/RevengineLogger*.dll", "mods/aurie/RevengineGM*.dll")


@dataclass
class GameInfo:
    folder: Path
    engine: str = "tidak dikenal"
    backend: str = ""
    exe: str = ""
    frameworks: list[str] = field(default_factory=list)
    installed: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def _engine(info: GameInfo) -> None:
    f = info.folder
    data_dirs = [d for d in f.glob("*_Data") if d.is_dir()]
    if (f / "UnityPlayer.dll").is_file() and data_dirs:
        info.evidence.append("UnityPlayer.dll dan folder *_Data")
        if (f / "GameAssembly.dll").is_file():
            info.engine = "Unity IL2CPP"
            info.evidence.append("GameAssembly.dll")
        elif any((d / "Managed" / "Assembly-CSharp.dll").is_file() for d in data_dirs):
            info.engine = "Unity Mono"
            info.evidence.append("Managed\\Assembly-CSharp.dll")
        else:
            info.engine = "Unity"
            info.notes.append("Unity terdeteksi, tapi jenisnya (Mono atau IL2CPP) tidak jelas")
    elif (f / "data.win").is_file():
        info.engine = "GameMaker"
        ids = gmdata.chunk_ids(f / "data.win")
        if not ids:
            info.backend = "?"
            info.notes.append("data.win tidak terbaca")
        else:
            has_code = "CODE" in ids
            info.backend = "VM" if has_code else "YYC"
            info.evidence.append(f"data.win: {len(ids)} bagian, {'ada' if has_code else 'tidak ada'} CODE")
    elif next(f.glob("*/Binaries/Win64/*-Shipping.exe"), None) or next(f.glob("*/Content/Paks/*.pak"), None):
        info.engine = "Unreal Engine"
        info.evidence.append("*-Shipping.exe atau Content\\Paks\\*.pak")
    elif next(f.glob("*.pck"), None):
        info.engine = "Godot"
        info.evidence.append("berkas .pck")
    elif (f / "resources" / "app.asar").is_file():
        info.engine = "Electron"
        info.evidence.append("resources\\app.asar")


def _frameworks(info: GameInfo) -> None:
    f = info.folder
    if (f / "BepInEx" / "core").is_dir():
        info.frameworks.append("BepInEx")
    if (f / "MelonLoader").is_dir():
        info.frameworks.append("MelonLoader")
    if (f / "mods" / "aurie").is_dir() or (f / "aurie.log").is_file():
        info.frameworks.append("Aurie")
    if next(f.glob("*/Binaries/Win64/ue4ss"), None) or next(f.glob("*/Binaries/Win64/UE4SS.dll"), None):
        info.frameworks.append("UE4SS")


def detect_game(folder: Path) -> GameInfo:
    folder = Path(folder)
    info = GameInfo(folder)
    if not folder.is_dir():
        info.notes.append("Bukan folder")
        return info
    sizes = []
    for p in folder.glob("*.exe"):
        try:
            sizes.append((p.stat().st_size, p.name))
        except OSError:
            continue
    info.exe = max(sizes)[1] if sizes else ""
    _engine(info)
    _frameworks(info)
    info.installed = [p.relative_to(folder).as_posix() for pat in PLUGIN_PATTERNS for p in folder.glob(pat)]
    return info


def find_log(folder: Path) -> Path | None:
    for rel in LOG_PATHS:
        path = Path(folder) / rel
        if path.is_file():
            return path
    return None


def describe(info: GameInfo) -> list[str]:
    machine = info.engine + (f" ({info.backend})" if info.backend else "")
    log = find_log(info.folder)
    rows = [
        ("Folder", str(info.folder)),
        ("Program", info.exe or "-"),
        ("Mesin", machine),
        ("Bukti", "; ".join(info.evidence) or "-"),
        ("Kerangka", ", ".join(info.frameworks) or "tidak ada"),
        ("Pencatat", LOGGER_STATUS.get(info.engine, "belum ada")),
        ("Terpasang", ", ".join(info.installed) or "belum"),
        ("Log", str(log) if log else "belum ada"),
    ]
    lines = [f"{key:<11}{value}" for key, value in rows] + info.notes
    lines.append("Batasan: dikenali dari nama berkas dan isi folder, bukan dari menjalankan game")
    lines.append("Cadangan: menu 'Cari nilai di memori game' berlaku untuk semua mesin")
    return lines