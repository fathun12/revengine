"""Plugin installer. Shows a plan, writes nothing without the caller's yes, backs up replaced files, can undo."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from revengine.core.config import PROJECT_ROOT, WORKSPACE
from revengine.core.engines import GameInfo


@dataclass(frozen=True)
class Kit:
    need: str  # mod framework that must already be in the game folder
    dll: str  # built plugin, relative to the project root
    dest: str  # where it goes, relative to the game folder
    build: str  # hint shown when the plugin is not built yet


KITS = {
    "Unity Mono": Kit(
        "BepInEx",
        "tools/plugin-build/RevengineLogger.dll",
        "BepInEx/plugins/RevengineLogger.dll",
        r"Bangun dengan: dotnet build -c Release -o D:\Projects\revengine\tools\plugin-build (di folder plugins\RevengineLogger)",
    ),
    "GameMaker": Kit(
        "Aurie",
        "tools/plugin-build/RevengineGM.dll",
        "mods/aurie/RevengineGM.dll",
        r"Bangun dengan: MSBuild plugins\RevengineGM\RevengineGM.vcxproj /p:Configuration=Release /p:Platform=x64",
    ),
}


@dataclass
class Step:
    src: Path
    dest: Path

    @property
    def replaces(self) -> bool:
        return self.dest.exists()


@dataclass
class Plan:
    info: GameInfo
    steps: list[Step] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)


def slug(name: str) -> str:
    return re.sub(r"[^\w-]+", "-", name).strip("-").lower()


def targets_path(info: GameInfo, workspace: Path = WORKSPACE) -> Path:
    return Path(workspace) / "targets" / f"{slug(info.folder.name)}-gm.txt"


def _key(folder: Path) -> str:
    digest = hashlib.sha1(str(Path(folder).resolve()).lower().encode("utf-8")).hexdigest()[:6]
    return f"{slug(Path(folder).name)}-{digest}"


def _manifest(folder: Path, workspace: Path) -> Path:
    return Path(workspace) / "_logs" / f"install-{_key(folder)}.json"


def _load(path: Path) -> dict:
    if path.is_file():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            pass
    return {"game": "", "files": []}


def log(*lines: str, workspace: Path = WORKSPACE) -> None:
    path = Path(workspace) / "_logs" / "install.log"
    path.parent.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with path.open("a", encoding="utf-8") as f:
        f.writelines(f"{stamp} | {line}\n" for line in lines)


def plan_install(info: GameInfo, root: Path = PROJECT_ROOT, workspace: Path = WORKSPACE) -> Plan:
    plan = Plan(info)
    kit = KITS.get(info.engine)
    if kit is None:
        plan.problems.append(f"Belum ada pencatat untuk: {info.engine}")
        return plan
    if kit.need not in info.frameworks:
        plan.problems.append(f"{kit.need} belum terpasang di game ini (dibutuhkan pencatat {info.engine})")
    dll = Path(root) / kit.dll
    if dll.is_file():
        plan.steps.append(Step(dll, info.folder / kit.dest))
    else:
        plan.problems.append(f"Plugin belum dibangun: {dll}. {kit.build}")
    if info.engine == "GameMaker":
        if not (info.folder / "mods" / "aurie" / "YYToolkit.dll").is_file():
            plan.problems.append("mods\\aurie\\YYToolkit.dll tidak ada")
        targets = targets_path(info, workspace)
        if targets.is_file():
            plan.steps.append(Step(targets, info.folder / "revengine" / "targets.txt"))
        else:
            plan.problems.append(
                f'Daftar target belum ada. Buat dulu: python -m revengine.cli.logger_cli target "{info.folder}"'
            )
    return plan


def apply(plan: Plan, workspace: Path = WORKSPACE) -> list[str]:
    """Copy the planned files. The caller must have asked the person first. Raises OSError on failure."""
    if plan.problems or not plan.steps:
        raise ValueError("Rencana punya masalah, tidak ada yang disalin")
    folder = plan.info.folder
    path = _manifest(folder, workspace)
    data = _load(path)
    data["game"] = str(folder)
    known = {rec["dest"] for rec in data["files"]}
    backup_root = Path(workspace) / "_backups" / f"{_key(folder)}-{datetime.now():%Y%m%d-%H%M%S}"
    lines = []
    for step in plan.steps:
        dest = str(step.dest)
        backup = ""
        if step.dest.exists() and dest not in known:  # keep the very first original, never our own earlier copy
            target = backup_root / step.dest.relative_to(folder)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(step.dest, target)
            backup = str(target)
        step.dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(step.src, step.dest)
        if dest not in known:
            data["files"].append({"dest": dest, "backup": backup})
            known.add(dest)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=1), encoding="utf-8")
        lines.append(f"disalin: {dest}" + (f" (cadangan: {backup})" if backup else ""))
    return lines


def uninstall(folder: Path, workspace: Path = WORKSPACE) -> list[str]:
    folder = Path(folder)
    path = _manifest(folder, workspace)
    if not path.is_file():
        return ["Tidak ada catatan pemasangan untuk game ini"]
    root = folder.resolve()
    lines = []
    for rec in _load(path)["files"]:
        dest = Path(rec["dest"])
        if not dest.resolve().is_relative_to(root):
            lines.append(f"dilewati (di luar folder game): {dest}")
        elif rec["backup"] and Path(rec["backup"]).is_file():
            shutil.copy2(rec["backup"], dest)
            lines.append(f"dikembalikan: {dest}")
        else:
            dest.unlink(missing_ok=True)
            lines.append(f"dihapus: {dest}")
    path.replace(path.with_suffix(".undone"))
    return lines