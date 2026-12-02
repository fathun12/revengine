"""Analyze a source project (folder, .zip or GitHub URL).

Usage: python -m revengine.cli.source_cli <target> [feature keyword]
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import zipfile
from pathlib import Path

from revengine.adapters import source
from revengine.core import pipeline
from revengine.core.config import PROJECT_ROOT

SAMPLES = PROJECT_ROOT / "samples"


def _fetch(target: str) -> Path:
    SAMPLES.mkdir(exist_ok=True)
    if re.match(r"^(https?://|git@)", target):
        name = re.sub(r"\.git$", "", target.rstrip("/")).rsplit("/", 1)[-1]
        dest = SAMPLES / name
        if dest.exists():
            print(f"Folder {dest} sudah ada, dipakai ulang.", file=sys.stderr)
        else:
            print(f"Mengunduh {target} ...", file=sys.stderr)
            env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
            r = subprocess.run(["git", "clone", "--depth", "1", target, str(dest)], env=env, timeout=900)
            if r.returncode != 0:
                raise SystemExit("git clone gagal (repo privat atau URL salah?).")
        return dest

    path = Path(target).expanduser().resolve()
    if not path.exists():
        raise SystemExit(f"Tidak ketemu: {path}")
    if path.is_file() and path.suffix.lower() == ".zip":
        dest = SAMPLES / path.stem
        if not dest.exists():
            with zipfile.ZipFile(path) as z:
                root = dest.resolve()
                for n in z.namelist():
                    if not (root / n).resolve().is_relative_to(root):
                        raise SystemExit(f"ZIP tidak aman, dibatalkan: {n}")
                z.extractall(dest)
        children = list(dest.iterdir())
        if len(children) == 1 and children[0].is_dir():
            dest = children[0]
        return dest
    return path


def _copy(file: Path) -> None:
    subprocess.run(
        ["powershell", "-NoProfile", "-Command", "Set-Clipboard -Value (Get-Content -Raw -Encoding UTF8 $env:RE_FILE)"],
        env={**os.environ, "RE_FILE": str(file)},
        check=False,
    )


def main() -> None:
    if len(sys.argv) < 2:
        print('Pakai: python -m revengine.cli.source_cli <folder | file.zip | URL GitHub> ["kata kunci fitur"]')
        return
    root = _fetch(sys.argv[1])
    term = " ".join(sys.argv[2:]).strip()
    report = pipeline.analyze(root)
    if term:
        report.sections.append(source.feature_section(root, term))
    folder = pipeline.save(report)
    for s in report.sections:
        print(f"- {s.name}: {s.headline}")
    print(f"\nHasil: {folder}")
    _copy(folder / "prompt.txt")
    print("Prompt Lanjutan sudah disalin ke clipboard. Tinggal paste ke chat AI.")


if __name__ == "__main__":
    main()