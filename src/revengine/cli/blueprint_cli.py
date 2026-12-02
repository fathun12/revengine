"""Build a blueprint for one feature of a source project and copy it to the clipboard.

Usage:
  python -m revengine.cli.blueprint_cli <folder | .zip | GitHub URL> <feature>
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from revengine.cli.source_cli import _fetch
from revengine.core.blueprint import write


def _copy(path: Path) -> bool:
    env = {**os.environ, "RV_PATH": str(path)}
    cmd = "Get-Content -Raw -Encoding UTF8 -LiteralPath $env:RV_PATH | Set-Clipboard"
    try:
        return subprocess.run(["powershell", "-NoProfile", "-Command", cmd], env=env).returncode == 0
    except OSError:
        return False


def main() -> None:
    if len(sys.argv) < 3:
        print("Pemakaian: python -m revengine.cli.blueprint_cli <folder|zip|url> <fitur>")
        return
    try:
        root = _fetch(sys.argv[1].strip().strip('"'))
    except SystemExit as exc:
        print(exc)
        return
    path = write(root, " ".join(sys.argv[2:]))
    print(f"Cetak biru: {path}")
    print("Sudah disalin. Tekan Ctrl+V di chat AI." if _copy(path) else "Gagal menyalin ke clipboard.")


if __name__ == "__main__":
    main()