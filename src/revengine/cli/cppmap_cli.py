"""Follow one function or API name through a C/C++ project: where it is defined, who calls it, what it calls.

Usage: python -m revengine.cli.cppmap_cli <folder | .zip | GitHub URL> <part of a function, file or API name>
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from revengine.cli.source_cli import _fetch
from revengine.core import cppmap
from revengine.core.config import PROJECT_ROOT


def _copy(path: Path) -> bool:
    env = {**os.environ, "RV_PATH": str(path)}
    cmd = "Get-Content -Raw -Encoding UTF8 -LiteralPath $env:RV_PATH | Set-Clipboard"
    try:
        return subprocess.run(["powershell", "-NoProfile", "-Command", cmd], env=env).returncode == 0
    except OSError:
        return False


def main() -> None:
    if len(sys.argv) < 3:
        print("Pemakaian: python -m revengine.cli.cppmap_cli <folder|zip|url> <kata kunci>")
        return
    try:
        root = _fetch(sys.argv[1].strip().strip('"'))
    except SystemExit as exc:
        print(exc)
        return
    proj = cppmap.load(root)
    if not proj.files:
        print("Tidak ada berkas C/C++ di sana.")
        return
    text = cppmap.trace(proj, " ".join(sys.argv[2:]))
    out = PROJECT_ROOT / "workspace" / "cppmap-terakhir.txt"
    out.parent.mkdir(exist_ok=True)
    out.write_text(text, encoding="utf-8")
    print("\n".join(text.splitlines()[:40]))
    print(f"\nLengkap: {out}")
    print("Sudah disalin. Tekan Ctrl+V di chat AI." if _copy(out) else "Gagal menyalin ke clipboard.")


if __name__ == "__main__":
    main()