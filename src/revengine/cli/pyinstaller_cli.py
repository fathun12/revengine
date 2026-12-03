"""Extract the contents of a PyInstaller executable into workspace\\<name>-pyinstaller.

Usage:
  python -m revengine.cli.pyinstaller_cli extract <file> [output folder]
"""

from __future__ import annotations

import sys
from pathlib import Path

from revengine.adapters import pyinstaller
from revengine.core.config import WORKSPACE


def main() -> None:
    sys.stdout.reconfigure(errors="replace")
    args = sys.argv[1:]
    if len(args) not in (2, 3) or args[0] != "extract":
        print(__doc__)
        return
    src = Path(args[1].strip('"'))
    out = Path(args[2].strip('"')) if len(args) == 3 else WORKSPACE / f"{src.name}-pyinstaller"
    try:
        written = pyinstaller.extract(src, out)
    except (OSError, ValueError) as exc:
        print(exc)
        return
    print(f"{len(written)} anggota ditulis ke {out}")
    for line in written[:30]:
        print(f"- {line}")
    if len(written) > 30:
        print(f"... (+{len(written) - 30} lagi)")


if __name__ == "__main__":
    main()