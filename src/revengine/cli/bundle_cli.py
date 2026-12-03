"""Export a saved report as a verifiable bundle, or check a bundle file.

Usage:
  python -m revengine.cli.bundle_cli export <report id> [--detail]
  python -m revengine.cli.bundle_cli verify <bundle file>
  python -m revengine.cli.bundle_cli import <bundle file> [--force]
"""

from __future__ import annotations

import sys
from pathlib import Path

from revengine.core import bundle


def main() -> None:
    sys.stdout.reconfigure(errors="replace")
    args = sys.argv[1:]
    try:
        if len(args) >= 2 and args[0] == "export":
            path = bundle.export_file(args[1], "--detail" in args[2:])
            print(f"saved: {path}")
            print("\n".join(bundle.check_file(path)))
        elif len(args) in (2, 3) and args[0] == "import":
            folder = bundle.import_file(Path(args[1].strip('"')), force="--force" in args[2:])
            print(f"imported: {folder}")
        elif len(args) == 2 and args[0] == "verify":
            print("\n".join(bundle.check_file(Path(args[1].strip('"')))))
        else:
            print(__doc__)
    except (ValueError, OSError) as exc:
        print(exc)


if __name__ == "__main__":
    main()