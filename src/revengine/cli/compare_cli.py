"""Compare two saved reports.

Usage:
  python -m revengine.cli.compare_cli                  (list saved report ids)
  python -m revengine.cli.compare_cli <id A> <id B>    (what changed from A to B)
"""

from __future__ import annotations

import sys

from revengine.core import compare


def main() -> None:
    sys.stdout.reconfigure(errors="replace")
    args = sys.argv[1:]
    if not args:
        ids = compare.list_ids()
        print("\n".join(ids) if ids else "Belum ada laporan tersimpan.")
        return
    if len(args) != 2:
        print(__doc__)
        return
    try:
        left = compare.load(compare.report_dir(args[0]))
        right = compare.load(compare.report_dir(args[1]))
    except ValueError as exc:
        print(exc)
        return
    print("\n".join(compare.compare(left, right)))


if __name__ == "__main__":
    main()