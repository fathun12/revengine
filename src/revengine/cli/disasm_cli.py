"""Disassemble bytes (for example the 'hex' field from a Frida report).

Usage:
  python -m revengine.cli.disasm_cli <x64|x86> <0xBASE> <hex bytes...>
"""

from __future__ import annotations

import sys

from revengine.core import disasm


def main() -> None:
    sys.stdout.reconfigure(errors="replace")
    args = sys.argv[1:]
    if len(args) < 3:
        print(__doc__)
        return
    try:
        base = int(args[1], 16)
        print("\n".join(disasm.disassemble(disasm.parse_hex(" ".join(args[2:])), base, args[0])))
    except ValueError as exc:
        print(exc)


if __name__ == "__main__":
    main()