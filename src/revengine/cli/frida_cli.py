"""Frida tools: list processes, list modules, trace one function. Observation only, nothing is changed.

Usage:
  python -m revengine.cli.frida_cli proses [filter]
  python -m revengine.cli.frida_cli modul <process name or pid> [seconds]
  python -m revengine.cli.frida_cli spawn <path to .exe> [seconds]
  python -m revengine.cli.frida_cli skrip <process, pid, or .exe path> <file.js> [seconds] [spawn]
  python -m revengine.cli.frida_cli jejak <process> <module> <export name or 0xOFFSET> [seconds]
  python -m revengine.cli.frida_cli pantau <process or pid> <0xADDRESS> [size 1/2/4/8] [seconds]
"""

from __future__ import annotations

import sys
from pathlib import Path

from revengine.core import frida_run
from revengine.core.pipeline import save

WARNING = (
    "Frida menyuntik agen kecil ke proses ini. Agen hanya mengamati dan tidak mengubah apa pun,\n"
    "tapi anti-cheat bisa menganggapnya serangan. Pakai hanya pada game single-player atau offline."
)


def _seconds(args: list[str], index: int) -> int:
    if len(args) <= index:
        return 5
    if not args[index].isdigit():
        raise ValueError("Jumlah detik harus berupa angka")
    return int(args[index])


def _run(process: str, js: str, label: str, seconds: int, spawn: bool = False) -> None:
    print(WARNING)
    if input("Proses ini single-player atau offline, tanpa anti-cheat? (y/N) ").strip().lower() != "y":
        print("Tidak ada yang dilakukan.")
        return
    report = frida_run.capture(process, js, label, seconds, spawn)
    folder = save(report)
    for section in report.sections:
        print(f"== {section.name}")
        print("\n".join(section.summary[:25]))
    print(f"Hasil: {folder}")


def main() -> None:
    sys.stdout.reconfigure(errors="replace")
    args = sys.argv[1:]
    try:
        if args[:1] == ["proses"]:
            print("\n".join(frida_run.list_processes(args[1] if len(args) > 1 else "")))
        elif args[:1] == ["modul"] and len(args) in (2, 3):
            _run(args[1], frida_run.script_for("modules"), "modules", _seconds(args, 2))
        elif args[:1] == ["spawn"] and len(args) in (2, 3):
            _run(args[1], frida_run.script_for("modules"), "modules (spawn)", _seconds(args, 2), spawn=True)
        elif args[:1] == ["skrip"] and len(args) >= 3:
            spawn = args[-1] == "spawn"
            rest = args[:-1] if spawn else args
            if len(rest) not in (3, 4):
                print(__doc__)
                return
            js = frida_run.script_from_file(rest[2])
            _run(rest[1], js, f"skrip {Path(rest[2]).name}", _seconds(rest, 3), spawn)
        elif args[:1] == ["pantau"] and len(args) in (3, 4, 5):
            if len(args) > 3 and not args[3].isdigit():
                raise ValueError("Ukuran harus berupa angka (1, 2, 4, atau 8)")
            size = int(args[3]) if len(args) > 3 else 8
            seconds = _seconds(args, 4)
            _run(args[1], frida_run.watch_script(args[2], size, seconds), f"watch {args[2]}", seconds)
        elif args[:1] == ["jejak"] and len(args) in (4, 5):
            _run(args[1], frida_run.script_for("trace", args[2], args[3]), f"trace {args[2]} {args[3]}", _seconds(args, 4))
        else:
            print(__doc__)
    except ValueError as exc:
        print(exc)


if __name__ == "__main__":
    main()