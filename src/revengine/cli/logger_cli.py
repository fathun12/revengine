"""Game-folder tools: identify the engine, list GameMaker target scripts, read the game's runtime.log.

Usage:
  python -m revengine.cli.logger_cli kenali <game folder>
  python -m revengine.cli.logger_cli target <game folder> [keyword ...]
  python -m revengine.cli.logger_cli baca <game folder>
  python -m revengine.cli.logger_cli pasang <game folder>   (asks first, backs up, logs)
  python -m revengine.cli.logger_cli copot <game folder>    (undo a pasang)
"""

from __future__ import annotations

import shutil
import sys
from datetime import datetime
from pathlib import Path

from revengine.core import gmdata
from revengine.core.config import WORKSPACE
from revengine.core.engines import describe, detect_game, find_log
from revengine.core.installer import apply, log, plan_install, targets_path, uninstall
from revengine.core.pipeline import analyze, save

DEFAULT_WORDS = ["money", "gold", "coin", "cash", "budget", "treasury", "wealth"]
PREVIEW = 20


def cmd_kenali(folder: str) -> None:
    print("\n".join(describe(detect_game(Path(folder)))))


def cmd_target(folder: str, words: list[str]) -> None:
    info = detect_game(Path(folder))
    if info.engine != "GameMaker":
        print(f"Daftar target saat ini hanya untuk GameMaker. Terdeteksi: {info.engine}")
        return
    names = gmdata.script_names(info.folder / "data.win")
    keywords = words or DEFAULT_WORDS
    chosen = gmdata.pick(names, keywords)
    if not chosen:
        print(f"{len(names)} script ditemukan, tidak ada yang cocok dengan: {', '.join(keywords)}")
        return
    out = targets_path(info)
    out.parent.mkdir(parents=True, exist_ok=True)
    header = [
        "# revengine GameMaker targets: satu nama script per baris, baris '#' diabaikan",
        f"# game: {info.folder.name} | script ditemukan: {len(names)} | dipilih: {len(chosen)} | kata kunci: {', '.join(keywords)}",
    ]
    out.write_text("\n".join(header + chosen) + "\n", encoding="utf-8")
    print(f"{len(names)} script ditemukan, {len(chosen)} dipilih (kata kunci: {', '.join(keywords)})")
    for name in chosen[:PREVIEW]:
        print(f"  {name}")
    if len(chosen) > PREVIEW:
        print(f"  ... {len(chosen) - PREVIEW} lagi ada di berkas")
    print(f"Disimpan: {out}")
    print(f'Belum dipasang ke game. Lanjutkan dengan: python -m revengine.cli.logger_cli pasang "{info.folder}"')


def cmd_baca(folder: str) -> None:
    info = detect_game(Path(folder))
    log = find_log(info.folder)
    if log is None:
        print("Belum ada runtime.log di folder game ini. Pasang pencatat dan main dulu.")
        return
    copy = WORKSPACE / "runtime-logs" / f"runtime-{datetime.now():%Y%m%d-%H%M%S}.log"
    copy.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(log, copy)
    report = analyze(copy)
    result = save(report)
    for section in report.sections:
        if section.headline:
            print(f"  {section.name:<14}{section.headline}")
    print(f"Hasil: {result}")


def cmd_pasang(folder: str) -> None:
    info = detect_game(Path(folder))
    plan = plan_install(info)
    print(f"Game  : {info.folder}")
    print(f"Mesin : {info.engine}")
    for problem in plan.problems:
        print(f"Masalah: {problem}")
    if plan.problems or not plan.steps:
        return
    for step in plan.steps:
        note = "  (mengganti berkas yang ada, dicadangkan dulu)" if step.replaces else ""
        print(f"Salin {step.src}\n   ke {step.dest}{note}")
    print("Tidak ada berkas lain yang disentuh. Bisa dikembalikan dengan: copot")
    if input("Lanjut? (y/N) ").strip().lower() != "y":
        print("Tidak ada yang diubah.")
        log(f"pasang {info.folder}: dibatalkan")
        return
    try:
        lines = apply(plan)
    except OSError as exc:
        print(f"Gagal: {exc}. Kalau game sedang berjalan, tutup dulu lalu ulangi.")
        log(f"pasang {info.folder}: GAGAL {exc}")
        return
    print("\n".join(lines))
    log(*(f"pasang {info.folder}: {line}" for line in lines))


def cmd_copot(folder: str) -> None:
    info = detect_game(Path(folder))
    print(f"Game  : {info.folder}")
    if input("Kembalikan game ke keadaan sebelum pasang? (y/N) ").strip().lower() != "y":
        print("Tidak ada yang diubah.")
        log(f"copot {info.folder}: dibatalkan")
        return
    try:
        lines = uninstall(info.folder)
    except OSError as exc:
        print(f"Gagal: {exc}. Kalau game sedang berjalan, tutup dulu lalu ulangi.")
        log(f"copot {info.folder}: GAGAL {exc}")
        return
    print("\n".join(lines))
    log(*(f"copot {info.folder}: {line}" for line in lines))


def main() -> None:
    args = sys.argv[1:]
    if len(args) < 2:
        print(__doc__)
        return
    cmd, folder = args[0], args[1].strip('"')
    if cmd == "kenali":
        cmd_kenali(folder)
    elif cmd == "target":
        cmd_target(folder, args[2:])
    elif cmd == "baca":
        cmd_baca(folder)
    elif cmd == "pasang":
        cmd_pasang(folder)
    elif cmd == "copot":
        cmd_copot(folder)
    else:
        print(__doc__)


if __name__ == "__main__":
    main()