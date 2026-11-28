"""Interactive memory value search. Run: python -m revengine.cli.memscan_cli"""

from __future__ import annotations

import os
import struct
import subprocess
from datetime import datetime

import questionary

from revengine.core import memscan
from revengine.core.config import WORKSPACE

KINDS = [
    questionary.Choice("Bilangan bulat (uang, HP, stok), paling umum", "int32"),
    questionary.Choice("Desimal (float)", "float32"),
    questionary.Choice("Bilangan bulat besar (int64)", "int64"),
    questionary.Choice("Desimal besar (double)", "double"),
]
STEPS = [
    questionary.Choice("Nilai berubah jadi angka tertentu", "exact"),
    questionary.Choice("Nilai berubah (angka apa saja)", "changed"),
    questionary.Choice("Nilai TIDAK berubah", "same"),
    questionary.Choice("Nilai naik", "up"),
    questionary.Choice("Nilai turun", "down"),
    questionary.Choice("Selesai, buat laporan", "done"),
]


def _number(kind: str, text: str):
    return float(text) if kind in ("float32", "double") else int(text)


def _copy(text: str) -> None:
    subprocess.run(["clip"], input=text.encode("utf-16"), check=False)


def main() -> None:
    if os.name != "nt" or struct.calcsize("P") != 8:
        print("Fitur ini hanya untuk Windows dengan Python 64-bit.")
        return
    print("Cari nilai di memori game. Hanya MEMBACA, tidak mengubah game. Buka game dulu dan masuk ke permainan.")
    procs = memscan.list_processes(questionary.text("Sebagian nama game (contoh: norland):").ask() or "")
    if not procs:
        print("Tidak ada proses yang cocok. Pastikan game sedang berjalan.")
        return
    pick = questionary.select(
        "Pilih proses (biasanya yang memorinya paling besar):",
        choices=[questionary.Choice(f"{n}  (PID {p}, {m // 1024} MB)", (n, p)) for n, p, m in procs],
    ).ask()
    kind = questionary.select("Tipe angka yang dicari:", choices=KINDS).ask()
    if not pick or not kind:
        return
    try:
        sc = memscan.Scanner(pick[1], pick[0], kind)
    except OSError as exc:
        print(exc)
        return
    try:
        raw = questionary.text("Angka yang kamu lihat di game sekarang (contoh uang 2000):").ask()
        try:
            count = sc.first(_number(kind, (raw or "").strip()))
        except ValueError:
            print("Itu bukan angka yang sah.")
            return
        while True:
            print(f"Sisa {count} alamat.")
            if 0 < count <= 20:
                for a, v in zip(sc.addrs, sc.vals):
                    print(f"  0x{a:X} = {v:g}")
            if count == 0:
                print("Tidak ada yang cocok. Ulangi dari awal dengan tipe angka lain.")
                break
            step = questionary.select("Sekarang ubah nilainya di game, lalu pilih yang terjadi:", choices=STEPS).ask()
            if step in (None, "done"):
                break
            target = None
            if step == "exact":
                try:
                    target = _number(kind, (questionary.text("Angka barunya:").ask() or "").strip())
                except ValueError:
                    print("Itu bukan angka yang sah.")
                    continue
            count = sc.next(step, target)
        text = memscan.report_text(sc)
        folder = WORKSPACE / "memscan" / f"{sc.name}-{datetime.now():%Y%m%d-%H%M%S}"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "report.md").write_text(text, encoding="utf-8")
        _copy(text)
        print(f"Laporan disalin ke clipboard (Ctrl+V di chat AI). Disimpan di: {folder}")
    finally:
        sc.close()


if __name__ == "__main__":
    main()