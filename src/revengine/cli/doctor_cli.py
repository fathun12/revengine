"""Environment check and investigation history.

Usage:
  python -m revengine.cli.doctor_cli              check setup (asks before installing)
  python -m revengine.cli.doctor_cli riwayat      list past investigations
  python -m revengine.cli.doctor_cli riwayat <id> show one investigation
  python -m revengine.cli.doctor_cli log          show the doctor log
"""

from __future__ import annotations

import subprocess
import sys
from datetime import datetime

from rich.console import Console
from rich.markup import escape

from revengine.core.config import WORKSPACE
from revengine.core.doctor import run_checks
from revengine.core.history import list_investigations

console = Console(highlight=False)
LOG = WORKSPACE / "_logs" / "doctor.log"


def _log(*lines: str) -> None:
    LOG.parent.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with LOG.open("a", encoding="utf-8") as f:
        f.writelines(f"{stamp} | {ln}\n" for ln in lines)


def cmd_doctor() -> None:
    checks = run_checks()
    for c in checks:
        word, color = ("ok", "green") if c.ok else ("tidak ada", "red")
        console.print(f"[{color}]{word:<10}[/]{c.name:<20}{escape(c.detail)}")
        if not c.ok and c.fix:
            console.print(f"{'':<30}[dim]butuh untuk: {c.needed_for}. {escape(c.fix)}[/]")
    _log(*(f"{'ok' if c.ok else 'MISSING'} | {c.name} | {c.detail}" for c in checks))

    missing = [c.pip for c in checks if not c.ok and c.pip]
    if not missing:
        console.print("\nTidak ada yang perlu dipasang otomatis.")
        return
    console.print(f"\nLibrary belum ada: {', '.join(missing)}")
    if input("Pasang ke .venv sekarang? (y/N) ").strip().lower() != "y":
        console.print("Tidak ada yang diubah.")
        _log("pasang library: dibatalkan")
        return
    r = subprocess.run([sys.executable, "-m", "pip", "install", *missing])
    _log(f"pip install {' '.join(missing)} -> kode {r.returncode}")
    console.print("Selesai. Jalankan lagi untuk cek ulang.")


def cmd_history(arg: str) -> None:
    rows = list_investigations(WORKSPACE)
    if arg:
        row = next((r for r in rows if r["id"] == arg), None)
        if not row:
            console.print(f"Tidak ketemu: {arg}")
            return
        console.print(f"{row['id']}  ({row['label']})")
        for s in row["sections"]:
            console.print(f"  {s['name']}: {escape(s.get('headline', ''))}")
        return
    if not rows:
        console.print("Belum ada investigasi.")
        return
    for r in rows[:20]:
        when = datetime.fromtimestamp(r["when"]).strftime("%d-%m %H:%M")
        console.print(f"{when}  {r['id']:<40}{len(r['sections'])} bagian")
    console.print("\nDetail satu investigasi: riwayat <id>")


def cmd_log() -> None:
    console.print(escape(LOG.read_text(encoding="utf-8")) if LOG.is_file() else "Log masih kosong.")


def main() -> None:
    args = sys.argv[1:]
    cmd = args[0] if args else "doctor"
    if cmd == "riwayat":
        cmd_history(args[1] if len(args) > 1 else "")
    elif cmd == "log":
        cmd_log()
    else:
        cmd_doctor()


if __name__ == "__main__":
    main()