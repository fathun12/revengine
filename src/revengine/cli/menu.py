"""Interactive menu. Thin layer: it only calls the core engine."""

from __future__ import annotations

from pathlib import Path

import questionary
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from revengine import __version__
from revengine.core.detect import detect
from revengine.core.report import Report

console = Console()


def _pick_file() -> Path | None:
    raw = questionary.path("File target (ketik path atau seret file ke sini):").ask()
    if not raw:
        return None
    path = Path(raw.strip().strip('"'))
    if not path.is_file():
        console.print(f"[red]File tidak ditemukan:[/red] {path}")
        return None
    return path


def _show_info(report: Report) -> None:
    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_row("Nama", report.file)
    table.add_row("Jenis", f"[bold]{report.kind.value}[/bold]")
    table.add_row("Ukuran", f"{report.size:,} byte")
    table.add_row("SHA-256", report.sha256)
    console.print(Panel(table, title="File target", expand=False))


def main() -> None:
    console.print(
        Panel(f"[bold]revengine[/bold] v{__version__}\nMesin bongkar file otomatis", expand=False)
    )
    report: Report | None = None

    while True:
        if report is None:
            target = _pick_file()
            if target is None:
                if not questionary.confirm("Coba lagi?", default=True).ask():
                    break
                continue
            report = Report.for_file(target, detect(target))
            _show_info(report)

        choice = questionary.select(
            "Mau ngapain?",
            choices=[
                questionary.Choice("Analisis cepat", "quick"),
                questionary.Choice("Ganti file target", "change"),
                questionary.Choice("Keluar", "quit"),
            ],
        ).ask()

        if choice in (None, "quit"):
            break
        if choice == "change":
            report = None
        elif choice == "quick":
            console.print("[yellow]Analisis cepat belum dipasang. Ini dikerjakan di ronde berikutnya.[/yellow]")

    console.print("Sampai jumpa!")