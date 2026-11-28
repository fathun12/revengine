"""Interactive menu. Thin layer: it only calls the core engine."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import questionary
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from revengine import __version__
from revengine.core.detect import detect
from revengine.core.pipeline import analyze, save
from revengine.core.registry import DEEP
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


def _copy_to_clipboard(file: Path) -> bool:
    """Copy a UTF-8 text file to the Windows clipboard via PowerShell."""
    command = "Get-Content -Raw -Encoding UTF8 -LiteralPath $env:REVENGINE_FILE | Set-Clipboard"
    result = subprocess.run(
        ["powershell", "-NoProfile", "-Command", command],
        env={**os.environ, "REVENGINE_FILE": str(file)},
        capture_output=True,
    )
    return result.returncode == 0


def _show_result(report: Report, folder: Path) -> None:
    lines = [f"[bold]{escape(report.file)}[/bold] · {report.kind.value}", ""]
    lines += [f"  • {escape(s.headline)}" for s in report.sections if s.headline]
    lines += ["", f"Laporan: {escape(str(folder))}"]
    console.print(Panel("\n".join(lines), title="Hasil analisis", expand=False))


def _run_quick(path: Path, deep: bool = False) -> str:
    """Run the quick analysis and show the result menu. Returns 'other' or 'quit'."""
    with console.status("Menganalisis... (analisis dalam bisa belasan menit)" if deep else "Menganalisis..."):
        report = analyze(path, deep)
        folder = save(report)
    if not report.sections:
        console.print("[yellow]Jenis file ini belum didukung analisisnya. Ditunggu di ronde berikutnya.[/yellow]")
        return "other"

    _show_result(report, folder)
    while True:
        choice = questionary.select(
            "Mau ngapain?",
            choices=[
                questionary.Choice("Salin Prompt Lanjutan ke clipboard", "copy"),
                questionary.Choice("Buka folder hasil", "open"),
                questionary.Choice("Analisis file lain", "other"),
                questionary.Choice("Keluar", "quit"),
            ],
        ).ask()
        if choice == "copy":
            if _copy_to_clipboard(folder / "prompt.txt"):
                console.print("[green]Prompt sudah disalin. Tekan Ctrl+V di chat AI, lalu isi bagian 'Tujuanku'.[/green]")
            else:
                console.print("[red]Gagal menyalin. Buka prompt.txt di folder hasil dan salin manual.[/red]")
        elif choice == "open":
            os.startfile(folder)
        else:
            return choice or "quit"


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
                questionary.Choice("Analisis dalam (Ghidra, bisa belasan menit)", "deep"),
                questionary.Choice("Ganti file target", "change"),
                questionary.Choice("Keluar", "quit"),
            ],
        ).ask()

        if choice in (None, "quit"):
            break
        if choice == "change":
            report = None
        elif choice == "quick":
            if _run_quick(target) == "quit":
                break
            report = None
        elif choice == "deep":
            if report.kind not in DEEP:
                console.print("[yellow]Jenis file ini belum punya analisis dalam.[/yellow]")
            else:
                if _run_quick(target, deep=True) == "quit":
                    break
                report = None

    console.print("Sampai jumpa!")