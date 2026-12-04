"""Interactive menu. Thin layer: it only calls the core engine."""

from __future__ import annotations

import os
import shutil
import subprocess
from datetime import datetime
from pathlib import Path

import questionary
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from revengine import __version__
from revengine.cli import doctor_cli, frida_cli, memscan_cli, source_cli
from revengine.core import blueprint, flow, frida_run, query, webui, website
from revengine.core.config import WORKSPACE
from revengine.core.detect import detect
from revengine.core.pipeline import analyze, save
from revengine.core.registry import DEEP
from revengine.core.report import Report

console = Console()

GAME_LOG = Path(r"C:\Program Files (x86)\Steam\steamapps\common\Let's School\BepInEx\revengine\runtime.log")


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
    console.print(table)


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
    console.print(f"\n[bold]{escape(report.file)}[/bold]  [dim]{report.kind.value}[/dim]\n")
    for s in report.sections:
        if s.headline:
            console.print(f"  {escape(s.name):<24}{escape(s.headline)}")
    console.print(f"\n[dim]{escape(str(folder))}[/dim]\n")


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
                *([questionary.Choice("Salin prompt mirip (bikin versi sendiri)", "mirip")] if (folder / "prompt-mirip.txt").is_file() else []),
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
        elif choice == "mirip":
            if _copy_to_clipboard(folder / "prompt-mirip.txt"):
                console.print("[green]Prompt mirip sudah disalin. Tekan Ctrl+V di chat AI.[/green]")
            else:
                console.print("[red]Gagal menyalin. Buka prompt-mirip.txt di folder hasil dan salin manual.[/red]")
        elif choice == "open":
            os.startfile(folder)
        else:
            return choice or "quit"


def _run_runtime() -> str:
    """Copy the game's runtime.log into the workspace (the game overwrites it), then analyze the copy."""
    if GAME_LOG.is_file():
        source = GAME_LOG
    else:
        console.print(f"[yellow]Catatan tidak ada di lokasi biasa:[/yellow] {GAME_LOG}")
        source = _pick_file()
        if source is None:
            return "other"
    folder = WORKSPACE / "runtime-logs"
    folder.mkdir(parents=True, exist_ok=True)
    copy = folder / f"runtime-{datetime.now():%Y%m%d-%H%M%S}.log"
    shutil.copy2(source, copy)
    return _run_quick(copy)


def _run_source() -> None:
    """Analyze a source project: folder, .zip or GitHub URL. Clone/extract goes to samples only."""
    target = questionary.text("Folder, file .zip, atau URL GitHub:").ask()
    if not target:
        return
    term = (questionary.text("Fitur yang mau ditelusuri (kosongkan jika tidak ada):").ask() or "").strip()
    try:
        root = source_cli._fetch(target.strip().strip('"'))
    except SystemExit as exc:
        console.print(f"[red]{escape(str(exc))}[/red]")
        return
    with console.status("Menganalisis..."):
        report = analyze(root)
        if term:
            report.sections += flow.feature_sections(root, term)
        folder = save(report)
    _show_result(report, folder)
    if term:
        plan = blueprint.write(root, term)
        console.print(f"Cetak biru: {escape(str(plan))}")
        if _copy_to_clipboard(plan):
            console.print("Cetak biru sudah disalin. Tekan Ctrl+V di chat AI.")
    elif _copy_to_clipboard(folder / "prompt.txt"):
        console.print("Prompt Lanjutan sudah disalin. Tekan Ctrl+V di chat AI.")


def _run_ask() -> None:
    """Ask questions about a kept Ghidra analysis; each answer is copied for a chat AI."""
    ids = query.analyses()
    if not ids:
        console.print("[yellow]Belum ada analisis dalam yang tersimpan. Jalankan 'Analisis dalam' pada sebuah file dulu.[/yellow]")
        return
    report_id = questionary.select("Pilih hasil analisis:", choices=ids).ask()
    if not report_id:
        return
    labels = {label: key for key, (label, _) in query.COMMANDS.items()}
    while True:
        picked = questionary.select("Mau tanya apa?", choices=[*labels, "Selesai"]).ask()
        if picked in (None, "Selesai"):
            return
        command = labels[picked]
        arg = questionary.text(query.COMMANDS[command][1] + ":").ask() or ""
        try:
            with console.status("Bertanya ke Ghidra..."):
                answer = query.ask(report_id, command, arg)
        except Exception as exc:
            console.print(f"[red]Gagal:[/red] {escape(str(exc))}")
            continue
        lines = answer.splitlines()
        console.print(escape("\n".join(lines[:40])))
        if len(lines) > 40:
            console.print(f"[dim]... {len(lines) - 40} baris lagi ada di jawaban yang disalin[/dim]")
        if _copy_to_clipboard(WORKSPACE / report_id / "ghidra" / "jawaban.txt"):
            console.print("[green]Jawaban sudah disalin. Tekan Ctrl+V di chat AI.[/green]")


def _run_frida() -> None:
    """Observe a running process with Frida: list processes, list modules, or trace one function."""
    what = questionary.select(
        "Mau lihat apa?",
        choices=[
            questionary.Choice("Daftar proses yang berjalan", "proses"),
            questionary.Choice("Daftar modul satu proses", "modul"),
            questionary.Choice("Jejak satu fungsi", "jejak"),
            questionary.Choice("Kembali", "back"),
        ],
    ).ask()
    if what in (None, "back"):
        return
    if what == "proses":
        name_filter = (questionary.text("Filter nama (kosongkan untuk semua):").ask() or "").strip()
        try:
            console.print(escape("\n".join(frida_run.list_processes(name_filter))))
        except Exception as exc:
            console.print(f"[red]Gagal:[/red] {escape(str(exc))}")
        return
    process = (questionary.text("Nama proses atau PID:").ask() or "").strip()
    if not process:
        return
    module = function = ""
    if what == "jejak":
        module = (questionary.text("Nama modul (contoh: USER32.dll):").ask() or "").strip()
        function = (questionary.text("Nama ekspor atau 0xOFFSET:").ask() or "").strip()
        if not module or not function:
            return
    seconds = (questionary.text("Berapa detik mengamati:", default="5").ask() or "5").strip()
    if not seconds.isdigit():
        console.print("[red]Jumlah detik harus berupa angka.[/red]")
        return
    console.print(escape(frida_cli.WARNING))
    if not questionary.confirm("Proses ini single-player atau offline, tanpa anti-cheat?", default=False).ask():
        console.print("Tidak ada yang dilakukan.")
        return
    try:
        with console.status("Mengamati..."):
            if what == "modul":
                js, label = frida_run.script_for("modules"), "modules"
            else:
                js, label = frida_run.script_for("trace", module, function), f"trace {module} {function}"
            report = frida_run.capture(process, js, label, int(seconds))
            folder = save(report)
    except Exception as exc:
        console.print(f"[red]Gagal:[/red] {escape(str(exc))}")
        return
    _show_result(report, folder)
    if (folder / "prompt.txt").is_file() and _copy_to_clipboard(folder / "prompt.txt"):
        console.print("[green]Prompt Lanjutan sudah disalin. Tekan Ctrl+V di chat AI.[/green]")


def _run_website() -> None:
    """Analyze a web page from a URL: GET only, nothing is run, asks for confirmation first."""
    url = (questionary.text("URL halaman:").ask() or "").strip().strip('"')
    if not url:
        return
    try:
        website.check_url(url, False)
        console.print(f"Akan mengakses (GET, maksimal 5 MB, tidak ada yang dijalankan): {escape(url)}")
        if not questionary.confirm("Lanjut?", default=False).ask():
            console.print("Dibatalkan.")
            return
        with console.status("Mengambil halaman..."):
            report = website.fetch_report(url, False)
            report.workdir = WORKSPACE / report.report_id
            folder = save(report)
    except Exception as exc:
        console.print(f"[red]Gagal:[/red] {escape(str(exc))}")
        return
    _show_result(report, folder)
    if (folder / "prompt.txt").is_file() and _copy_to_clipboard(folder / "prompt.txt"):
        console.print("[green]Prompt Lanjutan sudah disalin. Tekan Ctrl+V di chat AI.[/green]")


def _run_webui() -> None:
    """Read a page's UI and motion in a headless browser. The page's own JavaScript runs, so ask first."""
    url = (questionary.text("URL halaman:").ask() or "").strip().strip('"')
    if not url:
        return
    try:
        website.check_url(url, False)
        count = 1
        console.print(escape(webui.WARNING))
        console.print(escape(url))
        if not questionary.confirm("Lanjut?", default=False).ask():
            console.print("Dibatalkan.")
            return
        with console.status(f"Membuka browser dan menggulir {count} halaman..."):
            done, skipped, failed, index = webui.crawl(url, count, False)
    except Exception as exc:
        console.print(f"[red]Gagal:[/red] {escape(str(exc))}")
        return
    for report, folder in done:
        _show_result(report, folder)
    for _r, _f in done:
        console.print(f"[cyan]Ringkasan UI:[/cyan] {escape(webui.ui_stats(_f))}")
    if index:
        console.print(f"Ringkasan crawl: {escape(str(index))}")
    if skipped or failed:
        console.print(f"[yellow]Dilewati robots.txt: {len(skipped)}, gagal dibuka: {len(failed)}[/yellow]")
    if not done:
        return
    folder = done[0][1]
    try:
        target = webui.ai_package(folder, Path.home() / "Downloads")
        console.print(f"[bold green]Selesai.[/bold green] File untuk AI: {escape(str(target))}")
        console.print("Lampirkan file itu ke chat AI. Perintah membuat ulang websitenya sudah ada di dalamnya.")
    except OSError as exc:
        console.print(f"[red]Gagal menyimpan file untuk AI:[/red] {escape(str(exc))}")


def _offer_markdown(done, index) -> None:
    """Copy or save the scraped Markdown (Firecrawl style) so an AI can rebuild the same UI from it."""
    src = index.parent / "crawl-ui.md" if index else None
    if src is None or not src.is_file():
        src = done[0][1] / "ui.md"
    if not src.is_file():
        src = done[0][1] / "page.md"
    if not src.is_file():
        return
    what = "semua halaman crawl" if src.name == "crawl-ui.md" else "halaman ini"
    kind = "UI (elemen, layout, warna, animasi)" if "ui" in src.name else "isi halaman"
    choice = questionary.select(
        f"Markdown {kind} hasil scrape ({what}), dipakai AI untuk membuat UI yang sama:",
        choices=[
            questionary.Choice("Salin Markdown ke clipboard", "copy"),
            questionary.Choice("Simpan salinan .md ke folder Downloads", "save"),
            questionary.Choice("Lewati", "skip"),
        ],
    ).ask()
    if choice == "copy":
        if _copy_to_clipboard(src):
            console.print("[green]Markdown sudah disalin. Tekan Ctrl+V di chat AI.[/green]")
    elif choice == "save":
        target = Path.home() / "Downloads" / f"{src.parent.name}.md"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(src.read_bytes())
        console.print(f"[green]Tersimpan: {escape(str(target))}[/green]")


def main() -> None:
    console.print(f"[bold]revengine[/bold] [dim]v{__version__}[/dim]\n")
    report: Report | None = None

    while True:
        if report is None:
            start = questionary.select(
                "Mulai dari mana?",
                choices=[
                    questionary.Choice("Analisis file", "file"),
                    questionary.Choice("Proyek kode sumber (folder, zip, GitHub)", "source"),
                    questionary.Choice("Website dari URL", "website"),
                    questionary.Choice("Website: UI dan animasi (browser)", "webui"),
                    questionary.Choice("Cari nilai di memori game", "memscan"),
                    questionary.Choice("Cek setup", "doctor"),
                    questionary.Choice("Riwayat investigasi", "history"),
                    questionary.Choice("Baca catatan runtime (RevengineLogger)", "runtime"),
                    questionary.Choice("Tanya fungsi (hasil analisis dalam Ghidra)", "ask"),
                    questionary.Choice("Amati proses berjalan (Frida)", "frida"),
                    questionary.Choice("Keluar", "quit"),
                ],
            ).ask()
            if start in (None, "quit"):
                break
            if start == "runtime":
                if _run_runtime() == "quit":
                    break
                continue
            if start == "ask":
                _run_ask()
                continue
            if start == "frida":
                _run_frida()
                continue
            if start == "source":
                _run_source()
                continue
            if start == "website":
                _run_website()
                continue
            if start == "webui":
                _run_webui()
                continue
            if start == "memscan":
                memscan_cli.main()
                continue
            if start == "doctor":
                doctor_cli.cmd_doctor()
                continue
            if start == "history":
                doctor_cli.cmd_history("")
                continue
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