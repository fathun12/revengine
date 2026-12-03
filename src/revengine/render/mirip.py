"""Prompt 'bikin mirip': app map + instructions for an AI to guide building a similar app."""

from __future__ import annotations

from pathlib import Path

from revengine.core.report import Report

MAP_SECTIONS = (
    "Electron", "Tauri", "Kontrak perintah", "DotNet", "ILSpy", "Manifest", "Kode", "Endpoint",
    "Ghidra", "Peta panggilan", "Petunjuk fungsi", "Penangan perintah", "Fungsi menarik",
)
FOLDERS = {
    "Electron": "electron\\app (kode HTML/JS asli)",
    "Tauri": "tauri\\web (halaman HTML/JS/CSS asli)",
    "ILSpy": "ilspy (C# per class)",
    "Kode": "jadx\\sources (Java hasil dekompilasi)",
    "Ghidra": "ghidra (functions.tsv, callmap.tsv, pseudocode.c)",
}

INTRO = """Kamu adalah pemandu pembuat aplikasi yang sabar. Aku pemula dan memakai chat AI biasa (bukan agent). Aturan:
- Bahasa Indonesia sehari-hari yang sederhana. Jawab singkat.
- Satu langkah per jawaban, lalu tunggu hasilku.
- Jangan menebak. Kalau butuh isi file tertentu, sebutkan nama file-nya, aku akan menempelkannya.
- Jelaskan istilah teknis dengan contoh singkat.

Tujuanku: membuat aplikasi SENDIRI yang mirip dengan aplikasi di bawah (desain dan cara kerjanya), dengan kode yang kamu tulis ulang, bukan salinan mentah.

Tugas pertamamu: (1) jelaskan dalam 5 kalimat aplikasi ini sebenarnya apa dan bagaimana bagian-bagiannya terhubung, (2) usulkan teknologi yang paling mudah untukku, (3) beri langkah pertama membuat kerangkanya.

PETA APLIKASI (dari analisis otomatis):
"""

UI_SECTIONS = ("Pustaka dan teknik", "Animasi CSS", "Animasi berjalan", "Reveal saat scroll", "Efek hover", "Desain", "Struktur UI", "Tampilan mobile")

UI_INTRO = """Kamu adalah pemandu front-end yang sabar. Aku pemula dan memakai chat AI biasa (bukan agent). Aturan:
- Bahasa Indonesia sehari-hari yang sederhana. Jawab singkat.
- Satu langkah per jawaban, lalu tunggu hasilku.
- Jangan menebak. Kalau butuh isi file tertentu, sebutkan nama file-nya, aku akan menempelkannya.
- Jelaskan istilah teknis dengan contoh singkat.

Tujuanku: membuat tampilan SENDIRI yang terasa mirip dengan situs di bawah (susunan halaman, ukuran teks, gaya komponen, gerak, animasi, efek muncul saat scroll, efek hover, font, dan warna), dengan kode yang kamu tulis ulang, bukan salinan mentah.

Tugas pertamamu: (1) jelaskan dalam 5 kalimat bagaimana gerak dan animasi situs ini dibangun, (2) usulkan cara paling mudah untukku meniru efek utamanya (CSS saja atau pustaka tertentu), (3) beri langkah pertama membuat satu efek sederhana dulu.

HASIL PEMBACAAN UI (dari browser tanpa tampilan):
"""

NATIVE_HINT = (
    "Ini program native: nama asli fungsi hilang (FUN_*). Pohon panggilan dan string di atas adalah petunjuk "
    "tujuan tiap fungsi. Kalau butuh isi sebuah fungsi, minta aku memakai menu 'Tanya fungsi' "
    "(kode C, siapa memanggil, apa yang dipanggil) lalu menempelkan jawabannya."
)


def _render_ui(report: Report, ui) -> str:
    out = [UI_INTRO, f"Situs: {report.source_url or report.file}"]
    for s in ui:
        out += ["", f"## {s.name}", *[f"- {line.rstrip()}" for line in s.summary]]
        if s.limit:
            out.append(f"- Batasan: {s.limit}")
    folder = report.workdir or Path(".")
    out += ["", f"Detail lengkap (keyframes, transisi, hover) ada di {folder}\\detail dan tangkapan layar di folder screens.", "Minta aku menempelkan file tertentu dari situ kalau kamu butuh."]
    return "\n".join(out) + "\n"


def render(report: Report) -> str:
    """Return the prompt text, or an empty string when the report has no app-structure sections."""
    parts = [s for s in report.sections if s.name in MAP_SECTIONS]
    if not parts:
        ui = [s for s in report.sections if s.name in UI_SECTIONS]
        return _render_ui(report, ui) if ui else ""
    out = [INTRO, f"File: {report.file}"]
    for s in parts:
        out += ["", f"## {s.name}", *[f"- {line.rstrip()}" for line in s.summary]]
        if s.limit:
            out.append(f"- Batasan: {s.limit}")
    hints = [f"- {FOLDERS[s.name]}" for s in parts if s.name in FOLDERS]
    if hints:
        folder = report.workdir or Path(".")
        out += ["", f"Kode asli ada di folder {folder}, bagian:", *hints]
        out.append("Minta aku menempelkan file tertentu dari situ kalau kamu butuh.")
    if any(s.name == "Ghidra" for s in parts):
        out += ["", NATIVE_HINT]
    return "\n".join(out) + "\n"