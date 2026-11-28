"""Ask questions about a kept Ghidra analysis (functions, code, callers, strings). Used by CLI and MCP."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from revengine.adapters.ghidra import SCRIPT_DIR, _run_killing_children, _tools
from revengine.core.config import WORKSPACE

SCRIPT = "Query.java"
QUERY_TIMEOUT = 240  # seconds before a stuck question is stopped

# command -> (menu label, what to type)
COMMANDS: dict[str, tuple[str, str]] = {
    "functions": ("Daftar fungsi", "Kata kunci nama fungsi (boleh kosong untuk semua)"),
    "decompile": ("Kode C satu fungsi", "Nama atau alamat fungsi (contoh 0x401000)"),
    "disasm": ("Instruksi mesin", "Nama atau alamat (contoh 0x401000)"),
    "callers": ("Siapa yang memanggil fungsi ini", "Nama atau alamat fungsi"),
    "callees": ("Fungsi ini memanggil siapa", "Nama atau alamat fungsi"),
    "strings": ("Cari string dan pemakainya", "Kata kunci string (boleh kosong untuk semua)"),
}


def analyses() -> list[str]:
    """Report folders that still have a Ghidra project (made by 'Analisis dalam')."""
    return sorted(p.parent.parent.name for p in WORKSPACE.glob("*/ghidra/project.txt"))


def ask(report_id: str, command: str, arg: str = "") -> str:
    """Run one question against the kept Ghidra project. Every answer starts with its source."""
    if command not in COMMANDS:
        raise ValueError(f"Perintah '{command}' tidak dikenal. Pilihan: {', '.join(COMMANDS)}")
    folder = (WORKSPACE / report_id).resolve()
    marker = folder / "ghidra" / "project.txt"
    if folder.parent != WORKSPACE.resolve() or not marker.is_file():
        raise ValueError("Belum ada analisis dalam (Ghidra) yang tersimpan untuk laporan ini. Jalankan analisis dalam dulu.")
    project = Path(marker.read_text(encoding="utf-8").strip())
    if not (project / "p.gpr").is_file():
        raise ValueError("Proyek Ghidra tidak ada lagi. Jalankan analisis dalam ulang.")
    launcher, jdk = _tools()
    if not (launcher and jdk):
        raise ValueError("Ghidra atau Java 25 tidak ditemukan di folder tools.")

    answer = folder / "ghidra" / "answer.txt"
    answer.unlink(missing_ok=True)
    command_line = [
        str(launcher), str(project), "p",
        "-process", "-noanalysis", "-readOnly",
        "-scriptPath", str(SCRIPT_DIR),
        "-postScript", SCRIPT,
    ]
    env = {
        **os.environ,
        "JAVA_HOME": str(jdk),
        "REVENGINE_CMD": command,
        "REVENGINE_ARG": arg.strip(),
        "REVENGINE_ANSWER": str(answer),
    }
    try:
        log = _run_killing_children(command_line, env, timeout=QUERY_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"Ghidra tidak menjawab dalam {QUERY_TIMEOUT} detik dan dihentikan.") from None
    (folder / "ghidra" / "query.log").write_text(log, encoding="utf-8")
    if not answer.is_file():
        keys = ("ERROR", "Exception", "Caused by", "error:")
        errors = [line for line in log.splitlines() if any(k in line for k in keys)]
        raise RuntimeError("Ghidra tidak memberi jawaban. Baris error pertama:\n" + "\n".join(errors[:12]) + "\n(log lengkap: ghidra\\query.log)")

    meta = json.loads((folder / "report.json").read_text(encoding="utf-8"))
    head = f"# sumber: {meta['file']} (sha256 {meta['sha256'][:12]}), Ghidra, perintah: {command} {arg.strip()}".rstrip()
    text = head + "\n" + answer.read_text(encoding="utf-8")
    (folder / "ghidra" / "jawaban.txt").write_text(text, encoding="utf-8")
    return text