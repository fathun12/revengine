"""Deep analysis with Ghidra headless. Slow (minutes), so it is opt-in from the menu."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

from revengine.adapters.pe import LOOKUP
from revengine.core.config import TOOLS, WORKSPACE
from revengine.core.report import Report, Section

NAME = "ghidra"
SCRIPT_DIR = Path(__file__).parent / "ghidra_scripts"
SCRIPT = "ExportAnalysis.java"
ANALYSIS_TIMEOUT = 900  # seconds Ghidra may spend on auto-analysis
TIMEOUT = 1800  # seconds before the whole process is killed
MAX_DETAIL = 20000
MAX_BYTES = 60 * 1024 * 1024  # default; bigger files can take hours in Ghidra


def _max_bytes() -> int:
    """Size limit; raise it with the REVENGINE_GHIDRA_MAX_MB environment variable (timeouts stay the same)."""
    raw = os.environ.get("REVENGINE_GHIDRA_MAX_MB", "").strip()
    return int(raw) * 1024 * 1024 if raw.isdigit() and int(raw) > 0 else MAX_BYTES
PLAIN_PATH = re.compile(r"[\w.:\\/-]+", re.ASCII)


def _tools() -> tuple[Path | None, Path | None]:
    launcher = next((TOOLS / "ghidra").glob("ghidra_*/support/analyzeHeadless.bat"), None)
    jdk = next((TOOLS / "jdk25").glob("jdk-*"), None)
    return launcher, jdk


def available() -> bool:
    launcher, jdk = _tools()
    return bool(launcher and jdk and (jdk / "bin" / "java.exe").is_file())


def _plain_input(path: Path, scratch: Path) -> Path:
    """Ghidra's launcher can choke on spaces or odd characters, so copy such files to a plain name."""
    if PLAIN_PATH.fullmatch(str(path)):
        return path
    copy = scratch / f"target{path.suffix}"
    shutil.copy2(path, copy)
    return copy


def _run_killing_children(command: list[str], env: dict[str, str], timeout: int = TIMEOUT) -> str:
    """Run a command; on timeout or Ctrl+C also kill the Java process that the .bat started."""
    proc = subprocess.Popen(
        command, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace"
    )
    try:
        log, _ = proc.communicate(timeout=timeout)
    except BaseException:
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True)
        raise
    return log


def run(path: Path, report: Report) -> None:
    launcher, jdk = _tools()
    if path.stat().st_size > _max_bytes():
        raise RuntimeError(f"File {path.stat().st_size / 1024 / 1024:.0f} MB terlalu besar untuk Ghidra (batas {_max_bytes() // 1024 // 1024} MB; naikkan lewat variabel lingkungan REVENGINE_GHIDRA_MAX_MB, waktu tunggu tetap sama). Pakai data game dan analisis cepat.")
    out = (report.workdir or path.parent) / "ghidra"
    out.mkdir(parents=True, exist_ok=True)
    (out / "summary.txt").unlink(missing_ok=True)  # never reuse a stale result

    scratch = WORKSPACE / "_ghidra" / report.sha256[:8]
    shutil.rmtree(scratch / "proj", ignore_errors=True)  # fresh analysis; the new project is kept for queries
    (scratch / "proj").mkdir(parents=True, exist_ok=True)
    try:
        suspicious = scratch / "suspicious.txt"
        suspicious.write_text("\n".join(sorted(LOOKUP)), encoding="utf-8")
        command = [
            str(launcher), str(scratch / "proj"), "p",
            "-import", str(_plain_input(path, scratch)),
            "-scriptPath", str(SCRIPT_DIR),
            "-postScript", SCRIPT,
            "-analysisTimeoutPerFile", str(ANALYSIS_TIMEOUT),
        ]
        env = {
            **os.environ,
            "JAVA_HOME": str(jdk),
            "REVENGINE_OUT": str(out),
            "REVENGINE_SUSPICIOUS": str(suspicious),
        }
        log = _run_killing_children(command, env)
    finally:
        (scratch / "suspicious.txt").unlink(missing_ok=True)
        for copy in scratch.glob("target.*"):
            copy.unlink(missing_ok=True)

    if not (out / "summary.txt").is_file():
        raise RuntimeError("Ghidra tidak menghasilkan hasil. Akhir log: " + log[-500:].strip())
    (out / "project.txt").write_text(str(scratch / "proj"), encoding="utf-8")
    report.sections += summarize(out, _commands(report), _exports(report))


def _read_summary(file: Path) -> dict[str, str]:
    lines = file.read_text(encoding="utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines if "=" in line)


def _interesting(rows: list[str]) -> list[tuple[str, str, str, str]]:
    found = []
    for row in rows[1:]:  # first row is the header
        cols = row.split("\t")
        if len(cols) >= 5 and cols[4]:
            found.append((cols[0], cols[1], cols[2], cols[4]))
    found.sort(key=lambda r: -len(r[3].split(",")))
    return found


def summarize(out: Path, commands: list[str] | None = None, exports: list[str] | None = None) -> list[Section]:
    return _base(out) + _callmap(out, exports) + _names(out) + _handlers(out, commands or [])


def _base(out: Path) -> list[Section]:

    """Turn the files written by ExportAnalysis.java into report sections. Easy to test."""
    info = _read_summary(out / "summary.txt")
    rows = (out / "functions.tsv").read_text(encoding="utf-8").splitlines()
    code_file = out / "pseudocode.c"
    pseudocode = code_file.read_text(encoding="utf-8").splitlines() if code_file.is_file() else []

    hits = _interesting(rows)
    functions = int(info.get("functions", 0))
    named = int(info.get("named", 0))
    overview = [
        f"Prosesor/bahasa: {info.get('language', '?')}",
        f"Image base: {info.get('image_base', '?')}",
        f"{functions} fungsi ({named} bernama, {functions - named} otomatis FUN_*)",
        f"{len(hits)} fungsi memanggil API mencurigakan; {info.get('decompiled', 0)} teratas didekompilasi",
    ]
    top = [
        f"{addr} {name} ({size} byte): {apis.replace(',', ', ')}"
        + (" (biasanya bawaan kompiler, bukan anti-debug)" if apis == "IsDebuggerPresent" else "")
        for addr, name, size, apis in hits[:10]
    ]
    return [
        Section(
            "Ghidra",
            headline=f"Ghidra: {functions} fungsi, {len(hits)} memanggil API mencurigakan",
            summary=overview,
            source="Ghidra headless, ringkasan di ghidra\\summary.txt",
            limit="nama FUN_* dibuat otomatis; analisis otomatis Ghidra bisa melewatkan fungsi",
            finding="turunan",
        ),
        Section(
            "Fungsi menarik",
            summary=top or ["Tidak ada fungsi yang memanggil API mencurigakan"],
            detail=pseudocode,
            source="functions.tsv dan pseudocode.c hasil Ghidra; alamat dan nama fungsi ada di tiap baris",
            limit="hanya 40 fungsi teratas didekompilasi; pseudocode adalah tebakan dekompiler, bukan kode asli",
            finding="dugaan",
        ),
        Section(
            "Daftar fungsi",
            summary=["Daftar lengkap (alamat, nama, ukuran, jumlah pemanggil, API) ada di detail"],
            detail=rows[:MAX_DETAIL],
            source="ghidra\\functions.tsv (alamat, nama, ukuran, jumlah pemanggil, API)",
            limit="daftar dipotong di 20000 baris; jumlah pemanggil dihitung otomatis oleh Ghidra",
            finding="turunan",
        ),
    ]


TREE_LINES = 60


def _callmap(out: Path, exports: list[str] | None = None) -> list[Section]:
    """Call tree from the entry point, plus function hints taken from the strings each function uses."""
    file = out / "callmap.tsv"
    if not file.is_file():
        return []
    rows: dict[str, tuple[str, list[str], list[str]]] = {}
    for line in file.read_text(encoding="utf-8").splitlines()[1:]:
        cols = line.split("\t") + ["", "", ""]
        rows[cols[0]] = (cols[1], [c for c in cols[2].split("|") if c], [s for s in cols[3].split(";;") if s and ".cargo" not in s])
    entry = _read_summary(out / "summary.txt").get("entry", "")

    tree: list[str] = []
    seen: set[str] = set()

    def walk(addr: str, depth: int) -> None:
        if addr in seen or addr not in rows or len(tree) >= TREE_LINES:
            return
        seen.add(addr)
        name, callees, _ = rows[addr]
        tree.append("  " * depth + f"{name} @ {addr}")
        if depth >= 3:
            return
        for callee in callees:
            cname, _, caddr = callee.rpartition("@")
            if cname.startswith(NOISE):
                continue
            if caddr in rows:
                walk(caddr, depth + 1)
            elif len(tree) < TREE_LINES:
                tree.append("  " * (depth + 1) + f"{cname} (API atau di luar program)")

    wanted = set(exports or []) or ROOTS
    named = [a for a, r in rows.items() if r[0] in wanted] or [a for a, r in rows.items() if r[0] in ROOTS]
    for start in named or [entry]:
        walk(start, 0)
    if not tree:
        tree = ["Entry point tidak ditemukan di daftar fungsi"]

    with_text = sorted(((a, r) for a, r in rows.items() if r[2]), key=lambda kv: -len(kv[1][2]))
    hints = [f"{a} {r[0]}: " + " | ".join(r[2][:3]) for a, r in with_text[:15]]
    detail = [
        f"{a} {r[0]} -> " + ", ".join(c.rpartition("@")[0] for c in r[1]) + (" ; string: " + " | ".join(r[2]) if r[2] else "")
        for a, r in rows.items()
    ]
    return [
        Section(
            "Peta panggilan",
            headline=f"Peta panggilan: {len(rows)} fungsi, pohon dari {', '.join(rows[a][0] for a in named) or entry or '?'}",
            summary=tree,
            detail=detail,
            source="callmap.tsv dari Ghidra (fungsi yang dipanggil tiap fungsi, kedalaman 3 dari entry point)",
            limit="panggilan lewat pointer atau tabel fungsi tidak terlihat; maksimal 15 pemanggilan per fungsi",
            finding="turunan",
        ),
        Section(
            "Petunjuk fungsi",
            headline=f"{len(with_text)} fungsi memakai string yang bisa jadi petunjuk fungsinya",
            summary=hints or ["Tidak ada fungsi yang memakai string terbaca"],
            source="callmap.tsv: string yang dirujuk instruksi di dalam tiap fungsi",
            limit="string hanya petunjuk tujuan fungsi, bukan bukti; maksimal 5 string per fungsi",
            finding="dugaan",
        ),
    ]


ROOTS = {"entry", "main", "WinMain", "wWinMain", "mainCRTStartup", "WinMainCRTStartup"}
NOISE = (
    "__scrt_", "_guard_", "__security_", "__GSHandler", "__acrt_", "__vcrt_", "_RTC_", "_initterm",
    "_Init_thread", "__C_specific_handler", "_CxxThrowException", "__CxxFrameHandler", "_onexit",
    "_crt_", "__report_", "atexit",
)
CALL_NAME = re.compile(r"\b([A-Za-z_]\w{4,})\(\)\s*=>")
SOURCE_FILE = re.compile(r"([\w .-]+\.(?:cpp|cc|cxx|c|h|hpp))\b")


def _commands(report: Report) -> list[str]:
    """Tauri invoke command names found by the Tauri adapter (empty if none)."""
    for section in report.sections:
        if section.name == "Tauri":
            for line in section.summary:
                if line.startswith("Perintah Rust"):
                    return [c.strip() for c in line.rpartition("): ")[2].split(",") if c.strip()]
    return []


def _exports(report: Report) -> list[str]:
    """Names of exported functions found by the PE adapter (empty if none)."""
    for section in report.sections:
        if section.name == "Export":
            for line in section.summary:
                if "diekspor:" in line:
                    chunks = line.rpartition("diekspor:")[2].split(",")
                    return [c.split()[0] for c in chunks if c.strip()]
    return []


def _names(out: Path) -> list[Section]:
    """Names mentioned in log strings (for FUN_* functions) and original source files seen in strings."""
    file = out / "callmap.tsv"
    if not file.is_file():
        return []
    guessed: list[str] = []
    by_file: dict[str, list[str]] = {}
    for line in file.read_text(encoding="utf-8").splitlines()[1:]:
        cols = line.split("\t") + ["", "", ""]
        addr, name = cols[0], cols[1]
        texts = [s for s in cols[3].split(";;") if s]
        for text in texts:
            if "\\" in text or "/" in text:
                m = SOURCE_FILE.search(text)
                if m:
                    by_file.setdefault(m.group(1).strip(), []).append(f"{addr} {name}")
        if name.startswith("FUN_"):
            found = list(dict.fromkeys(n for t in texts for n in CALL_NAME.findall(t)))
            if found:
                guessed.append(f"{addr} {name} -> {' / '.join(found[:2])}")
    if not guessed and not by_file:
        return []
    files = sorted(by_file.items(), key=lambda kv: -len(kv[1]))
    summary = guessed[:25] + [f"{f}: {len(v)} fungsi, mis. {', '.join(v[:3])}" for f, v in files[:15]]
    detail = guessed + [f"{f}: {', '.join(v)}" for f, v in files]
    return [
        Section(
            "Nama dari log",
            headline=f"{len(guessed)} fungsi FUN_* menyebut nama di pesan lognya; {len(by_file)} berkas sumber asli terlihat",
            summary=summary,
            detail=detail,
            source="callmap.tsv: string di dalam tiap fungsi (pola 'Nama() =>' dan path berkas .cpp/.c/.h)",
            limit="nama diambil dari pesan log: fungsi itu bisa saja pemanggil, bukan fungsi bernama itu. Path yang terpotong (60 karakter) tidak terbaca",
            finding="dugaan",
        )
    ]


def _handlers(out: Path, commands: list[str]) -> list[Section]:
    """Find the function that uses each command name as a string: that is the code of that feature."""
    file = out / "callmap.tsv"
    if not commands or not file.is_file():
        return []
    found: dict[str, list[str]] = {}
    for line in file.read_text(encoding="utf-8").splitlines()[1:]:
        cols = line.split("\t") + ["", "", ""]
        for text in cols[3].split(";;"):
            for cmd in commands:
                if text.startswith(cmd) and (len(text) == len(cmd) or not (text[len(cmd)].isalnum() or text[len(cmd)] == "_")):
                    found.setdefault(cmd, []).append(f"{cols[0]} {cols[1]}")
    summary = [f"{cmd} -> {', '.join(found[cmd][:3])}" for cmd in commands if cmd in found]
    missing = [cmd for cmd in commands if cmd not in found]
    if missing:
        summary.append("Belum ketemu fungsinya: " + ", ".join(missing))
        summary.append("Nama perintah ini tidak berdiri sendiri di program, jadi cari lewat menu 'Tanya fungsi' (Cari string)")
    return [
        Section(
            "Penangan perintah",
            headline=f"{len(found)} dari {len(commands)} perintah aplikasi ketemu fungsinya",
            summary=summary,
            source="callmap.tsv: fungsi yang memakai nama perintah invoke sebagai string",
            limit="fungsi yang memakai nama perintah belum tentu isi fitur itu sendiri; bisa fungsi pendaftar. Cek dengan kode C-nya",
            finding="dugaan",
        )
    ]
