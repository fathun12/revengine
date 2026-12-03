"""Read-only environment checks. Never changes anything."""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from revengine.core.config import PROJECT_ROOT

TOOLS_DIR = PROJECT_ROOT / "tools"

LIBS = {
    "rich": "rich", "questionary": "questionary", "pefile": "pefile",
    "brotli": "brotli", "dnfile": "dnfile", "mcp": "mcp<2", "frida": "frida", "capstone": "capstone", "yara": "yara-python", "websocket": "websocket-client",
}


@dataclass
class Check:
    name: str
    ok: bool
    detail: str
    needed_for: str = ""
    fix: str = ""
    pip: str = ""


def _first(pattern: str) -> Path | None:
    return next(TOOLS_DIR.glob(pattern), None)


def _java_system() -> str:
    exe = shutil.which("java")
    if not exe:
        return ""
    try:
        r = subprocess.run([exe, "-version"], capture_output=True, text=True, timeout=15)
        return ((r.stderr or r.stdout).splitlines() or [""])[0]
    except (OSError, subprocess.SubprocessError):
        return ""


def run_checks() -> list[Check]:
    out = [Check("Python", sys.version_info >= (3, 11), sys.version.split()[0], "semua fitur")]
    for mod, pkg in LIBS.items():
        ok = importlib.util.find_spec(mod) is not None
        out.append(Check(f"Library {mod}", ok, "terpasang" if ok else "belum ada", "inti revengine", pip=pkg))

    tools = [
        ("JDK 25 (Ghidra)", "jdk25/*/bin/java.exe", "analisis dalam .exe/.dll native", r"taruh JDK 25 di tools\jdk25"),
        ("Ghidra", "ghidra/*/support/analyzeHeadless.bat", "pseudocode native", r"taruh Ghidra di tools\ghidra"),
        ("JADX", "jadx/bin/jadx.bat", "APK", r"taruh JADX di tools\jadx"),
        ("ilspycmd", "ilspy/ilspycmd.cmd", "dekompilasi .NET ke C#", r"dotnet tool install ilspycmd --tool-path tools\ilspy"),
    ]
    for name, pattern, use, fix in tools:
        found = _first(pattern)
        out.append(Check(name, found is not None, str(found.relative_to(PROJECT_ROOT)) if found else "tidak ditemukan", use, fix))

    for exe, use in (("git", "unduh repo GitHub"), ("dotnet", "bangun plugin BepInEx, ilspycmd")):
        path = shutil.which(exe)
        out.append(Check(exe, path is not None, path or "tidak ditemukan", use, f"pasang {exe} dulu"))

    java = _java_system()
    out.append(Check("Java sistem", bool(java), java or "tidak ada", "JADX (cukup Java 17)", "jangan diubah"))
    return out