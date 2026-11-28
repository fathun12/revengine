"""Deep .NET analysis: decompile the most trainer-like classes to C# with ilspycmd."""

from __future__ import annotations

import re
import subprocess
import time
from pathlib import Path

from revengine.adapters import dotnet
from revengine.core.config import PROJECT_ROOT
from revengine.core.report import Report, Section

NAME = "ilspy"

ILSPY = Path(PROJECT_ROOT) / "tools" / "ilspy" / "ilspycmd.cmd"
MAX_CLASSES = 12
CLASS_TIMEOUT = 120
TOTAL_TIMEOUT = 600
SHOW = 4  # trainer-like lines per class in the summary
KEEP = 60  # trainer-like lines per class in the detail
SKIP = re.compile(r"Panel|Widget|Color|Platte|TextTable|Test|Slider|Button|Popup|Window")
IDENT = re.compile(r"[A-Za-z_]\w*")


def available() -> bool:
    return ILSPY.exists()


def run(path: Path, report: Report) -> None:
    source = next((s for s in report.sections if s.name == "DotNet"), None)
    targets = _targets(source) if source else []
    if not targets:
        return
    out_dir = report.workdir / "ilspy" if report.workdir else None
    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)

    summary: list[str] = []
    detail: list[str] = []
    failed: list[str] = []
    done = 0
    start = time.monotonic()
    for cls in targets:
        if time.monotonic() - start > TOTAL_TIMEOUT:
            failed.append(f"{cls}: waktu total habis")
            continue
        code, error = _decompile(path, cls)
        if error:
            failed.append(f"{cls}: {error}")
            continue
        done += 1
        if out_dir:
            (out_dir / (re.sub(r"[^\w.\-]", "_", cls) + ".cs")).write_text(code, encoding="utf-8")
        lines = _lines(code)
        summary.append(f"{cls}: {len(code.splitlines())} baris C#, {len(lines)} baris berbau trainer")
        summary += [f"    {line}" for line in lines[:SHOW]]
        detail.append(cls)
        detail += [f"  {line}" for line in lines[:KEEP]]

    if done:
        summary.append("C# lengkap per class ada di folder 'ilspy' di folder hasil analisis")
    if failed:
        summary.append("Gagal: " + " | ".join(failed))
    headline = f"{done} class didekompilasi ke C#" + (f", {len(failed)} gagal" if failed else "")
    report.sections.append(Section("ILSpy", headline=headline, summary=summary, detail=detail))


def _targets(section: Section) -> list[str]:
    names = [line for line in section.detail if not line.startswith(" ")]
    return [n for n in names if not SKIP.search(n.rpartition(".")[2])][:MAX_CLASSES]


def _lines(code: str) -> list[str]:
    found = []
    for raw in code.splitlines():
        line = raw.strip()
        if not line or line.startswith(("using ", "namespace ", "//")):
            continue
        if any(dotnet._hit(token) for token in IDENT.findall(line)):
            found.append(line)
    return list(dict.fromkeys(found))


def _decompile(path: Path, cls: str) -> tuple[str, str]:
    try:
        proc = subprocess.run(
            [str(ILSPY), str(path), "-t", cls],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=CLASS_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        return "", "waktu habis"
    if proc.returncode != 0 or not proc.stdout.strip():
        return "", (proc.stderr.strip() or "hasil kosong")[:120]
    return proc.stdout, ""