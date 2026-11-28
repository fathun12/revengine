"""MCP server. Thin layer: it only calls the core engine."""

from __future__ import annotations

import json
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from revengine.core import query
from revengine.core.config import WORKSPACE
from revengine.core.pipeline import analyze, save

mcp = FastMCP("revengine")


def _details(folder: Path) -> dict[str, Path]:
    return {p.stem: p for p in sorted((folder / "detail").glob("*.txt"))}


def _report_dir(report_id: str) -> Path:
    folder = (WORKSPACE / report_id).resolve()
    if folder.parent != WORKSPACE.resolve() or not (folder / "report.json").is_file():
        raise ValueError(f"Report '{report_id}' not found. Use list_reports to see valid IDs.")
    return folder


@mcp.tool()
def analyze_file(path: str, deep: bool = False) -> str:
    """Analyze a binary (.exe, .dll, .apk). Returns a compact Level 1 report.

    The result starts with a report_id and the list of detail sections that
    can be fetched with get_section. deep=True also runs Ghidra (decompiled
    functions); it can take many minutes, so use it only when needed.
    """
    target = Path(path.strip().strip('"'))
    if not target.is_file():
        raise ValueError(f"File not found: {target}")
    report = analyze(target, deep)
    folder = save(report)
    if not report.sections:
        return f"File type '{report.kind.value}' has no analyzer yet."
    sections = ", ".join(_details(folder)) or "-"
    md = (folder / "report.md").read_text(encoding="utf-8")
    return f"report_id: {folder.name}\nsections for get_section: {sections}\n\n{md}"


@mcp.tool()
def get_section(report_id: str, section: str, start: int = 0, max_lines: int = 200) -> str:
    """Read one Level 2 detail section of a saved report, in chunks of lines.

    report_id and section names come from analyze_file or list_reports.
    Use start to continue where the previous chunk ended.
    """
    folder = _report_dir(report_id)
    files = _details(folder)
    if section not in files:
        raise ValueError(f"Section '{section}' not found. Available: {', '.join(files) or '-'}")
    lines = files[section].read_text(encoding="utf-8", errors="replace").splitlines()
    start = max(start, 0)
    end = start + max(max_lines, 1)
    head = f"[{section}] lines {start + 1}-{min(end, len(lines))} of {len(lines)}"
    if end < len(lines):
        head += f" (more: call again with start={end})"
    return head + "\n" + "\n".join(lines[start:end])


@mcp.tool()
def list_reports() -> list[dict]:
    """List saved reports with their report_id, file name, type, and detail sections."""
    rows = []
    for report_json in sorted(WORKSPACE.glob("*/report.json")):
        data = json.loads(report_json.read_text(encoding="utf-8"))
        rows.append(
            {
                "report_id": report_json.parent.name,
                "file": data["file"],
                "kind": data["label"],
                "sections": list(_details(report_json.parent)),
            }
        )
    return rows


@mcp.tool()
def ghidra_query(report_id: str, command: str, arg: str = "") -> str:
    """Ask one question about a binary that was analyzed with analyze_file(deep=True).

    command is one of: functions (arg = name filter, may be empty), decompile (arg = function
    name or address), disasm (arg = name or address), callers (who calls this function),
    callees (what this function calls), strings (arg = text filter, may be empty).
    Every answer starts with its source (file, sha256) and lists addresses and function names.
    """
    _report_dir(report_id)
    return query.ask(report_id, command, arg)


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()