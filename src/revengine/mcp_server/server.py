"""MCP server. Thin layer: it only calls the core engine."""

from __future__ import annotations

import json
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from revengine.adapters import source
from revengine.cli.source_cli import _fetch
from revengine.core import blueprint, bundle, compare, flow, frida_run, query, readcode, webui
from revengine.core.doctor import run_checks
from revengine.core.engines import describe, detect_game
from revengine.core.config import WORKSPACE
from revengine.core.pipeline import analyze, save

mcp = FastMCP("revengine")


def _details(folder: Path) -> dict[str, Path]:
    return {p.stem: p for p in sorted((folder / "detail").glob("*.txt"))}


def _report_dir(report_id: str) -> Path:
    return compare.report_dir(report_id)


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
def search_report(report_id: str, text: str, max_results: int = 50) -> str:
    """Find a word or phrase (case-insensitive) in one saved report and all its detail sections.

    Each hit is shown as section:line_number: text. Use get_section with that
    section and start=line_number-1 to read the surrounding lines.
    """
    folder = _report_dir(report_id)
    needle = text.strip().lower()
    if not needle:
        raise ValueError("text is empty")
    files = {"report": folder / "report.md", **_details(folder)}
    rows: list[str] = []
    total = 0
    for name, file in files.items():
        for number, line in enumerate(file.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            if needle in line.lower():
                total += 1
                if len(rows) < max(max_results, 1):
                    rows.append(f"{name}:{number}: {line[:200]}")
    head = f"{total} match for '{text}' in {report_id}"
    if total > len(rows):
        head += f" (showing first {len(rows)})"
    return head + "\n" + "\n".join(rows)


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
def compare_reports(report_a: str, report_b: str, max_examples: int = 8) -> str:
    """Compare two saved reports section by section: which lines appeared (+, only in B) or disappeared (-, only in A).

    report_a and report_b come from list_reports. Useful for two runtime logs or two versions of
    one application. Lines are compared as text, so a changed number shows as one removed and one added line.
    """
    left = compare.load(_report_dir(report_a))
    right = compare.load(_report_dir(report_b))
    return "\n".join(compare.compare(left, right, max(max_examples, 1)))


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


def _resolve(target: str) -> Path:
    try:
        return _fetch(target.strip().strip('"'))
    except SystemExit as exc:
        raise ValueError(str(exc)) from None


@mcp.tool()
def analyze_source(target: str, feature: str = "") -> str:
    """Analyze a source project: a local folder, a .zip file, or a GitHub URL (cloned shallow into samples/).

    Returns report_id plus a compact report: languages, dependencies, entry points,
    routes/endpoints, embedded binaries. If feature is given (for example "search"),
    also adds the files and functions related to that feature. Source code is only read, never run.
    """
    root = _resolve(target)
    report = analyze(root)
    if feature.strip():
        report.sections += flow.feature_sections(root, feature)
    folder = save(report)
    sections = ", ".join(_details(folder)) or "-"
    md = (folder / "report.md").read_text(encoding="utf-8")
    return f"report_id: {folder.name}\nsections for get_section: {sections}\n\n{md}"


@mcp.tool()
def find_feature(target: str, feature: str) -> str:
    """Find where a feature lives in a source project (folder, .zip or GitHub URL).

    Ranks files by keyword hits and function/class definitions, and shows the code
    around the hits as evidence. Try synonyms if nothing is found.
    """
    lines: list[str] = []
    for section in flow.feature_sections(_resolve(target), feature):
        lines += [f"## {section.name}: {section.headline}", f"Evidence: {section.source}", f"Limit: {section.limit}", ""]
        lines += section.summary + [""] + section.detail[:100] + [""]
    return "\n".join(lines)


@mcp.tool()
def read_code(target: str, file: str) -> str:
    """Summarize one TS/JS, C/C++ or Python file of a source project (folder, .zip or GitHub URL).

    file is a path relative to the project root. Shows every export with its doc comment,
    the fields of interfaces and types, the methods of classes, and the local files it imports.
    Use it after find_feature to see how a feature is built. Read-only; function bodies are not shown.
    """
    root = _resolve(target).resolve()
    path = (root / file).resolve()
    if root not in path.parents or not path.is_file():
        raise ValueError(f"File not found in project: {file}")
    return "\n".join(readcode.summarize(path))


@mcp.tool()
def make_blueprint(target: str, feature: str) -> str:
    """Build a blueprint for one feature of a source project (folder, .zip or GitHub URL).

    Returns one markdown document: call flow, files and code evidence, limits, and
    instructions for rebuilding a similar feature from scratch. Also saved under workspace/blueprints/.
    """
    path = blueprint.write(_resolve(target), feature)
    return f"saved: {path}\n\n" + path.read_text(encoding="utf-8")


@mcp.tool()
def export_bundle(report_id: str, include_detail: bool = False) -> str:
    """Export a saved report as one verifiable JSON bundle.

    Each section becomes a record with a fixed id and its source; each limit becomes an
    explicit unknown linked to its record; a SHA-256 digest covers everything. Saved under
    workspace/bundles/. include_detail=True also embeds the Level 2 detail lines (can be large).
    """
    path = bundle.export_file(report_id, include_detail)
    return f"saved: {path}\n" + "\n".join(bundle.check_file(path))


@mcp.tool()
def verify_bundle(path: str) -> str:
    """Check a bundle file made by export_bundle: format, digest, duplicate ids, detail hashes. Read-only."""
    return "\n".join(bundle.check_file(Path(path.strip().strip('"'))))


@mcp.tool()
def identify_game(folder: str) -> str:
    """Identify the engine of a game folder (Unity Mono/IL2CPP, GameMaker YYC/VM, Unreal, Godot, Electron).

    Read-only. Reports the evidence, installed mod frameworks, whether a revengine logger
    exists for that engine, and where its runtime.log is if present.
    """
    return "\n".join(describe(detect_game(Path(folder.strip().strip('"')))))


@mcp.tool()
def frida_processes(name_filter: str = "") -> str:
    """List running processes (pid and name) as Frida sees them. Read-only: attaches to nothing."""
    return "\n".join(frida_run.list_processes(name_filter))


@mcp.tool()
def frida_capture(
    process: str, kind: str = "modules", module: str = "", target: str = "", seconds: int = 5, confirm_offline: bool = False
) -> str:
    """Attach Frida to one running process, observe it for a few seconds and save the result as a report.

    kind is 'modules' (loaded modules) or 'trace' (log every call of one function: module plus
    target = export name or hex offset such as 0x1A2B0; shows args and return values).
    It only observes: nothing is changed in the process. Frida injects an agent into the process,
    so use it only on single-player or offline software you may analyze, never on games with
    anti-cheat. confirm_offline must be true to confirm that.
    """
    if not confirm_offline:
        raise ValueError("confirm_offline must be true: only single-player or offline software without anti-cheat")
    report = frida_run.capture(process, frida_run.script_for(kind, module, target), f"{kind} {module} {target}".strip(), seconds)
    folder = save(report)
    sections = ", ".join(_details(folder)) or "-"
    md = (folder / "report.md").read_text(encoding="utf-8")
    return f"report_id: {folder.name}\nsections for get_section: {sections}\n\n{md}"


@mcp.tool()
def inspect_web_ui(url: str, confirm_run_page: bool = False) -> str:
    """Read a web page's UI and motion in a headless Edge/Chrome: libraries, CSS animations, running animations, scroll reveals, design tokens, screenshots.

    The page's own JavaScript runs and the page is scrolled automatically (no clicks, no typing).
    confirm_run_page must be true. Use only on sites you may analyze. Local addresses are refused.
    """
    if not confirm_run_page:
        raise ValueError("confirm_run_page must be true: the page's JavaScript will run in a headless browser")
    report, shots = webui.capture(url.strip().strip('"'), False)
    folder = save(report)
    webui.write_shots(folder, shots)
    sections = ", ".join(_details(folder)) or "-"
    md = (folder / "report.md").read_text(encoding="utf-8")
    return f"report_id: {folder.name}\nsections for get_section: {sections}\n\n{md}"


@mcp.tool()
def crawl_web_ui(
    url: str,
    max_pages: int = 3,
    confirm_run_page: bool = False,
    use_sitemap: bool = True,
    includes: list[str] | None = None,
    excludes: list[str] | None = None,
    max_depth: int | None = None,
    allow_subdomains: bool = False,
    allow_query: bool = False,
    hash_routes: bool = False,
    dedupe: bool = False,
    max_path_depth: int | None = None,
    scope_path: bool = False,
) -> str:
    """Read the UI and motion of several pages of ONE site (same host, max 1000 pages, robots.txt respected) in a headless Edge/Chrome.

    Each page is saved as its own report (use get_section with its report_id). The answer starts with
    those ids, then the crawl index: pages read, pages skipped by robots.txt, and every link that was
    not visited with the reason. use_sitemap picks varied page types from sitemap.xml. includes/excludes
    are regex lists tested on the URL path; max_depth counts link hops from the start page.
    allow_subdomains follows subdomains of the start host; allow_query follows URLs with a query string;
    hash_routes keeps #/route links as separate pages (SPA sites); dedupe treats http/https, www, trailing slash and index.html as one page.
    max_path_depth skips links with more than N path segments; scope_path stays under the start URL's path (Firecrawl backward crawling off).
    Takes about 45 seconds per page. The pages' own JavaScript runs (no clicks, no typing), so
    confirm_run_page must be true. Use only on sites you may analyze. Local addresses are refused.
    """
    if not confirm_run_page:
        raise ValueError("confirm_run_page must be true: the pages' JavaScript will run in a headless browser")
    done, skipped, failed, index = webui.crawl(
        url.strip().strip('"'),
        max_pages,
        False,
        includes=includes or (),
        excludes=excludes or (),
        max_depth=max_depth,
        use_sitemap=use_sitemap,
        allow_subdomains=allow_subdomains,
        allow_query=allow_query,
        hash_routes=hash_routes,
        dedupe=dedupe,
        max_path_depth=max_path_depth,
        scope_path=scope_path,
    )
    heads = [f"{report.report_id}: sections for get_section: {', '.join(_details(folder)) or '-'}" for report, folder in done]
    body = index.read_text(encoding="utf-8") if index else (done[0][1] / "report.md").read_text(encoding="utf-8")
    return "\n".join(heads) + "\n\n" + body


@mcp.tool()
def scrape_markdown(url: str, confirm_run_page: bool = False, max_chars: int = 40000) -> str:
    """Scrape ONE page into Markdown (Firecrawl style: front matter, headings, text, links and images with absolute URLs and sizes) in a headless Edge/Chrome.

    The page is also saved as a full UI report (use get_section with the report_id). If the Markdown is longer
    than max_chars, continue with get_markdown. The page's own JavaScript runs and the page is scrolled
    automatically (no clicks, no typing), so confirm_run_page must be true. Use only on sites you may analyze.
    Local addresses are refused.
    """
    if not confirm_run_page:
        raise ValueError("confirm_run_page must be true: the page's JavaScript will run in a headless browser")
    report, shots = webui.capture(url.strip().strip('"'), False)
    folder = save(report)
    webui.write_shots(folder, shots)
    md = report.markdown or ""
    if not md:
        raise ValueError("No Markdown could be read from the page")
    head = f"report_id: {folder.name}\nmarkdown chars: {len(md)}\n\n"
    tail = f"\n\n[truncated: continue with get_markdown(report_id, start={max_chars})]" if len(md) > max_chars else ""
    return head + md[:max_chars] + tail


@mcp.tool()
def scrape_ui_md(url: str, confirm_run_page: bool = False, max_chars: int = 40000) -> str:
    """Scan ONE page and return its UI description (ui.md): element tree with boxes, layout, colors, fonts, transitions, animations, measured scroll reveals and hover effects, desktop and mobile.

    Use this to rebuild the same UI. The page's own JavaScript runs and the page is scrolled and hovered
    automatically (no clicks, no typing), so confirm_run_page must be true. Use only on sites you may analyze.
    If the result is longer than max_chars, continue with get_ui_md. Local addresses are refused.
    """
    if not confirm_run_page:
        raise ValueError("confirm_run_page must be true: the page's JavaScript will run in a headless browser")
    report, shots = webui.capture(url.strip().strip('"'), False)
    folder = save(report)
    webui.write_shots(folder, shots)
    md = getattr(report, "ui_md", "") or ""
    if not md:
        raise ValueError("No UI description could be read from the page")
    head = f"report_id: {folder.name}\nui.md chars: {len(md)}\n\n"
    tail = f"\n\n[truncated: continue with get_ui_md(report_id, start={max_chars})]" if len(md) > max_chars else ""
    return head + md[:max_chars] + tail


@mcp.tool()
def get_ui_md(report_id: str, start: int = 0, max_chars: int = 40000) -> str:
    """Read the saved UI description (ui.md) of a scanned page in chunks. Use start to continue where the previous chunk ended."""
    path = _report_dir(report_id) / "ui.md"
    if not path.is_file():
        raise ValueError(f"No ui.md saved for '{report_id}' (only pages scanned with the web UI reader have it)")
    md = path.read_text(encoding="utf-8", errors="replace")
    chunk = md[start : start + max_chars]
    end = start + len(chunk)
    return chunk + (f"\n\n[next: start={end}]" if end < len(md) else "")


@mcp.tool()
def get_markdown(report_id: str, start: int = 0, max_chars: int = 40000) -> str:
    """Read the saved Markdown (page.md) of a scraped page in chunks. Use start to continue where the previous chunk ended."""
    path = _report_dir(report_id) / "page.md"
    if not path.is_file():
        raise ValueError(f"No Markdown saved for '{report_id}' (only pages scanned with the web UI reader have it)")
    md = path.read_text(encoding="utf-8", errors="replace")
    chunk = md[start : start + max_chars]
    end = start + len(chunk)
    return chunk + (f"\n\n[next: start={end}]" if end < len(md) else "")


@mcp.tool()
def doctor() -> str:
    """Check which analysis tools are installed (read-only). Reports what is missing and what it is needed for."""
    return "\n".join(
        f"{'ok' if c.ok else 'MISSING'} | {c.name} | {c.detail}" + ("" if c.ok else f" | needed for: {c.needed_for}")
        for c in run_checks()
    )


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()