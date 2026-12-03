"""The flow: detect -> plan -> run -> normalize -> render/save."""

from __future__ import annotations

from pathlib import Path

from revengine.core.config import WORKSPACE
from revengine.core.detect import detect
from revengine.core.registry import plan_for
from revengine.core.report import Report, Section
from revengine.render import json_out, markdown, mirip, prompt

NATIVE_ONLY = {"ghidra"}  # native decompiler: pointless on .NET assemblies


def analyze(path: str | Path, deep: bool = False) -> Report:
    path = Path(path)
    kind = detect(path)
    report = Report.for_file(path, kind)
    report.workdir = WORKSPACE / report.report_id
    for adapter in plan_for(kind, deep):
        if adapter.NAME in NATIVE_ONLY and any(s.name == "DotNet" for s in report.sections):
            continue
        if not adapter.available():
            note = f"Tool {adapter.NAME} tidak ditemukan, bagian ini dilewati"
            report.sections.append(Section(f"Tool hilang {adapter.NAME}", headline=note, summary=[note], finding="tidak diketahui"))
            continue
        try:
            adapter.run(path, report)
        except Exception as exc:  # one broken tool must not kill the whole report
            report.sections.append(
                Section(
                    f"Error {adapter.NAME}",
                    headline=f"Analyzer {adapter.NAME} gagal: {exc}",
                    summary=[f"Gagal: {exc}"],
                    finding="tidak diketahui",
                )
            )
    return report


def save(report: Report) -> Path:
    folder = report.workdir or WORKSPACE / report.report_id
    (folder / "detail").mkdir(parents=True, exist_ok=True)

    md = markdown.render(report)
    (folder / "report.md").write_text(md, encoding="utf-8")
    (folder / "report.json").write_text(json_out.render(report), encoding="utf-8")
    (folder / "prompt.txt").write_text(prompt.render(md), encoding="utf-8")
    if getattr(report, "markdown", ""):
        (folder / "page.md").write_text(report.markdown, encoding="utf-8")
    if getattr(report, "ui_md", ""):
        (folder / "ui.md").write_text(report.ui_md, encoding="utf-8")
    copy_prompt = mirip.render(report)
    if copy_prompt:
        (folder / "prompt-mirip.txt").write_text(copy_prompt, encoding="utf-8")
    for section in report.sections:
        if section.detail:
            (folder / "detail" / f"{section.slug}.txt").write_text("\n".join(section.detail), encoding="utf-8")
    return folder