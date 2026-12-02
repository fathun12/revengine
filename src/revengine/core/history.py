"""List past investigations. A workspace folder with report.json is one investigation."""

from __future__ import annotations

import json
from pathlib import Path


def list_investigations(workspace: Path) -> list[dict]:
    rows = []
    if not workspace.is_dir():
        return rows
    for d in workspace.iterdir():
        rj = d / "report.json"
        if d.name.startswith("_") or not rj.is_file():
            continue
        try:
            data = json.loads(rj.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            continue
        rows.append({
            "id": d.name,
            "file": data.get("file", ""),
            "label": data.get("label", ""),
            "sections": data.get("sections", []),
            "when": rj.stat().st_mtime,
        })
    rows.sort(key=lambda r: -r["when"])
    return rows