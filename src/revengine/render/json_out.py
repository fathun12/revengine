"""JSON report (Level 1 only; details stay in files)."""

from __future__ import annotations

import json

from revengine.core.report import Report


def render(report: Report) -> str:
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=2)