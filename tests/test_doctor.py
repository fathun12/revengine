import json

from revengine.core.doctor import run_checks
from revengine.core.history import list_investigations


def test_checks_cover_python_and_libs():
    names = {c.name for c in run_checks()}
    assert "Python" in names and "Library pefile" in names


def test_history(tmp_path):
    d = tmp_path / "a.exe-12345678"
    d.mkdir()
    (d / "report.json").write_text(json.dumps({"file": "a.exe", "label": "x", "sections": [{"name": "PE"}]}), encoding="utf-8")
    (tmp_path / "_logs").mkdir()
    (tmp_path / "runtime-logs").mkdir()
    rows = list_investigations(tmp_path)
    assert [r["id"] for r in rows] == ["a.exe-12345678"]