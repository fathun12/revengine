import json

import pytest

from revengine.core import compare
from revengine.core.detect import Kind
from revengine.core.report import Report, Section


def _report(name, sha, sections):
    return Report(name, Kind.UNKNOWN, 10, sha * 64, sections)


def _store(ws, report):
    folder = ws / report.report_id
    (folder / "detail").mkdir(parents=True)
    (folder / "report.json").write_text(json.dumps(report.to_dict()), encoding="utf-8")
    for s in report.sections:
        if s.detail:
            (folder / "detail" / f"{s.slug}.txt").write_text("\n".join(s.detail), encoding="utf-8")
    return folder


def _load(ws, report):
    return compare.load(compare.report_dir(report.report_id, ws))


def test_report_ids_and_dir(tmp_path):
    r = _report("x.log", "a", [Section("Uang Total", summary=["s"])])
    assert r.report_id == "x.log-aaaaaaaa"
    assert r.to_dict()["sections"][0]["id"] == "x.log-aaaaaaaa/uang-total"
    folder = _store(tmp_path, r)
    assert compare.report_dir(r.report_id, tmp_path) == folder.resolve()
    with pytest.raises(ValueError):
        compare.report_dir("../x", tmp_path)
    assert compare.list_ids(tmp_path) == [r.report_id]


def test_compare_shows_added_removed_and_same(tmp_path):
    a = _report("a.log", "a", [
        Section("Uang", summary=["Sales 100", "Tuition 50"], detail=["d1", "d2"]),
        Section("Tetap", summary=["x"]),
        Section("Lama", summary=["y"]),
    ])
    b = _report("b.log", "b", [
        Section("Uang", summary=["Sales 100", "Tuition 70", "Recycle 5"], detail=["d1"]),
        Section("Tetap", summary=["x"]),
        Section("Baru", summary=["z"]),
    ])
    _store(tmp_path, a)
    _store(tmp_path, b)
    out = compare.compare(_load(tmp_path, a), _load(tmp_path, b))
    assert "## Uang: ringkasan +2 -1, detail +0 -1" in out
    assert "  + Tuition 70" in out and "  + Recycle 5" in out
    assert "  - Tuition 50" in out and "  - d2" in out
    assert "## Lama: hanya di A" in out and "## Baru: hanya di B" in out
    assert "1 bagian tidak berubah" in out
    short = compare.compare(_load(tmp_path, a), _load(tmp_path, b), examples=1)
    assert "  + ... 1 baris lagi" in short