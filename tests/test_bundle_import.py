import json

import pytest

from revengine.core import bundle, compare
from revengine.core.detect import Kind
from revengine.core.pipeline import save
from revengine.core.report import Report, Section


def _saved(root, money, sha):
    sections = [
        Section("Uang", summary=[f"Total: {money}"], detail=[f"AddMoney +{money}", "TANDA 1"], headline="uang",
                source="runtime.log", limit="digabung per 5 detik", finding="pengamatan"),
        Section("Sesi", summary=["sesi 1"], finding="pengamatan"),
    ]
    report = Report("runtime.log", Kind.UNKNOWN, 100, sha, sections)
    report.workdir = root / report.report_id
    save(report)
    return report.report_id


def test_export_detail_import_roundtrip(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    rid = _saved(a, 100, "a" * 64)
    path = bundle.export_file(rid, True, a)
    assert bundle.check_file(path)[0].startswith("OK")
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["records"][0]["detail"] == ["AddMoney +100", "TANDA 1"]
    folder = bundle.import_file(path, b)
    assert folder == (b / rid).resolve() and (folder / "report.md").is_file()
    left, right = compare.load(compare.report_dir(rid, a)), compare.load(compare.report_dir(rid, b))
    assert "2 bagian tidak berubah" in compare.compare(left, right)
    assert right["sections"][0]["limit"] == "digabung per 5 detik"
    with pytest.raises(ValueError):
        bundle.import_file(path, b)
    bundle.import_file(path, b, force=True)


def test_import_without_detail(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    rid = _saved(a, 100, "a" * 64)
    folder = bundle.import_file(bundle.export_file(rid, False, a), b)
    assert (folder / "report.json").is_file()
    assert compare.load(folder)["sections"][0]["detail"] == []


def test_import_rejects_tampered_bundle(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    rid = _saved(a, 100, "a" * 64)
    path = bundle.export_file(rid, True, a)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["records"][0]["headline"] = "diubah"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError):
        bundle.import_file(path, b)
    assert not b.exists()


def test_compare_two_different_reports(tmp_path):
    first = _saved(tmp_path, 100, "a" * 64)
    second = _saved(tmp_path, 250, "b" * 64)
    out = compare.compare(compare.load(compare.report_dir(first, tmp_path)), compare.load(compare.report_dir(second, tmp_path)))
    assert any(line.startswith("## Uang") for line in out)
    assert "  + Total: 250" in out and "  - Total: 100" in out
    assert "1 bagian tidak berubah" in out