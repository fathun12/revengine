import json

from revengine.core import bundle
from revengine.core.detect import Kind
from revengine.core.report import Report, Section


def _report(sections):
    return Report("a.log", Kind.UNKNOWN, 10, "a" * 64, sections)


def _store(ws, report):
    folder = ws / report.report_id
    (folder / "detail").mkdir(parents=True)
    (folder / "report.json").write_text(json.dumps(report.to_dict()), encoding="utf-8")
    for s in report.sections:
        if s.detail:
            (folder / "detail" / f"{s.slug}.txt").write_text("\n".join(s.detail), encoding="utf-8")


def _sample(tmp_path, detail=False):
    r = _report([Section("Uang", summary=["Sales 100"], detail=["d1", "d2"], headline="h", source="log", limit="hanya baris")])
    _store(tmp_path, r)
    path = bundle.export_file(r.report_id, detail, tmp_path)
    return path, json.loads(path.read_text(encoding="utf-8"))


def test_export_and_check(tmp_path):
    path, data = _sample(tmp_path)
    rec = data["records"][0]
    assert rec["id"] == "a.log-aaaaaaaa/uang" and rec["source"] == "log" and rec["detail_lines"] == 2
    assert "detail" not in rec
    assert data["unknowns"] == [{"id": "a.log-aaaaaaaa/uang#limit", "about": "a.log-aaaaaaaa/uang", "statement": "hanya baris"}]
    assert bundle.check_file(path)[0].startswith("OK: 1 rekaman, 1 batasan")


def test_changed_summary_fails_digest(tmp_path):
    path, data = _sample(tmp_path)
    data["records"][0]["summary"] = ["Sales 999"]
    path.write_text(json.dumps(data), encoding="utf-8")
    out = bundle.check_file(path)
    assert out[0] == "GAGAL" and "Digest" in out[1]


def test_changed_detail_fails_even_with_new_digest(tmp_path):
    _, data = _sample(tmp_path, detail=True)
    assert data["records"][0]["detail"] == ["d1", "d2"]
    data["records"][0]["detail"] = ["d1", "x"]
    body = {k: v for k, v in data.items() if k != "digest"}
    data["digest"] = bundle._sha(bundle._canon(body))
    problems = bundle.verify(data)
    assert len(problems) == 1 and "Detail" in problems[0]


def test_unknown_format_and_shape():
    assert bundle.verify({"bundle_format": 99})[0].startswith("Format")
    assert bundle.verify([]) == ["Isi berkas bukan objek JSON"]