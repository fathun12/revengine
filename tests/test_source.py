from revengine.adapters import source
from revengine.core.detect import Kind, detect
from revengine.core.pipeline import analyze


def _make(root):
    (root / "package.json").write_text('{"main":"index.js","dependencies":{"express":"4"}}', encoding="utf-8")
    (root / "index.js").write_text("app.get('/search', handler)\nfunction searchItems(q) {\n  return q\n}\n", encoding="utf-8")
    return root


def test_detect_dir(tmp_path):
    assert detect(tmp_path) is Kind.SOURCE_DIR


def test_analyze_source(tmp_path):
    report = analyze(_make(tmp_path))
    names = {s.name for s in report.sections}
    assert {"Proyek", "Dependensi", "Titik masuk", "Rute dan endpoint"} <= names
    routes = next(s for s in report.sections if s.name == "Rute dan endpoint")
    assert any("/search" in line for line in routes.summary)


def test_feature(tmp_path):
    section = source.feature_section(_make(tmp_path), "search")
    assert any("index.js" in line for line in section.summary)