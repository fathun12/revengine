from revengine.core import blueprint


def _project(tmp_path):
    src = tmp_path / "proj"
    src.mkdir()
    (src / "a.py").write_text(
        "def search_items(q):\n    return build(q)\n\ndef build(q):\n    return q\n",
        encoding="utf-8",
    )
    return src


def test_build_has_all_parts(tmp_path):
    text = blueprint.build(_project(tmp_path), "search")
    assert "# Cetak biru: search" in text
    assert "## Alur pemanggilan" in text
    assert "search_items" in text
    assert "## Instruksi untuk AI" in text


def test_write_creates_file(tmp_path, monkeypatch):
    monkeypatch.setattr(blueprint, "WORKSPACE", tmp_path / "ws")
    path = blueprint.write(_project(tmp_path), "search")
    assert path.is_file()
    assert path.parent.name == "blueprints"