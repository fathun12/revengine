from revengine.core.flow import flow_section


def test_flow_python(tmp_path):
    (tmp_path / "a.py").write_text(
        "def search_items(q):\n    return build(q)\n\n"
        "def build(q):\n    return q\n\n"
        "def handler():\n    search_items(1)\n",
        encoding="utf-8",
    )
    s = flow_section(tmp_path, "search")
    text = "\n".join(s.summary)
    assert "[inti] search_items" in text
    assert "dipanggil oleh handler" in text
    assert "memanggil build" in text


def test_flow_js(tmp_path):
    (tmp_path / "a.js").write_text(
        "function searchItems(q) {\n  return build(q)\n}\nfunction build(q) {\n  return q\n}\n",
        encoding="utf-8",
    )
    s = flow_section(tmp_path, "search")
    assert any("memanggil build" in line for line in s.summary)