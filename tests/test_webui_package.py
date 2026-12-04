from revengine.core.webui import ai_package


def test_ai_package_has_instruction_ui_and_page(tmp_path):
    folder = tmp_path / "x.com-ui-abc"
    folder.mkdir()
    (folder / "ui.md").write_text("## Desktop\ndiv.a [0,0 1x1]\n", encoding="utf-8")
    (folder / "page.md").write_text("Halo dunia", encoding="utf-8")
    out = ai_package(folder, tmp_path / "dl")
    text = out.read_text(encoding="utf-8")
    assert out.name == "x.com-ui-abc-untuk-AI.md"
    assert text.startswith("# Tugas: buat ulang website ini persis")
    assert "div.a [0,0 1x1]" in text
    assert "# Teks isi halaman" in text and "Halo dunia" in text


def test_ai_package_without_page(tmp_path):
    folder = tmp_path / "y"
    folder.mkdir()
    (folder / "ui.md").write_text("## Desktop\n", encoding="utf-8")
    text = ai_package(folder, tmp_path / "dl").read_text(encoding="utf-8")
    assert "# Teks isi halaman" not in text


def test_tree_walk_depth_limit_is_deep_enough():
    from revengine.core import webui

    assert "depth > 40" in webui.DEFS