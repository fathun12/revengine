from revengine.core.webui import ui_stats


def test_ui_stats_counts(tmp_path):
    (tmp_path / "ui.md").write_text(
        "## Desktop 1366x768\n"
        "div.a [0,0 10x10]\n"
        "  svg [1,1 16x16] viewBox 0 0 24 24\n"
        "  div.b [0,0 5x5] visibility hidden\n"
        "## Mobile 390x844\n"
        "div.a [0,0 10x10]\n"
        "## Reveal terukur\n"
        "- div [0,0 1x1] | opacity\n"
        "- div [0,0 1x1] | opacity\n"
        "## Hover terukur\n"
        "- a [0,0 1x1] | x\n"
        "## Klik terukur\n"
        "### button.a \"x\"\n"
        "### button.b \"y\"\n",
        encoding="utf-8",
    )
    s = ui_stats(tmp_path)
    assert "Desktop 3 elemen" in s
    assert "Mobile 1" in s
    assert "reveal 2" in s and "hover 1" in s and "klik 2" in s
    assert "svg 1" in s and "visibility hidden 1" in s


def test_ui_stats_missing(tmp_path):
    assert ui_stats(tmp_path) == "ui.md tidak ada"