from revengine.core import webui

PROPS = " display flex | flex row | gap 12px 12px | padding 24 24 24 24 | border 1px solid rgb(52, 48, 52)"
D = f"  div.card [10,20 300x100]{PROPS}"
M = f"    div.card [5,6 200x80]{PROPS}"


def _ui(desktop, mobile):
    return "\n".join(["## Desktop 1366x768", *desktop, "## Mobile 390x844", *mobile, "## Mode gelap", *mobile])


def test_shrink_mobile_points_to_desktop_line():
    out, n, saved = webui._shrink_mobile(_ui([D], [M]))
    new = "    div.card [5,6 200x80] (isi sama dengan Desktop [10,20])"
    assert out.split("\n").count(new) == 1
    assert out.split("\n").count(M) == 1
    assert n == 1
    assert saved == len(M) - len(new)


def test_shrink_mobile_keeps_different_and_short_lines():
    d = [D, "div.b [1,2 3x4] cursor pointer"]
    m = [f"{M} | opacity 0", "div.b [5,6 3x4] cursor pointer"]
    t = _ui(d, m)
    assert webui._shrink_mobile(t) == (t, 0, 0)


def test_ai_package_notes_mobile_pointers(tmp_path):
    folder = tmp_path / "site-ui-3"
    folder.mkdir()
    (folder / "ui.md").write_text(_ui([D], [M]) + "\n", encoding="utf-8")
    text = webui.ai_package(folder, tmp_path / "out").read_text(encoding="utf-8")
    assert "(isi sama dengan Desktop [10,20])" in text
    assert "Catatan Mobile: 1 baris" in text


def test_shrink_mobile_points_click_lines_to_desktop_click():
    text = "\n".join([
        "## Klik terukur 1366x768 (x)", '### button "A"', "```", D, "```",
        "## Klik terukur Mobile 390x844 (x)", '### button "A"', "```", M, "```",
    ])
    out, n, saved = webui._shrink_mobile(text)
    lines = out.split("\n")
    assert "    div.card [5,6 200x80] (isi sama dengan klik Desktop [10,20])" in lines
    assert lines.count(D) == 1
    assert n == 1 and saved > 0