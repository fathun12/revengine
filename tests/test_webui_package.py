from revengine.core import webui

LONG = "path " + "M0 0L1 1 " * 30


def test_shrink_ui_points_to_first_line():
    a = f"svg [10,20 81x20] overflow hidden/hidden | {LONG}"
    b = f"svg [30,40 81x20] overflow hidden/hidden | {LONG}"
    out, count, saved = webui._shrink_ui(a + "\n" + b)
    ptr = "(sama dengan svg [10,20 81x20])"
    assert out.split("\n") == [a, f"svg [30,40 81x20] overflow hidden/hidden | {ptr}"]
    assert count == 1
    assert saved == len(LONG) - len(ptr)


def test_shrink_ui_keeps_short_segments_and_first_part():
    long_first = "x" * 250
    t = f"a [1,2 3x4] {long_first}\nb [5,6 7x8] {long_first}\nc [1,1 1x1] grid | cursor pointer\nd [2,2 1x1] grid | cursor pointer"
    assert webui._shrink_ui(t) == (t, 0, 0)


def test_ai_package_notes_shrunk_segments(tmp_path):
    folder = tmp_path / "site-ui-1"
    folder.mkdir()
    a = f"svg [10,20 81x20] x | {LONG}"
    b = f"svg [30,40 81x20] x | {LONG}"
    (folder / "ui.md").write_text(a + "\n" + b + "\n", encoding="utf-8")
    text = webui.ai_package(folder, tmp_path / "out").read_text(encoding="utf-8")
    assert "(sama dengan svg [10,20 81x20])" in text
    assert "1 segmen panjang berulang" in text
    assert text.count(LONG) == 1


def test_ai_package_no_note_without_repeats(tmp_path):
    folder = tmp_path / "site-ui-2"
    folder.mkdir()
    (folder / "ui.md").write_text("h1 [1,2 3x4]\n", encoding="utf-8")
    text = webui.ai_package(folder, tmp_path / "out").read_text(encoding="utf-8")
    assert "segmen panjang berulang" not in text