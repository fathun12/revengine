import json

from revengine.core import webui


def _item(name, rows):
    return {"n": name, "d": 1, "r": rows}


def test_motion_lines_merges_identical_paths_and_compresses():
    rows = [[t * 100, t * 10, 5, 100, 50, 1, ""] for t in range(12)]
    raw = json.dumps([_item("li.card", rows) for _ in range(5)])
    out = webui._motion_lines(raw)
    assert len(out) == 1
    assert out[0].startswith("li.card x5 | 0: 0,5 100x50")
    assert out[0].count(" | ") == 8


def test_motion_lines_formats_opacity_and_transform():
    rows = [[0, 1, 2, 3, 4, 1, ""], [100, 1, 2, 3, 4, 0.5, "T 0,0 S 1 R 0"], [200, 1, 2, 3, 4, 0.5, "T 0,0 S 1 R 0"]]
    out = webui._motion_lines(json.dumps([_item("div.x", rows)]))
    assert out == ["div.x | 0: 1,2 3x4 | 100: 1,2 3x4 o0.5 T 0,0 S 1 R 0"]


def test_motion_lines_bad_input():
    assert webui._motion_lines("bukan json") == []
    assert webui._motion_lines(None) == []


def _path(x0):
    return [[0, x0, 5, 100, 50, 1, ""], [100, x0 + 50, 5, 100, 50, 1, ""]]


def test_motion_lines_keeps_different_paths_separate():
    raw = json.dumps([_item("li", _path(i * 10)) for i in range(5)])
    out = webui._motion_lines(raw)
    assert len(out) == 5
    assert not any(ln.startswith("...") for ln in out)


def test_motion_lines_merges_li_and_img_with_same_path():
    raw = json.dumps([_item("li", _path(0)), _item("img", _path(0)), _item("li", _path(30)), _item("img", _path(30))])
    out = webui._motion_lines(raw)
    assert [ln.split(" | ")[0] for ln in out] == ["li+img", "li+img"]


def test_motion_lines_limit_folds_rest():
    raw = json.dumps([_item("li", _path(i * 10)) for i in range(20)])
    out = webui._motion_lines(raw)
    assert len(out) == 19
    assert out[-1] == "... +2 li bergerak dengan lintasan lain (tidak ditulis)"