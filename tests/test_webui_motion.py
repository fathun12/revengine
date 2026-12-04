import json

from revengine.core import webui


def _item(name, rows):
    return {"n": name, "d": 1, "r": rows}


def test_motion_lines_folds_and_compresses():
    rows = [[t * 100, t * 10, 5, 100, 50, 1, ""] for t in range(12)]
    raw = json.dumps([_item("li.card", rows) for _ in range(5)])
    out = webui._motion_lines(raw)
    assert len(out) == 4
    assert out[-1] == "... +2 li.card bergerak serupa"
    assert out[0].count(" | ") == 8


def test_motion_lines_formats_opacity_and_transform():
    rows = [[0, 1, 2, 3, 4, 1, ""], [100, 1, 2, 3, 4, 0.5, "T 0,0 S 1 R 0"], [200, 1, 2, 3, 4, 0.5, "T 0,0 S 1 R 0"]]
    out = webui._motion_lines(json.dumps([_item("div.x", rows)]))
    assert out == ["div.x | 0: 1,2 3x4 | 100: 1,2 3x4 o0.5 T 0,0 S 1 R 0"]


def test_motion_lines_bad_input():
    assert webui._motion_lines("bukan json") == []
    assert webui._motion_lines(None) == []