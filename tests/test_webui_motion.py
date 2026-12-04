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
    assert out == ["div.x | 0: 1,2 3x4 | 100: 1,2 o0.5 T 0,0 S 1 R 0"]


def test_motion_lines_writes_size_when_it_changes():
    rows = [[0, 0, 0, 10, 10, 1, ""], [100, 5, 0, 12, 10, 1, ""]]
    out = webui._motion_lines(json.dumps([_item("a", rows)]))
    assert out == ["a | 0: 0,0 10x10 | 100: 5,0 12x10"]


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


class _Cdp:
    def __init__(self, cands):
        self.events = []
        self.calls = []
        self.cands = cands

    def call(self, method, **kw):
        self.calls.append((method, kw))
        return {}

    def wait(self, *a):
        return None

    def js(self, expr):
        if expr == webui._DRAG_LIST:
            return json.dumps(self.cands)
        if "all[0]" in expr:
            return json.dumps({"x": 600, "y": 300, "w": 800})
        if "__rvMotionEnd" in expr:
            return json.dumps([{"n": "li", "d": 1, "r": [[0, 1, 2, 3, 4, 1, ""], [100, 9, 2, 3, 4, 1, ""]]}])
        if expr == webui._SCROLLS:
            return "[]"
        return "ok"


def test_drag_scan_records_drag_and_wheel(monkeypatch):
    monkeypatch.setattr(webui.time, "sleep", lambda s: None)
    cdp = _Cdp([{"sel": "div.stage", "y": 100, "w": 1366, "h": 599}])
    text = "\n".join(webui._drag_scan(cdp, "http://x/", 0.0))
    assert "## Geser dan roda" in text
    assert "### div.stage [1366x599 di y=100]" in text
    assert "geser (drag) 400 px" in text
    assert "roda mouse horizontal (deltaX 400)" in text
    kinds = [kw.get("type") for m, kw in cdp.calls if m == "Input.dispatchMouseEvent"]
    assert "mousePressed" in kinds and "mouseReleased" in kinds and "mouseWheel" in kinds


def test_drag_scan_no_candidates(monkeypatch):
    monkeypatch.setattr(webui.time, "sleep", lambda s: None)
    assert webui._drag_scan(_Cdp([]), "http://x/", 0.0) == []


def test_motion_lines_groups_same_x_followers():
    li = [[0, 0, 140, 280, 452, 1, ""], [100, 50, 140, 280, 452, 1, ""]]
    img = [[0, 0, 140, 280, 420, 1, ""], [100, 50, 140, 280, 420, 1, ""]]
    out = webui._motion_lines(json.dumps([_item("li", li), _item("img", img)]))
    assert len(out) == 2
    assert out[0].startswith("li | 0: 0,140 280x452")
    assert out[1] == "  ikut gerak x sama: img 280x420 y140"


def test_motion_lines_easing_linear_and_ease_out():
    lin = [[t * 100, t * 10, 0, 10, 10, 1, ""] for t in range(11)]
    out = webui._motion_lines(json.dumps([_item("a", lin)]))
    assert "sekitar 1000 ms" in out[0] and "0.25/0.50/0.75" in out[0] and out[0].endswith("linear]")
    eo = [[t * 100, round(100 * (1 - (1 - t / 10) ** 3)), 0, 10, 10, 1, ""] for t in range(11)]
    out = webui._motion_lines(json.dumps([_item("b", eo)]))
    assert out[0].endswith("ease-out]")


def test_motion_lines_no_easing_for_loop_wrap():
    xs = [0, 60, 120, -200, -150, -100, -50, 0]
    rows = [[t * 100, x, 0, 10, 10, 1, ""] for t, x in enumerate(xs)]
    out = webui._motion_lines(json.dumps([_item("a", rows)]))
    assert "sekitar" not in out[0]


def test_text_lines_series_and_limit():
    raw = json.dumps([{"n": "span.t", "r": [[0, "a"], [100, "ab"], [200, "abc"]]}])
    assert webui._text_lines(raw) == ['span.t | 0: "a" | 100: "ab" | 200: "abc"']
    assert webui._text_lines("bukan json") == []
    many = json.dumps([{"n": f"s{i}", "r": [[0, "a"], [1, "b"]]} for i in range(10)])
    out = webui._text_lines(many)
    assert len(out) == 9 and out[-1] == "... +2 teks lain berubah"


def test_click_more_and_text_hook_defined():
    assert "all.slice(16, 30)" in webui._CLICK_MORE and "all.slice(0, 16)" not in webui._CLICK_MORE
    assert "__rvTextEnd" in webui._MOTION and "__rvTextData" in webui._MOTION