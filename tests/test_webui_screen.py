import json

from revengine.core import webui


class _Cdp:
    def __init__(self, table=None):
        self.events = []
        self.calls = []
        self.scripts = []
        self.table = table or {}

    def call(self, method, **kw):
        self.calls.append((method, kw))
        return {}

    def wait(self, *a):
        return None

    def js(self, code):
        self.scripts.append(code)
        for key, val in self.table.items():
            if key in code:
                return val
        return "ok"


def test_screen_target_keywords():
    c = _Cdp()
    assert webui._screen_target(c, "footer", 12000) == 12000
    assert webui._screen_target(c, "Atas", 12000) == 0
    assert webui._screen_target(c, "y:500", 12000) == 500
    assert webui._screen_target(c, "y:99999", 12000) == 12000
    assert webui._screen_target(c, "tidak jelas", 12000) is None
    assert webui._screen_target(c, "y:abc", 12000) is None


def test_screen_target_text():
    assert webui._screen_target(_Cdp({"includes": "1234"}), "teks:Contact", 12000) == 1134
    assert webui._screen_target(_Cdp({"includes": "-1"}), "teks:Contact", 12000) is None


def test_tree_window_keeps_lines_touching_the_window():
    tree = "\n".join([
        "div.a [0,0 100x50] cursor pointer",
        "div.b [0,100 100x50] cursor pointer",
        "  span.c [0,120 10x10] cursor pointer",
        "... +3 sejenis: li",
    ])
    out = webui._tree_window(tree, 90, 160).split("\n")
    assert "div.a [0,0 100x50] cursor pointer" not in out
    assert "div.b [0,100 100x50] cursor pointer" in out
    assert "  span.c [0,120 10x10] cursor pointer" in out
    assert "... +3 sejenis: li" in out


def test_screen_scan_starts_recorder_in_the_same_call_as_the_jump(monkeypatch):
    monkeypatch.setattr(webui.time, "sleep", lambda s: None)
    c = _Cdp({
        "JSON.stringify({v: innerHeight": json.dumps({"v": 768, "w": 1366}),
        "__rvMotionEnd": json.dumps([{"n": "div.f", "d": 1, "r": [[0, 1, 2, 3, 4, 0, ""], [100, 1, 2, 3, 4, 1, ""]]}]),
        "__rvTextEnd": json.dumps([{"n": "span", "r": [[0, "a"], [100, "b"]]}]),
    })
    text = "\n".join(webui._screen_scan(c, "http://x/", 0.0, 12000))
    assert "## Layar tunggal y=12000" in text
    assert "div.f" in text
    assert any("scrollTo({top: 12000" in s and "__rvMotionStart(2600" in s for s in c.scripts)
    assert any("scrollTo({top: 11232" in s for s in c.scripts)
    assert any(m == "Input.dispatchMouseEvent" for m, _ in c.calls)


def test_screen_scan_scrolls_slowly_and_records_second_block(monkeypatch):
    monkeypatch.setattr(webui.time, "sleep", lambda s: None)
    c = _Cdp({
        "JSON.stringify({v: innerHeight": json.dumps({"v": 768, "w": 1366}),
        "__rvMotionEnd": json.dumps([{"n": "div.f", "d": 1, "r": [[0, 1, 2, 3, 4, 0, ""], [100, 1, 2, 3, 4, 1, ""]]}]),
        "__rvTextEnd": "[]",
    })
    text = "\n".join(webui._screen_scan(c, "http://x/", 0.0, 12000))
    assert "gerak saat digulir pelan ke layar ini (24 px per 50 ms dari y=11232" in text
    assert any("setInterval" in s and "var s = 11232" in s and "__rvMotionStart(" in s for s in c.scripts)