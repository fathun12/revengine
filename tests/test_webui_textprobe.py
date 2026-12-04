import json

from revengine.core import webui


class _Cdp:
    def __init__(self, value):
        self.value = value

    def js(self, expr):
        if isinstance(self.value, Exception):
            raise self.value
        return self.value


def test_text_seen_reads_count():
    assert webui._text_seen(_Cdp("7/3")) == "7/3"
    assert webui._text_seen(_Cdp(12)) == "?"


def test_stage_ys_adds_position_for_clipped_stage():
    ys = webui._stage_ys(_Cdp("[[7566, 400], [100, 400]]"), [0, 7174], 768, 12000)
    assert ys == [0, 7174, 7382]


def test_stage_ys_unchanged_when_covered_or_error():
    assert webui._stage_ys(_Cdp("[[100, 400]]"), [0, 7174], 768, 12000) == [0, 7174]
    assert webui._stage_ys(_Cdp(RuntimeError("x")), [0, 7174], 768, 12000) == [0, 7174]


def test_text_seen_unknown_on_error():
    assert webui._text_seen(_Cdp("[]")) == "?"
    assert webui._text_seen(_Cdp(RuntimeError("x"))) == "?"


def test_motion_js_reads_own_text_nodes():
    assert "nodeType === 3" in webui._MOTION
    assert "if (tx || te)" in webui._MOTION
    assert "MutationObserver" in webui._MOTION


class _MenuCdp:
    def __init__(self, items):
        self.events = []
        self.calls = []
        self.items = items

    def call(self, method, **kw):
        self.calls.append((method, kw))
        return {}

    def js(self, expr):
        if expr == webui._MENU_LIST:
            return json.dumps(self.items)
        if "Math.round(scrollY)" in expr:
            return "7500"
        if "__rvMotionEnd" in expr:
            return "[]"
        if "__rvTextEnd" in expr:
            return json.dumps([{"n": "span", "r": [[0, "Work"], [100, "=*?"], [200, "Work"]]}])
        return "ok"


def test_menu_hover_records_text_per_item(monkeypatch):
    monkeypatch.setattr(webui.time, "sleep", lambda s: None)
    cdp = _MenuCdp([{"text": "01 Work", "y": 7884, "x": 600, "w": 334, "h": 40}])
    text = "\n".join(webui._menu_hover(cdp, 768, 12000))
    assert "## Hover item menu" in text
    assert '### hover item "01 Work" (334x40 di y=7884)' in text
    assert 'span | 0: "Work" | 100: "=*?" | 200: "Work"' in text
    assert "teks berubah saat kursor masuk:" in text
    assert any(kw.get("x") == 600 and kw.get("y") == 404 for m, kw in cdp.calls if m == "Input.dispatchMouseEvent")


def test_menu_hover_empty_without_items(monkeypatch):
    monkeypatch.setattr(webui.time, "sleep", lambda s: None)
    assert webui._menu_hover(_MenuCdp([]), 768, 12000) == []