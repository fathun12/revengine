import json

from revengine.core import webui
from revengine.core.webui import DEFS, _click_states

BASE = 'div.root [0,0 10x10]\n  button.menu [0,0 5x5] cursor pointer "Menu"'
EXTRA = '\n  div#panel [0,0 9x9] opacity 1'


class Fake:
    def __init__(self):
        self.events = []
        self.clicked = False

    def call(self, method, **kw):
        if method == "Page.navigate":
            self.clicked = False
        return {}

    def wait(self, *a):
        return None

    def js(self, code):
        if code == DEFS:
            return ""
        if ".click()" in code:
            self.clicked = True
            return "ok"
        if "__rvUiTree" in code:
            return json.dumps({"tree": BASE + (EXTRA if self.clicked else "")})
        if "querySelectorAll" in code:
            return json.dumps([{"sel": "button.menu", "text": "Menu"}])
        return ""


def test_click_states_reports_new_lines(monkeypatch):
    monkeypatch.setattr(webui.time, "sleep", lambda s: None)
    out = _click_states(Fake(), "https://x.test/", 0)
    text = "\n".join(out)
    assert '### button.menu "Menu"' in text
    assert "div#panel" in text
    assert "Klik terukur" in text


def test_click_states_empty_when_no_candidates(monkeypatch):
    monkeypatch.setattr(webui.time, "sleep", lambda s: None)

    class Empty(Fake):
        def js(self, code):
            if "querySelectorAll" in code and ".click()" not in code:
                return "[]"
            return super().js(code)

    assert _click_states(Empty(), "https://x.test/", 0) == []


def test_click_states_drops_idle_drift(monkeypatch):
    monkeypatch.setattr(webui.time, "sleep", lambda s: None)

    class Drift(Fake):
        def __init__(self):
            super().__init__()
            self.reads = 0

        def call(self, method, **kw):
            if method == "Page.navigate":
                self.reads = 0
            return super().call(method, **kw)

        def js(self, code):
            if "__rvUiTree" in code and ".click()" not in code:
                self.reads += 1
                tree = BASE
                if self.reads >= 2:
                    tree += '\n  div.noise [0,0 3x3] opacity 1'
                if self.clicked:
                    tree += EXTRA
                return json.dumps({"tree": tree})
            return super().js(code)

    text = "\n".join(_click_states(Drift(), "https://x.test/", 0))
    assert "div.noise" not in text
    assert "div#panel" in text


def test_click_states_reports_scroll_left(monkeypatch):
    monkeypatch.setattr(webui.time, "sleep", lambda s: None)

    class Scroll(Fake):
        def js(self, code):
            if "scrollLeft" in code:
                return '["ul.track 240"]' if self.clicked else "[]"
            return super().js(code)

    text = "\n".join(_click_states(Scroll(), "https://x.test/", 0))
    assert "scrollLeft [] -> " in text.replace("'", "") or "scrollLeft" in text
    assert "ul.track 240" in text


def test_click_states_drops_selector_that_keeps_changing(monkeypatch):
    monkeypatch.setattr(webui.time, "sleep", lambda s: None)

    class Anim(Fake):
        def __init__(self):
            super().__init__()
            self.n = 0

        def js(self, code):
            if "__rvUiTree" in code and ".click()" not in code:
                self.n += 1
                tree = BASE + f'\n  span.dot [0,0 2x2] latar rgba(1, 1, 1, 0.{self.n})'
                if self.clicked:
                    tree += EXTRA
                return json.dumps({"tree": tree})
            return super().js(code)

    text = "\n".join(_click_states(Anim(), "https://x.test/", 0))
    assert "span.dot" not in text
    assert "div#panel" in text


def test_click_states_drops_selector_common_to_many_blocks(monkeypatch):
    monkeypatch.setattr(webui.time, "sleep", lambda s: None)

    class Many(Fake):
        idx = None

        def call(self, method, **kw):
            if method == "Page.navigate":
                self.idx = None
            return super().call(method, **kw)

        def js(self, code):
            if ".click()" in code:
                self.idx = int(code.split("all[")[1].split("]")[0])
                return "ok"
            if "querySelectorAll" in code and "scrollIntoView" not in code and "scrollLeft" not in code:
                return json.dumps([{"sel": f"button.b{i}", "text": str(i)} for i in range(4)])
            if "__rvUiTree" in code:
                tree = BASE
                if self.idx is not None:
                    tree += '\n  span.dot [0,0 2x2] latar rgba(1, 1, 1, 0.5)'
                    if self.idx == 0:
                        tree += '\n  div#only [0,0 9x9] opacity 1'
                return json.dumps({"tree": tree})
            return super().js(code)

    text = "\n".join(_click_states(Many(), "https://x.test/", 0))
    assert "span.dot" not in text
    assert "div#only" in text


def test_click_states_clicks_sibling_first_when_nothing_changes(monkeypatch):
    monkeypatch.setattr(webui.time, "sleep", lambda s: None)

    class Mode(Fake):
        mode = "A"

        def call(self, method, **kw):
            if method == "Page.navigate":
                self.mode = "A"
            return super().call(method, **kw)

        def js(self, code):
            if ".click()" in code:
                self.mode = "A" if int(code.split("all[")[1].split("]")[0]) == 0 else "B"
                return "ok"
            if "getAttributeNames" in code:
                return json.dumps({"aria-pressed": "true"})
            if "parentElement" in code:
                return "1" if "all[0]" in code else "0"
            if "all.slice(16, 30)" in code:
                return "[]"
            if "all.slice(0, 16)" in code:
                return json.dumps([{"sel": "button", "text": "A"}, {"sel": "button", "text": "B"}])
            if "__rvUiTree" in code:
                opacity = "1" if self.mode == "A" else "0.5"
                return json.dumps({"tree": BASE + "\n  div#stage [0,0 9x9] opacity " + opacity})
            return super().js(code)

    text = "\n".join(_click_states(Mode(), "https://x.test/", 0))
    assert "atribut tombol sebelum klik: aria-pressed=true" in text
    assert '### button "A (setelah klik saudara "B")"' in text
    assert "div#stage" in text.split("setelah klik saudara")[1]


def test_click_states_notes_missing_neighbor(monkeypatch):
    monkeypatch.setattr(webui.time, "sleep", lambda s: None)

    class NoNb(Fake):
        def js(self, code):
            if "getAttributeNames" in code:
                return json.dumps({"aria-pressed": "true"})
            if "parentElement" in code:
                return "-1"
            if "all.slice(16, 30)" in code:
                return "[]"
            if "all.slice(0, 16)" in code:
                return json.dumps([{"sel": "button", "text": "A"}, {"sel": "button", "text": "B"}])
            if "__rvUiTree" in code:
                return json.dumps({"tree": BASE})
            return super().js(code)

    text = "\n".join(_click_states(NoNb(), "https://x.test/", 0))
    assert "(tidak ada tombol tetangga)" in text


def test_mobile_click_states_uses_mobile_metrics_and_first_page_only(monkeypatch):
    monkeypatch.setattr(webui.time, "sleep", lambda s: None)
    calls = []

    class Rec(Fake):
        def call(self, method, **kw):
            calls.append((method, kw))
            return super().call(method, **kw)

    text = "\n".join(webui._mobile_click_states(Rec(), "https://x.test/", 0))
    assert any(m == "Emulation.setDeviceMetricsOverride" and kw.get("mobile") is True and kw.get("width") == 390 for m, kw in calls)
    assert "## Klik terukur Mobile 390x844" in text
    assert "## Klik terukur 1366x768" not in text
    assert text.count('### button.menu "Menu"') == 1


def test_click_states_pressed_button_retried_even_with_tree_diff(monkeypatch):
    monkeypatch.setattr(webui.time, "sleep", lambda s: None)

    class Pressed(Fake):
        def js(self, code):
            if ".click()" in code:
                self.clicked = True
                return "ok"
            if "getAttributeNames" in code:
                return json.dumps({"aria-pressed": "true"})
            if "parentElement" in code:
                return "1"
            if "all.slice(16, 30)" in code:
                return "[]"
            if "all.slice(0, 16)" in code:
                return json.dumps([{"sel": "button", "text": "A"}, {"sel": "button", "text": "B"}])
            return super().js(code)

    text = "\n".join(_click_states(Pressed(), "https://x.test/", 0))
    assert '(setelah klik saudara "B")' in text