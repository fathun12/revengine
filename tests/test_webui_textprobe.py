from revengine.core import webui


class _Cdp:
    def __init__(self, value):
        self.value = value

    def js(self, expr):
        if isinstance(self.value, Exception):
            raise self.value
        return self.value


def test_text_seen_reads_count():
    assert webui._text_seen(_Cdp("7")) == "7"
    assert webui._text_seen(_Cdp(12)) == "12"


def test_text_seen_unknown_on_error():
    assert webui._text_seen(_Cdp("[]")) == "?"
    assert webui._text_seen(_Cdp(RuntimeError("x"))) == "?"


def test_motion_js_reads_own_text_nodes():
    assert "nodeType === 3" in webui._MOTION
    assert "if (tx || te)" in webui._MOTION