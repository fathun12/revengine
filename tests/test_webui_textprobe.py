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