import pytest

from revengine.core import webui
from revengine.core.detect import Kind

PREP = {
    "title": "Demo", "vw": 1366, "vh": 768, "scrollHeight": 3000, "globals": ["gsap", "ScrollTrigger"],
    "markers": {"[data-aos]": 4, "canvas": 0}, "rafPerSec": 60,
    "hook": {"io": 3, "ioOpts": ['{"threshold":0.2}'], "scroll": 2, "wheel": 1, "mousemove": 0, "pointermove": 0, "raf": 90,
             "waapi": [{"el": "DIV.card", "kf": "[{opacity:0}]", "opt": "{duration:400}"}]},
    "scripts": ["https://cdn.test/gsap.min.js", "https://cdn.test/app.js"], "styles": [],
    "keyframes": [{"name": "fadeUp", "frames": "from{opacity:0} to{opacity:1}"}],
    "rules": {"transition": 5, "animation": 2, "timeline": 0, "sticky": 1, "snap": 0, "smooth": 1, "willChange": 1, "backdrop": 0, "clip": 0},
    "media": ["(max-width: 768px)"], "vars": {"--bg": "#111"}, "fontFaces": ["Inter"], "blockedSheets": 1,
    "transitions": ["opacity | 0.6s | ease x12"], "animations": ["fadeUp | 0.8s | ease | ulang 1 | tunda 0s x3"],
    "fonts": ["Inter x100"], "colors": ["rgb(255, 255, 255) x50"], "layout": {"flex": 10, "grid": 2, "fixed": 1, "sticky": 1},
    "willChange": 1, "timelineEls": 0, "tracked": 40,
    "running": [{"kind": "CSSAnimation", "name": "fadeUp", "target": "div.hero", "duration": "800", "delay": 0, "easing": "ease",
                 "iterations": "1", "direction": "normal", "state": "running", "keyframes": [{"opacity": "0"}, {"opacity": "1"}]}],
}
STEPS = [{"y": 0, "anims": 1}, {"y": 540, "anims": 3}]
FINAL = {"tracked": 40, "reveals": [
    {"el": "div.fade-up", "kind": "kelas berubah", "first": 1, "changes": 1, "from": {"o": "0", "t": "matrix(1, 0, 0, 1, 0, 40)"},
     "to": {"o": "1", "t": "none"}, "added": ["is-visible"], "removed": [], "reverts": False}]}


def test_build_report():
    report = webui.build_report("https://example.com/a", PREP, STEPS, FINAL, ["01-y0.png"])
    names = [s.name for s in report.sections]
    assert report.kind is Kind.WEBSITE and report.report_id.startswith("example.com_a-ui-")
    assert names == ["Pustaka dan teknik", "Animasi CSS", "Animasi berjalan", "Reveal saat scroll", "Desain", "Tangkapan layar"]
    text = "\n".join(line for s in report.sections for line in s.summary + s.detail)
    assert "gsap" in text and "fadeUp" in text and "div.fade-up" in text and "kelas +is-visible" in text and "rAF 60/dtk" in report.sections[0].headline


def test_find_browser_env(tmp_path, monkeypatch):
    exe = tmp_path / "b.exe"
    exe.write_bytes(b"x")
    monkeypatch.setenv("REVENGINE_BROWSER", str(exe))
    assert webui.find_browser() == str(exe)


def test_local_address_refused():
    with pytest.raises(ValueError):
        webui.capture("http://127.0.0.1/", False)

def test_hover_rules():
    css = "a{color:red} .btn:hover{opacity:.8} /* x */ @media (min-width:1px){.x:hover::after{width:100%}}"
    rules = webui._hover_rules([css])
    assert len(rules) == 2 and rules[0].startswith(".btn:hover") and "width:100%" in rules[1]


def test_hover_rules_strip_url_and_keep_long_body():
    css = ".a:hover{background:url(data:image/png;base64," + "A" * 500 + ") no-repeat;opacity:.5}"
    rules = webui._hover_rules([css])
    assert len(rules) == 1 and "base64" not in rules[0] and "url(...)" in rules[0] and "opacity:.5" in rules[0]


def test_hover_rules_in_report():
    prep = dict(PREP, hoverRules=[".btn:hover { opacity:.8 }"])
    report = webui.build_report("https://example.com/a", prep, STEPS, FINAL, [], [])
    hover = next(s for s in report.sections if s.name == "Efek hover")
    assert any("CSS :hover" in line for line in hover.summary)