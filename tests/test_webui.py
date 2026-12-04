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


STRUCT = {
    "sections": ["header#top | tinggi 48px | y 0 | display flex fixed | latar rgb(255, 255, 255) | padding 0px 22px | anak 3"],
    "type": ["h1 | SF Pro Display | 56px | berat 600 | tinggi baris 60px | jarak huruf -0.28px | warna rgb(29, 29, 31) | x1"],
    "comps": ["tombol | latar rgb(0, 113, 227) | radius 980px | padding 8px 16px | x3 | contoh: Beli"],
    "tokens": {"radius": ["980px x3"], "shadow": [], "gap": ["16px x5"], "maxw": ["980px x2"], "grid": ["3 kolom, gap 20px/20px x1"], "padding": []},
    "texts": {"headings": ["iPhone 17 Pro"], "buttons": ["Beli", "Pelajari lebih lanjut"]},
}


def test_structure_section():
    report = webui.build_report("https://example.com/a", PREP, STEPS, FINAL, [], [], STRUCT)
    sec = next(s for s in report.sections if s.name == "Struktur UI")
    text = "\n".join(sec.summary)
    assert sec.finding == "pengamatan" and sec.headline.startswith("1 section")
    assert "header#top" in text and "SF Pro Display" in text and "980px" in text and "iPhone 17 Pro" in text and "Pelajari lebih lanjut" in text


def test_structure_in_ui_prompt():
    from revengine.render import mirip

    report = webui.build_report("https://example.com/a", PREP, STEPS, FINAL, [], [], STRUCT)
    assert "## Struktur UI" in mirip.render(report)


def test_hover_rules_strip_url_and_keep_long_body():
    css = ".a:hover{background:url(data:image/png;base64," + "A" * 500 + ") no-repeat;opacity:.5}"
    rules = webui._hover_rules([css])
    assert len(rules) == 1 and "base64" not in rules[0] and "url(...)" in rules[0] and "opacity:.5" in rules[0]


def test_hover_rules_in_report():
    prep = dict(PREP, hoverRules=[".btn:hover { opacity:.8 }"])
    report = webui.build_report("https://example.com/a", prep, STEPS, FINAL, [], [])
    hover = next(s for s in report.sections if s.name == "Efek hover")
    assert any("CSS :hover" in line for line in hover.summary)


def test_mobile_section():
    mob = {
        "structure": {
            "sections": ["header#top | tinggi 120px | y 0 | display block | latar rgb(255, 255, 255) | padding 0px 12px | anak 3"],
            "type": ["h1 | SF Pro Display | 32px | berat 600 | tinggi baris 36px | jarak huruf 0px | warna rgb(0, 0, 0) | x1"],
            "tokens": {"grid": ["1 kolom, gap 8px/8px x1"]},
        },
        "meta": {"vw": 390, "sw": 500, "h": 5000},
    }
    report = webui.build_report("https://example.com/a", PREP, STEPS, FINAL, [], [], STRUCT, mob)
    sec = next(s for s in report.sections if s.name == "Tampilan mobile")
    text = "\n".join(sec.summary)
    assert "geser horizontal" in text and "header#top" in text and "h1 56px→32px" in text and "tinggi 48px→120px" in text and "Grid desktop" in text

def test_mobile_type_all_rows():
    desk = {"sections": [], "type": ["p | Inter | 18px | berat 400 | x2", "p | Inter | 14px | berat 400 | x1"], "comps": ["tombol | radius 8px | padding 8px 16px | x3"]}
    mob = {"structure": {"sections": [], "type": ["p | Inter | 16px | berat 400 | x2", "p | Inter | 14px | berat 400 | x1"], "comps": ["tombol | radius 8px | padding 4px 8px | x3"]}, "meta": {"vw": 390, "sw": 390, "h": 3000}}
    sec = webui._mobile_section(desk, mob)
    text = "\n".join(sec.summary)
    assert "p 18px/14px→16px/14px" in text and "hanya desktop: tombol | radius 8px | padding 8px 16px" in text and "hanya mobile: tombol | radius 8px | padding 4px 8px" in text

def test_tab_focus_in_structure():
    st = dict(STRUCT, tabfocus={"n": 12, "fv": 12, "rows": ["a | outline none -> auto | x9 dari 12"], "seq": ["a.nav", "button.cta"]})
    sec = webui._structure_section(st)
    text = "\n".join(sec.summary)
    assert "Fokus lewat tombol Tab: 12" in text and "x9 dari 12" in text
    assert any(d.startswith("Urutan Tab | a.nav") for d in sec.detail)

def test_hover_pseudo_in_report():
    hov = [{"sel": "a.nav", "changed": {}, "pseudo": {"::after": {"width": ["0px", "100%"]}}, "transition": "all 0.3s"}]
    report = webui.build_report("https://example.com/a", PREP, STEPS, FINAL, [], hov)
    sec = next(s for s in report.sections if s.name == "Efek hover")
    assert sec.headline.startswith("1 dari 1") and any("::after width 0px→100%" in line for line in sec.summary)

def test_crawl_skips_redirect_duplicate(monkeypatch, tmp_path):
    calls = []

    def fake(cur, allow_local=False, settle=1.5):
        calls.append(cur)
        r = webui.build_report(cur, PREP, STEPS, FINAL, [])
        if cur.endswith("/goto"):
            r.source_url = f"{cur} (dialihkan ke https://example.com/store)"
            return r, {}, ["https://example.com/store"]
        return r, {}, []

    monkeypatch.setattr(webui, "capture_full", fake)
    monkeypatch.setattr(webui, "_robots", lambda u: None)
    monkeypatch.setattr(webui, "WORKSPACE", tmp_path)
    monkeypatch.setattr("revengine.core.pipeline.save", lambda r: tmp_path)
    pages, skipped, failed, index = webui.crawl("https://example.com/goto", 4)
    assert len(pages) == 1 and calls == ["https://example.com/goto"]


def test_defs_svg_path_bg_url_hover_scope():
    assert "querySelectorAll('path')" in webui.DEFS and "svgSeen" in webui.DEFS
    assert "url(data:)" in webui.DEFS and "? 'url' :" not in webui.DEFS
    assert "scopeOf" in webui.DEFS and "hidden ? 3 : 0" in webui.DEFS


def test_ai_header_explains_svg_path():
    assert "atribut d" in webui.AI_HEADER and "isi path SVG (hanya viewBox)" not in webui.AI_HEADER


def test_scroll_new_lazy_and_folded():
    base = "body [1x1]\n  div.a [0,0 10x10]"
    t1 = "body [1x1]\n  div.a [0,0 10x10]\n  div.demo [0,5 10x10]\n  li.g [0,0 1x1] transform matrix(1, 0, 0, 1, 1, 0)"
    trees = [t1] + [f"body [1x1]\n  li.g [0,0 1x1] transform matrix(1, 0, 0, 1, {n}, 0)" for n in range(2, 7)]
    out = webui._scroll_new(base, trees)
    assert any("div.demo" in ln for ln in out)
    assert sum("li.g [" in ln for ln in out) == 3
    assert any("li.g: 3 variasi lain" in ln for ln in out)


def test_click_mounts_lazy_content_and_takes_16():
    assert "all.slice(0, 16)" in webui._CLICK_LIST and "scrollTo(0, y)" in webui._MOUNT
    assert "posisi AKHIR" in webui.AI_HEADER


def test_repeated_rows_only_classed():
    base = "  div.card [0,0 1x1]\n  div.card [0,2 1x1]\n  svg [0,0 1x1]\n  svg [0,3 1x1]\n  div.once [0,0 1x1]"
    assert webui._repeated(base) == {"div.card"}