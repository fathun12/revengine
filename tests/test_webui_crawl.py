from revengine.core import webui


def test_crawlable_same_site_only():
    base = "https://www.example.com/"
    assert webui._crawlable("https://example.com/work/a#top", base) == "https://example.com/work/a"
    assert webui._crawlable("https://other.com/x", base) == ""
    assert webui._crawlable("https://example.com/file.pdf", base) == ""
    assert webui._crawlable("https://example.com/s?q=1", base) == ""
    assert webui._crawlable("mailto:a@b.c", base) == ""


def test_hover_section():
    hovers = [
        {"sel": "a.btn", "changed": {"background": ["rgb(0, 0, 0)", "rgb(255, 0, 0)"]}, "transition": "background-color 0.3s ease"},
        {"sel": "p", "changed": {}, "transition": "all 0s ease 0s"},
    ]
    report = webui.build_report("https://example.com/", {}, [], {}, [], hovers)
    text = "\n".join(line for s in report.sections for line in s.summary)
    assert "Efek hover" in [s.name for s in report.sections]
    heads = " ".join(s.headline or "" for s in report.sections)
    assert "1 dari 2 elemen" in heads and "a.btn" in text and "background" in text


def test_framer_hint():
    report = webui.build_report("https://example.com/", {"markers": {"[data-projection-id]": 3}}, [], {})
    assert "Framer Motion" in "\n".join(report.sections[0].summary)

def test_mirip_ui_prompt():
    from revengine.render import mirip

    hovers = [{"sel": "a.btn", "changed": {"background": ["a", "b"]}, "transition": "all 0.3s"}]
    report = webui.build_report("https://example.com/", {}, [], {}, [], hovers)
    text = mirip.render(report)
    assert "Efek hover" in text and "animasi" in text.lower()