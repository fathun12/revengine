import pytest
from types import SimpleNamespace

from revengine.mcp_server import server


def test_crawl_web_ui_tool(monkeypatch, tmp_path):
    (tmp_path / "detail").mkdir()
    (tmp_path / "detail" / "animasi.txt").write_text("x", encoding="utf-8")
    index = tmp_path / "index.md"
    index.write_text("# Crawl UI", encoding="utf-8")
    seen = {}

    def fake(url, pages, local, **kw):
        seen.update(url=url, pages=pages, local=local, **kw)
        return [(SimpleNamespace(report_id="r1"), tmp_path)], [], [], index

    monkeypatch.setattr(server.webui, "crawl", fake)
    out = server.crawl_web_ui("https://a.com/", 2, True, includes=["^/work"])
    assert out.startswith("r1: sections for get_section: animasi")
    assert "# Crawl UI" in out
    assert seen["local"] is False and seen["use_sitemap"] is True and seen["includes"] == ["^/work"]


def test_crawl_web_ui_needs_confirmation():
    with pytest.raises(ValueError):
        server.crawl_web_ui("https://a.com/", 2, False)