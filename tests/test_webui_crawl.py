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

def test_merge_css_from_text():
    css = "@keyframes fade{0%{opacity:0}100%{opacity:1}} :root{--a:#fff;} a{transition:color .3s;} b{position:sticky}"
    prep = webui._merge_css({"rules": {}, "keyframes": [], "vars": {}}, [css])
    assert [k["name"] for k in prep["keyframes"]] == ["fade"]
    assert prep["vars"]["--a"] == "#fff"
    assert prep["rules"]["transition"] == 1 and prep["rules"]["sticky"] == 1


def test_url_hover_detail_and_detached():
    hv = [{"sel": "p", "changed": {}, "transition": "all 0s"}]
    report = webui.build_report("https://example.com/a", {}, [], {"detached": 3}, [], hv)
    assert report.source_url == "https://example.com/a"
    hover = next(s for s in report.sections if s.name == "Efek hover")
    assert any("tanpa perubahan" in d for d in hover.detail)
    assert "3 elemen dilepas" in "\n".join(next(s for s in report.sections if s.name == "Reveal saat scroll").summary)


def _fake_crawl(monkeypatch, tmp_path, site):
    from types import SimpleNamespace

    from revengine.core import pipeline

    visited = []
    monkeypatch.setattr(webui, "WORKSPACE", tmp_path)
    monkeypatch.setattr(webui, "_robots", lambda url: None)
    monkeypatch.setattr(pipeline, "save", lambda report: tmp_path / report.report_id)

    def fake(url, allow_local=False):
        links, landed = site[url]
        visited.append(url)
        src = f"{url} (dialihkan ke {landed})" if landed else url
        return SimpleNamespace(report_id=f"r{len(visited)}", sections=[], source_url=src), {}, links

    monkeypatch.setattr(webui, "capture_full", fake)
    return visited


def test_crawl_filters_and_reasons(monkeypatch, tmp_path):
    site = {
        "https://a.com/": (
            ["https://a.com/work", "https://a.com/blog/x", "https://a.com/work/deep", "https://b.com/", "mailto:x@a.com", "https://a.com/s?q=1"],
            None,
        ),
        "https://a.com/work": ([], None),
    }
    visited = _fake_crawl(monkeypatch, tmp_path, site)
    _, _, _, index = webui.crawl("https://a.com/", 5, includes=["^/work"], excludes=["deep"], max_depth=1)
    text = index.read_text(encoding="utf-8")
    assert visited == ["https://a.com/", "https://a.com/work"]
    for reason in ("beda situs", "bukan http/https", "URL punya query", "path cocok pola exclude", "path tidak cocok pola include"):
        assert reason in text


def test_crawl_max_depth(monkeypatch, tmp_path):
    site = {
        "https://a.com/": (["https://a.com/p1"], None),
        "https://a.com/p1": (["https://a.com/p2"], None),
        "https://a.com/p2": ([], None),
    }
    visited = _fake_crawl(monkeypatch, tmp_path, site)
    _, _, _, index = webui.crawl("https://a.com/", 5, max_depth=1)
    assert visited == ["https://a.com/", "https://a.com/p1"]
    assert "melebihi kedalaman maksimal" in index.read_text(encoding="utf-8")


def test_crawl_redirect_to_other_host(monkeypatch, tmp_path):
    site = {
        "https://a.com/": (["https://a.com/go"], None),
        "https://a.com/go": ([], "https://evil.com/x"),
    }
    _fake_crawl(monkeypatch, tmp_path, site)
    pages, _, _, index = webui.crawl("https://a.com/", 5)
    assert len(pages) == 1
    assert "dialihkan ke situs lain" in index.read_text(encoding="utf-8")


def test_crawl_invalid_regex():
    import pytest

    with pytest.raises(ValueError):
        webui.crawl("https://a.com/", 2, includes=["("])


def test_sitemap_urls_index_and_same_site(monkeypatch):
    maps = {
        "https://a.com/sitemap.xml": "<sitemapindex><sitemap><loc>https://a.com/s1.xml</loc></sitemap><sitemap><loc>https://evil.com/s2.xml</loc></sitemap></sitemapindex>",
        "https://a.com/s1.xml": "<urlset><url><loc>https://a.com/x?a=1&amp;b=2</loc></url><url><loc>https://a.com/y</loc></url></urlset>",
    }
    fetched = []
    monkeypatch.setattr(webui, "_get", lambda u: (fetched.append(u), maps[u])[1])
    assert webui._sitemap_urls("https://a.com/", None) == ["https://a.com/x?a=1&b=2", "https://a.com/y"]
    assert "https://evil.com/s2.xml" not in fetched


def test_crawl_uses_sitemap_for_variety(monkeypatch, tmp_path):
    site = {
        "https://a.com/": (["https://a.com/zzz"], None),
        "https://a.com/blog/a": ([], None),
        "https://a.com/work/x": ([], None),
    }
    visited = _fake_crawl(monkeypatch, tmp_path, site)
    monkeypatch.setattr(webui.website, "check_url", lambda url, local=False: None)
    xml = "<urlset>" + "".join(f"<url><loc>https://a.com/{p}</loc></url>" for p in ("blog/a", "blog/b", "work/x")) + "</urlset>"
    monkeypatch.setattr(webui, "_get", lambda u: xml)
    _, _, _, index = webui.crawl("https://a.com/", 3, use_sitemap=True)
    assert visited == ["https://a.com/", "https://a.com/blog/a", "https://a.com/work/x"]
    assert "Sitemap: 3 URL ditemukan" in index.read_text(encoding="utf-8")


def test_norm_hash_routes_and_canon():
    assert webui._norm("https://a.com/#/about") == "https://a.com/"
    assert webui._norm("https://a.com/#/about", True) == "https://a.com/#/about"
    assert webui._norm("https://a.com/#top", True) == "https://a.com/"
    assert webui._canon("http://www.a.com/x/index.html") == webui._canon("https://a.com/x/") == webui._canon("https://a.com/x")


def test_reject_options():
    base = "https://www.a.com/"
    assert webui._reject("https://blog.a.com/x", base) == "external"
    assert webui._reject("https://blog.a.com/x", base, subdomains=True) == ""
    assert webui._reject("https://a.com/x?p=2", base) == "query"
    assert webui._reject("https://a.com/x?p=2", base, allow_query=True) == ""
    assert webui._reject("https://evila.com/x", base, subdomains=True) == "external"


def test_crawl_options_hash_query_dedupe(monkeypatch, tmp_path):
    site = {
        "https://a.com/": (
            ["http://www.a.com/x/", "https://a.com/x", "https://a.com/x/index.html", "https://a.com/#/team", "https://a.com/p?page=2", "https://blog.a.com/z"],
            None,
        ),
        "http://www.a.com/x/": ([], None),
        "https://a.com/#/team": ([], None),
        "https://a.com/p?page=2": ([], None),
        "https://blog.a.com/z": ([], None),
    }
    visited = _fake_crawl(monkeypatch, tmp_path, site)
    webui.crawl("https://a.com/", 9, allow_subdomains=True, allow_query=True, hash_routes=True, dedupe=True)
    assert visited == ["https://a.com/", "http://www.a.com/x/", "https://a.com/#/team", "https://a.com/p?page=2", "https://blog.a.com/z"]


def test_scope_and_path_depth_helpers():
    assert webui._scope("https://a.com/") == ("/", None)
    assert webui._scope("https://a.com") == ("/", None)
    assert webui._scope("https://a.com/docs/") == ("/docs/", None)
    assert webui._scope("https://a.com/docs") == ("/docs/", "/docs")
    assert webui._scope("https://a.com/docs/guide.md") == ("/docs/", None)
    scope = webui._scope("https://a.com/docs")
    assert webui._in_scope("/docs", scope) and webui._in_scope("/docs/x", scope)
    assert not webui._in_scope("/docsearch", scope)
    assert webui._path_depth("/a/b/index.html") == 2
    assert webui._path_depth("/") == 0


def test_crawl_scope_pathdepth_social(monkeypatch, tmp_path):
    site = {
        "https://a.com/docs": (
            ["https://a.com/docs/x", "https://a.com/blog", "https://a.com/docs/x/y/z", "https://github.com/a", "https://b.com/"],
            None,
        ),
        "https://a.com/docs/x": ([], None),
    }
    visited = _fake_crawl(monkeypatch, tmp_path, site)
    _, _, _, index = webui.crawl("https://a.com/docs", 5, scope_path=True, max_path_depth=3)
    text = index.read_text(encoding="utf-8")
    assert visited == ["https://a.com/docs", "https://a.com/docs/x"]
    for reason in ("di luar scope jalur awal", "melebihi kedalaman jalur", "media sosial", "beda situs"):
        assert reason in text


def test_sitemap_urls_follow_all_children_and_nested_xml(monkeypatch):
    maps = {
        "https://a.com/sitemap.xml": "<sitemapindex>" + "".join(f"<sitemap><loc>https://a.com/s{i}.xml</loc></sitemap>" for i in range(5)) + "</sitemapindex>",
        "https://a.com/s0.xml": "<urlset><url><loc>https://a.com/p0</loc></url><url><loc>https://a.com/nested.xml.gz</loc></url></urlset>",
        "https://a.com/nested.xml.gz": "<urlset><url><loc>https://a.com/deep</loc></url></urlset>",
        "https://a.com/s1.xml": "<urlset><url><loc>https://a.com/p1</loc></url></urlset>",
    }
    monkeypatch.setattr(webui, "_get", lambda u: maps.get(u, ""))
    assert webui._sitemap_urls("https://a.com/", None) == ["https://a.com/p0", "https://a.com/p1", "https://a.com/deep"]


def test_get_decompresses_gz(monkeypatch):
    import gzip

    class Resp:
        def __init__(self, data):
            self.data = data

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n):
            return self.data

    class Opener:
        def __init__(self, data):
            self.data = data

        def open(self, req, timeout=10):
            return Resp(self.data)

    monkeypatch.setattr(webui.urllib.request, "build_opener", lambda *h: Opener(gzip.compress(b"<urlset></urlset>")))
    assert webui._get("https://a.com/s.xml.gz") == "<urlset></urlset>"
    monkeypatch.setattr(webui.urllib.request, "build_opener", lambda *h: Opener(b"<urlset></urlset>"))
    assert webui._get("https://a.com/s.xml") == "<urlset></urlset>"


def test_structure_js_grid_details_and_no_link_cap():
    js = next(v for v in vars(webui).values() if isinstance(v, str) and "window.__rvStructure" in v)
    assert "lebar elemen" in js and "ncol(cx.gridTemplateColumns)" in js
    defs = next(v for v in vars(webui).values() if isinstance(v, str) and "out.links" in v)
    assert ".slice(0, 300)" not in defs.split("out.links")[1].split(";")[0]


def test_crawl_allows_more_than_20_pages(monkeypatch, tmp_path):
    site = {"https://a.com/": ([f"https://a.com/p{i}" for i in range(24)], None)}
    site.update({f"https://a.com/p{i}": ([], None) for i in range(24)})
    visited = _fake_crawl(monkeypatch, tmp_path, site)
    webui.crawl("https://a.com/", 25)
    assert len(visited) == 25


def test_grid_columns_ignore_line_names():
    js = next(v for v in vars(webui).values() if isinstance(v, str) and "window.__rvStructure" in v)
    assert "ncol(cx.gridTemplateColumns)" in js and "ncol(c.gridTemplateColumns)" in js
    assert "gridTemplateColumns.split(' ').length" not in js


def test_crawl_reasons_parse_section_robots(monkeypatch, tmp_path):
    from types import SimpleNamespace

    site = {
        "https://a.com/": (["https://a.com/#contact", "https://a.com/private", "http://[bad", "https://a.com/ok"], None),
        "https://a.com/ok": ([], None),
    }
    visited = _fake_crawl(monkeypatch, tmp_path, site)
    robots = SimpleNamespace(can_fetch=lambda ua, u: "/private" not in u, crawl_delay=lambda ua: None, site_maps=lambda: [])
    monkeypatch.setattr(webui, "_robots", lambda url: robots)
    assert webui._reject("http://[bad", "https://a.com/") == "parse"
    _, _, _, index = webui.crawl("https://a.com/", 5)
    text = index.read_text(encoding="utf-8")
    assert visited == ["https://a.com/", "https://a.com/ok"]
    for reason in ("anchor (#)", "diblokir robots.txt", "URL tidak valid"):
        assert reason in text


def test_sitemap_urls_skip_unparseable_child(monkeypatch):
    maps = {
        "https://a.com/sitemap.xml": "<sitemapindex><sitemap><loc>http://[bad</loc></sitemap><sitemap><loc>https://a.com/s1.xml</loc></sitemap></sitemapindex>",
        "https://a.com/s1.xml": "<urlset><url><loc>https://a.com/y</loc></url></urlset>",
    }
    monkeypatch.setattr(webui, "_get", lambda u: maps.get(u, ""))
    assert webui._sitemap_urls("https://a.com/", None) == ["https://a.com/y"]


def test_link_extraction_js_covers_area_iframe_and_single_slash():
    js = next(v for v in vars(webui).values() if isinstance(v, str) and "out.links" in v)
    assert "area[href]" in js and "srcdoc" in js and "data:text/html" in js
    assert "getAttribute('href')" in js


def test_markdown_js_defined():
    js = next(v for v in vars(webui).values() if isinstance(v, str) and "window.__rvMarkdown" in v)
    assert "og:image" in js and "canonical" in js and "![" in js
    assert "const gap = " in js


def test_crawl_writes_combined_markdown(monkeypatch, tmp_path):
    from types import SimpleNamespace

    from revengine.core import pipeline

    monkeypatch.setattr(webui, "WORKSPACE", tmp_path)
    monkeypatch.setattr(webui, "_robots", lambda url: None)
    monkeypatch.setattr(pipeline, "save", lambda report: tmp_path / report.report_id)
    site = {"https://a.com/": ["https://a.com/b"], "https://a.com/b": []}

    def fake(url, allow_local=False):
        rid = url.rstrip("/").split("/")[-1].replace(".", "_")
        return SimpleNamespace(report_id=rid, sections=[], source_url=url, markdown="# " + url), {}, site[url]

    monkeypatch.setattr(webui, "capture_full", fake)
    _, _, _, index = webui.crawl("https://a.com/", 2)
    text = (index.parent / "crawl.md").read_text(encoding="utf-8")
    assert "# https://a.com/" in text and "# https://a.com/b" in text


def test_ui_tree_js_and_markdown():
    js = next(v for v in vars(webui).values() if isinstance(v, str) and "window.__rvUiTree" in v)
    assert "transisi " in js and "latar-gambar" in js and "sejenis" in js
    md = webui._ui_markdown(
        "https://a.com/",
        {"vars": {"--a": "#fff"}, "keyframes": [{"name": "fade", "frames": "0%{opacity:0}"}]},
        "div.hero [0,0 100x50] display flex",
        "div.hero [0,0 390x50]",
    )
    assert "--a: #fff" in md and "fade" in md and "Desktop 1366x768" in md and "Mobile 390x844" in md


def test_ui_behavior_sections():
    rev = {"el": "div.a", "box": [1, 2, 3, 4], "kind": "transisi/animasi", "first": 2, "from": {"opacity": "0", "transform": "none"}, "to": {"opacity": "1", "transform": "none"}, "added": [], "removed": [], "reverts": True}
    hovers = [{"sel": "a.b", "box": [5, 6, 7, 8], "changed": {"opacity": ["0.7", "1"]}, "pseudo": {}, "transition": "all 0s ease"}]
    md = webui._ui_markdown("https://a.com/", {}, "", "", {"reveals": [rev, rev]}, hovers)
    assert "opacity 0 -> 1" in md and "(x2)" in md and "a.b [5,6 7x8]" in md and "Hover terukur" in md


def test_ui_behavior_child_hover():
    hovers = [{"sel": "a.card", "box": [1, 2, 3, 4], "changed": {}, "pseudo": {}, "transition": "all 0.7s", "kids": [{"sel": "span.site-ul", "box": [5, 6, 7, 8], "changed": {"bgSize": ["0% 1px", "100% 1px"]}, "pseudo": {}}]}]
    md = webui._ui_markdown("https://a.com/", {}, "", "", {"reveals": []}, hovers)
    assert "anak span.site-ul [5,6 7x8]" in md and "background-size 0% 1px -> 100% 1px" in md and "a.card" in md


def test_hover_scrolls_to_targets():
    js = next(v for v in vars(webui).values() if isinstance(v, str) and "window.__rvHoverAim" in v)
    assert "behavior: 'instant'" in js and "docH" in js and "kidMs" in js and "box: [Math.round(r.left)" in js


def test_hover_ignores_invisible_border_and_outline():
    js = next(v for v in vars(webui).values() if isinstance(v, str) and "window.__rvHoverAim" in v)
    assert "c.borderTopWidth === '0px'" in js and "c.outlineStyle === 'none'" in js


def test_mcp_ui_md_tools(monkeypatch, tmp_path):
    from types import SimpleNamespace

    import pytest

    from revengine.mcp_server import server

    folder = tmp_path / "r1"
    folder.mkdir()
    (folder / "ui.md").write_text("y" * 50, encoding="utf-8")
    monkeypatch.setattr(server, "_report_dir", lambda rid: folder)
    assert server.get_ui_md("r1", 0, 20).endswith("[next: start=20]")
    monkeypatch.setattr(server.webui, "capture", lambda url, local=False: (SimpleNamespace(ui_md="# ui"), {}))
    monkeypatch.setattr(server, "save", lambda report: folder)
    monkeypatch.setattr(server.webui, "write_shots", lambda f, s: None)
    out = server.scrape_ui_md("https://a.com/", True)
    assert "report_id: r1" in out and "# ui" in out
    with pytest.raises(ValueError):
        server.scrape_ui_md("https://a.com/")


def test_dark_mode_section():
    import inspect

    assert webui._dark_diff("a\nb", "a\nc") == ["c"]
    assert "prefers-color-scheme" in inspect.getsource(webui.capture_full)
    md = webui._ui_markdown("https://a.com/", {}, "", "", {"reveals": []}, [], ["div [0,0 1x1] latar rgb(0, 0, 0)"])
    assert "Mode gelap" in md and "latar rgb(0, 0, 0)" in md
    assert "Tidak ada perbedaan" in webui._ui_markdown("https://a.com/", {}, "", "", {"reveals": []}, [], [])
    assert "Mode gelap" not in webui._ui_markdown("https://a.com/", {}, "", "", {"reveals": []}, [])


def test_dark_diff_ignores_position_shift_and_leaf_info():
    light = "  div.a [0,100 10x10] latar rgb(255, 255, 255)"
    dark = "  div.a [0,118 10x10] latar rgb(255, 255, 255)\n  div.b [0,0 5x5] latar rgb(0, 0, 0)"
    assert webui._dark_diff(light, dark) == ["  div.b [0,0 5x5] latar rgb(0, 0, 0)"]
    js = next(v for v in vars(webui).values() if isinstance(v, str) and "window.__rvUiTree" in v)
    assert "naturalWidth" in js and "viewBox" in js and "poster" in js


def test_dark_diff_ignores_size_drift_and_keeps_full_image_src():
    light = "body [1366x7960] font x\n  div.a [0,0 1366x100] latar rgb(1, 1, 1)"
    dark = "body [1366x7938] font x\n  div.a [0,0 1366x90] latar rgb(2, 2, 2)"
    assert webui._dark_diff(light, dark) == ["  div.a [0,0 1366x90] latar rgb(2, 2, 2)"]
    js = next(v for v in vars(webui).values() if isinstance(v, str) and "window.__rvUiTree" in v)
    assert "'data:' : u, 300" in js


def test_mcp_markdown_tools(monkeypatch, tmp_path):
    from types import SimpleNamespace

    import pytest

    from revengine.mcp_server import server

    folder = tmp_path / "r1"
    folder.mkdir()
    (folder / "page.md").write_text("x" * 50, encoding="utf-8")
    monkeypatch.setattr(server, "_report_dir", lambda rid: folder)
    assert server.get_markdown("r1", 0, 20).endswith("[next: start=20]")
    assert server.get_markdown("r1", 40, 20) == "x" * 10
    monkeypatch.setattr(server.webui, "capture", lambda url, local=False: (SimpleNamespace(markdown="# hi"), {}))
    monkeypatch.setattr(server, "save", lambda report: folder)
    monkeypatch.setattr(server.webui, "write_shots", lambda f, s: None)
    out = server.scrape_markdown("https://a.com/", True)
    assert "report_id: r1" in out and "# hi" in out
    with pytest.raises(ValueError):
        server.scrape_markdown("https://a.com/")