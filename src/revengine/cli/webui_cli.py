"""Read a web page's UI and motion (animations, transitions, scroll reveals) in a headless browser.

Usage:
  python -m revengine.cli.webui_cli <url> [--ya] [--lokal] [--halaman=N] [--sitemap] [--depth=N] [--include=REGEX] [--exclude=REGEX] [--subdomain] [--query] [--hash] [--dedupe] [--pathdepth=N] [--scope]
    --ya         skip the confirmation question
    --ringkas    print only the one-line UI summary, not every report section
    --halaman=N  read up to N pages of the same site (default 1, maximum 1000)
    --sitemap    also pick varied pages from the site's sitemap.xml
    --depth=N    follow links at most N hops from the start page
    --include=R  only visit pages whose path matches regex R (repeatable)
    --exclude=R  skip pages whose path matches regex R (repeatable)
    --subdomain  also follow subdomains of the start host
    --query      also follow URLs with a query string (?page=2)
    --hash       keep #/route and #!/route links as separate pages (SPA sites)
    --dedupe     treat http/https, www, trailing slash and index.html as one page
    --pathdepth=N  skip links deeper than N path segments (Firecrawl DEPTH_LIMIT)
    --scope      stay under the start URL's path (Firecrawl backward crawling off)
    --lokal  allow localhost or private addresses
"""

from __future__ import annotations

import sys

from revengine.core import webui


def main() -> None:
    sys.stdout.reconfigure(errors="replace")
    args = sys.argv[1:]
    urls = [a for a in args if not a.startswith("--")]
    if len(urls) != 1:
        print(__doc__)
        return
    url, local = urls[0].strip('"'), "--lokal" in args
    pages = next((int(a.split("=", 1)[1]) for a in args if a.startswith("--halaman=") and a.split("=", 1)[1].isdigit()), 1)
    depth = next((int(a.split("=", 1)[1]) for a in args if a.startswith("--depth=") and a.split("=", 1)[1].isdigit()), None)
    includes = [a.split("=", 1)[1] for a in args if a.startswith("--include=")]
    excludes = [a.split("=", 1)[1] for a in args if a.startswith("--exclude=")]
    pathdepth = next((int(a.split("=", 1)[1]) for a in args if a.startswith("--pathdepth=") and a.split("=", 1)[1].isdigit()), None)
    print(webui.WARNING)
    print(f"URL: {url}")
    if "--ya" not in args and input("Ketik 'ya' untuk lanjut: ").strip().lower() != "ya":
        print("Dibatalkan.")
        return
    try:
        done, skipped, failed, index = webui.crawl(
            url,
            pages,
            local,
            lambda i, n, u: print(f"[{i}/{n}] {u}"),
            includes=includes,
            excludes=excludes,
            max_depth=depth,
            use_sitemap="--sitemap" in args,
            allow_subdomains="--subdomain" in args,
            allow_query="--query" in args,
            hash_routes="--hash" in args,
            dedupe="--dedupe" in args,
            max_path_depth=pathdepth,
            scope_path="--scope" in args,
        )
    except (ValueError, RuntimeError, TimeoutError) as exc:
        print(f"Gagal: {exc}")
        return
    for report, folder in done:
        print(report.report_id)
        if "--ringkas" not in args:
            for s in report.sections:
                print(f"- {s.name}: {s.headline or (s.summary[0] if s.summary else '')}")
        print(f"Ringkasan UI: {webui.ui_stats(folder)}")
        print(f"Hasil: {folder}")
        if (folder / "ui.md").is_file():
            print(f"UI Markdown: {folder / 'ui.md'}")
        if (folder / "page.md").is_file():
            print(f"Markdown isi: {folder / 'page.md'}")
    if skipped:
        print(f"Dilewati robots.txt: {len(skipped)}")
    for u, m in failed:
        print(f"Gagal: {u}: {m}")
    if index:
        print(f"Ringkasan: {index}")
        if (index.parent / "crawl.md").is_file():
            print(f"Markdown gabungan: {index.parent / 'crawl.md'}")


if __name__ == "__main__":
    main()