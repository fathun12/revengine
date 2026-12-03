"""Analyze a web page from a URL (the only revengine tool that uses the network).

Usage:
  python -m revengine.cli.website_cli <url> [--ya] [--lokal]
    --ya     skip the confirmation question
    --lokal  allow localhost or private addresses
"""

from __future__ import annotations

import sys

from revengine.core import pipeline, website
from revengine.core.config import WORKSPACE


def main() -> None:
    sys.stdout.reconfigure(errors="replace")
    args = sys.argv[1:]
    urls = [a for a in args if not a.startswith("--")]
    if len(urls) != 1:
        print(__doc__)
        return
    url, local = urls[0].strip('"'), "--lokal" in args
    try:
        website.check_url(url, local)
        print(f"Akan mengakses (GET, maksimal 5 MB, tidak ada yang dijalankan): {url}")
        if "--ya" not in args and input("Ketik 'ya' untuk lanjut: ").strip().lower() != "ya":
            print("Dibatalkan.")
            return
        report = website.fetch_report(url, local)
    except ValueError as exc:
        print(exc)
        return
    report.workdir = WORKSPACE / report.report_id
    pipeline.save(report)
    print(report.report_id)
    for s in report.sections:
        print(f"- {s.name}: {s.headline or (s.summary[0] if s.summary else '')}")
    print(f"Hasil: {report.workdir}")


if __name__ == "__main__":
    main()