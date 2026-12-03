"""Read a web page's UI and motion (animations, transitions, scroll reveals) in a headless browser.

Usage:
  python -m revengine.cli.webui_cli <url> [--ya] [--lokal]
    --ya     skip the confirmation question
    --lokal  allow localhost or private addresses
"""

from __future__ import annotations

import sys

from revengine.core import pipeline, webui


def main() -> None:
    sys.stdout.reconfigure(errors="replace")
    args = sys.argv[1:]
    urls = [a for a in args if not a.startswith("--")]
    if len(urls) != 1:
        print(__doc__)
        return
    url, local = urls[0].strip('"'), "--lokal" in args
    print(webui.WARNING)
    print(f"URL: {url}")
    if "--ya" not in args and input("Ketik 'ya' untuk lanjut: ").strip().lower() != "ya":
        print("Dibatalkan.")
        return
    try:
        report, shots = webui.capture(url, local)
    except (ValueError, RuntimeError, TimeoutError) as exc:
        print(f"Gagal: {exc}")
        return
    folder = pipeline.save(report)
    webui.write_shots(folder, shots)
    print(report.report_id)
    for s in report.sections:
        print(f"- {s.name}: {s.headline or (s.summary[0] if s.summary else '')}")
    print(f"Hasil: {folder}")


if __name__ == "__main__":
    main()