"""Describe a SQLite database: tables, columns, indexes, views, triggers, row counts. Opened read-only; row contents are never copied."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "sqlite"

MAX_TABLES = 200
COUNT_LIMIT = 200 * 1024 * 1024
SENSITIVE = ("password", "passwd", "token", "secret", "api_key", "apikey", "cookie", "session", "email", "phone", "credit", "card", "license", "serial")


def available() -> bool:
    return True


def _q(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def run(path: Path, report: Report) -> None:
    try:
        con = sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)
    except sqlite3.Error as exc:
        report.sections.append(_failed(exc))
        return
    try:
        count_rows = path.stat().st_size <= COUNT_LIMIT
        page = con.execute("PRAGMA page_size").fetchone()[0]
        pages = con.execute("PRAGMA page_count").fetchone()[0]
        encoding = con.execute("PRAGMA encoding").fetchone()[0]
        version = con.execute("PRAGMA user_version").fetchone()[0]
        objects = con.execute("SELECT type, name, tbl_name FROM sqlite_master ORDER BY type, name").fetchall()
        tables = [n for t, n, _tb in objects if t == "table" and not n.startswith("sqlite_")]
        lines, flagged = [], []
        for name in tables[:MAX_TABLES]:
            cols = con.execute(f"PRAGMA table_info({_q(name)})").fetchall()
            rows = ""
            if count_rows:
                try:
                    rows = f", {con.execute(f'SELECT COUNT(*) FROM {_q(name)}').fetchone()[0]:,} baris"
                except sqlite3.Error:
                    rows = ", jumlah baris tidak terbaca (tabel virtual?)"
            lines.append(f"{name}{rows}: " + ", ".join(f"{c[1]} {c[2]}".strip() for c in cols))
            flagged += [f"{name}.{c[1]}" for c in cols if any(w in c[1].lower() for w in SENSITIVE)]
        kinds = {k: sum(1 for t, *_r in objects if t == k) for k in ("table", "index", "view", "trigger")}
    except sqlite3.Error as exc:
        report.sections.append(_failed(exc))
        return
    finally:
        con.close()
    summary = [
        f"{kinds['table']} tabel, {kinds['index']} index, {kinds['view']} view, {kinds['trigger']} trigger",
        f"Halaman {page:,} byte x {pages:,}, encoding {encoding}, user_version {version}",
    ]
    summary += lines[:15] + ([f"... (+{len(lines) - 15} tabel lagi, lihat detail)"] if len(lines) > 15 else [])
    if flagged:
        summary.append("Kolom bernama sensitif (hanya nama, isi tidak dibaca): " + ", ".join(flagged[:15]) + (" ..." if len(flagged) > 15 else ""))
    report.sections.append(
        Section(
            "SQLite", headline=f"{kinds['table']} tabel" + (f", {len(flagged)} kolom bernama sensitif" if flagged else ""), summary=summary,
            detail=lines + [f"{t} {n} (pada {tb})" for t, n, tb in objects if t != "table"],
            source="sqlite_master dan PRAGMA, dibuka read-only dan immutable",
            limit="isi baris tidak disalin; berkas WAL tidak ikut dibaca; kolom sensitif hanya dari kemiripan nama", finding="pengamatan",
        )
    )


def _failed(exc: Exception) -> Section:
    return Section("SQLite", summary=[f"Gagal membaca database: {exc}"], source="berkas database", limit="rusak, terenkripsi (misal SQLCipher), atau bukan SQLite", finding="tidak diketahui")