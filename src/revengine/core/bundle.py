"""Export a saved report as one verifiable bundle (canonical JSON + SHA-256 digest) and check it again."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from revengine.core import compare
from revengine.core.config import WORKSPACE
from revengine.core.report import FINDINGS

FORMAT = 1
SUBJECT_KEYS = ("report_id", "file", "label", "kind", "size", "sha256")


def _canon(obj: object) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def build(data: dict, detail: bool = False) -> dict:
    records, unknowns = [], []
    for s in data["sections"]:
        lines = s.get("detail", [])
        record = {
            "id": s.get("id") or f"{data['report_id']}/{s['name']}",
            "section": s["name"],
            "headline": s.get("headline", ""),
            "finding": s.get("finding", ""),
            "summary": s["summary"],
            "source": s.get("source", ""),
            "detail_lines": len(lines),
            "detail_sha256": _sha("\n".join(lines)),
        }
        if detail:
            record["detail"] = lines
        records.append(record)
        if s.get("limit"):
            unknowns.append({"id": f"{record['id']}#limit", "about": record["id"], "statement": s["limit"]})
    body = {
        "bundle_format": FORMAT,
        "subject": {k: data[k] for k in SUBJECT_KEYS},
        "records": records,
        "unknowns": unknowns,
    }
    return {**body, "digest": _sha(_canon(body))}


def verify(bundle: object) -> list[str]:
    if not isinstance(bundle, dict):
        return ["Isi berkas bukan objek JSON"]
    if bundle.get("bundle_format") != FORMAT:
        return [f"Format tidak dikenal: {bundle.get('bundle_format')!r} (didukung: {FORMAT})"]
    problems: list[str] = []
    try:
        body = {k: v for k, v in bundle.items() if k != "digest"}
        if bundle.get("digest") != _sha(_canon(body)):
            problems.append("Digest tidak cocok: isi bundle berubah sejak diekspor")
        records = bundle.get("records", [])
        ids = [r["id"] for r in records]
        if len(ids) != len(set(ids)):
            problems.append("Ada ID rekaman ganda")
        for r in records:
            if r.get("finding", "") not in ("", *FINDINGS):
                problems.append(f"Jenis temuan {r['id']} tidak dikenal: {r['finding']!r}")
            if "detail" in r and _sha("\n".join(r["detail"])) != r.get("detail_sha256"):
                problems.append(f"Detail {r['id']} tidak cocok dengan hash-nya")
        for u in bundle.get("unknowns", []):
            if u["about"] not in ids:
                problems.append(f"Batasan {u['id']} menunjuk rekaman yang tidak ada")
    except (KeyError, TypeError):
        problems.append("Struktur bundle tidak sesuai format")
    return problems


def export_file(report_id: str, detail: bool = False, workspace: Path = WORKSPACE) -> Path:
    data = compare.load(compare.report_dir(report_id, workspace))
    out = Path(workspace) / "bundles" / f"{report_id}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(build(data, detail), ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8")
    return out


def import_file(path: Path, workspace: Path = WORKSPACE, force: bool = False) -> Path:
    """Rebuild a saved report folder from a verified bundle (same files as a normal analysis)."""
    from revengine.core.detect import Kind
    from revengine.core.pipeline import save
    from revengine.core.report import Report, Section

    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"Tidak bisa dibaca: {exc}") from exc
    problems = verify(data)
    if problems:
        raise ValueError("Bundle ditolak: " + "; ".join(problems))
    try:
        subject = data["subject"]
        kind = Kind[subject["kind"]]
        limits = {u["about"]: u["statement"] for u in data["unknowns"]}
        sections = [
            Section(
                r["section"], summary=r["summary"], detail=r.get("detail", []), headline=r.get("headline", ""),
                source=r.get("source", ""), limit=limits.get(r["id"], ""), finding=r.get("finding", ""),
            )
            for r in data["records"]
        ]
        report = Report(subject["file"], kind, subject["size"], subject["sha256"], sections)
        stated = subject["report_id"]
    except (KeyError, TypeError) as exc:
        raise ValueError(f"Data subjek bundle tidak lengkap atau jenis berkas tidak dikenal: {exc}") from exc
    if report.report_id != stated:
        raise ValueError("report_id di bundle tidak cocok dengan nama file dan SHA-256-nya")
    root = Path(workspace).resolve()
    folder = (root / report.report_id).resolve()
    if folder.parent != root:
        raise ValueError("report_id tidak aman sebagai nama folder")
    if folder.exists() and not force:
        raise ValueError(f"Laporan '{report.report_id}' sudah ada. Pakai --force untuk menimpa")
    report.workdir = folder
    save(report)
    return folder


def check_file(path: Path) -> list[str]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        return ["GAGAL", f"Tidak bisa dibaca: {exc}"]
    problems = verify(data)
    if problems:
        return ["GAGAL", *problems]
    return [f"OK: {len(data['records'])} rekaman, {len(data['unknowns'])} batasan, digest {data['digest'][:12]}"]