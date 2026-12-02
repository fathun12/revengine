"""Compare two saved reports (workspace folders): which lines appeared, disappeared or stayed."""

from __future__ import annotations

import json
from pathlib import Path

from revengine.core.config import WORKSPACE
from revengine.core.report import Section

EXAMPLES = 8
LINE_MAX = 160


def report_dir(report_id: str, workspace: Path = WORKSPACE) -> Path:
    root = Path(workspace).resolve()
    folder = (root / report_id).resolve()
    if folder.parent != root or not (folder / "report.json").is_file():
        raise ValueError(f"Report '{report_id}' not found. Use list_reports to see valid IDs.")
    return folder


def list_ids(workspace: Path = WORKSPACE) -> list[str]:
    return [p.parent.name for p in sorted(Path(workspace).glob("*/report.json"))]


def load(folder: Path) -> dict:
    data = json.loads((folder / "report.json").read_text(encoding="utf-8"))
    data["report_id"] = folder.name
    for section in data["sections"]:
        detail = folder / "detail" / f"{Section(section['name']).slug}.txt"
        section["detail"] = detail.read_text(encoding="utf-8", errors="replace").splitlines() if detail.is_file() else []
    return data


def _diff(a: list[str], b: list[str]) -> tuple[list[str], list[str]]:
    in_a, in_b = set(a), set(b)
    return [x for x in dict.fromkeys(b) if x not in in_a], [x for x in dict.fromkeys(a) if x not in in_b]


def compare(a: dict, b: dict, examples: int = EXAMPLES) -> list[str]:
    out = [
        f"A: {a['report_id']} ({a['label']}, {a['size']:,} byte)",
        f"B: {b['report_id']} ({b['label']}, {b['size']:,} byte)",
        "Tanda: + = ada di B saja, - = ada di A saja",
    ]
    if a["kind"] != b["kind"]:
        out.append("Peringatan: jenis kedua laporan berbeda, perbandingan per baris mungkin tidak bermakna")
    if a["sha256"] == b["sha256"]:
        out.append("Catatan: SHA-256 sama, isi kedua berkas identik")
    left = {s["name"]: s for s in a["sections"]}
    right = {s["name"]: s for s in b["sections"]}
    same = 0
    for name in [*left, *(n for n in right if n not in left)]:
        if name not in right:
            out.append(f"## {name}: hanya di A")
            continue
        if name not in left:
            out.append(f"## {name}: hanya di B")
            continue
        add_s, del_s = _diff(left[name]["summary"], right[name]["summary"])
        add_d, del_d = _diff(left[name]["detail"], right[name]["detail"])
        if not (add_s or del_s or add_d or del_d):
            same += 1
            continue
        out.append(f"## {name}: ringkasan +{len(add_s)} -{len(del_s)}, detail +{len(add_d)} -{len(del_d)}")
        for tag, items in (("+", add_s + add_d), ("-", del_s + del_d)):
            out += [f"  {tag} {line[:LINE_MAX]}" for line in items[:examples]]
            if len(items) > examples:
                out.append(f"  {tag} ... {len(items) - examples} baris lagi")
    out += [
        f"{same} bagian tidak berubah",
        "Bukti: report.json dan folder detail dari kedua laporan",
        "Batasan: dibandingkan per baris teks; baris yang hanya berubah angkanya tampil sebagai satu hapus dan satu tambah; urutan baris diabaikan; bagian tanpa detail hanya dibandingkan di ringkasan",
    ]
    return out