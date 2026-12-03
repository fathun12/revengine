"""Describe OCI image layouts (a folder with oci-layout, index.json, blobs/): manifests, config, layers. Pure Python, read-only; no registry, no layer extraction."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from revengine.core.report import Report, Section

NAME = "ocilayout"

LIMIT = "hanya manifest dan config yang di-hash dan dicocokkan; isi layer tidak dibaca atau di-hash (hanya keberadaan dan ukuran); nilai Env disembunyikan dan riwayat disamarkan; tanpa registry; dibaca dari fixture dan provider REA, parser lengkap REA belum dibaca, belum diuji layout nyata"
MAX_BLOB = 4 << 20
MAX_DESCRIPTORS = 500
MAX_DEPTH = 4
MANIFEST_REF = "org.opencontainers.image.ref.name"
DIGEST = re.compile(r"^(sha256|sha512):([0-9a-f]+)$")
SECRET = re.compile(r"\b([A-Za-z0-9_]*(?:SECRET|TOKEN|PASS|PASSWORD|KEY)[A-Za-z0-9_]*)=\S+", re.I)


def available() -> bool:
    return True


def _blob_path(root: Path, desc: dict) -> tuple[Path | None, str, str]:
    digest = desc.get("digest")
    m = DIGEST.match(digest) if isinstance(digest, str) else None
    if m is None:
        return None, "", "digest tidak valid"
    alg, hexd = m.groups()
    if len(hexd) != (64 if alg == "sha256" else 128):
        return None, "", "digest tidak valid"
    p = root / "blobs" / alg / hexd
    if p.is_symlink():
        return None, "", "symlink ditolak"
    if not p.is_file():
        return None, "", "hilang"
    return p, alg, hexd


def _read_blob(root: Path, desc) -> tuple[bytes | None, str]:
    if not isinstance(desc, dict):
        return None, "tidak ada"
    p, alg, hexd = _blob_path(root, desc)
    if p is None:
        return None, alg or hexd
    if p.stat().st_size > MAX_BLOB:
        return None, "terlalu besar untuk dibaca"
    data = p.read_bytes()
    ok = hashlib.new(alg, data).hexdigest() == hexd and desc.get("size") in (None, len(data))
    return data, "cocok" if ok else "TIDAK COCOK"


def _short(value) -> str:
    return value[:19] if isinstance(value, str) else "?"


def _images(root: Path, descs: list, state: dict) -> None:
    stack = [(d, 0) for d in reversed(descs)]
    while stack:
        desc, depth = stack.pop()
        if state["n"] >= MAX_DESCRIPTORS:
            state["notes"].append(f"deskriptor dipotong di {MAX_DESCRIPTORS}")
            return
        state["n"] += 1
        if not isinstance(desc, dict):
            continue
        data, status = _read_blob(root, desc)
        doc = None
        if data is not None:
            try:
                doc = json.loads(data)
            except ValueError:
                status = "bukan JSON"
        if not isinstance(doc, dict):
            state["notes"].append(f"deskriptor {_short(desc.get('digest'))}: {status}")
            continue
        if isinstance(doc.get("manifests"), list):
            if depth >= MAX_DEPTH:
                state["notes"].append(f"index bersarang lebih dari {MAX_DEPTH} tingkat dilewati")
                continue
            stack.extend((sub, depth + 1) for sub in reversed(doc["manifests"]))
        elif "layers" in doc or "config" in doc:
            state["images"].append((desc, doc, status))


def _layer_state(root: Path, layer) -> str:
    if not isinstance(layer, dict):
        return "tidak valid"
    p, _, why = _blob_path(root, layer)
    if p is None:
        return "HILANG" if why == "hilang" else why
    size = p.stat().st_size
    return "ada, ukuran cocok" if layer.get("size") in (None, size) else f"ada, ukuran BEDA ({size} vs {layer.get('size')})"


def _image(root: Path, desc: dict, manifest: dict, status: str) -> tuple[list[str], list[str]]:
    lines: list[str] = []
    detail: list[str] = []
    cdata, cstatus = _read_blob(root, manifest.get("config"))
    cfg: dict = {}
    if cdata is not None:
        try:
            parsed = json.loads(cdata)
            cfg = parsed if isinstance(parsed, dict) else {}
        except ValueError:
            cstatus += " (bukan JSON)"
    plat = f"{cfg.get('os', '?')}/{cfg.get('architecture', '?')}"
    if cfg.get("variant"):
        plat += f"/{cfg['variant']}"
    ann = desc.get("annotations")
    ref = ann.get(MANIFEST_REF, "-") if isinstance(ann, dict) else "-"
    layers = manifest.get("layers") if isinstance(manifest.get("layers"), list) else []
    lines.append(f"Image {plat} (ref {ref}): {len(layers)} layer")
    lines.append(f"Digest manifest {status}, digest config {cstatus}")
    for label, key in (("Dibuat", "created"), ("Penulis", "author")):
        if cfg.get(key):
            lines.append(f"{label}: {cfg[key]}")
    c = cfg.get("config") if isinstance(cfg.get("config"), dict) else {}
    for label, key in (("User", "User"), ("WorkingDir", "WorkingDir"), ("StopSignal", "StopSignal")):
        if c.get(key):
            lines.append(f"{label}: {c[key]}")
    for label, key in (("Entrypoint", "Entrypoint"), ("Cmd", "Cmd")):
        if isinstance(c.get(key), list):
            lines.append(f"{label}: {' '.join(str(x) for x in c[key])}")
    for label, key in (("Port", "ExposedPorts"), ("Volume", "Volumes")):
        if isinstance(c.get(key), dict) and c[key]:
            lines.append(f"{label}: {', '.join(c[key])}")
    if isinstance(c.get("Labels"), dict) and c["Labels"]:
        lines.append(f"Label: {len(c['Labels'])} ({', '.join(list(c['Labels'])[:5])})")
    if isinstance(c.get("Env"), list) and c["Env"]:
        lines.append("Env (nama saja, nilai disembunyikan): " + ", ".join(e.split("=", 1)[0] for e in c["Env"] if isinstance(e, str)))
    rootfs = cfg.get("rootfs") if isinstance(cfg.get("rootfs"), dict) else {}
    diff_ids = rootfs.get("diff_ids") if isinstance(rootfs.get("diff_ids"), list) else []
    note = "" if len(diff_ids) == len(layers) else " (TIDAK SAMA dengan jumlah layer)"
    lines.append(f"Layer: {len(layers)}, diff_ids di config: {len(diff_ids)}{note}")
    history = cfg.get("history") if isinstance(cfg.get("history"), list) else []
    if history:
        real = sum(1 for h in history if isinstance(h, dict) and not h.get("empty_layer"))
        lines.append(f"Riwayat: {len(history)} langkah, {real} menghasilkan layer")
    for i, layer in enumerate(layers, 1):
        size = layer.get("size") if isinstance(layer, dict) else "?"
        mt = layer.get("mediaType", "?") if isinstance(layer, dict) else "?"
        detail.append(f"layer {i}: {mt}, {size} byte, {_layer_state(root, layer)}")
    for h in history[:50]:
        if isinstance(h, dict) and isinstance(h.get("created_by"), str):
            detail.append("riwayat: " + SECRET.sub(r"\1=[disembunyikan]", h["created_by"])[:160])
    return lines, detail


def run(path: Path, report: Report) -> None:
    if not path.is_dir() or not (path / "oci-layout").is_file() or not (path / "index.json").is_file():
        return
    try:
        layout = json.loads((path / "oci-layout").read_bytes()[:MAX_BLOB])
        index = json.loads((path / "index.json").read_bytes()[:MAX_BLOB])
        if not isinstance(layout, dict) or not isinstance(index, dict):
            raise ValueError("oci-layout atau index.json bukan objek JSON")
        entries = index.get("manifests") if isinstance(index.get("manifests"), list) else []
        state: dict = {"n": 0, "notes": [], "images": []}
        _images(path, entries, state)
        summary = [f"OCI image layout versi {layout.get('imageLayoutVersion', '?')}, {len(entries)} entri index, {len(state['images'])} image"]
        detail: list[str] = []
        for desc, manifest, status in state["images"][:20]:
            lines, more = _image(path, desc, manifest, status)
            summary += lines
            detail += more
        summary += [f"Peringatan: {n}" for n in state["notes"]]
        report.sections.append(
            Section(
                "OCI image layout", headline=f"OCI: {len(state['images'])} image", summary=summary, detail=detail,
                source="oci-layout, index.json, blobs/<alg>/<hex>", limit=LIMIT, finding="pengamatan",
            )
        )
    except (OSError, ValueError) as exc:
        report.sections.append(Section("OCI image layout", summary=[f"Gagal membaca: {exc}"], source="oci-layout, index.json", limit=LIMIT, finding="tidak diketahui"))