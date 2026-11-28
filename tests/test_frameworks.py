import json
import struct

import pytest

from revengine.core import pipeline
from revengine.core.detect import Kind


def _asar(files):
    tree, blob = {"files": {}}, b""
    for path, content in files.items():
        node = tree
        *dirs, name = path.split("/")
        for d in dirs:
            node = node["files"].setdefault(d, {"files": {}})
        node["files"][name] = {"size": len(content), "offset": str(len(blob))}
        blob += content
    raw = json.dumps(tree).encode()
    payload = struct.pack("<I", len(raw)) + raw + bytes(-len(raw) % 4)
    pickle = struct.pack("<I", len(payload)) + payload
    return struct.pack("<II", 4, len(pickle)) + pickle + blob


def test_asar_maps_structure_and_extracts(tmp_path, monkeypatch):
    monkeypatch.setattr(pipeline, "WORKSPACE", tmp_path / "ws")
    f = tmp_path / "app.asar"
    f.write_bytes(
        _asar(
            {
                "package.json": b'{"name":"demo","version":"1.2.3","main":"main.js","dependencies":{"left-pad":"1.0.0"}}',
                "main.js": b"ipcMain.handle('save-data', () => 1); win.loadFile('index.html');",
                "node_modules/left-pad/package.json": b"{}",
            }
        )
    )
    report = pipeline.analyze(f)
    section = next(s for s in report.sections if s.name == "Electron")
    text = "\n".join(section.summary)
    assert report.kind is Kind.ASAR
    assert "demo v1.2.3" in text
    assert "save-data" in text
    assert "index.html" in text
    assert (report.workdir / "electron" / "app" / "main.js").is_file()
    assert not (report.workdir / "electron" / "app" / "node_modules").exists()


def test_tauri_finds_brotli_assets():
    brotli = pytest.importorskip("brotli")
    from revengine.adapters import tauri

    base = 0x400000
    name = b"/index.html"
    html = b"<html><script>invoke('save_cat')</script></html>"
    body = brotli.compress(html)
    data = bytearray(0x400)
    data[0x100 : 0x100 + len(name)] = name
    data[0x100 + len(name) : 0x100 + len(name) + len(body)] = body
    data[0x200:0x220] = struct.pack("<4Q", base + 0x100, len(name), base + 0x100 + len(name), len(body))
    assets, failed = tauri.find_assets(bytes(data), [(0, 0x400)], base, 0x10000, lambda va: va - base)
    assert assets == {"/index.html": html}
    assert failed == 0