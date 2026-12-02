import json

from revengine.adapters import source
from revengine.core.detect import Kind
from revengine.core.report import Report


def _write(root, rel, text=""):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _run(root):
    report = Report.for_file(root, Kind.SOURCE_DIR)
    source.run(root, report)
    return {s.name: s for s in report.sections}


def test_is_test_and_layer():
    assert source._is_test("src/a.test.ts")
    assert source._is_test("tests/x.ts")
    assert not source._is_test("src/domain/a.ts")
    assert source._layer("src/domain/a.ts") == "src/domain"
    assert source._layer("src/main.ts") == "src"
    assert source._layer("README.md") == "(akar)"
    assert source._layer("scripts/a/b.mjs") == "scripts"


def test_layer_import_flow(tmp_path):
    _write(tmp_path, "src/domain/a.ts", "export const a = 1\n")
    _write(tmp_path, "src/application/index.ts", "import { a } from '../domain/a.js'\n")
    _write(tmp_path, "src/cli/c.ts", "import { b } from '../application'\n")
    _write(tmp_path, "tests/x.test.ts", "import { c } from '../src/cli/c'\n")
    lines = _run(tmp_path)["Struktur"].summary
    assert "src/application -> src/domain: 1 impor" in lines
    assert "src/cli -> src/application: 1 impor" in lines
    assert not any(ln.startswith(("src/domain ->", "tests ->")) for ln in lines)


def test_routes_entries_readme_requirements(tmp_path):
    _write(tmp_path, "src/m.ts", "ipcMain.handle('real', () => 1)\n")
    _write(tmp_path, "tests/a.test.ts", "ipcMain.handle('fake', () => 1)\n")
    _write(tmp_path, "package.json", json.dumps({"name": "x", "bin": {"xcli": "scripts/x.mjs"}}))
    _write(tmp_path, "README.md", '<div align="center">\n[English](a.md) · [Other](b.md)\n# Judul Proyek Contoh Panjang\n')
    _write(tmp_path, "requirements.txt", "requests==2.0 \\\n    --hash=sha256:abc\n--only-binary :all:\n")
    sections = _run(tmp_path)
    routes = sections["Rute dan endpoint"].summary
    assert any("real" in ln for ln in routes) and not any("fake" in ln for ln in routes)
    assert any("perintah xcli: scripts/x.mjs" in ln for ln in sections["Titik masuk"].summary)
    readme = [ln for ln in sections["Proyek"].summary if ln.startswith("README:")]
    assert any("Judul Proyek" in ln for ln in readme) and not any("<div" in ln for ln in readme)
    names = " ".join(sections["Dependensi"].detail)
    assert "requests" in names and "--hash" not in names and "only-binary" not in names