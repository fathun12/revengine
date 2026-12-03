import json
import struct
import zlib

from revengine.adapters import electronfuse, rust, tauri
from revengine.core.detect import Kind
from revengine.core.registry import plan_for
from revengine.core.report import Report


def _rep():
    return Report("x", Kind.UNKNOWN, 1, "0" * 64)


def _text(report):
    return "\n".join(line for s in report.sections for line in s.summary + s.detail)


def _thin_macho():
    data = {"packages": [{"name": "app", "version": "0.1.0", "source": "local", "root": True}, {"name": "serde", "version": "1.0.200", "source": "crates.io", "kind": "runtime"}]}
    blob = zlib.compress(json.dumps(data).encode())
    sect = struct.pack("<16s16sQQ" + "I" * 8, b".dep-v0", b"__DATA", 0, len(blob), 184, 0, 0, 0, 0, 0, 0, 0)
    seg = struct.pack("<II16sQQQQiiII", 0x19, 152, b"__DATA", 0, len(blob), 184, len(blob), 3, 3, 1, 0) + sect
    assert len(seg) == 152
    hdr = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, len(seg), 0, 0)
    return hdr + seg + blob


def test_rust_macho_thin(tmp_path):
    f = tmp_path / "app"
    f.write_bytes(_thin_macho())
    r = _rep()
    rust.run(f, r)
    assert "Program Rust app: 2 paket" in r.sections[0].headline and "serde 1.0.200 (crates.io)" in _text(r)


def test_rust_macho_universal(tmp_path):
    thin = _thin_macho()
    f = tmp_path / "app"
    f.write_bytes(b"\xca\xfe\xba\xbe" + struct.pack(">I", 1) + struct.pack(">IIIII", 0x0100000C, 0, 64, len(thin), 6) + bytes(36) + thin)
    r = _rep()
    rust.run(f, r)
    assert "Program Rust app: 2 paket" in r.sections[0].headline


def test_electron_fuses(tmp_path):
    f = tmp_path / "app.exe"
    f.write_bytes(b"MZ" + bytes(1024 * 1024) + b"Electron/33.2.0\0Chrome/130.0.6723.19\0" + electronfuse.SENTINEL + bytes([1, 8]) + b"11000000")
    r = _rep()
    electronfuse.run(f, r)
    t = _text(r)
    assert r.sections[0].headline == "Electron 33.2.0: 3 fuse perlu diperhatikan"
    assert "Versi Chromium: 130.0.6723.19" in t and "RunAsNode: aktif" in t and "EnableEmbeddedAsarIntegrityValidation: nonaktif" in t


def test_electron_without_markers_is_silent(tmp_path):
    f = tmp_path / "plain.exe"
    f.write_bytes(b"MZ" + bytes(2_000_000))
    r = _rep()
    electronfuse.run(f, r)
    assert r.sections == []


def test_electron_bad_sentinel_is_silent(tmp_path):
    f = tmp_path / "x.exe"
    f.write_bytes(b"MZ" + bytes(1024 * 1024) + electronfuse.SENTINEL + bytes([1, 2]) + b"zz")
    r = _rep()
    electronfuse.run(f, r)
    assert r.sections == []


def test_tauri_ignores_datauri(tmp_path):
    f = tmp_path / "app.exe"
    f.write_bytes(b"MZ" + bytes(100) + b"kDataURIMemoryCache" + bytes(100))
    r = _rep()
    tauri.run(f, r)
    assert r.sections == []


def test_registry_plan():
    assert rust in plan_for(Kind.MACHO) and electronfuse in plan_for(Kind.MACHO)
    assert electronfuse in plan_for(Kind.PE_EXE) and electronfuse in plan_for(Kind.ELF)