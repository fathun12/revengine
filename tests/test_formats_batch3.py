import io
import json
import struct
import tarfile
import zipfile
import zlib

from revengine.adapters import archive, godotpck, lnk, rust
from revengine.core.detect import Kind, _blob
from revengine.core.report import Report

CLSID = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"


def _rep():
    return Report("x", Kind.UNKNOWN, 1, "0" * 64)


def _text(report):
    return "\n".join(line for s in report.sections for line in s.summary + s.detail)


def _kind(path):
    return _blob(path.read_bytes()[:4096], path)


def _tar_bytes(files, mode="w"):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as t:
        for name, data in files:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _ar_bytes(members):
    out = b"!<arch>\n"
    for name, data in members:
        out += name.encode().ljust(16) + b"0".ljust(12) + b"0".ljust(6) + b"0".ljust(6) + b"100644".ljust(8) + str(len(data)).encode().ljust(10) + b"`\n" + data
        out += b"\n" if len(data) % 2 else b""
    return out


def test_detect_new_kinds(tmp_path):
    cases = {
        "a.tar": (bytes(257) + b"ustar" + bytes(300), Kind.TAR),
        "a.ar": (b"!<arch>\n" + bytes(100), Kind.AR),
        "a.pck": (b"GDPC" + bytes(100), Kind.GODOT_PCK),
        "a.lnk": (b"L\x00\x00\x00" + CLSID + bytes(100), Kind.LNK),
    }
    for name, (data, kind) in cases.items():
        f = tmp_path / name
        f.write_bytes(data)
        assert _kind(f) is kind


def test_tar_unsafe_path(tmp_path):
    f = tmp_path / "a.tar"
    f.write_bytes(_tar_bytes([("a.txt", b"hi"), ("../evil.sh", b"x")]))
    assert _kind(f) is Kind.TAR
    r = _rep()
    archive.run(f, r)
    assert r.sections[0].headline == "TAR: 2 entri, 1 jalur tidak aman"
    assert "evil.sh" in _text(r)


def test_deb(tmp_path):
    control = _tar_bytes([("./control", b"Package: foo\nVersion: 1.0\nArchitecture: amd64\nDepends: libc6\n")], "w:gz")
    f = tmp_path / "foo.deb"
    f.write_bytes(_ar_bytes([("debian-binary", b"2.0\n"), ("control.tar.gz", control), ("data.tar.gz", b"xyz")]))
    assert _kind(f) is Kind.AR
    r = _rep()
    archive.run(f, r)
    t = _text(r)
    assert r.sections[0].headline.startswith("Paket Debian: 3 entri") and "Package: foo" in t and "Depends: libc6" in t


def test_nuget(tmp_path):
    f = tmp_path / "foo.nupkg"
    with zipfile.ZipFile(f, "w") as z:
        z.writestr("Foo.nuspec", '<package><metadata><id>Foo</id><version>1.2.3</version><authors>Me</authors><dependencies><dependency id="Bar" version="2.0" /></dependencies></metadata></package>')
        z.writestr("lib/net6.0/Foo.dll", "x")
    r = _rep()
    archive.run(f, r)
    t = _text(r)
    assert r.sections[0].headline.startswith("Paket NuGet") and "Paket: Foo" in t and "Bar 2.0" in t and "berkas program" in t


def test_godot_pck(tmp_path):
    def entry(name, off, size):
        raw = name.encode() + b"\0"
        raw = raw.ljust((len(raw) + 3) // 4 * 4, b"\0")
        return struct.pack("<I", len(raw)) + raw + struct.pack("<QQ", off, size) + bytes(16) + struct.pack("<I", 0)
    body = b"GDPC" + struct.pack("<4I", 2, 4, 2, 0) + struct.pack("<IQ", 0, 0) + bytes(64) + struct.pack("<I", 2)
    body += entry("res://main.gd", 0, 10) + entry("res://icon.png", 10, 20)
    f = tmp_path / "game.pck"
    f.write_bytes(body)
    r = _rep()
    godotpck.run(f, r)
    t = _text(r)
    assert "Godot 4.2.0" in r.sections[0].headline and "res://main.gd" in t and "res://icon.png" in t and "2 berkas" in t


def test_lnk(tmp_path):
    base = b"C:\\Windows\\System32\\cmd.exe\0"
    info = struct.pack("<IIIIIII", 28 + len(base), 28, 1, 0, 28, 0, 0) + base
    args = "/c powershell -enc AAAA"
    data = struct.pack("<I16sIIQQQIiIHHII", 0x4C, CLSID, 0x02 | 0x20 | 0x80, 0x20, 0, 0, 0, 1234, 0, 7, 0, 0, 0, 0)
    data += info + struct.pack("<H", len(args)) + args.encode("utf-16-le")
    f = tmp_path / "x.lnk"
    f.write_bytes(data)
    assert _kind(f) is Kind.LNK
    r = _rep()
    lnk.run(f, r)
    t = _text(r)
    assert "cmd.exe" in t and "powershell -enc AAAA" in t and "diminimalkan" in t and "mencurigakan" in r.sections[0].headline


def test_rust_cargo_auditable_elf(tmp_path):
    data = {"packages": [{"name": "app", "version": "0.1.0", "source": "local", "root": True}, {"name": "serde", "version": "1.0.200", "source": "crates.io", "kind": "runtime"}]}
    blob = zlib.compress(json.dumps(data).encode())
    shstr = b"\0.dep-v0\0.shstrtab\0"
    shoff = 64 + len(blob) + len(shstr)

    def sec(*a):
        return struct.pack("<IIQQQQIIQQ", *a)
    shdrs = bytes(64) + sec(1, 1, 0, 0, 64, len(blob), 0, 0, 1, 0) + sec(9, 3, 0, 0, 64 + len(blob), len(shstr), 0, 0, 1, 0)
    hdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8) + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 0, shoff, 0, 64, 56, 0, 64, 3, 2)
    f = tmp_path / "app"
    f.write_bytes(hdr + blob + shstr + shdrs)
    r = _rep()
    rust.run(f, r)
    t = _text(r)
    assert "Program Rust app: 2 paket" in r.sections[0].headline and "serde 1.0.200 (crates.io)" in t