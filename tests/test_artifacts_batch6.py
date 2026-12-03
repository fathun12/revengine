import gzip
import hashlib
import io
import json
import struct
import tarfile
import zipfile

from revengine.adapters import beam, deb, nupkg, ocilayout, vsix
from revengine.core.detect import Kind, _blob
from revengine.core.report import Report


def _rep():
    return Report("x", Kind.UNKNOWN, 1, "0" * 64)


def _text(report):
    return "\n".join(line for s in report.sections for line in s.summary + s.detail)


def _tar(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as t:
        for name, data in entries:
            ti = tarfile.TarInfo(name)
            ti.mode = 0o644
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _ar(members):
    out = b"!<arch>\n"
    for name, data in members:
        out += f"{name + '/':<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(data):<10}".encode() + b"`\n" + data
        if len(data) % 2:
            out += b"\n"
    return out


def _deb(tmp_path):
    control = b"Package: hello\nVersion: 1:2.03-1\nArchitecture: all\nMaintainer: A <a@x>\nInstalled-Size: 12\nDescription: greeting tool\n prints hi\nDepends: libc6 (>= 2.34), python3 | python3-minimal\n"
    ctar = _tar([("./control", control), ("./md5sums", b"d41d8cd98f00b204e9800998ecf8427e  usr/bin/hello\n"), ("./preinst", b"#!/bin/sh\nexit 0\n")])
    dtar = _tar([("./usr/bin/hello", b"x"), ("./etc/other", b"y")])
    f = tmp_path / "hello.deb"
    f.write_bytes(_ar([("debian-binary", b"2.0\n"), ("control.tar.gz", gzip.compress(ctar)), ("data.tar.gz", gzip.compress(dtar))]))
    return f


def test_deb(tmp_path):
    r = _rep()
    deb.run(_deb(tmp_path), r)
    t = _text(r)
    assert "Paket Debian: hello 1:2.03-1 (all)" in t
    assert "libc6" in t and "python3-minimal" in t
    assert "preinst (#!/bin/sh" in t
    assert "Isi data: 2 berkas, 0 folder" in t
    assert "1 tercatat, 1 ada di data, 0 tidak ada di data, 1 berkas data tanpa md5" in t


def test_deb_ignores_plain_ar(tmp_path):
    f = tmp_path / "lib.a"
    f.write_bytes(_ar([("foo.o", b"abc")]))
    r = _rep()
    deb.run(f, r)
    assert r.sections == []


def _zip(path, files):
    with zipfile.ZipFile(path, "w") as z:
        for name, data in files.items():
            z.writestr(name, data)
    return path


NUSPEC = (
    '<?xml version="1.0"?><package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata>'
    "<id>Demo.Package</id><version>1.2.3</version><authors>Alice, Bob</authors><description>Tiny.</description>"
    '<license type="expression">MIT</license>'
    '<repository type="git" url="https://user:pw@example.invalid/demo" branch="main"/>'
    '<dependencies><group targetFramework="net8.0"><dependency id="Newtonsoft.Json" version="13.0.1"/></group></dependencies>'
    "</metadata></package>"
)


def test_nupkg(tmp_path):
    f = _zip(tmp_path / "a.nupkg", {"Demo.Package.nuspec": NUSPEC, "lib/net8.0/Demo.dll": b"MZ", "runtimes/win-x64/native/demo.dll": b"\0"})
    r = _rep()
    nupkg.run(f, r)
    t = _text(r)
    assert "Paket NuGet: Demo.Package 1.2.3" in t
    assert "Dependensi net8.0: Newtonsoft.Json 13.0.1" in t
    assert "lib=1" in t and "runtimes=1" in t
    assert "Penulis: Alice, Bob" in t
    assert "pw@" not in t and "[disembunyikan]@" in t


def test_nupkg_ignores_other_zip(tmp_path):
    f = _zip(tmp_path / "b.zip", {"readme.txt": b"hi"})
    r = _rep()
    nupkg.run(f, r)
    vsix.run(f, r)
    assert r.sections == []


VSIXMANIFEST = (
    '<PackageManifest Version="2.0.0" xmlns="http://schemas.microsoft.com/developer/vsx-schema/2011"><Metadata>'
    '<Identity Id="hello" Version="1.2.3" Publisher="demo" TargetPlatform="win32-x64"/><DisplayName>Hello</DisplayName>'
    '<Properties><Property Id="Microsoft.VisualStudio.Code.Engine" Value="^1.74.0"/></Properties></Metadata>'
    '<Assets><Asset Type="Microsoft.VisualStudio.Code.Manifest" Path="extension/package.json"/></Assets></PackageManifest>'
)
PACKAGE_JSON = json.dumps(
    {
        "name": "hello", "publisher": "demo", "version": "1.2.3", "main": "./out/extension.js",
        "activationEvents": ["onCommand:demo.hello", "*"],
        "contributes": {"commands": [{"command": "demo.hello", "title": "Hi"}]},
    }
)


def test_vsix(tmp_path):
    f = _zip(
        tmp_path / "a.vsix",
        {
            "extension.vsixmanifest": VSIXMANIFEST, "extension/package.json": PACKAGE_JSON,
            "extension/out/extension.js": "x", "extension/native/x.node": b"\0",
        },
    )
    r = _rep()
    vsix.run(f, r)
    t = _text(r)
    assert "Ekstensi VS Code: demo.hello 1.2.3" in t
    assert "Platform target: win32-x64" in t
    assert "Titik masuk main: extension/out/extension.js (ada)" in t
    assert "Aktivasi eager (dugaan): *" in t
    assert "Perintah: demo.hello" in t
    assert "extension/native/x.node (native_addon" in t


def _put(root, data):
    h = hashlib.sha256(data).hexdigest()
    (root / "blobs" / "sha256").mkdir(parents=True, exist_ok=True)
    (root / "blobs" / "sha256" / h).write_bytes(data)
    return "sha256:" + h


def _oci(tmp_path):
    root = tmp_path / "img"
    root.mkdir()
    layer = _put(root, b"layer-bytes")
    cfg = json.dumps(
        {
            "architecture": "amd64", "os": "linux",
            "config": {"Entrypoint": ["/bin/sh"], "Cmd": ["-c", "true"], "Env": ["PATH=/usr/bin", "SECRET=redact-me"], "ExposedPorts": {"80/tcp": {}}},
            "rootfs": {"type": "layers", "diff_ids": [layer]},
            "history": [{"created_by": "/bin/sh -c #(nop) ENV SECRET=redact-me", "empty_layer": False}],
        }
    ).encode()
    cd = _put(root, cfg)
    man = json.dumps(
        {
            "schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cd, "size": len(cfg)},
            "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": layer, "size": 11}],
        }
    ).encode()
    md = _put(root, man)
    (root / "index.json").write_text(
        json.dumps({"schemaVersion": 2, "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": md, "size": len(man), "annotations": {"org.opencontainers.image.ref.name": "latest"}}]})
    )
    (root / "oci-layout").write_text(json.dumps({"imageLayoutVersion": "1.0.0"}))
    return root, cd


def test_oci(tmp_path):
    root, _ = _oci(tmp_path)
    r = _rep()
    ocilayout.run(root, r)
    t = _text(r)
    assert "OCI image layout versi 1.0.0" in t
    assert "linux/amd64 (ref latest): 1 layer" in t
    assert "Digest manifest cocok, digest config cocok" in t
    assert "Entrypoint: /bin/sh" in t
    assert "Env (nama saja, nilai disembunyikan): PATH, SECRET" in t
    assert "redact-me" not in t
    assert "ada, ukuran cocok" in t


def test_oci_tampered_config(tmp_path):
    root, cd = _oci(tmp_path)
    (root / "blobs" / "sha256" / cd.split(":")[1]).write_bytes(b"{}")
    r = _rep()
    ocilayout.run(root, r)
    assert "digest config TIDAK COCOK" in _text(r)


def test_oci_ignores_plain_folder(tmp_path):
    r = _rep()
    ocilayout.run(tmp_path, r)
    assert r.sections == []


def _chunk(name, payload):
    return name.encode() + struct.pack(">I", len(payload)) + payload + b"\0" * (-len(payload) % 4)


def _beam_bytes():
    atoms = ["demo", "module_info", "start", "erlang", "get_module_info"]
    chunks = [
        _chunk("AtU8", struct.pack(">I", len(atoms)) + b"".join(bytes([len(a)]) + a.encode() for a in atoms)),
        _chunk("Code", struct.pack(">5I", 16, 0, 169, 4, 2) + b"code"),
        _chunk("ExpT", struct.pack(">I", 1) + struct.pack(">3I", 3, 0, 2)),
        _chunk("ImpT", struct.pack(">I", 1) + struct.pack(">3I", 4, 5, 1)),
        _chunk("FunT", struct.pack(">I", 1) + struct.pack(">6I", 3, 1, 4, 0, 0, 42)),
    ]
    form = b"BEAM" + b"".join(chunks)
    return b"FOR1" + struct.pack(">I", len(form)) + form


def test_beam(tmp_path):
    f = tmp_path / "demo.beam"
    f.write_bytes(_beam_bytes())
    assert _blob(f.read_bytes()[:4096], f) is Kind.BEAM
    r = _rep()
    beam.run(f, r)
    t = _text(r)
    assert "Modul Erlang: demo" in t
    assert "Chunk (5): AtU8, Code, ExpT, ImpT, FunT" in t
    assert "Atom: 5 (AtU8)" in t
    assert "Ekspor (1): start/0" in t
    assert "Impor (1): erlang:get_module_info/1" in t
    assert "opcode maks 169" in t and "4 label" in t


def test_beam_truncated(tmp_path):
    f = tmp_path / "cut.beam"
    f.write_bytes(_beam_bytes()[:-4])
    r = _rep()
    beam.run(f, r)
    t = _text(r)
    assert "Gagal membaca" in t and "terpotong" in t


def test_beam_compact_atoms():
    payload = struct.pack(">i", -2) + b"\x40demo" + b"\x20ab"
    assert beam._atoms(payload, True)[0] == ["demo", "ab"]