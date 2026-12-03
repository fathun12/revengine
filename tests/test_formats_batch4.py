import struct
import zipfile

from revengine.adapters import deno, flutter, godotpck, kernelmod
from revengine.core.detect import Kind
from revengine.core.registry import plan_for
from revengine.core.report import Report


def _rep():
    return Report("x", Kind.UNKNOWN, 1, "0" * 64)


def _text(report):
    return "\n".join(line for s in report.sections for line in s.summary + s.detail)


def _entry(name, off, size):
    raw = name.encode() + b"\0"
    raw = raw.ljust((len(raw) + 3) // 4 * 4, b"\0")
    return struct.pack("<I", len(raw)) + raw + struct.pack("<QQ", off, size) + bytes(16) + struct.pack("<I", 0)


def _pck_v2():
    body = b"GDPC" + struct.pack("<4I", 2, 4, 2, 0) + struct.pack("<IQ", 0, 0) + bytes(64) + struct.pack("<I", 2)
    return body + _entry("res://main.gd", 0, 10) + _entry("res://icon.png", 10, 20)


def test_godot_pck_v3(tmp_path):
    header = b"GDPC" + struct.pack("<4I", 3, 4, 4, 0) + struct.pack("<IQQ", 0, 0, 40)
    assert len(header) == 40
    f = tmp_path / "game.pck"
    f.write_bytes(header + struct.pack("<I", 2) + _entry("res://main.gd", 0, 10) + _entry("res://icon.png", 10, 20))
    r = _rep()
    godotpck.run(f, r)
    t = _text(r)
    assert "Godot 4.4.0" in r.sections[0].headline and "res://main.gd" in t and "res://icon.png" in t


def test_godot_pck_embedded(tmp_path):
    pck = _pck_v2()
    f = tmp_path / "game.exe"
    f.write_bytes(b"MZ" + bytes(200) + pck + struct.pack("<Q", len(pck)) + b"GDPC")
    r = _rep()
    godotpck.run(f, r)
    t = _text(r)
    assert "tertanam" in t and "res://main.gd" in t and "2 berkas" in t


def test_godot_not_pck_is_silent(tmp_path):
    f = tmp_path / "x.exe"
    f.write_bytes(b"MZ" + bytes(200))
    r = _rep()
    godotpck.run(f, r)
    assert r.sections == []


def _ko():
    modinfo = b"license=GPL\0author=Me\0description=Test mod\0vermagic=6.1.0 SMP mod_unload\0depends=\0name=hello\0"
    shstr = b"\0.modinfo\0.shstrtab\0.symtab\0.strtab\0"
    strtab = b"\0printk\0commit_creds\0init_module\0"

    def sym(name, info, shndx):
        return struct.pack("<IBBHQQ", strtab.index(name), info, 0, shndx, 0, 0)

    symtab = bytes(24) + sym(b"printk", 0x10, 0) + sym(b"commit_creds", 0x10, 0) + sym(b"init_module", 0x12, 1)

    def shdr(name, typ, off, size, link):
        return struct.pack("<IIQQQQIIQQ", shstr.index(name), typ, 0, 0, off, size, link, 0, 1, 0)

    o1 = 64
    o2 = o1 + len(modinfo)
    o3 = o2 + len(shstr)
    o4 = o3 + len(symtab)
    shoff = o4 + len(strtab)
    shdrs = bytes(64) + shdr(b".modinfo", 1, o1, len(modinfo), 0) + shdr(b".shstrtab", 3, o2, len(shstr), 0) + shdr(b".symtab", 2, o3, len(symtab), 4) + shdr(b".strtab", 3, o4, len(strtab), 0)
    hdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8) + struct.pack("<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, shoff, 0, 64, 0, 0, 64, 5, 2)
    assert len(hdr) == 64
    return hdr + modinfo + shstr + symtab + strtab + shdrs


def test_kernel_module(tmp_path):
    f = tmp_path / "hello.ko"
    f.write_bytes(_ko())
    r = _rep()
    kernelmod.run(f, r)
    t = _text(r)
    assert r.sections[0].headline == "Modul kernel Linux hello: lisensi GPL"
    assert "Penulis: Me" in t and "6.1.0" in t and "printk" in t
    assert [s.name for s in r.sections] == ["Modul kernel", "API kernel mencolok"] and "commit_creds" in r.sections[1].summary[0]


def test_not_kernel_module_is_silent(tmp_path):
    f = tmp_path / "plain"
    f.write_bytes(_ko().replace(b".modinfo", b".moxinfo"))
    r = _rep()
    kernelmod.run(f, r)
    assert r.sections == []


def test_deno_trailer(tmp_path):
    f = tmp_path / "app.exe"
    f.write_bytes(b"MZ" + bytes(50) + b"file:///app/main.ts\0https://deno.land/std/path/mod.ts\0" + b"d3n0l4nd" + struct.pack("<4Q", 1, 2, 3, 4))
    r = _rep()
    deno.run(f, r)
    t = _text(r)
    assert r.sections[0].headline.startswith("Program Deno")
    assert "file:///app/main.ts" in t and "https://deno.land/std/path/mod.ts" in t


def test_deno_absent_is_silent(tmp_path):
    f = tmp_path / "plain.exe"
    f.write_bytes(b"MZ" + bytes(300))
    r = _rep()
    deno.run(f, r)
    assert r.sections == []


def test_flutter_windows_aot(tmp_path):
    (tmp_path / "data" / "flutter_assets").mkdir(parents=True)
    (tmp_path / "app.exe").write_bytes(b"MZ" + bytes(10))
    (tmp_path / "flutter_windows.dll").write_bytes(b"x")
    (tmp_path / "data" / "app.so").write_bytes(b"x")
    (tmp_path / "data" / "flutter_assets" / "AssetManifest.json").write_text('{"assets/a.png":["assets/a.png"],"packages/cupertino_icons/assets/CupertinoIcons.ttf":["x"]}')
    r = _rep()
    flutter.run(tmp_path / "app.exe", r)
    t = _text(r)
    assert "release AOT" in r.sections[0].headline and "2 aset" in t and "cupertino_icons" in t


def test_flutter_apk(tmp_path):
    f = tmp_path / "app.apk"
    with zipfile.ZipFile(f, "w") as z:
        z.writestr("lib/arm64-v8a/libflutter.so", "x")
        z.writestr("lib/arm64-v8a/libapp.so", "x")
        z.writestr("assets/flutter_assets/AssetManifest.json", '{"assets/b.png":["assets/b.png"]}')
    r = _rep()
    flutter.run(f, r)
    assert "release AOT" in r.sections[0].headline and "1 aset" in _text(r)


def test_registry_plan():
    assert flutter in plan_for(Kind.APK) and deno in plan_for(Kind.PE_EXE) and godotpck in plan_for(Kind.PE_EXE) and kernelmod in plan_for(Kind.ELF)