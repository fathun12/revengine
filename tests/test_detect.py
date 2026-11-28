import zipfile

from revengine.core.detect import Kind, detect


def make_pe(dll: bool) -> bytes:
    head = bytearray(0x40)
    head[0:2] = b"MZ"
    head[0x3C:0x40] = (0x40).to_bytes(4, "little")
    coff = bytearray(24)
    coff[0:4] = b"PE\0\0"
    coff[22:24] = (0x2000 if dll else 0x0002).to_bytes(2, "little")
    return bytes(head + coff)


def make_zip(path, names):
    with zipfile.ZipFile(path, "w") as z:
        for name in names:
            z.writestr(name, b"x")


def test_pe_exe_and_dll(tmp_path):
    exe = tmp_path / "a.bin"
    dll = tmp_path / "b.bin"
    exe.write_bytes(make_pe(dll=False))
    dll.write_bytes(make_pe(dll=True))
    assert detect(exe) is Kind.PE_EXE
    assert detect(dll) is Kind.PE_DLL


def test_detects_by_content_not_name(tmp_path):
    f = tmp_path / "innocent.txt"
    f.write_bytes(make_pe(dll=False))
    assert detect(f) is Kind.PE_EXE


def test_elf(tmp_path):
    head = bytearray(20)
    head[0:4] = b"\x7fELF"
    f = tmp_path / "lib.so"
    f.write_bytes(bytes(head))
    assert detect(f) is Kind.ELF


def test_apk_jar_zip(tmp_path):
    apk = tmp_path / "a.zip"
    jar = tmp_path / "b.zip"
    plain = tmp_path / "c.zip"
    make_zip(apk, ["AndroidManifest.xml", "classes.dex"])
    make_zip(jar, ["META-INF/MANIFEST.MF", "Main.class"])
    make_zip(plain, ["readme.txt"])
    assert detect(apk) is Kind.APK
    assert detect(jar) is Kind.JAR
    assert detect(plain) is Kind.ZIP


def test_dex_and_pyc(tmp_path):
    dex = tmp_path / "classes.dex"
    pyc = tmp_path / "mod.pyc"
    dex.write_bytes(b"dex\n035\0" + bytes(16))
    pyc.write_bytes(b"\xcb\x0d\r\n" + bytes(12))
    assert detect(dex) is Kind.DEX
    assert detect(pyc) is Kind.PYC


def test_unknown(tmp_path):
    f = tmp_path / "x.dat"
    f.write_bytes(b"hello")
    assert detect(f) is Kind.UNKNOWN