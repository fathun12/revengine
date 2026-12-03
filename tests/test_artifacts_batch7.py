import json
import struct

from revengine.adapters import appleips, elfnotes, image4
from revengine.core.detect import Kind, _image4, _ips
from revengine.core.report import Report


def _rep():
    return Report("x", Kind.UNKNOWN, 1, "0" * 64)


def _text(report):
    return "\n".join(line for s in report.sections for line in s.summary + s.detail)


def _note(owner, typ, desc, pad=4):
    name = owner.encode() + b"\0"
    desc_at = (12 + len(name) + pad - 1) // pad * pad
    total = (desc_at + len(desc) + pad - 1) // pad * pad
    buf = bytearray(total)
    struct.pack_into("<III", buf, 0, len(name), len(desc), typ)
    buf[12 : 12 + len(name)] = name
    buf[desc_at : desc_at + len(desc)] = desc
    return bytes(buf)


def _elf(notes, align=4, e_type=3):
    hdr = bytearray(64)
    hdr[:4] = b"\x7fELF"
    hdr[4], hdr[5], hdr[6] = 2, 1, 1
    struct.pack_into("<HHI", hdr, 16, e_type, 62, 1)
    struct.pack_into("<Q", hdr, 32, 64)
    struct.pack_into("<HHH", hdr, 52, 64, 56, 1)
    ph = struct.pack("<IIQQQQQQ", 4, 4, 120, 0, 0, len(notes), len(notes), align)
    return bytes(hdr) + ph + notes


def test_elf_notes(tmp_path):
    notes = (
        _note("GNU", 3, bytes.fromhex("0123456789abcdef0123456789abcdef01234567"))
        + _note("GNU", 1, struct.pack("<4I", 0, 3, 2, 0))
        + _note("Android", 1, struct.pack("<I", 24) + b"r27c".ljust(64, b"\0") + b"12297006".ljust(64, b"\0"))
    )
    f = tmp_path / "libx.so"
    f.write_bytes(_elf(notes))
    r = _rep()
    elfnotes.run(f, r)
    t = _text(r)
    assert "ELF shared untuk x86-64: 1 tabel catatan, 3 catatan" in t
    assert "build-id 0123456789abcdef0123456789abcdef01234567" in t
    assert "ABI tag Linux 3.2.0" in t
    assert "Android ident: API 24, NDK r27c, build 12297006" in t


def test_elf_notes_gnu_property(tmp_path):
    desc = struct.pack("<IIII", 0xC0000002, 4, 3, 0)
    f = tmp_path / "p.so"
    f.write_bytes(_elf(_note("GNU", 5, desc, pad=8), align=8))
    r = _rep()
    elfnotes.run(f, r)
    assert "IBT+SHSTK" in _text(r)


def test_elf_without_notes_is_silent(tmp_path):
    f = tmp_path / "plain.so"
    f.write_bytes(_elf(b"")[:64] + bytes(64))
    r = _rep()
    elfnotes.run(f, r)
    assert r.sections == []


def _ips_file(tmp_path):
    meta = {"app_name": "Game", "bug_type": "309", "bundleID": "com.x.game", "timestamp": "2026-12-01 10:00:00.00 +0700"}
    body = {
        "procName": "Game", "procPath": "/p/Game", "pid": 123, "parentProc": "launchd", "parentPid": 1, "cpuType": "ARM-64", "translated": False,
        "osVersion": {"train": "iPhone OS 17.2", "build": "21C62"},
        "exception": {"type": "EXC_BAD_ACCESS", "signal": "SIGSEGV", "subtype": "KERN_INVALID_ADDRESS at 0x0"},
        "termination": {"namespace": "DYLD", "indicator": "Library missing", "reasons": ["Library not loaded: libfoo.dylib"]},
        "faultingThread": 0,
        "threads": [{"id": 1, "triggered": True, "frames": [{"imageIndex": 0, "imageOffset": 4660, "symbol": "crashy", "symbolLocation": 8}, {"imageIndex": 1, "imageOffset": 16}]}],
        "usedImages": [
            {"source": "P", "arch": "arm64", "base": 4294967296, "size": 65536, "uuid": "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE", "name": "Game", "path": "/p/Game"},
            {"source": "S", "arch": "arm64", "base": 6442450944, "size": 1, "name": "libsystem"},
        ],
    }
    f = tmp_path / "crash.ips"
    f.write_text(json.dumps(meta) + "\n" + json.dumps(body))
    return f


def test_apple_ips(tmp_path):
    f = _ips_file(tmp_path)
    assert _ips(f.read_bytes()[:4096]) is Kind.IPS
    r = _rep()
    appleips.run(f, r)
    t = _text(r)
    assert "Laporan crash Apple: Game (bundle com.x.game)" in t
    assert "EXC_BAD_ACCESS" in t and "SIGSEGV" in t
    assert "dyld: library yang dibutuhkan tidak ditemukan" in t
    assert "#0 Game+0x1234 crashy+8 (alamat runtime 0x100001234)" in t
    assert "S=1" in t and "P=1" in t


def test_apple_ips_watchdog(tmp_path):
    f = _ips_file(tmp_path)
    meta, body = f.read_text().split("\n", 1)
    doc = json.loads(body)
    doc["termination"] = {"namespace": "FRONTBOARD", "code": 0x8BADF00D}
    f.write_text(meta + "\n" + json.dumps(doc))
    r = _rep()
    appleips.run(f, r)
    assert "watchdog" in _text(r)


def test_apple_ips_other_bug_type(tmp_path):
    f = tmp_path / "other.ips"
    f.write_text(json.dumps({"bug_type": "210"}) + "\n{}")
    r = _rep()
    appleips.run(f, r)
    assert "bukan laporan crash" in _text(r)


def _len(n):
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _tlv(tag, content):
    return bytes([tag]) + _len(len(content)) + content


def _seq(*p):
    return _tlv(0x30, b"".join(p))


def _set(*p):
    return _tlv(0x31, b"".join(p))


def _ia5(s):
    return _tlv(0x16, s.encode("latin-1"))


def _oct(b):
    return _tlv(0x04, b)


def _int(v):
    raw = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True)
    return _tlv(0x02, raw)


def _private(four, content):
    n = int.from_bytes(four.encode("latin-1"), "big")
    groups = []
    while True:
        groups.insert(0, n & 0x7F)
        n >>= 7
        if n == 0:
            break
    ident = bytes([0xFF] + [g | 0x80 if i < len(groups) - 1 else g for i, g in enumerate(groups)])
    return ident + _len(len(content)) + content


def _prop(name, value):
    return _private(name, _seq(_ia5(name), value))


def _obj(name, *props):
    return _private(name, _seq(_ia5(name), _set(*props)))


def _im4p(**kw):
    parts = [_ia5("IM4P"), _ia5("krnl"), _ia5("Kernelcache"), _oct(b"kernel-bytes")]
    if kw.get("keybag"):
        parts.append(kw["keybag"])
    if kw.get("comp"):
        parts.append(kw["comp"])
    return _seq(*parts)


def _im4m():
    manp = _obj("MANP", _prop("CHIP", _int(0x8030)), _prop("ECID", _int(9007199254740993)), _prop("CPRO", _tlv(1, b"\xff")))
    ibot = _obj("ibot", _prop("DGST", _oct(bytes.fromhex("00112233445566778899aabbccddeeff"))))
    body = _set(_obj("MANB", manp, ibot))
    return _seq(_ia5("IM4M"), _int(0), body, _oct(b"signature-bytes"), _seq(_oct(b"cert-bytes")))


def _im4r():
    return _seq(_ia5("IM4R"), _set(_prop("BNCN", _oct(b"BOOTNONCE-SECRET-VALUE!!"))))


def test_image4_im4p(tmp_path):
    bag = _oct(_seq(_seq(_int(1), _oct(bytes.fromhex("00112233445566778899aabbccddeeff")), _oct(bytes.fromhex("aabbccddeeff00112233445566778899")))))
    f = tmp_path / "kernelcache.im4p"
    f.write_bytes(_im4p(keybag=bag, comp=_seq(_int(1), _int(12))))
    assert _image4(f.read_bytes()[:4096]) is Kind.IMAGE4
    r = _rep()
    image4.run(f, r)
    t = _text(r)
    assert "Kontainer Image4: IM4P" in t and "'krnl'" in t and "'Kernelcache'" in t
    assert "algoritma 1 (LZFSE), ukuran asli 12" in t
    assert "keybag: 1 entri (tipe 1)" in t
    assert "00112233445566778899aabbccddeeff" not in t and "aabbccddeeff00112233445566778899" not in t


def test_image4_img4(tmp_path):
    f = tmp_path / "x.img4"
    f.write_bytes(_seq(_ia5("IMG4"), _im4p(), _tlv(0xA0, _im4m()), _tlv(0xA1, _im4r())))
    r = _rep()
    image4.run(f, r)
    t = _text(r)
    assert "Kontainer Image4: IMG4" in t
    assert "MANB.MANP.CHIP=32816" in t
    assert "MANB.MANP.ECID=9007199254740993" in t
    assert "MANB.MANP.CPRO=true" in t
    assert "MANB.ibot.DGST=00112233445566778899aabbccddeeff" in t
    assert "Ukuran tanda tangan: 15 byte" in t
    assert "properti BNCN" in t and "BOOTNONCE" not in t


def test_image4_truncated(tmp_path):
    f = tmp_path / "cut.im4p"
    f.write_bytes(_im4p()[:-5])
    r = _rep()
    image4.run(f, r)
    assert "Gagal membaca" in _text(r)