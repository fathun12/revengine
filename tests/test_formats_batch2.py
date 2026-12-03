import json
import struct
import zipfile

from revengine.adapters import apksig, go, il2cpp, model, pecert, wasm
from revengine.core.detect import Kind, _blob
from revengine.core.report import Report


def _rep():
    return Report("x", Kind.UNKNOWN, 1, "0" * 64)


def _text(report):
    return "\n".join(line for s in report.sections for line in s.summary + s.detail)


def _kind(path):
    return _blob(path.read_bytes()[:4096], path)


def _str(s):
    return bytes([len(s)]) + s.encode()


def test_wasm(tmp_path):
    def sec(i, body):
        return bytes([i, len(body)]) + body
    body = b"\0asm" + struct.pack("<I", 1)
    body += sec(1, bytes([1, 0x60, 0, 0]))
    body += sec(2, bytes([1]) + _str("env") + _str("log") + bytes([0, 0]))
    body += sec(3, bytes([1, 0]))
    body += sec(7, bytes([1]) + _str("run") + bytes([0, 1]))
    body += sec(0, _str("name") + b"xx")
    f = tmp_path / "a.wasm"
    f.write_bytes(body)
    assert _kind(f) is Kind.WASM
    r = _rep()
    wasm.run(f, r)
    t = _text(r)
    assert "env.log (func)" in t and "run (func)" in t and "1 fungsi" in t and "nama fungsi asli" in t


def test_gguf(tmp_path):
    def kv(key, t, val):
        return struct.pack("<Q", len(key)) + key.encode() + struct.pack("<I", t) + val
    s = lambda x: struct.pack("<Q", len(x)) + x.encode()
    body = b"GGUF" + struct.pack("<IQQ", 3, 7, 3)
    body += kv("general.architecture", 8, s("llama"))
    body += kv("llama.context_length", 4, struct.pack("<I", 4096))
    body += kv("tokenizer.ggml.tokens", 9, struct.pack("<IQ", 8, 2) + s("a") + s("bc"))
    f = tmp_path / "m.gguf"
    f.write_bytes(body)
    assert _kind(f) is Kind.GGUF
    r = _rep()
    model.run(f, r)
    t = _text(r)
    assert "arsitektur llama" in r.sections[0].headline and "llama.context_length: 4096" in t and "[2 nilai]" in t and "7 tensor" in t


def test_safetensors(tmp_path):
    head = json.dumps({"__metadata__": {"format": "pt"}, "w": {"dtype": "F16", "shape": [2, 3], "data_offsets": [0, 12]}}).encode()
    f = tmp_path / "m.safetensors"
    f.write_bytes(struct.pack("<Q", len(head)) + head + bytes(12))
    assert _kind(f) is Kind.SAFETENSORS
    r = _rep()
    model.run(f, r)
    t = _text(r)
    assert "6 parameter" in t and "F16 x1" in t and "pt" in t


def test_not_safetensors(tmp_path):
    f = tmp_path / "x.bin"
    f.write_bytes(bytes(100))
    assert _kind(f) is None


def test_il2cpp(tmp_path):
    lit = b"https://evil.test/a"
    strings = b"\0PlayerHealth\0Foo\0AddGold\0"
    head = struct.pack("<I7i", 0xFAB11BAF, 29, 256, 8, 264, len(lit), 300, len(strings))
    body = head.ljust(256, b"\0") + struct.pack("<II", len(lit), 0) + lit
    body = body.ljust(300, b"\0") + strings
    f = tmp_path / "global-metadata.dat"
    f.write_bytes(body)
    assert _kind(f) is Kind.IL2CPP_META
    r = _rep()
    il2cpp.run(f, r)
    t = _text(r)
    assert "PlayerHealth" in t and "AddGold" in t and "https://evil.test/a" in t and "Foo," not in r.sections[0].summary[1]
    assert r.sections[0].headline.endswith("2 nama berbau trainer")


def test_go(tmp_path):
    info = "path\texample.com/app\nmod\texample.com/app\t(devel)\t\ndep\tgithub.com/x/y\tv1.2.3\th1:abc=\nbuild\t-ldflags=-s -w\nbuild\tGOOS=windows\n"
    mod = b"\0" * 16 + info.encode() + b"\0" * 16

    def uv(n):
        out = b""
        while True:
            b = n & 0x7F
            n >>= 7
            out += bytes([b | (0x80 if n else 0)])
            if not n:
                return out
    f = tmp_path / "app.exe"
    f.write_bytes(b"MZ" + bytes(100) + b"\xff Go buildinf:" + bytes([8, 2]) + bytes(16) + uv(8) + b"go1.22.1" + uv(len(mod)) + mod + bytes(50))
    r = _rep()
    go.run(f, r)
    t = _text(r)
    assert "Versi Go: go1.22.1" in t and "github.com/x/y v1.2.3" in t and "-ldflags=-s -w" in t and "example.com/app" in t
    plain = tmp_path / "p.exe"
    plain.write_bytes(b"MZ" + bytes(500))
    r = _rep()
    go.run(plain, r)
    assert r.sections == []


def _apk(tmp_path, with_block):
    f = tmp_path / "a.apk"
    with zipfile.ZipFile(f, "w") as z:
        z.writestr("AndroidManifest.xml", "x")
        z.writestr("META-INF/CERT.RSA", "sig")
    if with_block:
        data = f.read_bytes()
        eocd = data.rfind(b"PK\x05\x06")
        cd = struct.unpack_from("<I", data, eocd + 16)[0]
        pairs = b"".join(struct.pack("<QI", 4 + 3, i) + b"abc" for i in (0x7109871A, 0xF05368C0))
        total = len(pairs) + 24
        block = struct.pack("<Q", total) + pairs + struct.pack("<Q", total) + b"APK Sig Block 42"
        new = bytearray(data[:cd] + block + data[cd:])
        struct.pack_into("<I", new, new.rfind(b"PK\x05\x06") + 16, cd + len(block))
        f.write_bytes(bytes(new))
    return f


def test_apksig(tmp_path):
    r = _rep()
    apksig.run(_apk(tmp_path, True), r)
    assert "v1, v2, v3" in r.sections[0].summary[0]
    r = _rep()
    apksig.run(_apk(tmp_path, False), r)
    assert "Hanya v1" in _text(r)


def _pe(cert):
    opt = bytearray(240)
    struct.pack_into("<H", opt, 0, 0x20B)
    struct.pack_into("<Q", opt, 24, 0x140000000)
    struct.pack_into("<II", opt, 32, 0x1000, 0x200)
    struct.pack_into("<II", opt, 56, 0x1000, 0x200)
    struct.pack_into("<H", opt, 68, 2)
    struct.pack_into("<I", opt, 108, 16)
    if cert:
        struct.pack_into("<II", opt, 112 + 32, 0x200, len(cert))
    head = b"MZ" + bytes(0x3A) + struct.pack("<I", 0x40) + b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, 0, 0, 0, 0, 240, 0x22) + bytes(opt)
    return head.ljust(0x200, b"\0") + cert


def test_pecert(tmp_path):
    body = b"\x30\x00" + b"\x55\x04\x03\x0c\x07Acme Co" + b"\x55\x04\x0a\x13\x04Acme"
    cert = struct.pack("<IHH", 8 + len(body), 0x200, 2) + body
    f = tmp_path / "s.exe"
    f.write_bytes(_pe(cert))
    r = _rep()
    pecert.run(f, r)
    t = _text(r)
    assert "CN=Acme Co" in t and "O=Acme" in t and "PKCS#7" in t and "SHA-256 blok" in t
    g = tmp_path / "u.exe"
    g.write_bytes(_pe(b""))
    r = _rep()
    pecert.run(g, r)
    assert "Tidak ada blok tanda tangan" in _text(r)