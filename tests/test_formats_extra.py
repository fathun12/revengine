import json
import random
import struct

import pytest

from revengine.core import pipeline, website
from revengine.core.detect import Kind, detect


def _text(report):
    return "\n".join(line for s in report.sections for line in s.summary + s.detail)


def _macho64():
    strtab = b"\0_main\0_ptrace\0_helper\0"
    syms = struct.pack("<IBBHQ", 1, 0x0F, 1, 0, 0x1000) + struct.pack("<IBBHQ", 7, 0x01, 0, 0, 0) + struct.pack("<IBBHQ", 15, 0x0E, 1, 0, 0x1010)
    seg = struct.pack("<II16sQQQQiiII", 0x19, 152, b"__TEXT", 0x1000, 0x1000, 0, 0x1000, 5, 5, 1, 0)
    seg += struct.pack("<16s16sQQIIIIIIII", b"__text", b"__TEXT", 0x1000, 4, 0x800, 2, 0, 0, 0, 0, 0, 0)
    name = b"/usr/lib/libSystem.B.dylib\0"
    lib = struct.pack("<IIIIII", 0xC, 56, 24, 0, 0, 0) + name.ljust(32, b"\0")
    symoff = 32 + 152 + 56 + 24
    sym = struct.pack("<IIIIII", 2, 24, symoff, 3, symoff + len(syms), len(strtab))
    cmds = seg + lib + sym
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 3, len(cmds), 0, 0)
    return header + cmds + syms + strtab


def test_macho_thin(tmp_path):
    f = tmp_path / "app"
    f.write_bytes(_macho64())
    assert detect(f) is Kind.MACHO
    text = _text(pipeline.analyze(f))
    assert "ARM64" in text and "libSystem" in text and "__TEXT/__text" in text
    assert "Anti-debug: ptrace" in text and "main" in text


def test_macho_universal(tmp_path):
    thin = _macho64()
    fat = b"\xca\xfe\xba\xbe" + struct.pack(">I", 1) + struct.pack(">IIIII", 0x0100000C, 0, 4096, len(thin), 12)
    f = tmp_path / "fat"
    f.write_bytes(fat.ljust(4096, b"\0") + thin)
    assert detect(f) is Kind.MACHO
    report = pipeline.analyze(f)
    assert any(s.name == "Header arm64" for s in report.sections)


def test_java_class_is_not_macho(tmp_path):
    f = tmp_path / "A.class"
    f.write_bytes(b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + bytes(100))
    assert detect(f) is not Kind.MACHO


def test_firmware_signatures_and_entropy(tmp_path):
    f = tmp_path / "fw.bin"
    f.write_bytes(b"hsqs" + bytes(1000) + random.Random(1).randbytes(300000))
    assert detect(f) is Kind.FIRMWARE
    text = _text(pipeline.analyze(f))
    assert "SquashFS" in text and "acak" in text


def test_har(tmp_path):
    har = {"log": {"entries": [
        {"request": {"method": "POST", "url": "https://api.example.com/login?token=abc123&x=1", "headers": [{"name": "Authorization", "value": "Bearer SECRETVALUE"}]},
         "response": {"status": 200, "content": {"size": 120, "mimeType": "application/json"}}, "time": 12.5},
        {"request": {"method": "GET", "url": "http://cdn.example.com/a.js", "headers": []},
         "response": {"status": 404, "content": {"size": 0, "mimeType": "text/javascript"}}, "time": 3},
    ]}}
    f = tmp_path / "x.har"
    f.write_text(json.dumps(har), encoding="utf-8")
    assert detect(f) is Kind.HAR
    report = pipeline.analyze(f)
    text = _text(report)
    assert "api.example.com" in text and "POST" in text and "token=***" in text
    assert "abc123" not in text and "SECRETVALUE" not in text and "authorization" in text


def test_pcap_dns(tmp_path):
    dns = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
    udp = struct.pack(">HHHH", 54321, 53, 8 + len(dns), 0) + dns
    ip = bytes([0x45, 0]) + struct.pack(">H", 20 + len(udp)) + bytes(4) + bytes([64, 17]) + bytes(2) + bytes([192, 168, 1, 2]) + bytes([8, 8, 8, 8])
    frame = bytes(12) + b"\x08\x00" + ip + udp
    pcap = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + struct.pack("<IIII", 1700000000, 0, len(frame), len(frame)) + frame
    f = tmp_path / "cap.pcap"
    f.write_bytes(pcap)
    assert detect(f) is Kind.PCAP
    text = _text(pipeline.analyze(f))
    assert "example.com (A)" in text and "192.168.1.2 -> 8.8.8.8:53 UDP" in text


def test_website_report_offline():
    html = ('<html><head><title>Toko</title><meta name="generator" content="WP 6"></head><body>'
            '<form method="get" action="/login"><input name="u" type="text"><input name="p" type="password"></form>'
            '<script src="https://cdn.other.net/lib.js"></script>'
            '<script>fetch("/api/v1/users")</script></body></html>').encode()
    headers = [("Server", "nginx"), ("Content-Type", "text/html; charset=utf-8"), ("Set-Cookie", "sid=s3cr3tvalue; Path=/; HttpOnly")]
    report = website.build_report("https://example.com/", 200, headers, html)
    text = _text(report)
    assert report.kind is Kind.WEBSITE and report.file == "example.com"
    assert "nginx" in text and "cdn.other.net" in text and "/api/v1/users" in text
    assert "content-security-policy" in text and "sid" in text and "s3cr3tvalue" not in text
    assert any("form password yang memakai GET" in s.headline for s in report.sections)


def test_website_rejects_bad_and_local_urls():
    for bad in ("ftp://example.com/", "http://127.0.0.1/", "http://localhost/"):
        with pytest.raises(ValueError):
            website.check_url(bad)