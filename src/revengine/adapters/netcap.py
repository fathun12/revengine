"""Read a network capture: HAR (browser export) or PCAP/PCAPNG. Pure Python, read-only, no reassembly or decryption."""

from __future__ import annotations

import ipaddress
import json
import struct
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from revengine.core.detect import Kind
from revengine.core.report import Report, Section

NAME = "netcap"

MAX_BYTES = 200 * 1024 * 1024
MAX_PACKETS = 1_000_000
SECRET_WORDS = ("token", "key", "secret", "passw", "auth", "sig", "session", "jwt", "code")
SENSITIVE_HEADERS = {"authorization", "cookie", "x-api-key", "x-auth-token", "proxy-authorization"}
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"PATCH ", b"OPTIONS ")
QTYPES = {1: "A", 2: "NS", 5: "CNAME", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}
PROTOS = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}


def available() -> bool:
    return True


def run(path: Path, report: Report) -> None:
    (_har if report.kind is Kind.HAR else _pcap)(path, report)


def _failed(name: str, why: str) -> Section:
    return Section(name, summary=[why], source="isi file", limit="file rusak, terpotong, atau bentuknya tidak umum", finding="tidak diketahui")


def _mask(url: str) -> str:
    base, sep, query = url.partition("?")
    if not sep:
        return url
    parts = []
    for pair in query.split("&"):
        key, eq, value = pair.partition("=")
        parts.append(f"{key}=***" if eq and value and any(w in key.lower() for w in SECRET_WORDS) else pair)
    return base + "?" + "&".join(parts)


def _top(counter: Counter, n: int = 10, sep: str = " | ") -> str:
    return sep.join(f"{k} ({v})" for k, v in counter.most_common(n))


# ---------------- HAR ----------------
def _har(path: Path, report: Report) -> None:
    if path.stat().st_size > MAX_BYTES:
        report.sections.append(_failed("Rekaman HAR", "File terlalu besar untuk dibaca (batas 200 MB)"))
        return
    try:
        entries = json.loads(path.read_text(encoding="utf-8-sig"))["log"]["entries"]
        if not isinstance(entries, list):
            raise TypeError("log.entries bukan daftar")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        report.sections.append(_failed("Rekaman HAR", f"Gagal membaca HAR: {exc}"))
        return
    hosts, statuses, methods, mimes = Counter(), Counter(), Counter(), Counter()
    sensitive: set[str] = set()
    lines, interesting = [], []
    total_bytes = plain = 0
    for e in entries:
        req, resp = e.get("request", {}), e.get("response", {})
        url, method = str(req.get("url", "")), str(req.get("method", "?"))
        status = resp.get("status", "?")
        content = resp.get("content", {}) or {}
        size = content.get("size") or resp.get("bodySize") or 0
        size = size if isinstance(size, int) and size > 0 else 0
        mime = str(content.get("mimeType", "")).split(";")[0]
        try:
            took = f"{float(e.get('time', 0)):.0f} ms"
        except (TypeError, ValueError):
            took = "? ms"
        parts = urlsplit(url)
        hosts[parts.hostname or "?"] += 1
        statuses[status] += 1
        methods[method] += 1
        if mime:
            mimes[mime] += 1
        total_bytes += size
        plain += parts.scheme == "http"
        for h in req.get("headers", []) or []:
            if str(h.get("name", "")).lower() in SENSITIVE_HEADERS:
                sensitive.add(str(h["name"]).lower())
        line = f"{method} {status} {_mask(url)} ({size:,} byte, {took})"
        lines.append(line)
        if method != "GET" or "json" in mime:
            interesting.append(line)
    summary = [
        f"{len(entries)} permintaan ke {len(hosts)} host",
        "Host teratas: " + _top(hosts),
        "Status: " + _top(statuses, 8, ", "),
        "Metode: " + _top(methods, 8, ", "),
        "Tipe isi: " + _top(mimes, 6, ", "),
        f"Total isi respons: {total_bytes:,} byte",
    ]
    if plain:
        summary.append(f"{plain} permintaan lewat http (tanpa enkripsi)")
    if sensitive:
        summary.append("Header sensitif ada di rekaman (nilai tidak disalin ke laporan): " + ", ".join(sorted(sensitive)))
    report.sections.append(
        Section(
            "Rekaman HAR", headline=f"{len(entries)} permintaan, {len(hosts)} host", summary=summary, detail=lines[:20000],
            source="log.entries di file HAR; nilai parameter URL yang mirip rahasia disamarkan",
            limit="HAR hanya memuat yang dilihat browser; isi respons dan nilai header tidak dianalisis", finding="turunan",
        )
    )
    if interesting:
        report.sections.append(
            Section(
                "Permintaan menarik", headline=f"{len(interesting)} permintaan non-GET atau JSON",
                summary=interesting[:15] + ([f"... (+{len(interesting) - 15} lagi, lihat detail)"] if len(interesting) > 15 else []),
                detail=interesting[:20000], source="entri HAR bermetode selain GET atau bertipe JSON",
                limit="dipilih dari metode dan tipe isi saja, belum tentu penting", finding="turunan",
            )
        )


# ---------------- PCAP ----------------
def _iter_pcap(data: bytes):
    magic = data[:4]
    if magic == b"\x0a\x0d\x0d\x0a":
        yield from _iter_pcapng(data)
        return
    order = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    scale = 1e9 if magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e6
    link = struct.unpack_from(order + "I", data, 20)[0]
    pos = 24
    while pos + 16 <= len(data):
        sec, frac, incl, _orig = struct.unpack_from(order + "IIII", data, pos)
        pos += 16
        if incl > 0x4000000 or pos + incl > len(data):
            break
        yield sec + frac / scale, link, data[pos : pos + incl]
        pos += incl


def _iter_pcapng(data: bytes):
    pos, order, links = 0, "<", []
    while pos + 12 <= len(data):
        if data[pos : pos + 4] == b"\x0a\x0d\x0d\x0a":
            order = "<" if data[pos + 8 : pos + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            links = []
        btype, blen = struct.unpack_from(order + "II", data, pos)
        if blen < 12 or pos + blen > len(data):
            break
        if btype == 1:
            links.append(struct.unpack_from(order + "H", data, pos + 8)[0])
        elif btype == 6:
            ifid, hi, lo, caplen, _orig = struct.unpack_from(order + "IIIII", data, pos + 8)
            yield ((hi << 32) | lo) / 1e6, links[ifid] if ifid < len(links) else 1, data[pos + 28 : pos + 28 + caplen]
        elif btype == 3 and links:
            orig = struct.unpack_from(order + "I", data, pos + 8)[0]
            yield 0.0, links[0], data[pos + 12 : pos + blen - 4][:orig]
        pos += blen


def _l3(link: int, frame: bytes):
    if link == 1 and len(frame) >= 14:
        et, off = int.from_bytes(frame[12:14], "big"), 14
        while et in (0x8100, 0x88A8) and len(frame) >= off + 4:
            et, off = int.from_bytes(frame[off + 2 : off + 4], "big"), off + 4
        return et, frame[off:]
    if link == 113 and len(frame) >= 16:
        return int.from_bytes(frame[14:16], "big"), frame[16:]
    if link in (101, 12, 228, 229) and frame:
        return (0x0800 if frame[0] >> 4 == 4 else 0x86DD if frame[0] >> 4 == 6 else 0), frame
    return None


def _l4(et: int, pkt: bytes):
    if et == 0x0800 and len(pkt) >= 20:
        ihl, total = (pkt[0] & 15) * 4, int.from_bytes(pkt[2:4], "big")
        end = total if ihl <= total <= len(pkt) else len(pkt)
        return pkt[9], str(ipaddress.ip_address(pkt[12:16])), str(ipaddress.ip_address(pkt[16:20])), pkt[ihl:end]
    if et == 0x86DD and len(pkt) >= 40:
        return pkt[6], str(ipaddress.ip_address(pkt[8:24])), str(ipaddress.ip_address(pkt[24:40])), pkt[40:]
    return None


def _dns_query(data: bytes):
    if len(data) < 13 or data[2] & 0x80 or int.from_bytes(data[4:6], "big") < 1:
        return None
    pos, labels = 12, []
    while pos < len(data):
        n = data[pos]
        if n == 0:
            qtype = int.from_bytes(data[pos + 1 : pos + 3], "big")
            return ".".join(labels), QTYPES.get(qtype, str(qtype))
        if n & 0xC0 or len(labels) > 60:
            return None
        labels.append(data[pos + 1 : pos + 1 + n].decode("ascii", "replace"))
        pos += 1 + n
    return None


def _sni(data: bytes):
    try:
        if len(data) < 45 or data[0] != 0x16 or data[5] != 1:
            return None
        pos = 43
        pos += 1 + data[pos]
        pos += 2 + int.from_bytes(data[pos : pos + 2], "big")
        pos += 1 + data[pos]
        end = min(pos + 2 + int.from_bytes(data[pos : pos + 2], "big"), len(data))
        pos += 2
        while pos + 4 <= end:
            etype, elen = int.from_bytes(data[pos : pos + 2], "big"), int.from_bytes(data[pos + 2 : pos + 4], "big")
            if etype == 0 and elen >= 5:
                nlen = int.from_bytes(data[pos + 7 : pos + 9], "big")
                return data[pos + 9 : pos + 9 + nlen].decode("ascii", "replace")
            pos += 4 + elen
    except IndexError:
        return None
    return None


def _http_request(data: bytes):
    if not data.startswith(HTTP_METHODS):
        return None
    head = data[:2048].split(b"\r\n")
    first = head[0].decode("latin-1").split(" ")
    if len(first) < 2:
        return None
    host = next((h[5:].strip().decode("latin-1") for h in head[1:] if h[:5].lower() == b"host:"), "")
    return first[0], (f"http://{host}{first[1]}" if host else first[1])


def _pcap(path: Path, report: Report) -> None:
    size = path.stat().st_size
    with path.open("rb") as f:
        data = f.read(MAX_BYTES)
    protos, convs, conv_bytes, dns, sni, http, http_hosts = Counter(), Counter(), Counter(), Counter(), Counter(), [], Counter()
    packets = unread = 0
    first = last = None
    try:
        for ts, link, frame in _iter_pcap(data):
            packets += 1
            if packets > MAX_PACKETS:
                break
            first = ts if first is None else first
            last = ts
            l3 = _l3(link, frame)
            l4 = _l4(*l3) if l3 else None
            if not l4:
                unread += 1
                continue
            proto, src, dst, payload = l4
            name = PROTOS.get(proto, f"IP-{proto}")
            protos[name] += 1
            if proto in (6, 17) and len(payload) >= 8:
                sport, dport = struct.unpack_from(">HH", payload, 0)
                body = payload[(payload[12] >> 4) * 4 :] if proto == 6 and len(payload) >= 20 else payload[8:]
                key = (src, dst, dport, name)
                convs[key] += 1
                conv_bytes[key] += len(frame)
                if proto == 17 and 53 in (sport, dport):
                    q = _dns_query(body)
                    if q:
                        dns[f"{q[0]} ({q[1]})"] += 1
                elif proto == 6:
                    name_sni = _sni(body)
                    if name_sni:
                        sni[name_sni] += 1
                    req = _http_request(body)
                    if req:
                        http.append(f"{req[0]} {_mask(req[1])}")
                        http_hosts[urlsplit(req[1]).hostname or "?"] += 1
    except (struct.error, ValueError, IndexError) as exc:
        report.sections.append(_failed("Ringkasan paket", f"Gagal membaca paket: {exc}"))
        return
    if not packets:
        report.sections.append(_failed("Ringkasan paket", "Tidak ada paket terbaca"))
        return

    def stamp(ts):
        try:
            return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds")
        except (OverflowError, OSError, ValueError):
            return "?"

    summary = [f"{min(packets, MAX_PACKETS)} paket, {len(convs)} percakapan", "Protokol: " + _top(protos, 8, ", ")]
    if first:
        summary.append(f"Rentang waktu (UTC): {stamp(first)} sampai {stamp(last)}")
    if unread:
        summary.append(f"{unread} paket tidak diurai (bukan IP, atau jenis link tidak didukung)")
    if size > len(data):
        summary.append(f"Catatan: hanya {len(data) / 1024 / 1024:.0f} MB pertama dibaca")
    if packets > MAX_PACKETS:
        summary.append(f"Catatan: dibatasi {MAX_PACKETS:,} paket")
    report.sections.append(
        Section(
            "Ringkasan paket", headline=f"{min(packets, MAX_PACKETS)} paket, {len(convs)} percakapan", summary=summary,
            source="header pcap/pcapng, lalu header Ethernet/IP/TCP/UDP tiap paket",
            limit="tanpa perakitan ulang TCP, tanpa dekripsi TLS, tanpa QUIC atau HTTP/2; isi terenkripsi tidak terlihat", finding="turunan",
        )
    )
    if dns:
        report.sections.append(
            Section(
                "DNS", headline=f"{len(dns)} nama ditanyakan", summary=[_top(dns, 15, "; ")], detail=[f"{k} x{v}" for k, v in dns.most_common()],
                source="pertanyaan DNS (UDP port 53) yang terlihat", limit="DNS terenkripsi (DoH, DoT) tidak terlihat", finding="turunan",
            )
        )
    names = sni + http_hosts
    if names:
        report.sections.append(
            Section(
                "Host dan SNI", headline=f"{len(names)} host terlihat", summary=[_top(names, 15, "; ")],
                detail=[f"{k} x{v}" for k, v in names.most_common()],
                source="SNI di TLS ClientHello dan header Host di HTTP polos",
                limit="hanya ClientHello yang utuh dalam satu paket; ECH atau QUIC menyembunyikan nama", finding="turunan",
            )
        )
    if http:
        unique = list(dict.fromkeys(http))
        report.sections.append(
            Section(
                "Permintaan HTTP", headline=f"{len(unique)} permintaan HTTP polos",
                summary=unique[:15] + ([f"... (+{len(unique) - 15} lagi, lihat detail)"] if len(unique) > 15 else []), detail=unique[:20000],
                source="paket TCP yang diawali metode HTTP; nilai parameter mirip rahasia disamarkan",
                limit="hanya permintaan yang mulai di awal paket; tanpa perakitan ulang", finding="turunan",
            )
        )
    rows = [f"{s} -> {d}:{p} {n}: {c} paket, {conv_bytes[(s, d, p, n)]:,} byte" for (s, d, p, n), c in convs.most_common()]
    ranked = sorted(rows, key=lambda r: -int(r.rsplit(", ", 1)[1].split(" ")[0].replace(",", ""))) if rows else []
    report.sections.append(
        Section(
            "Percakapan", headline=f"{len(rows)} percakapan", summary=ranked[:15] + ([f"... (+{len(rows) - 15} lagi, lihat detail)"] if len(rows) > 15 else []),
            detail=ranked[:20000], source="pasangan alamat sumber, tujuan, port tujuan, dan protokol",
            limit="satu percakapan di sini = satu arah ke satu port; bukan sesi TCP utuh", finding="turunan",
        )
    )