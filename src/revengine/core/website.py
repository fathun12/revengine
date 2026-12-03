"""Analyze one web page from a URL you give. GET only, size-limited, nothing is executed.
This is the only revengine tool that uses the network."""

from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
import urllib.error
import urllib.parse
import urllib.request
from html.parser import HTMLParser

from revengine.core.detect import Kind
from revengine.core.report import Report, Section

MAX_BYTES = 5 * 1024 * 1024
TIMEOUT = 15
USER_AGENT = "revengine (read-only analysis)"
SECURITY_HEADERS = ("content-security-policy", "strict-transport-security", "x-frame-options", "x-content-type-options", "referrer-policy")
ENDPOINT_RES = (
    re.compile(r"""["'](/(?:api|graphql|rest|v\d+)(?:/[\w./%-]*)?(?:\?[\w=&%.-]*)?)["']"""),
    re.compile(r"""["'](https?://[^"'\s<>]+/(?:api|graphql|rest|v\d+)(?:/[^"'\s<>]*)?)["']"""),
)
JS_MARKERS = ("fetch(", "XMLHttpRequest", "WebSocket", "eval(", "localStorage", "document.cookie")


def check_url(url: str, allow_local: bool = False) -> None:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("URL harus diawali http:// atau https:// dan memuat nama host")
    try:
        infos = socket.getaddrinfo(parts.hostname, None)
    except socket.gaierror as exc:
        raise ValueError(f"Host tidak ditemukan: {exc}") from exc
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%")[0])
        if not allow_local and (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved):
            raise ValueError(f"Host mengarah ke alamat lokal atau privat ({ip}); tambahkan --lokal bila memang disengaja")


class _Redirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, allow_local: bool) -> None:
        self.allow_local = allow_local

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl, self.allow_local)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch(url: str, allow_local: bool = False):
    check_url(url, allow_local)
    opener = urllib.request.build_opener(_Redirect(allow_local))
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.8"}, method="GET")
    try:
        with opener.open(req, timeout=TIMEOUT) as resp:
            body, status, headers, final = resp.read(MAX_BYTES + 1), resp.status, list(resp.headers.items()), resp.geturl()
    except urllib.error.HTTPError as exc:
        body, status, headers, final = exc.read(MAX_BYTES + 1), exc.code, list(exc.headers.items()), url
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise ValueError(f"Gagal mengunduh: {exc}") from exc
    return final, status, headers, body[:MAX_BYTES], len(body) > MAX_BYTES


def fetch_report(url: str, allow_local: bool = False) -> Report:
    return build_report(*fetch(url, allow_local))


class _Page(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title, self.in_title, self.in_script = "", False, False
        self.scripts, self.links, self.iframes, self.forms = [], [], [], []
        self.inline, self.inline_text, self.images, self.meta, self.form = 0, [], 0, {}, None

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "title":
            self.in_title = True
        elif tag == "script":
            if a.get("src"):
                self.scripts.append(a["src"])
            else:
                self.inline += 1
                self.in_script = True
        elif tag == "link" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "img":
            self.images += 1
        elif tag == "iframe" and a.get("src"):
            self.iframes.append(a["src"])
        elif tag == "form":
            self.form = {"action": a.get("action", ""), "method": (a.get("method") or "get").upper(), "fields": []}
            self.forms.append(self.form)
        elif tag in ("input", "select", "textarea") and self.form is not None:
            self.form["fields"].append(f"{a.get('name') or '?'}:{a.get('type') or tag}")
        elif tag == "meta":
            key = (a.get("name") or a.get("property") or "").lower()
            if key:
                self.meta[key] = a.get("content", "")[:200]

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False
        elif tag == "script":
            self.in_script = False
        elif tag == "form":
            self.form = None

    def handle_data(self, data):
        if self.in_title:
            self.title += data
        if self.in_script:
            self.inline_text.append(data)


def build_report(url, status, headers, body, truncated=False) -> Report:
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or "site"
    name = re.sub(r"[^A-Za-z0-9._-]", "_", host + parts.path.rstrip("/"))[:80]
    hdr: dict[str, list[str]] = {}
    for k, v in headers:
        hdr.setdefault(k.lower(), []).append(v)
    ctype = (hdr.get("content-type") or [""])[0]
    match = re.search(r"charset=([\w-]+)", ctype, re.I)
    try:
        text = body.decode(match.group(1) if match else "utf-8", "replace")
    except LookupError:
        text = body.decode("utf-8", "replace")

    resp = [f"Status: {status}", f"URL akhir: {url}", f"Content-Type: {ctype or '?'}", f"Ukuran isi: {len(body):,} byte"]
    if truncated:
        resp.append(f"Catatan: isi dipotong di {MAX_BYTES // 1024 // 1024} MB")
    for h in ("server", "x-powered-by", "via"):
        if h in hdr:
            resp.append(f"{h}: {hdr[h][0][:100]}")
    missing = [h for h in SECURITY_HEADERS if h not in hdr]
    resp.append("Header keamanan yang tidak ada: " + (", ".join(missing) if missing else "tidak ada yang kurang"))
    cookies = []
    for raw in hdr.get("set-cookie", []):
        cname, _, rest = raw.partition("=")
        flags = [f for f in ("Secure", "HttpOnly", "SameSite") if f.lower() in rest.lower()]
        cookies.append(f"{cname.strip()} (nilai tidak disalin; flag: {', '.join(flags) or 'tidak ada'})")
    if cookies:
        resp.append("Cookie: " + "; ".join(cookies))
    sections = [
        Section(
            "Respons", headline=f"HTTP {status}, {len(missing)} header keamanan tidak ada", summary=resp,
            source="respons GET tunggal ke URL ini", limit="satu permintaan dari satu tempat; isi bisa berbeda untuk browser, login, atau lokasi lain",
            finding="pengamatan",
        )
    ]

    page = _Page()
    page.feed(text)
    resolved = [urllib.parse.urljoin(url, s) for s in page.scripts]
    external = sorted({urllib.parse.urlsplit(u).hostname or "" for u in resolved + [urllib.parse.urljoin(url, i) for i in page.iframes + page.links]} - {host, ""})
    info = [
        f"Judul: {page.title.strip()[:120] or '(kosong)'}",
        f"{len(page.scripts)} skrip eksternal, {page.inline} skrip inline, {len(page.forms)} form, {len(page.iframes)} iframe, {page.images} gambar",
    ]
    if page.meta.get("generator"):
        info.append(f"Generator: {page.meta['generator']}")
    if external:
        info.append(f"Host lain yang dirujuk ({len(external)}): " + ", ".join(external[:15]) + (" ..." if len(external) > 15 else ""))
    sections.append(
        Section(
            "Halaman", headline=f"{len(page.scripts)} skrip, {len(page.forms)} form", summary=info, detail=external,
            source="HTML halaman utama saja, diurai tanpa dijalankan",
            limit="konten yang dibuat JavaScript saat berjalan tidak terlihat; skrip eksternal tidak diunduh", finding="turunan",
        )
    )
    inline = "\n".join(page.inline_text)
    marks = [f"{m} x{inline.count(m)}" for m in JS_MARKERS if m in inline]
    if resolved or marks:
        summary = resolved[:15] + ([f"... (+{len(resolved) - 15} lagi, lihat detail)"] if len(resolved) > 15 else [])
        if marks:
            summary.append("Penanda di skrip inline: " + ", ".join(marks))
        sections.append(
            Section(
                "Skrip", headline=f"{len(resolved)} skrip eksternal", summary=summary, detail=resolved,
                source="tag script dan teks skrip inline", limit="penanda hanya pencarian teks, bukan bukti perilaku", finding="turunan",
            )
        )
    if page.forms:
        rows = [f"{f['method']} {f['action'] or '(halaman ini)'}: {', '.join(f['fields']) or 'tanpa field'}" for f in page.forms]
        risky = [f for f in page.forms if any(x.endswith(":password") for x in f["fields"]) and f["method"] == "GET"]
        sections.append(
            Section(
                "Form", headline="Ada form password yang memakai GET" if risky else f"{len(rows)} form", summary=rows[:15], detail=rows,
                source="tag form dan input", limit="validasi dan pengiriman nyata bergantung JavaScript dan server", finding="turunan",
            )
        )
    found: list[str] = []
    for rx in ENDPOINT_RES:
        found += rx.findall(text)
    found = list(dict.fromkeys(found))
    if found:
        sections.append(
            Section(
                "Endpoint", headline=f"{len(found)} jalur mirip API", summary=found[:15] + ([f"... (+{len(found) - 15} lagi, lihat detail)"] if len(found) > 15 else []),
                detail=found, source="pencocokan regex jalur /api, /graphql, /rest, /vN di isi halaman",
                limit="hanya yang tertulis di halaman ini; belum tentu aktif atau bisa diakses", finding="dugaan",
            )
        )
    return Report(name, Kind.WEBSITE, len(body), hashlib.sha256(body).hexdigest(), sections)