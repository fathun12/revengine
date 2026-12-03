"""Decompile an APK with JADX, then summarize manifest, permissions, code and endpoints."""

from __future__ import annotations

import re
import subprocess
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

from revengine.core.config import TOOLS
from revengine.core.report import Report, Section

NAME = "jadx"
JADX = TOOLS / "jadx" / "bin" / "jadx.bat"
TIMEOUT = 900
MAX_DETAIL = 20000
ANDROID = "{http://schemas.android.com/apk/res/android}"

SENSITIVE = {
    "READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_CONTACTS", "WRITE_CONTACTS", "READ_CALL_LOG",
    "RECORD_AUDIO", "CAMERA", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
    "ACCESS_BACKGROUND_LOCATION", "READ_PHONE_STATE", "READ_EXTERNAL_STORAGE",
    "WRITE_EXTERNAL_STORAGE", "MANAGE_EXTERNAL_STORAGE", "SYSTEM_ALERT_WINDOW",
    "REQUEST_INSTALL_PACKAGES", "BIND_ACCESSIBILITY_SERVICE", "READ_CALENDAR",
    "GET_ACCOUNTS", "QUERY_ALL_PACKAGES",
}
LIB_DIRS = (
    "androidx/", "android/", "kotlin/", "kotlinx/", "org/jetbrains/", "com/google/android/",
    "com/google/protobuf/", "com/google/gson/", "okhttp3/", "okio/", "retrofit2/",
)
NOISE_HOSTS = {
    "schemas.android.com", "www.w3.org", "xmlpull.org", "www.xmlpull.org", "www.apache.org",
    "apache.org", "developer.android.com", "ns.adobe.com", "java.sun.com", "schemas.microsoft.com",
}
URL_RE = re.compile(r"https?://[^\s\"'<>\\)]+")
RETROFIT_RE = re.compile(r'@(GET|POST|PUT|DELETE|PATCH|HEAD)\("([^"]*)"\)')


def available() -> bool:
    return JADX.is_file()


def _run_killing_children(command: list[str]) -> str:
    """Run JADX; on timeout or Ctrl+C also kill the Java process that jadx.bat started."""
    proc = subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace"
    )
    try:
        log, _ = proc.communicate(timeout=TIMEOUT)
    except BaseException:
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True)
        raise
    return log


def run(path: Path, report: Report) -> None:
    out = (report.workdir or path.parent) / "jadx"
    out.mkdir(parents=True, exist_ok=True)
    log = _run_killing_children([str(JADX), "-d", str(out), str(path)])
    if not (out / "resources" / "AndroidManifest.xml").is_file() and not (out / "sources").is_dir():
        raise RuntimeError("JADX tidak menghasilkan apa pun. Akhir log: " + log[-300:].strip())
    found = re.search(r"finished with errors, count: (\d+)", log)
    report.sections += summarize(out, int(found.group(1)) if found else 0)


def summarize(out: Path, jadx_errors: int = 0) -> list[Section]:
    """Turn a JADX output folder into report sections. Pure function, easy to test."""
    sections: list[Section] = []
    package = ""
    manifest_file = out / "resources" / "AndroidManifest.xml"
    if manifest_file.is_file():
        manifest, permissions, package = _manifest(ET.parse(manifest_file).getroot())
        sections += [manifest, permissions]
    sections += [_code(out / "sources", package, jadx_errors), _endpoints(out)]
    return sections


def _a(element: ET.Element | None, name: str) -> str | None:
    return element.get(ANDROID + name) if element is not None else None


def _launcher(app: ET.Element) -> str:
    for element in app.findall("activity") + app.findall("activity-alias"):
        for intent in element.findall("intent-filter"):
            actions = {_a(x, "name") for x in intent.findall("action")}
            categories = {_a(x, "name") for x in intent.findall("category")}
            if "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in categories:
                return _a(element, "name") or "?"
    return "tidak ada"


def _manifest(root: ET.Element) -> tuple[Section, Section, str]:
    package = root.get("package", "?")
    version_name = _a(root, "versionName") or "?"
    sdk = root.find("uses-sdk")
    app = root.find("application")
    if app is None:
        app = ET.Element("application")

    counts: list[str] = []
    exported: list[str] = []
    for tag in ("activity", "service", "receiver", "provider"):
        items = app.findall(tag)
        counts.append(f"{len(items)} {tag}")
        exported += [_a(i, "name") or "?" for i in items if _a(i, "exported") == "true"]

    debuggable = _a(app, "debuggable") == "true"
    summary = [
        f"Package: {package}",
        f"Versi: {version_name} (code {_a(root, 'versionCode') or '?'})",
        f"SDK minimal {_a(sdk, 'minSdkVersion') or '?'}, target {_a(sdk, 'targetSdkVersion') or '?'}",
        f"Activity utama: {_launcher(app)}",
        "Komponen: " + ", ".join(counts),
    ]
    if exported:
        more = " ..." if len(exported) > 8 else ""
        summary.append(f"Komponen terbuka (exported=true) {len(exported)}: {', '.join(exported[:8])}{more}")
    if debuggable:
        summary.append("debuggable=true (aplikasi bisa di-debug, biasanya hanya build percobaan)")
    if _a(app, "usesCleartextTraffic") == "true":
        summary.append("usesCleartextTraffic=true (boleh HTTP tanpa enkripsi)")
    if _a(app, "allowBackup") == "true":
        summary.append("allowBackup=true (data aplikasi bisa dicadangkan lewat adb)")

    headline = f"{package} v{version_name}" + (" · DEBUGGABLE" if debuggable else "")
    manifest = Section(
        "Manifest",
        headline=headline,
        summary=summary,
        source="resources\\AndroidManifest.xml hasil JADX",
        limit="manifest bisa diubah saat build; komponen exported belum tentu bisa disalahgunakan",
        finding="pengamatan",
    )
    return manifest, _permissions(root), package


def _permissions(root: ET.Element) -> Section:
    full = [
        _a(e, "name") or ""
        for e in root.findall("uses-permission") + root.findall("uses-permission-sdk-23")
    ]
    full = [p for p in full if p]
    short = [p.removeprefix("android.permission.") for p in full]
    sensitive = [p for p in short if p in SENSITIVE]
    others = [p for p in short if p not in SENSITIVE]

    summary = [f"Total {len(short)} izin"]
    if sensitive:
        summary.append(f"Sensitif ({len(sensitive)}): {', '.join(sensitive)}")
    if others:
        more = " ..." if len(others) > 15 else ""
        summary.append(f"Lainnya ({len(others)}): {', '.join(others[:15])}{more}")

    headline = f"{len(short)} izin"
    if sensitive:
        headline += f", {len(sensitive)} sensitif ({', '.join(sensitive[:3])})"
    return Section(
        "Izin",
        headline=headline,
        summary=summary,
        detail=full,
        source="elemen uses-permission di AndroidManifest.xml",
        limit="izin yang diminta belum tentu dipakai; daftar sensitif adalah pilihan kami, bukan standar",
        finding="turunan",
    )


def _code(src: Path, package: str, errors: int) -> Section:
    files = sorted(p.relative_to(src) for p in src.rglob("*.java")) if src.is_dir() else []
    groups = Counter(".".join(f.parent.parts[:3]) or "(root)" for f in files)
    prefix = package.replace(".", "/") + "/" if package else ""
    own = sum(1 for f in files if prefix and f.as_posix().startswith(prefix))

    summary = [f"{len(files)} file Java hasil dekompilasi"]
    if package:
        summary.append(f"{own} di paket aplikasi ({package})")
    if groups:
        summary.append("Paket terbanyak: " + ", ".join(f"{name} ({n})" for name, n in groups.most_common(6)))
    if errors:
        summary.append(f"{errors} kelas gagal didekompilasi penuh, kodenya bisa tidak lengkap")
    return Section(
        "Kode",
        headline=f"{len(files)} kelas Java didekompilasi",
        summary=summary,
        detail=[f.as_posix() for f in files[:MAX_DETAIL]],
        source="folder sources\\ hasil JADX",
        limit="hasil dekompilasi bisa tidak lengkap atau salah; kode yang diacak (obfuscation) sulit dibaca",
        finding="turunan",
    )


def _host(url: str) -> str:
    match = re.match(r"https?://([^/:?#]+)", url)
    return match.group(1).lower() if match else ""


def _endpoints(out: Path) -> Section:
    src = out / "sources"
    files = (
        [p for p in src.rglob("*.java") if not p.relative_to(src).as_posix().startswith(LIB_DIRS)]
        if src.is_dir()
        else []
    )
    files += list((out / "resources" / "res").glob("values*/strings.xml"))

    urls: dict[str, None] = {}
    calls: dict[str, None] = {}
    for f in files:
        text = f.read_text(encoding="utf-8", errors="ignore")
        for url in URL_RE.findall(text):
            url = url.rstrip(".,;")
            host = _host(url)
            if "." in host and host not in NOISE_HOSTS:
                urls[url] = None
        for verb, route in RETROFIT_RE.findall(text):
            calls[f"{verb} {route}"] = None

    hosts = Counter(_host(u) for u in urls)
    summary = ["Kode pustaka umum (androidx, kotlin, dll.) dilewati agar hasil tidak berisik"]
    if hosts:
        summary.append("Host: " + ", ".join(f"{h} ({n})" for h, n in hosts.most_common(10)))
    if urls:
        summary.append(f"URL ({len(urls)}): " + " | ".join(list(urls)[:8]))
    if calls:
        summary.append(f"Retrofit ({len(calls)}): " + " | ".join(list(calls)[:8]))

    if urls or calls:
        headline = f"{len(urls)} URL dan {len(calls)} endpoint Retrofit ditemukan"
    else:
        headline = "Tidak ada URL/endpoint terbaca di kode aplikasi"
    return Section(
        "Endpoint",
        headline=headline,
        summary=summary,
        detail=[*urls, "", *calls],
        source="URL dan anotasi Retrofit dicari dengan regex di kode aplikasi dan strings.xml",
        limit="pustaka umum dilewati; alamat yang disusun saat berjalan atau dienkripsi tidak terlihat",
        finding="turunan",
    )