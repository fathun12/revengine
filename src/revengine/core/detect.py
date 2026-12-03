"""Identify a file's type from its content (magic bytes), not its name."""

from __future__ import annotations

import zipfile
from enum import Enum
from pathlib import Path


class Kind(Enum):
    """Each value is the friendly label shown to the user."""

    PE_EXE = "Program Windows (.exe)"
    PE_DLL = "Library Windows (.dll)"
    ELF = "Program/library Linux (ELF, .so)"
    APK = "Aplikasi Android (.apk)"
    DEX = "Kode Android (.dex)"
    JAR = "Java Archive (.jar)"
    PYC = "Python terkompilasi (.pyc)"
    ASAR = "Arsip aplikasi Electron (.asar)"
    RUNTIME_LOG = "Catatan runtime revengine (runtime.log)"
    MACHO = "Program/library macOS (Mach-O)"
    FIRMWARE = "Firmware atau image perangkat"
    HAR = "Rekaman jaringan browser (HAR)"
    PCAP = "Rekaman paket jaringan (PCAP)"
    WEBSITE = "Website (dari URL)"
    SQLITE = "Database SQLite"
    WASM = "Modul WebAssembly (.wasm)"
    GGUF = "Model AI (GGUF)"
    SAFETENSORS = "Model AI (safetensors)"
    IL2CPP_META = "Metadata Unity IL2CPP (global-metadata.dat)"
    LABVIEW = "File LabVIEW (.vi, .ctl, .llb)"
    TAR = "Arsip TAR"
    AR = "Arsip AR atau paket Debian (.deb)"
    GODOT_PCK = "Paket game Godot (.pck)"
    LNK = "Pintasan Windows (.lnk)"
    BEAM = "Modul Erlang (.beam)"
    IPS = "Laporan crash Apple (.ips)"
    IMAGE4 = "Kontainer Apple Image4 (.im4p, .img4, .im4m)"
    ZIP = "Arsip ZIP biasa"
    SOURCE_DIR = "Folder proyek kode sumber"
    UNKNOWN = "Tidak dikenali"


HEAD_SIZE = 4096


def detect(path: str | Path) -> Kind:
    path = Path(path)
    if path.is_dir():
        return Kind.SOURCE_DIR
    with path.open("rb") as f:
        head = f.read(HEAD_SIZE)

    kind = _pe(head) or _elf(head) or _macho(head) or _pcap(head) or _firmware(head) or _har(head) or _sqlite(head) or _ips(head) or _image4(head) or _blob(head, path)
    if kind:
        return kind
    if head.startswith(b"dex\n"):
        return Kind.DEX
    if head.lstrip(b"\xef\xbb\xbf").startswith(b"# revengine runtime log"):
        return Kind.RUNTIME_LOG
    if head[:4] == b"\x04\x00\x00\x00" and head[16:17] == b"{":
        return Kind.ASAR
    if head.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return _zip(path)
    if path.suffix.lower() == ".pyc" and head[2:4] == b"\r\n":
        return Kind.PYC
    return Kind.UNKNOWN


def _pe(head: bytes) -> Kind | None:
    if head[:2] != b"MZ" or len(head) < 0x40:
        return None
    offset = int.from_bytes(head[0x3C:0x40], "little")
    if offset + 24 > len(head) or head[offset : offset + 4] != b"PE\0\0":
        return None
    characteristics = int.from_bytes(head[offset + 22 : offset + 24], "little")
    return Kind.PE_DLL if characteristics & 0x2000 else Kind.PE_EXE


def _elf(head: bytes) -> Kind | None:
    if head[:4] != b"\x7fELF" or len(head) < 18:
        return None
    return Kind.ELF


MACHO_MAGIC = (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")
FAT_MAGIC = (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")
PCAP_MAGIC = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a")
FIRMWARE_MAGIC = (b"\x27\x05\x19\x56", b"hsqs", b"sqsh", b"UBI#", b"ANDROID!")


def _macho(head: bytes) -> Kind | None:
    if head[:4] in MACHO_MAGIC:
        return Kind.MACHO
    # Java class files share the fat magic; there the next number is a version of 45 or more
    if head[:4] in FAT_MAGIC and 0 < int.from_bytes(head[4:8], "big") < 30:
        return Kind.MACHO
    return None


def _pcap(head: bytes) -> Kind | None:
    return Kind.PCAP if head[:4] in PCAP_MAGIC else None


def _firmware(head: bytes) -> Kind | None:
    return Kind.FIRMWARE if head.startswith(FIRMWARE_MAGIC) else None


def _har(head: bytes) -> Kind | None:
    text = head.lstrip(b"\xef\xbb\xbf").lstrip()
    return Kind.HAR if text[:1] == b"{" and b'"log"' in text[:200] else None


def _sqlite(head: bytes) -> Kind | None:
    return Kind.SQLITE if head.startswith(b"SQLite format 3\x00") else None


def _ips(head: bytes) -> Kind | None:
    text = head.lstrip(b"\xef\xbb\xbf")
    end = text.find(b"\n")
    first = text[:end] if end > 0 else b""
    return Kind.IPS if first.startswith(b"{") and b'"bug_type"' in first else None


def _image4(head: bytes) -> Kind | None:
    if len(head) < 16 or head[0] != 0x30:
        return None
    pos = 2 + (head[1] & 0x7F if head[1] & 0x80 else 0)
    return Kind.IMAGE4 if head[pos : pos + 6] in (b"\x16\x04IM4P", b"\x16\x04IMG4", b"\x16\x04IM4M") else None


def _blob(head: bytes, path: Path) -> Kind | None:
    if head.startswith(b"\0asm"):
        return Kind.WASM
    if head.startswith(b"GGUF"):
        return Kind.GGUF
    if head.startswith(b"\xaf\x1b\xb1\xfa"):
        return Kind.IL2CPP_META
    if head[257:262] == b"ustar":
        return Kind.TAR
    if head.startswith(b"!<arch>\n"):
        return Kind.AR
    if head[:6] == b"RSRC\r\n" and head[12:16] == b"LBVW":
        return Kind.LABVIEW
    if head.startswith(b"FOR1") and head[8:12] == b"BEAM":
        return Kind.BEAM
    if head.startswith(b"GDPC"):
        return Kind.GODOT_PCK
    if head.startswith(b"L\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"):
        return Kind.LNK
    if len(head) > 10 and head[8:10] in (b'{"', b"{}"):
        n = int.from_bytes(head[:8], "little")
        if 2 <= n <= 100_000_000 and n + 8 <= path.stat().st_size:
            return Kind.SAFETENSORS
    return None


def _zip(path: Path) -> Kind:
    try:
        with zipfile.ZipFile(path) as z:
            names = z.namelist()
    except zipfile.BadZipFile:
        return Kind.ZIP
    if "AndroidManifest.xml" in names:
        return Kind.APK
    if any(n.endswith(".class") for n in names):
        return Kind.JAR
    return Kind.ZIP