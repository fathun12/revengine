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

    kind = _pe(head) or _elf(head)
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