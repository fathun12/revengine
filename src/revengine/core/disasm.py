"""Turn raw bytes into x86 instructions with capstone. Read-only: nothing is executed."""

from __future__ import annotations

import re

MAX_BYTES = 4096
ARCHS = ("x64", "x86", "arm64", "arm", "thumb")


def parse_hex(text: str) -> bytes:
    clean = re.sub(r"0[xX]|[\s,]", "", text)
    if not clean or len(clean) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", clean):
        raise ValueError("Byte harus berupa angka heks berpasangan, contoh: 55 48 89 e5 c3")
    data = bytes.fromhex(clean)
    if len(data) > MAX_BYTES:
        raise ValueError(f"Maksimal {MAX_BYTES} byte sekali bongkar")
    return data


def disassemble(data: bytes, base: int = 0, arch: str = "x64") -> list[str]:
    if arch not in ARCHS:
        raise ValueError("Arsitektur harus x64, x86, arm64, arm, atau thumb")
    try:
        import capstone
    except ImportError as exc:
        raise ValueError("Library capstone belum terpasang: jalankan  .\\.venv\\Scripts\\python.exe -m pip install capstone") from exc
    family, mode = {
        "x64": (capstone.CS_ARCH_X86, capstone.CS_MODE_64),
        "x86": (capstone.CS_ARCH_X86, capstone.CS_MODE_32),
        "arm64": (capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM),
        "arm": (capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM),
        "thumb": (capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB),
    }[arch]
    md = capstone.Cs(family, mode)
    rows, used = [], 0
    for ins in md.disasm(data, base):
        used += ins.size
        rows.append(f"{ins.address:#x}  {ins.bytes.hex():<20} {ins.mnemonic} {ins.op_str}".rstrip())
    if used < len(data):
        rows.append(f"({len(data) - used} byte terakhir tidak terbaca: awal mungkin tidak sejajar dengan batas instruksi)")
    return rows or ["Tidak ada instruksi yang bisa dibaca."]