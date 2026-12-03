"""Plan stage: which analyzers run for which file type. Add a row to add a tool."""

from __future__ import annotations

from types import ModuleType

from revengine.adapters import dotnet, electron, elf, firmware, gamemaker, ghidra, hardening, ilspy, jadx, macho, netcap, pe, pyc, pyinstaller, runtime, source, sqlite, strings, tauri
from revengine.core.detect import Kind

PLAN: dict[Kind, list[ModuleType]] = {
    Kind.PE_EXE: [pe, hardening, pyinstaller, dotnet, tauri, electron, gamemaker, strings],
    Kind.ASAR: [electron],
    Kind.PE_DLL: [pe, hardening, dotnet, strings],
    Kind.APK: [jadx],
    Kind.ELF: [elf, hardening, pyinstaller, strings],
    Kind.DEX: [strings],
    Kind.PYC: [pyc, strings],
    Kind.RUNTIME_LOG: [runtime],
    Kind.SOURCE_DIR: [source],
    Kind.MACHO: [macho, hardening, strings],
    Kind.SQLITE: [sqlite],
    Kind.FIRMWARE: [firmware, strings],
    Kind.HAR: [netcap],
    Kind.PCAP: [netcap],
    Kind.UNKNOWN: [strings],
}


# Slow, opt-in analysis chosen from the menu; runs after the quick analyzers.
DEEP: dict[Kind, list[ModuleType]] = {
    Kind.PE_EXE: [ghidra, ilspy],
    Kind.PE_DLL: [ghidra, ilspy],
    Kind.ELF: [ghidra],
}


def plan_for(kind: Kind, deep: bool = False) -> list[ModuleType]:
    return PLAN.get(kind, []) + (DEEP.get(kind, []) if deep else [])