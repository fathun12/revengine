"""Plan stage: which analyzers run for which file type. Add a row to add a tool."""

from __future__ import annotations

from types import ModuleType

from revengine.adapters import apksig, archive, beam, deb, deno, dotnet, dwarf, electron, electronfuse, elf, entrydisasm, firmware, flutter, gamemaker, ghidra, go, godotpck, hardening, il2cpp, ilspy, jadx, kernelmod, labview, lnk, macho, model, netcap, nupkg, ocilayout, pe, pecert, pyc, pyinstaller, runtime, rust, source, sqlite, strings, tauri, vsix, wasm, yarascan
from revengine.adapters import appleips, cppsource, elfnotes, image4
from revengine.core.detect import Kind

PLAN: dict[Kind, list[ModuleType]] = {
    Kind.PE_EXE: [pe, pecert, hardening, entrydisasm, pyinstaller, go, rust, dotnet, tauri, electron, electronfuse, gamemaker, godotpck, deno, flutter, labview, yarascan, strings],
    Kind.ASAR: [electron],
    Kind.PE_DLL: [pe, pecert, hardening, entrydisasm, go, dotnet, yarascan, strings],
    Kind.APK: [apksig, jadx, flutter],
    Kind.ELF: [elf, elfnotes, hardening, entrydisasm, dwarf, kernelmod, pyinstaller, go, rust, electronfuse, godotpck, deno, flutter, yarascan, strings],
    Kind.DEX: [strings],
    Kind.PYC: [pyc, strings],
    Kind.RUNTIME_LOG: [runtime],
    Kind.SOURCE_DIR: [source, cppsource, ocilayout],
    Kind.MACHO: [macho, hardening, entrydisasm, go, rust, electronfuse, yarascan, strings],
    Kind.SQLITE: [sqlite],
    Kind.WASM: [wasm, strings],
    Kind.GGUF: [model],
    Kind.SAFETENSORS: [model],
    Kind.IL2CPP_META: [il2cpp],
    Kind.LABVIEW: [labview, strings],
    Kind.TAR: [archive],
    Kind.AR: [archive, deb],
    Kind.ZIP: [archive, nupkg, vsix],
    Kind.BEAM: [beam, strings],
    Kind.JAR: [archive],
    Kind.GODOT_PCK: [godotpck],
    Kind.LNK: [lnk],
    Kind.FIRMWARE: [firmware, strings],
    Kind.HAR: [netcap],
    Kind.PCAP: [netcap],
    Kind.IPS: [appleips],
    Kind.IMAGE4: [image4, strings],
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