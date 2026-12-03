# revengine

Automated binary analysis engine for Windows. Point it at a file, get a compact report you can paste into any chat AI, plus a ready-made follow-up prompt that walks you through the next steps.

Pure Python core, read-only analysis, no account, no cloud. Built for people who use an ordinary chat AI instead of a paid coding agent, and also exposes an MCP server for agents.

## What it does

- **Detects** the file type from its content (magic bytes), not its name.
- **Plans** which analyzers to run for that type and runs them.
- **Normalizes** every result into one report model, with an evidence source, a limit ("what this does NOT prove"), and a finding label: observation, derived, guess, or unknown.
- **Renders** a short Markdown report (Level 1), full details saved separately (Level 2), JSON, and a follow-up prompt.

## Supported formats

- **Native:** Windows PE (.exe/.dll: imports, exports, hardening, signature block, imphash), Linux ELF (.so, kernel modules .ko, DWARF debug info), macOS Mach-O (thin and universal).
- **Android:** APK (signature v1/v2/v3, JADX decompilation).
- **.NET:** metadata via dnfile, decompilation via ILSpy.
- **Python:** .pyc and PyInstaller bundles (list and extract).
- **Languages and frameworks:** Go (build info), Rust (cargo-auditable), Electron (app.asar, fuses, versions), Tauri, Flutter, Deno, GameMaker, Godot (.pck), Unity IL2CPP metadata.
- **Data and models:** WebAssembly, GGUF and safetensors (headers), SQLite.
- **Archives and packages:** zip, jar, tar, ar/deb, NuGet, VSIX. Windows shortcuts (.lnk).
- **Firmware images:** signatures and entropy map.
- **Network:** HAR files, PCAP/PCAPNG, and a web page from a URL.
- **Source projects:** folder, zip, or GitHub URL.
- **Runtime:** observation of a running process with Frida (read-only scripts only), disassembly with capstone.

## Analysis levels

- **Quick analysis:** fast, pure Python, runs on every file.
- **Deep analysis:** Ghidra headless (and ILSpy for .NET). Slow, opt-in from the menu.

## Install

Windows, Python 3.10 or newer.

1. Create a virtual environment: `python -m venv .venv`
2. Install: `.\.venv\Scripts\python.exe -m pip install -e .[dev]`
3. Run the menu: `.\.venv\Scripts\revengine.exe`

Optional external tools go in the `tools` folder (the menu item "Cek setup" tells you what is missing): JDK 25 and Ghidra for deep analysis, JADX for APK, ilspycmd for .NET.

## Output

Each analysis writes a folder `workspace\<file>-<first 8 of sha256>\` with `report.md`, `report.json`, `prompt.txt`, and a `detail` folder. Copy `prompt.txt` into a chat AI and fill in your goal.

## MCP server

The `mcp_server` package exposes the same core to AI agents (tools such as `analyze_file`, `get_section`, `list_reports`). Logic lives in the core; the CLI and MCP server are thin front-ends.

## Limits

- New adapters are tested with synthetic data; testing on real files is still in progress.
- Signatures are detected, not verified. Names and categories are derived from patterns, not proof of intent.
- Each report section states its own limit. Read it before drawing a conclusion.

## Responsible use

For software you own or are allowed to analyze, and for offline or single-player games. revengine does not build trainers and does not bypass anti-cheat in online games.

## License

MIT. See `LICENSE`.