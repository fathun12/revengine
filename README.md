# revengine

Mesin analisis biner otomatis (Reverse + Engine). Satu perintah, pilih file, dan hasilnya berupa laporan padat yang siap di-paste ke chat AI atau dipanggil langsung oleh AI agent lewat MCP.

## Fitur

- Mengenali jenis file dari isinya (magic bytes), bukan dari nama.
- Laporan berlapis agar hemat token: ringkasan (Level 1) dan detail per bagian (Level 2, diminta bila perlu).
- Prompt Lanjutan otomatis: tinggal paste ke chat AI, lalu AI memandu langkah demi langkah.
- Server MCP untuk OpenCode, Cline, Claude Code, dan agent lain.

## Jenis file

| Jenis | Analisis cepat | Analisis dalam |
|---|---|---|
| .exe / .dll | header, bagian + entropi, import mencurigakan, export, overlay, strings | Ghidra (fungsi + pseudocode) |
| .apk | JADX: manifest, izin, kode, URL dan endpoint | - |
| .so (ELF) | header, bagian + entropi, import, export, fungsi JNI, strings | Ghidra |
| .pyc | versi Python, import, fungsi | - |
| .dex dan lainnya | strings | - |

## Kebutuhan

- Windows, Python 3.10 atau lebih baru.
- Folder `tools\` (tidak ikut Git) berisi:
  - `tools\jadx\bin\jadx.bat` (butuh Java 17)
  - `tools\ghidra\ghidra_*\support\analyzeHeadless.bat` dan `tools\jdk25\jdk-*` (Ghidra wajib Java 25; hanya dipakai untuk proses Ghidra, Java sistem tidak diubah)

## Pemasangan

    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -e ".[dev]"

## Cara pakai

    .\.venv\Scripts\python.exe -m revengine

Pilih file, lalu pilih "Analisis cepat" atau "Analisis dalam". Hasil ada di `workspace\<nama-file>-<8 huruf sha256>\`: `report.md`, `report.json`, `prompt.txt`, dan folder `detail\`.

## Server MCP

    .\.venv\Scripts\python.exe -m revengine.mcp_server.server

Tool yang tersedia: `analyze_file`, `get_section`, `list_reports`.

## Tes

    .\.venv\Scripts\python.exe -m pytest -q

## Menambah tool baru

Buat satu file di `src\revengine\adapters\` berisi `NAME`, `available()`, dan `run(path, report)` yang menambah `Section` ke `report.sections`, lalu tambahkan satu baris di `src\revengine\core\registry.py`.
