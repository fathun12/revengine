# revengine

**Bahasa:** [Indonesia](#indonesia) | [English](#english)

---

## Indonesia

revengine (Reverse + Engine) adalah alat analisis biner otomatis berbasis Python. Satu perintah, pilih file, dan hasilnya berupa laporan padat yang bisa di-paste ke chat AI biasa atau dipanggil AI agent lewat MCP. Alat ini mengumpulkan bahan untuk analisis; ia tidak membuat trainer, cheat, atau bypass.

Proyek ini terinspirasi [REA (Reverse Engineer Anything)](https://github.com/morluto/rea). revengine adalah proyek terpisah yang masih berkembang dan belum menyamai cakupan REA.

### Fitur yang sudah terbukti

- Deteksi jenis file dari isinya (magic bytes), bukan dari nama.
- Laporan berlapis agar hemat token: ringkasan (Level 1) dan detail per bagian (Level 2). Tiap bagian memuat bukti, batasan, dan jenis temuan (pengamatan, turunan, dugaan, tidak diketahui).
- Prompt Lanjutan otomatis: tinggal paste ke chat AI, lalu AI memandu langkah demi langkah.
- Analisis cepat dan analisis dalam:

| Jenis | Analisis cepat | Analisis dalam |
|---|---|---|
| .exe / .dll (native) | header, bagian + entropi, import, export, strings | Ghidra: daftar fungsi, pseudocode, peta panggilan |
| .NET (.dll / .exe) | class, field, method, nama berbau trainer | ilspycmd: dekompilasi ke C# |
| .apk | JADX: manifest, izin, kode, endpoint | - |
| .so (ELF) | header, import, export, fungsi JNI | Ghidra |
| .pyc | versi Python, import, fungsi, string | - |
| Tauri / Electron | aset web tertanam, perintah invoke, IPC | - |
| GameMaker (data.win) | bagian data, nama aset, berkas JSON game | - |
| Proyek kode sumber | peta struktur, titik masuk, cetak biru fitur | - |

- Pembaca catatan runtime (runtime.log) dari plugin BepInEx `RevengineLogger` untuk game Unity Mono (hanya membaca dan mencatat). Saat ini terkunci pada satu game.
- Pengamat proses berjalan lewat Frida (daftar proses, modul, jejak satu fungsi, mode spawn, skrip `.js` sendiri dengan filter teks yang menolak skrip pengubah). Hanya mengamati.
- Pencari nilai memori (`memscan`), hanya membaca.
- Bundle bukti (JSON baku + digest SHA-256) dan pembanding dua laporan.
- Pemasang plugin yang aman (rencana, konfirmasi, cadangan, batalkan).
- Server MCP.

### Pemasangan

Kebutuhan: Windows, PowerShell 5.1, Python 3.10 atau lebih baru.

    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -e ".[dev]"

Alat opsional ditaruh di folder `tools\` (tidak ikut Git):

- Ghidra (`tools\ghidra\...\support\analyzeHeadless.bat`) dan JDK 25 (`tools\jdk25\...`). Ghidra wajib Java 25; hanya proses Ghidra yang memakainya, Java sistem tidak diubah.
- JADX (`tools\jadx\bin\jadx.bat`, cukup Java 17).
- ilspycmd (`tools\ilspy\ilspycmd.cmd`, butuh .NET SDK).

Cek hasil pemasangan lewat menu "Cek setup".

### Cara pakai

    .\.venv\Scripts\python.exe -m revengine

Pilih file, lalu "Analisis cepat" atau "Analisis dalam". Hasil ada di `workspace\<nama-file>-<8 huruf sha256>\`: `report.md`, `report.json`, `prompt.txt`, dan folder `detail\`. Paste isi `report.md` (atau Prompt Lanjutan) ke chat AI.

Perintah lain:

    .\.venv\Scripts\python.exe -m revengine.cli.compare_cli
    .\.venv\Scripts\python.exe -m revengine.cli.bundle_cli export <id>
    .\.venv\Scripts\python.exe -m revengine.cli.bundle_cli verify <berkas>
    .\.venv\Scripts\python.exe -m revengine.cli.frida_cli proses [filter]
    .\.venv\Scripts\python.exe -m revengine.cli.memscan_cli
    .\.venv\Scripts\python.exe -m revengine.mcp_server.server

Tes:

    .\.venv\Scripts\python.exe -m pytest -q

### Arsitektur

Satu pintu masuk, banyak pintu keluar. Semua logika ada di `core`; CLI dan server MCP hanya lapisan tipis yang memanggil fungsi inti yang sama.

1. Detect: kenali jenis file.
2. Plan: tabel "jenis file ke daftar adapter" di `core/registry.py`.
3. Run: tiap adapter memanggil tool eksternal.
4. Normalize: semua hasil menjadi satu bentuk `Report`.
5. Render: JSON, Markdown ringkas, dan Prompt Lanjutan.

Menambah tool baru: buat satu file di `src\revengine\adapters\` berisi `NAME`, `available()`, dan `run(path, report)`, lalu tambahkan satu baris di `core/registry.py`.

### Batasan

- Ghidra menolak file di atas 60 MB.
- Hanya Ghidra sebagai penyedia dekompilasi native; belum ada IDA, Hopper, gdb, atau rizin.
- Belum ada Mach-O, firmware, website, dan rekaman jaringan.
- Plugin runtime baru ada untuk Unity Mono (BepInEx) dan baru terbukti pada satu game.
- Tool MCP baru sebagian dibuktikan lewat CLI; belum semuanya diuji lewat AI agent.
- Hasil analisis otomatis bisa keliru; periksa kolom "Batasan" dan "Jenis temuan" di tiap bagian laporan.

### Penggunaan etis

Gunakan hanya pada perangkat lunak milik sendiri atau yang memang boleh dianalisis. Untuk game, hanya single-player atau offline. revengine tidak dimaksudkan dan tidak boleh dipakai untuk melewati anti-cheat game online.

### Lisensi

MIT. Lihat berkas `LICENSE`.

---

## English

revengine (Reverse + Engine) is an automated binary analysis tool written in Python. One command, pick a file, and you get a compact report you can paste into an ordinary AI chat or let an AI agent call through MCP. It gathers material for analysis; it does not build trainers, cheats, or bypasses.

It is inspired by [REA (Reverse Engineer Anything)](https://github.com/morluto/rea). revengine is a separate, still-growing project and does not yet match REA's coverage.

### Proven features

- File type detection from content (magic bytes), not file names.
- Layered reports to save tokens: a summary (Level 1) and per-section details (Level 2). Each section carries evidence, limits, and a finding type (observation, derived, guess, unknown).
- Automatic "Follow-up Prompt" (Prompt Lanjutan, written in Indonesian): paste it into an AI chat and the AI guides you step by step.
- Quick and deep analysis:

| Type | Quick analysis | Deep analysis |
|---|---|---|
| .exe / .dll (native) | headers, sections + entropy, imports, exports, strings | Ghidra: function list, pseudocode, call map |
| .NET (.dll / .exe) | classes, fields, methods, trainer-like names | ilspycmd: decompile to C# |
| .apk | JADX: manifest, permissions, code, endpoints | - |
| .so (ELF) | headers, imports, exports, JNI functions | Ghidra |
| .pyc | Python version, imports, functions, strings | - |
| Tauri / Electron | embedded web assets, invoke commands, IPC | - |
| GameMaker (data.win) | data chunks, asset names, game JSON files | - |
| Source projects | structure map, entry points, feature blueprint | - |

- Reader for runtime logs (runtime.log) from the `RevengineLogger` BepInEx plugin for Unity Mono games (read-only logging). Currently tied to one game.
- Running-process observer via Frida (process list, modules, single-function trace, spawn mode, your own `.js` scripts behind a text filter that rejects scripts that modify the process). Observation only.
- Memory value scanner (`memscan`), read-only.
- Evidence bundles (canonical JSON + SHA-256 digest) and a two-report comparison.
- Safe plugin installer (plan, confirmation, backup, undo).
- MCP server.

### Installation

Requirements: Windows, PowerShell 5.1, Python 3.10 or newer.

    python -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -e ".[dev]"

Optional tools go in the `tools\` folder (not tracked by Git):

- Ghidra (`tools\ghidra\...\support\analyzeHeadless.bat`) and JDK 25 (`tools\jdk25\...`). Ghidra requires Java 25; only the Ghidra process uses it, the system Java is untouched.
- JADX (`tools\jadx\bin\jadx.bat`, Java 17 is enough).
- ilspycmd (`tools\ilspy\ilspycmd.cmd`, needs the .NET SDK).

Verify the setup with the "Cek setup" (setup check) menu item.

### Usage

    .\.venv\Scripts\python.exe -m revengine

Pick a file, then "Analisis cepat" (quick) or "Analisis dalam" (deep). Output goes to `workspace\<file-name>-<first 8 chars of sha256>\`: `report.md`, `report.json`, `prompt.txt`, and a `detail\` folder. Paste `report.md` (or the Follow-up Prompt) into an AI chat. Note that the CLI text is in Indonesian.

Other commands:

    .\.venv\Scripts\python.exe -m revengine.cli.compare_cli
    .\.venv\Scripts\python.exe -m revengine.cli.bundle_cli export <id>
    .\.venv\Scripts\python.exe -m revengine.cli.bundle_cli verify <file>
    .\.venv\Scripts\python.exe -m revengine.cli.frida_cli proses [filter]
    .\.venv\Scripts\python.exe -m revengine.cli.memscan_cli
    .\.venv\Scripts\python.exe -m revengine.mcp_server.server

Tests:

    .\.venv\Scripts\python.exe -m pytest -q

### Architecture

One entry point, many front-ends. All logic lives in `core`; the CLI and the MCP server are thin layers calling the same core functions.

1. Detect: identify the file type.
2. Plan: a "file type to adapter list" table in `core/registry.py`.
3. Run: each adapter calls external tools.
4. Normalize: all results become one `Report` shape.
5. Render: JSON, compact Markdown, and the Follow-up Prompt.

Adding a tool: create one file in `src\revengine\adapters\` with `NAME`, `available()`, and `run(path, report)`, then add one line to `core/registry.py`.

### Limitations

- Ghidra rejects files above 60 MB.
- Ghidra is the only native decompilation provider; no IDA, Hopper, gdb, or rizin yet.
- No Mach-O, firmware, website, or network capture support yet.
- The runtime plugin exists only for Unity Mono (BepInEx) and has been proven on a single game.
- MCP tools have been partly verified through the CLI; not all have been tested through an AI agent.
- Automated analysis can be wrong; check the "Batasan" (limits) and "Jenis temuan" (finding type) lines in each report section.

### Ethical use

Use only on software you own or are allowed to analyze. For games, single-player or offline only. revengine is not intended for, and must not be used for, bypassing anti-cheat in online games.

### License

MIT. See the `LICENSE` file.