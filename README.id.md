# revengine

Mesin analisis biner otomatis untuk Windows. Arahkan ke sebuah file, dapatkan laporan padat yang bisa langsung di-paste ke chat AI apa pun, plus prompt lanjutan siap pakai yang memandu langkah berikutnya.

Inti Python murni, analisis hanya membaca, tanpa akun, tanpa cloud. Dibuat untuk pengguna chat AI biasa (bukan agen berbayar), dan juga menyediakan server MCP untuk agen.

## Apa yang dilakukan

- **Mengenali** jenis file dari isinya (magic bytes), bukan dari namanya.
- **Merencanakan** analyzer mana yang dijalankan untuk jenis itu, lalu menjalankannya.
- **Menyeragamkan** semua hasil ke satu bentuk laporan, lengkap dengan sumber bukti, batas ("apa yang TIDAK dibuktikan"), dan penanda jenis temuan: pengamatan, turunan, dugaan, atau tidak diketahui.
- **Menyajikan** laporan Markdown ringkas (Level 1), detail lengkap disimpan terpisah (Level 2), JSON, dan prompt lanjutan.

## Format yang didukung

- **Native:** PE Windows (.exe/.dll: import, export, hardening, blok tanda tangan, imphash), ELF Linux (.so, modul kernel .ko, info debug DWARF), Mach-O macOS (thin dan universal).
- **Android:** APK (tanda tangan v1/v2/v3, dekompilasi JADX).
- **.NET:** metadata lewat dnfile, dekompilasi lewat ILSpy.
- **Python:** .pyc dan bundel PyInstaller (daftar dan ekstrak).
- **Bahasa dan framework:** Go (build info), Rust (cargo-auditable), Electron (app.asar, fuse, versi), Tauri, Flutter, Deno, GameMaker, Godot (.pck), metadata Unity IL2CPP.
- **Data dan model:** WebAssembly, GGUF dan safetensors (header), SQLite.
- **Arsip dan paket:** zip, jar, tar, ar/deb, NuGet, VSIX. Pintasan Windows (.lnk).
- **Image firmware:** tanda tangan dan peta entropi.
- **Jaringan:** berkas HAR, PCAP/PCAPNG, dan halaman web dari URL.
- **Proyek kode sumber:** folder, zip, atau URL GitHub.
- **Runtime:** pengamatan proses berjalan dengan Frida (hanya skrip baca), pembongkaran instruksi dengan capstone.

## Tingkat analisis

- **Analisis cepat:** cepat, Python murni, jalan di setiap file.
- **Analisis dalam:** Ghidra headless (dan ILSpy untuk .NET). Lambat, dipilih sendiri dari menu.

## Pasang

Windows, Python 3.10 atau lebih baru.

1. Buat virtual env: `python -m venv .venv`
2. Pasang: `.\.venv\Scripts\python.exe -m pip install -e .[dev]`
3. Jalankan menu: `.\.venv\Scripts\revengine.exe`

Tool eksternal opsional ditaruh di folder `tools` (menu "Cek setup" memberi tahu apa yang belum ada): JDK 25 dan Ghidra untuk analisis dalam, JADX untuk APK, ilspycmd untuk .NET.

## Hasil

Tiap analisis menulis folder `workspace\<nama-file>-<8 huruf pertama sha256>\` berisi `report.md`, `report.json`, `prompt.txt`, dan folder `detail`. Salin `prompt.txt` ke chat AI lalu isi tujuanmu.

## Server MCP

Paket `mcp_server` membuka inti yang sama untuk agen AI (tool seperti `analyze_file`, `get_section`, `list_reports`). Logika ada di inti; CLI dan server MCP hanya lapisan tipis.

## Batasan

- Adapter baru baru diuji dengan data tiruan; uji pada berkas nyata masih berjalan.
- Tanda tangan hanya dideteksi, tidak diverifikasi. Nama dan kategori diturunkan dari pola, bukan bukti niat.
- Tiap bagian laporan menyebut batasnya sendiri. Baca sebelum menyimpulkan.

## Penggunaan yang bertanggung jawab

Untuk perangkat lunak milik sendiri atau yang boleh dianalisis, dan game offline atau single-player. revengine tidak membuat trainer dan tidak membypass anti-cheat game online.

## Lisensi

MIT. Lihat `LICENSE`.