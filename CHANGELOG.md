# Changelog

Semua perubahan penting pada proyek ini didokumentasikan di file ini.
Format mengikuti [Keep a Changelog](https://keepachangelog.com/id/1.1.0/),
versi mengikuti [Semantic Versioning](https://semver.org/lang/id/).

## [1.0.0] — 2026-12-02

Rilis stabil pertama: **hashcat ter-embed di dalam EXE**, UI baru, ekstraksi arsip,
dan mode terminal.

### Ditambahkan

- **Hashcat ter-embed** — `hashcat.exe`, DLL, `modules/` (13000/23700/23800/12500),
  `OpenCL/`, dan `rules/best66.rule` ikut di dalam EXE. Tab **Hashcat (GPU)** siap
  pakai tanpa instalasi.
- **Mode terminal** — `Unlocker-advanced.exe --crack-hashcat` menerima hash lewat
  argumen atau stdin, mencetak password ke konsol.
- **Ekstraksi arsip** — tombol _Ekstrak arsip…_ memanggil UnRAR/7-Zip dengan log
  progres, mendeteksi tool di `UNRAR_PATH`, `PATH`, dan lokasi instalasi umum.
- **UI baru** — tema terang (Segoe UI), header gelap dengan chip status self-test &
  hashcat, kartu info arsip, notebook 3 tab (Serangan CPU / Hashcat / Log & Hasil),
  status bar, dialog hasil, tombol salin password.
- `docs/SDLC.md` — dokumen siklus hidup pengembangan (analisis → desain → bangun →
  uji → rilis), matriks uji, prosedur rilis, backlog.
- `docs/ARCHITECTURE.md` — referensi format hash, layout header, jebakan hashcat.
- `docs/screenshots/` — tangkapan layar tab Hashcat dan Log.
- `tools/test_hashcat_format.py` — regression test yang memanggil hashcat asli:
  `$rar5$` wajib diterima `-m 13000` dan ditolak `-m 23700`.
- `unlocker.hashcat_crack.validate_hash_line()` — validasi panjang salt/IV/PswCheck
  sebelum hashcat dijalankan, dengan pesan Bahasa Indonesia.

### Diperbaiki

- **Bug utama: mode hashcat salah.** `$rar5$` dijalankan dengan `-m 23700`
  (= `RAR3-p`, bukan RAR5) sehingga hashcat menolak dengan
  `Separator unmatched (expected '*')` dan `No hashes loaded`. Mode kini dipilih
  otomatis dari prefix: `$rar5$` → 13000, `$RAR3$` → 23700, `$RAR$` → 12500.
- **Typo IV di dokumentasi** `5f50f4f3acceb78963377c06724e7cb7f` (33 hex / 16,5 byte)
  → `5f50f4f3acceb789637c06724e7cb77f` (16 byte). Baris hash lama tidak akan pernah
  diparse hashcat.
- `crack_hashcat.bat` ditulis ulang: deteksi mode, validasi prefix, `--show` setelah
  serangan, path relatif terhadap lokasi file.
- `unlocker.spec`: `pathex` menunjuk `app/` (paket `unlocker`), `block_cipher`
  dideklarasikan, `upx=False`, `hiddenimports` via `collect_submodules`.
- Pencarian wordlist & hashcat kini memakai satu sumber (`hashcat_crack.py`) dengan
  urutan yang benar: folder EXE → `dl\` → bundle `_MEIPASS` (terakhir).
- Hashcat dijalankan sebagai **binary asli** (bukan disalin sebagian) — menyalin
  `hashcat.exe` tanpa DLL/`modules/` menyebabkan `0xC0000135` / "specified module could
  not be found".
- Potfile & restore file memakai path absolut (bundle `_MEIPASS` read-only).
- `--quiet` tidak lagi menelan hasil: password dibaca dari potfile + `--show`.

### Catatan

- `rockyou.txt` (133 MB) **tidak** dibundel. Taruh di `dl\wordlists\`; wordlist
  cadangan `Pwdb_top-100000.txt` ikut di bundle.
- Dekripsi rantai header `-hp` native (`Rar5Extractor.list_files`) belum lengkap;
  ekstraksi memakai UnRAR/7-Zip dan hal ini didokumentasikan jujur di `extract.py`.

---

## [0.3.0] — 2026-11-30

### Ditambahkan

- Integrasi hashcat pertama (`crack_hashcat.bat`).
- Verifikasi password berhasil pada arsip target (password `14121996`).

### Diperbaiki

- `PswCheck` harus memakai iterasi `2^lg2 + 32`, bukan `2^lg2`.

---

## [0.2.0] — 2026-11-29

### Ditambahkan

- Mesin serangan CPU: dictionary + rule, mask, brute-force, multiprocessing,
  checkpoint/resume JSON.

---

## [0.1.0] — 2026-11-28

### Ditambahkan

- Parser header RAR5 `HEAD_CRYPT`, ekstraksi baris `$rar5$`.
- Verifier PBKDF2-HMAC-SHA256 + XOR-fold dengan self-test test vector hashcat.
- GUI tkinter awal (3 panel: file, konfigurasi, log).
