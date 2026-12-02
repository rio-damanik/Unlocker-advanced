# Unlocker-advanced

**Pemulihan password arsip RAR — temasuk RAR5 dengan header terenkripsi (`-hp`).**

[![Versi](https://img.shields.io/badge/versi-1.0.0-blue.svg)](CHANGELOG.md)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-lightgrey.svg)](#persyaratan)
[![Python](https://img.shields.io/badge/python-3.10%2B-3776ab.svg)](#menjalankan-dari-source)
[![Lisensi](https://img.shields.io/badge/lisensi-MIT-green.svg)](LICENSE)

Aplikasi desktop Windows untuk membuka arsip RAR yang lupa password. Dibuat karena
aplikasi "unlocker" umumnya menolak file dengan pesan _"format RAR5 dengan fitur
Encrypted headers (header terenkripsi) aktif"_ — padahal justru itu kasus yang paling
sering dipakai orang (WinRAR → _Set password_ → centang _Encrypt file names_).

> ⚠️ **Hanya untuk arsip milik Anda sendiri.** Pemakaian terhadap arsip orang lain tanpa
> izin dapat melanggar hukum.

---

## 📸 Tampilan

| Tab Hashcat (akselerasi GPU)             | Tab Log & Hasil                  |
| ---------------------------------------- | -------------------------------- |
| ![Hashcat](docs/screenshots/hashcat.png) | ![Log](docs/screenshots/log.png) |

---

## ✨ Fitur

| Fitur                     | Keterangan                                                                                                                   |
| ------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| **Parser RAR5 native**    | Membaca byte-per-byte header `HEAD_CRYPT` (salt, `lg2`, IV, PswCheck, checksum SHA-256) tanpa 7-Zip/unrar                    |
| **Ekstrak hash `$rar5$`** | Format kompatibel hashcat (`-m 13000`) dan John the Ripper (`rar2john`)                                                      |
| **Verifier mandiri**      | PBKDF2-HMAC-SHA256 `2^lg2 + 32` iterasi + XOR-fold 8 byte, diuji otomatis ke test vector resmi hashcat setiap start          |
| **Serangan CPU**          | Dictionary + rule, mask, brute-force; paralel multi-core; checkpoint/resume                                                  |
| **Hashcat ter-embed**     | `hashcat.exe` + DLL + modules + OpenCL ada di dalam EXE — tinggal isi hash, jalan. Mode dipilih otomatis (13000/23700/12500) |
| **Ekstrak arsip**         | Setelah password ketemu, ekstrak langsung lewat UnRAR/7-Zip dengan progress log                                              |
| **Mode terminal**         | `Unlocker-advanced.exe --crack-hashcat` untuk pakai tanpa GUI                                                                |
| **UI modern**             | Tema terang, header, kartu info, notebook 3 tab, status bar, dialog hasil                                                    |

---

## 🚀 Mulai cepat

### Pakai EXE (paling mudah)

1. Unduh **`Unlocker-advanced.exe`** dari [halaman Releases](../../releases).
2. Letakkan EXE di folder yang berisi `dl\` (wordlist + hashcat), atau buat folder baru:
   ```
   Unlocker-advanced\
   ├── Unlocker-advanced.exe
   └── dl\
       ├── hashcat\hashcat-8.1.0\      (opsional; hashcat sudah ada di dalam EXE)
       └── wordlists\rockyou.txt       (133 MB — unduh terpisah)
   ```
3. Jalankan → **Buka file .rar** → **Ekstrak hash** → pilih tab **Hashcat (GPU)** → **Mulai hashcat**.
4. Password muncul di tab **Log & Hasil** (otomatis disalin ke clipboard) → **Ekstrak arsip…**

### Menjalankan dari source

```powershell
git clone https://github.com/<username>/Unlocker-advanced.git
cd Unlocker-advanced
pip install -r requirements.txt
python app\unlocker\gui.py
```

### Mode terminal (tanpa GUI)

```powershell
Unlocker-advanced.exe --crack-hashcat
```

---

## 📖 Cara pakai mode CPU vs Hashcat

|                                   | Serangan CPU (native) | Hashcat (GPU)           |
| --------------------------------- | --------------------- | ----------------------- |
| Kecepatan (RTX 5050, RAR5 `2^15`) | ± 600 c/s (16 thread) | ± 25 000 c/s            |
| rockyou.txt (14,3 jt kata)        | ± 6,6 jam             | ± 10 menit              |
| Butuh instalasi hashcat?          | Tidak                 | Tidak — sudah ter-embed |
| Rule (`-r`)                       | Ya                    | Ya                      |
| Pause/resume                      | Ya (checkpoint JSON)  | Ya (restore hashcat)    |

**Tip:** untuk arsip `-hp`, hash `$rar5$` **selalu** mode `13000`. Mode `23700` di
hashcat adalah `RAR3-p (Uncompressed)`, bukan RAR5 — inilah penyebab error
`Separator unmatched (expected '*')` pada skrip-skrip lama.

---

## 🧪 Mengapa hash Anda ditolak hashcat?

```
Hash parsing error: ... Separator unmatched near '$rar5$16$...' (expected '*')
No hashes loaded.
```

Itu terjadi bila `$rar5$` dijalankan dengan `-m 23700`. Perbaikannya satu angka:

```diff
- hashcat -m 23700 -a 0 hash.txt rockyou.txt
+ hashcat -m 13000 -a 0 hash.txt rockyou.txt
```

Aplikasi ini memilih mode otomatis dan memvalidasi baris hash sebelum dijalankan,
jadi pesan error seperti di atas tidak akan Anda lihat lagi.

---

## 🧰 Persyaratan

- Windows 10/11 (64-bit)
- (Opsional) [WinRAR](https://www.win-rar.com/) atau [7-Zip](https://www.7-zip.org/)
  untuk ekstraksi arsip setelah password ditemukan
- (Opsional) Driver GPU + OpenCL untuk akselerasi hashcat

---

## 🏗️ Struktur proyek

```
Unlocker-advanced/
├── app/unlocker/
│   ├── gui.py              # GUI tkinter (3 tab, tema terang)
│   ├── rar5.py             # parser header RAR5 / HEAD_CRYPT
│   ├── verifier.py         # PBKDF2 + XOR-fold + self-test
│   ├── attack.py           # mesin serangan CPU (multiprocessing)
│   ├── hashcat_crack.py    # wrapper hashcat ter-embed + mode CLI
│   ├── extract.py          # ekstraksi via UnRAR/7-Zip
│   ├── masks.py, rules.py  # mask & ruleset
│   └── gpu.py              # eksperimen OpenCL
├── tools/
│   ├── test_hashcat_format.py   # regression: $rar5$ harus diterima -m 13000
│   ├── parse_rar5.py, verify_rar5.py, check_crc.py, check_csum.py
├── docs/
│   ├── SDLC.md             # siklus hidup pengembangan
│   ├── ARCHITECTURE.md
│   └── screenshots/
├── unlocker.spec           # konfigurasi PyInstaller (hashcat ter-embed)
├── crack_hashcat.bat       # pembungkus mode terminal (legacy)
├── requirements.txt
├── CHANGELOG.md
└── README_ID.md
```

---

## 🧪 Menjalankan test

```powershell
# verifier (test vector resmi hashcat)
python app\unlocker\verifier.py

# regresi mode hashcat: $rar5$ diterima -m 13000, ditolak -m 23700
python tools\test_hashcat_format.py
```

---

## 🔧 Build EXE

```powershell
pip install pyinstaller
python -m PyInstaller unlocker.spec --noconfirm
# hasil: dist13\Unlocker-advanced.exe  (± 19 MB, hashcat ter-embed)
```

`unlocker.spec` membundel: paket `unlocker`, `hashcat.exe` + DLL + modules
(`13000/23700/23800/12500`) + OpenCL + `best66.rule`, serta wordlist cadangan
`Pwdb_top-100000.txt`. `rockyou.txt` (133 MB) dibaca dari `dl\wordlists\` di samping EXE.

---

## ❓ FAQ

**Apakah ini bisa membobol arsip orang lain?**
Secara teknis algoritmanya memang hanya brute-force/dictionary. Praktisnya butuh waktu
sangat lama bila password kuat, dan secara hukum hanya boleh untuk arsip Anda sendiri.

**Kenapa ekstraksi butuh WinRAR/7-Zip?**
Dekripsi data file RAR5 `-hp` (rantai header terenkripsi + record `FHEXTRA_CRYPT`) belum
diimplementasikan penuh secara native. Tertulis jujur di `extract.py`; aplikasi memakai
UnRAR/7-Zip yang sudah terpasang dan menampilkan lognya.

**Wordlist saya di mana?**
Taruh `rockyou.txt` di `dl\wordlists\`. Ukuran ± 133 MB sehingga tidak ikut di-commit
(lihat `.gitignore`).

---

## 📄 Lisensi

MIT — lihat [LICENSE](LICENSE). Komponen pihak ketiga: [hashcat](https://hashcat.net/hashcat/)
(MIT), [UnRAR](https://www.rarlab.com/rar_add.htm) (freeware, hanya dipanggil bila terpasang).
