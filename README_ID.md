# Unlocker-advanced — README (Bahasa Indonesia)

Panduan lengkap versi Bahasa Indonesia. Untuk ringkasan cepat, lihat [README.md](README.md).

---

## Apa ini?

**Unlocker-advanced** adalah aplikasi Windows untuk **memulihkan password arsip RAR**,
termasuk arsip **RAR5 dengan header terenkripsi** (`-hp` / WinRAR: _Encrypt file names_).

Kebanyakan aplikasi "unlocker" menolak arsip seperti itu dengan alasan "format tidak
didukung". Aplikasi ini justru dirancang untuk kasus tersebut: membaca header terenkripsi,
mengekstrak hash, lalu memecahkannya dengan CPU (bawaan) atau GPU (hashcat ter-embed).

> ⚠️ Gunakan hanya untuk arsip milik Anda sendiri.

---

## Unduh & pasang

1. Buka halaman **Releases** repo ini.
2. Unduh `Unlocker-advanced.exe` (Windows 10/11 64-bit).
3. (Disarankan) unduh juga `rockyou.txt` dari sumber wordlist publik, lalu taruh di:
   ```
   Unlocker-advanced\
   ├── Unlocker-advanced.exe
   └── dl\
       └── wordlists\
           └── rockyou.txt
   ```
4. Jalankan EXE. Tidak perlu Python, tidak perlu instal hashcat — semuanya sudah di dalam.

---

## Langkah pemakaian

### 1. Buka arsip

Klik **Buka file .rar**. Panel kiri akan menampilkan file, ukuran, status header
terenkripsi, **salt**, **iterasi PBKDF2**, **PswCheck**, **checksum**, dan **IV**.

### 2. Ekstrak hash

Klik **Ekstrak hash**. Baris hash `$rar5$…` muncul dan otomatis tersalin ke clipboard.
Format ini bisa dipakai di:

- hashcat → `-m 13000` (**bukan** 23700)
- John the Ripper → `rar2john` + `--format=rar5`

### 3. Pilih cara memecahkan

**A. Tab “Hashcat (GPU)” — disarankan**

- Tempel/pilih hash (biasanya sudah terisi otomatis)
- Pilih wordlist (default `rockyou.txt`)
- (Opsional) pilih file `.rule`
- Klik **Mulai hashcat** → progres & hasil muncul di tab **Log & Hasil**

**B. Tab “Serangan CPU” — tanpa GPU**

- Mode: Dictionary + aturan / Mask / Brute-force
- Tentukan jumlah worker CPU
- Klik **Mulai serangan**; bisa **Jeda**, **Lanjutkan**, **Hentikan**
- Progres disimpan otomatis (checkpoint) sehingga bisa dilanjutkan setelah aplikasi ditutup

### 4. Ekstrak isi arsip

Setelah password ditemukan, tombol **Ekstrak arsip…** aktif. Pilih folder tujuan;
aplikasi memakai **WinRAR/UnRAR** atau **7-Zip** yang terpasang dan menampilkan log.

---

## Mode terminal (tanpa GUI)

```powershell
.\Unlocker-advanced.exe --crack-hashcat
```

Masukkan hash saat diminta, atau langsung:

```cmd
Unlocker-advanced.exe --crack-hashcat "$rar5$16$...$8$..."
```

> Di PowerShell, tanda `$` harus di-escape dengan backtick atau dibungkus kutip tunggal
> agar tidak dianggap variabel.

---

## Masalah umum

| Gejala                                                       | Penyebab                                   | Solusi                                        |
| ------------------------------------------------------------ | ------------------------------------------ | --------------------------------------------- |
| `Separator unmatched (expected '*')` lalu `No hashes loaded` | hash `$rar5$` dijalankan dengan `-m 23700` | pakai `-m 13000` (aplikasi sudah otomatis)    |
| “Hashcat tidak ditemukan”                                    | `dl\hashcat` tidak ada dan bundle rusak    | unduh ulang EXE dari Releases                 |
| Wordlist kosong                                              | `rockyou.txt` belum ada                    | taruh di `dl\wordlists\` atau pilih file lain |
| Ekstraksi gagal: “UnRAR/7-Zip tidak ditemukan”               | belum ada tool arsip                       | pasang WinRAR atau 7-Zip                      |
| EXE tidak mau dibuka dua kali                                | single-instance lock                       | tutup jendela yang sudah berjalan             |

---

## Kecepatan (perkiraan)

| Metode     | Perangkat | Kecepatan    | rockyou.txt (14,3 jt) |
| ---------- | --------- | ------------ | --------------------- |
| CPU native | 16 thread | ± 600 c/s    | ± 6,6 jam             |
| hashcat    | RTX 5050  | ± 25 000 c/s | ± 10 menit            |

Rumus: `2^15 + 32 = 32 800` iterasi HMAC-SHA256 per kandidat.

---

## Struktur & pengembangan

Lihat [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) dan
[docs/SDLC.md](docs/SDLC.md). Untuk berkontribusi, baca [CONTRIBUTING.md](CONTRIBUTING.md).

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app\unlocker\gui.py
```

Build EXE:

```powershell
python -m PyInstaller unlocker.spec --noconfirm
```

---

## Lisensi

MIT. hashcat didistribusikan ulang sesuai lisensinya; UnRAR tidak didistribusikan.
Lihat [LICENSE](LICENSE).
