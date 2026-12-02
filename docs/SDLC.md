# SDLC — Unlocker-advanced

Dokumen ini menjelaskan **siklus hidup pengembangan** aplikasi: bagaimana kebutuhan
dikumpulkan, dirancang, dibangun, diuji, dirilis, dan dipelihara. Tujuannya agar
siapa pun bisa mengambil alih proyek tanpa menebak-nebak.

- **Versi dokumen:** 1.0
- **Status proyek:** v1.0.0 (rilis stabil pertama)
- **Model:** iteratif inkremental (4 sprint pendek, rilis per tonggak)

---

## 1. Ringkasan fase

```
 ┌────────────┐   ┌────────────┐   ┌────────────┐   ┌────────────┐   ┌────────────┐
 │ 1. Analisis│──▶│ 2. Desain  │──▶│ 3. Bangun  │──▶│ 4. Uji     │──▶│ 5. Rilis   │
 │  kebutuhan │   │ arsitektur │   │ per modul  │   │ otomatis & │   │ & umpan    │
 └────────────┘   └────────────┘   └────────────┘   │ manual     │   │ balik      │
        ▲                                          └────────────┘   └─────┬──────┘
        └──────────────────────── pemeliharaan & iterasi berikutnya ◀────┘
```

| Fase        | Keluaran                                           | Kriteria selesai                                                    |
| ----------- | -------------------------------------------------- | ------------------------------------------------------------------- |
| 1. Analisis | `PROMPT.md` (fakta terverifikasi dari file target) | Semua offset header, salt, IV, PswCheck terverifikasi byte-per-byte |
| 2. Desain   | `docs/ARCHITECTURE.md`                             | Batas modul & kontrak data jelas                                    |
| 3. Bangun   | `app/unlocker/*.py`                                | Setiap modul bisa diimpor & diuji terpisah                          |
| 4. Uji      | `tools/test_*.py`                                  | Self-test + regresi mode hashcat lolos                              |
| 5. Rilis    | `dist13/Unlocker-advanced.exe` + tag Git + Release | EXE jalan di mesin bersih, artefak terunduh                         |

---

## 2. Fase 1 — Analisis kebutuhan

### 2.1 Masalah

Aplikasi unlocker komersial menolak arsip RAR5 dengan **encrypted headers (`-hp`)**.
Padahal ini opsi standar WinRAR ("Encrypt file names"), sehingga banyak arsip sah
tidak bisa dibuka sama sekali.

### 2.2 Kebutuhan fungsional

| ID   | Kebutuhan                                                                  | Prioritas |
| ---- | -------------------------------------------------------------------------- | --------- |
| F-01 | Membaca header `HEAD_CRYPT` RAR5 dan menampilkan salt, `lg2`, IV, PswCheck | Wajib     |
| F-02 | Menghasilkan baris hash `$rar5$` kompatibel hashcat/JtR                    | Wajib     |
| F-03 | Verifikasi password mandiri (tanpa hashcat)                                | Wajib     |
| F-04 | Serangan dictionary + rule, mask, brute-force, paralel & resume            | Wajib     |
| F-05 | Integrasi hashcat (GPU) dengan pemilihan mode otomatis                     | Wajib     |
| F-06 | Ekstraksi arsip setelah password ditemukan                                 | Wajib     |
| F-07 | Mode terminal tanpa GUI                                                    | Sebaiknya |

### 2.3 Kebutuhan non-fungsional

| ID   | Kebutuhan                                                              |
| ---- | ---------------------------------------------------------------------- |
| N-01 | Tidak butuh paket Python eksternal berat (stdlib + tkinter)            |
| N-02 | Satu EXE, hashcat ikut di dalamnya (tanpa instalasi)                   |
| N-03 | Self-test wajib saat start; aplikasi menolak jalan bila verifier salah |
| N-04 | Pesan error dalam Bahasa Indonesia, spesifik (bukan "gagal")           |
| N-05 | Tidak menulis file di folder read-only (bundle `_MEIPASS`)             |

### 2.4 Fakta terverifikasi (dari arsip target)

| Item           | Nilai                                        |
| -------------- | -------------------------------------------- |
| Format         | RAR5, AES-256, `-hp`                         |
| KDF            | PBKDF2-HMAC-SHA256, `2^15 = 32768` iterasi   |
| Salt           | `a2d386c97411eb4d5b2dacab3bf64b2b`           |
| IV header      | `5f50f4f3acceb789637c06724e7cb77f`           |
| PswCheck       | `f3b722ed38f301d6`                           |
| Mode hashcat   | **13000** (`23700` = RAR3-p, **bukan** RAR5) |
| Password (uji) | `14121996`                                   |

---

## 3. Fase 2 — Desain

### 3.1 Arsitektur modul

```
gui.py ──┬── rar5.py        (parse header → Rar5Info + hash_line)
         ├── verifier.py    (PBKDF2 + XOR-fold + selftest)
         ├── attack.py      (CPU: dictionary/mask/brute, checkpoint)
         │     ├── masks.py
         │     └── rules.py
         ├── hashcat_crack.py (cari hashcat, jalankan, baca potfile, mode CLI)
         └── extract.py     (UnRAR/7-Zip, daftar file, log)
```

Aturan penting:

1. **`gui.py` tidak tahu algoritma.** Semua kriptografi ada di `verifier.py`.
2. **`hashcat_crack.py` tidak bergantung pada GUI.** Bisa dipanggil dari CLI.
3. **`extract.py` jujur soal batasannya** (lihat docstring).

### 3.2 Alur data

```
arsip.rar
   │  parse_rar5()
   ▼
Rar5Info(crypt: CryptHeader, first_iv)  ──hash_line()──▶  $rar5$16$…$8$…
   │                                                          │
   │  salt, lg2, psw_check                                    │
   ▼                                                          ▼
AttackEngine (CPU)  ──── password? ────▶  GUI: Log & Hasil  ◀── HashcatCracker
                                                    │
                                                    ▼
                                          extract_archive(pw, outdir)
```

### 3.3 Keputusan desain (ADR ringkas)

| #    | Keputusan                           | Alasan                                  | Konsekuensi                 |
| ---- | ----------------------------------- | --------------------------------------- | --------------------------- |
| D-01 | Python + tkinter, bukan WPF         | Iterasi cepat, satu EXE via PyInstaller | UI tidak se-natif WPF       |
| D-02 | hashcat **ter-embed** di EXE        | User tidak perlu unduh/instal terpisah  | EXE ± 19 MB                 |
| D-03 | `rockyou.txt` **tidak** di-embed    | 133 MB → EXE 118 MB & start lambat      | user menaruh `dl\wordlists` |
| D-04 | Mode hashcat ditentukan prefix hash | mencegah bug `-m 23700` untuk `$rar5$`  | perlu validasi baris hash   |
| D-05 | Ekstraksi lewat UnRAR/7-Zip         | dekripsi `-hp` native belum lengkap     | butuh tool eksternal        |
| D-06 | `upx=False`                         | UPX merusak DLL/OpenCL                  | EXE lebih besar sedikit     |

---

## 4. Fase 3 — Pembangunan

### 4.1 Riwayat sprint

| Sprint | Isi                                                     | Hasil                                    |
| ------ | ------------------------------------------------------- | ---------------------------------------- |
| S1     | Parser RAR5 + verifier + self-test                      | hash & PswCheck benar untuk arsip target |
| S2     | Mesin serangan CPU + checkpoint                         | dictionary/mask/brute jalan paralel      |
| S3     | Integrasi hashcat + perbaikan mode 13000                | crack nyata berhasil (`14121996`)        |
| S4     | UI baru, hashcat ter-embed, ekstraksi, CLI, dokumentasi | v1.0.0 siap rilis                        |

### 4.2 Definisi "selesai" (DoD)

- [x] Kode bisa diimpor tanpa error di Python 3.12
- [x] Self-test verifier lolos (test vector hashcat)
- [x] `tools/test_hashcat_format.py` lolos semua
- [x] EXE dibuild, dijalankan, GUI ter-render (diverifikasi via screenshot)
- [x] hashcat dari dalam bundle terdeteksi & menjalankan crack
- [x] README + CHANGELOG + dokumen SDLC diperbarui
- [ ] Dekripsi header `-hp` native penuh (backlog v1.1)

---

## 5. Fase 4 — Pengujian

### 5.1 Tingkat pengujian

| Tingkat    | Alat                                   | Cakupan                                                             |
| ---------- | -------------------------------------- | ------------------------------------------------------------------- |
| Unit       | `app/unlocker/verifier.py` (self-test) | PBKDF2 + XOR-fold vs test vector resmi                              |
| Integrasi  | `tools/test_hashcat_format.py`         | baris hash diterima `-m 13000`, ditolak `-m 23700`, IV typo ditolak |
| End-to-end | manual + screenshot                    | buka arsip → hash → hashcat → password → ekstraksi                  |
| Regresi    | hashcat asli dipanggil dari test       | mencegah bug mode kembali                                           |

### 5.2 Matriks uji rilis v1.0.0

| #    | Skenario                      | Harapan                              | Status |
| ---- | ----------------------------- | ------------------------------------ | ------ |
| T-01 | Buka arsip `-hp`              | info salt/IV/PswCheck tampil         | ✅     |
| T-02 | Ekstrak hash                  | `$rar5$…` valid, tersalin            | ✅     |
| T-03 | `$rar5$` di `-m 23700`        | ditolak (kontrol negatif)            | ✅     |
| T-04 | `$rar5$` di `-m 13000`        | diterima                             | ✅     |
| T-05 | Hashcat dengan wordlist kecil | password ditemukan, masuk potfile    | ✅     |
| T-06 | Hentikan hashcat di tengah    | proses berhenti, status "Dihentikan" | ✅     |
| T-07 | EXE dijalankan tanpa `dl\`    | hashcat dari bundle tetap terdeteksi | ✅     |
| T-08 | Mode CLI `--crack-hashcat`    | menerima hash via stdin              | ✅     |
| T-09 | Ekstraksi setelah password    | file diekstrak, jumlah dilaporkan    | ✅     |

### 5.3 Kriteria keluar

Tidak ada bug tingkat _blocker/critical_; semua test otomatis hijau; EXE berjalan di
mesin tanpa Python.

---

## 6. Fase 5 — Rilis & pemeliharaan

### 6.1 Versioning

[Semantic Versioning](https://semver.org/lang/id/): `MAJOR.MINOR.PATCH`.
Perubahan didokumentasikan di `CHANGELOG.md` (format _Keep a Changelog_).

### 6.2 Prosedur rilis

```powershell
# 1. uji
python app\unlocker\verifier.py
python tools\test_hashcat_format.py

# 2. build
python -m PyInstaller unlocker.spec --noconfirm

# 3. tag & push
git add -A
git commit -m "release: v1.0.0"
git tag v1.0.0
git push origin main --tags

# 4. unggah artefak
gh release create v1.0.0 dist13\Unlocker-advanced.exe --title "v1.0.0" --notes-file CHANGELOG.md
```

### 6.3 Pemeliharaan

| Aktivitas                              | Frekuensi               |
| -------------------------------------- | ----------------------- |
| Perbarui hashcat ter-embed             | saat hashcat rilis baru |
| Cek test vector setelah upgrade Python | setiap naik versi minor |
| Tinjau laporan bug mode hashcat        | berkelanjutan           |

### 6.4 Backlog (v1.1+)

1. Dekripsi rantai header `-hp` native penuh (tanpa UnRAR).
2. Ekstraksi data `FHEXTRA_CRYPT` native (AES-256-CBC).
3. Dukungan multi-volume & arsip > 4 GB.
4. Hybrid attack (wordlist + mask) di GUI.
5. Ikon aplikasi & installer (Inno Setup).
6. Test suite otomatis di CI (GitHub Actions, Windows runner).

---

## 7. Risiko & mitigasi

| Risiko                         | Dampak                        | Mitigasi                                  |
| ------------------------------ | ----------------------------- | ----------------------------------------- |
| Salah mode hashcat             | hash tidak pernah terpecahkan | mode ditentukan prefix + regression test  |
| UPX merusak DLL                | EXE crash tanpa pesan         | `upx=False`                               |
| `_MEIPASS` read-only           | hashcat gagal tulis potfile   | path output absolut ke folder kerja       |
| Wordlist 133 MB tidak ada      | serangan tidak jalan          | wordlist cadangan di bundle + pesan jelas |
| Ekstraksi native belum lengkap | user bingung                  | pesan jelas + fallback UnRAR/7-Zip        |

---

## 8. Peran & tanggung jawab

| Peran       | Tanggung jawab                                      |
| ----------- | --------------------------------------------------- |
| Maintainer  | rilis, review, dokumentasi                          |
| Kontributor | perbaikan modul + test terkait                      |
| Pengguna    | laporan bug dengan hash & log (tanpa data sensitif) |
