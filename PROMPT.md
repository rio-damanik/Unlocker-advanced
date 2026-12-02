# PROMPT — Bangun Aplikasi Pemulihan Password RAR (dukung RAR5 + Encrypted Headers / `-hp`)

> Prompt ini siap pakai. Salin ke awal sesi Claude Code / Claude.ai.
> Bagian "FAKTA TERVERIFIKASI" berisi data nyata dari file target Anda — jangan diubah, jangan dikira karangan.

---

## 1. Perintah (copy-paste ke AI)

```
Bangun aplikasi desktop Windows untuk memulihkan password arsip RAR yang lupa password,
dengan dukungan penuh RAR3, RAR5, dan terutama RAR5 dengan HEADER TERENKIPSI (-hp).

Konteks: aplikasi "Unlocker-advanced" sebelumnya MENOLAK file saya dengan pesan
"nonaktif karena file arsip yang Anda pilih menggunakan format RAR5 dengan fitur
Encrypted headers (header terenkripsi) yang aktif". Frasa: fitur pemulihan password
harus TIDAK dinonaktifkan untuk RAR5 -hp — justru itu kasus utama yang harus
ditangani.

Yang harus dibangun:
1. GUI (Windows) untuk: pilih file .rar -> ekstrak hash -> jalankan serangan -> tampilkan
   password ditemukan -> ekstrak arsip.
2. Parser RAR5 native (bukan bergantung pada 7-Zip/unrar eksternal) untuk membaca header
   CRYPT secara presisi dan menghasilkan hash kompatibel hashcat/JtR.
3. Verifier password native yang benar (self-contained, tanpa hashcat wajib).
4. Mesin serangan: dictionary + rule, mask, dan brute-force terkurasi, paralel multi-core,
   dengan checkpoint/progres yang bisa di-resume.
5. Integrasi opsional hashcat/JtR bila terpasang di mesin.
6. Setelah password ditemukan: dekripsi header, tampilkan daftar file, ekstrak isi arsip
   (termasuk file > 4 GB / multi-volume).

Semua detail teknis TERVERIFIKASI ada di bagian "FAKTA TERVERIFIKASI" di bawah.
Gunakan persis. Jangan mengarang offset header, jangan menebak algoritma.

Bahasa: C# .NET 8 (WPF, Windows) untuk GUI + worker, dengan
P/Invoke / FFI ke native OpenSSL atau bundle BouncyCastle untuk AES-256 & PBKDF2.
Alternatif yang diterima: C++17 + Qt, atau Python 3.12 + PySide6 + cffi, asal
worker serangan berjalan paralel dan tidak bottleneck di Python.
Pilih C# .NET 8 + P/Invoke ke OpenSSL (dengan fallback managed) sebagai default.

## 2. FAKTA TERVERIFIKASI (dari file target — pakai persis)

Arsip target: D:\Unlocker-advanced\MOCK LOCATION.rar   (2.135.221.038 byte, RAR5)

Layout header CRYPT (header type 4) yang sudah di-parse byte-per-byte:
  offset 0x08  CRC32 header                 = 0x7E1FCFAC  (crc32 atas byte 0x0C..0x2D)
  offset 0x0C  HeaderSize (vint)            = 33
  offset 0x0D  HeaderType (vint)            = 4   (HEAD_CRYPT)
  offset 0x0E  HeaderFlags (vint)           = 0x0000
  offset 0x0F  Encryption version (vint)    = 0   (AES-256)
  offset 0x10  Encryption flags (vint)      = 0x0001  (CHFL_CRYPT_PSWCHECK -> ada password check)
  offset 0x11  KDF count (1 byte)           = 15  -> 2^15 = 32768 iterasi PBKDF2
  offset 0x12  Salt                         = a2d386c97411eb4d5b2dacab3bf64b2b   (16 byte)
  offset 0x22  PswCheck                     = f3b722ed38f301d6                   (8 byte)
  offset 0x2A  PswCheck checksum (4 byte)   = db843306
  offset 0x2E  IV header terenkripsi pertama= 5f50f4f3acceb789637c06724e7cb77f (16 byte)
  (header CRYPT berakhir tepat di 0x2D; byte 0x2E adalah IV yang mendahului
   setiap header terenkripsi berikutnya — IV BUKAN field di dalam header CRYPT)

Pola header CRYPT RAR5 (untuk parser generik):
  CRC32(4) | HeaderSize(vint) | HeaderType(vint) | HeaderFlags(vint)
  [ ExtraAreaSize(vint) bila HeaderFlags & 0x0001 ]
  [ DataSize(vint)      bila HeaderFlags & 0x0002 ]
  EncryptionVersion(vint) | EncryptionFlags(vint) | KDFcount(1 byte)
  Salt(16) | PswCheck(8) | PswCheckChecksum(4)      <- body = 31 byte, total header = 33 byte
  Body CRYPT TIDAK memuat IV. IV menyertai setiap blok header terenkripsi berikutnya.

Aturan checksum (TERVERIFIKASI):
  checksum4 == sha256(PswCheck)[0..4]   (4 byte pertama SHA-256 dari PswCheck)

Baris hash kompatibel hashcat / John the Ripper untuk file ini (VERIFIED):
  $rar5$16$a2d386c97411eb4d5b2dacab3bf64b2b$15$5f50f4f3acceb789637c06724e7cb77f$8$f3b722ed38f301d6

FormatUmum:
  $rar5$<saltLen>$<hexSalt>$<lg2Count>$<hexIV>$<pswCheckLen>$<hexPswCheck>
  - saltLen   : 16
  - lg2Count  : 15  (bukan jumlah iterasi; iterasi = 1 << lg2Count = 32768)
  - pswCheckLen: 8
  - Mode hashcat:  13000 (RAR5 — semua arsip RAR5, baik header terenkripsi / -hp
                    maupun hanya data terenkripsi). Mode 23700 di hashcat 8.x adalah
                    RAR3-p (Uncompressed), BUKAN RAR5 — jangan dipakai untuk $rar5$.
  - Mode John : rar2john, format $rar5$ sama

Algoritma verifikasi password (TERVERIFIKASI terhadap contoh resmi hashcat,
password "hashcat" -> PswCheck 9843834ed0f7c754, hasil = COCOK):

  1. pwd   = password sebagai UTF-8
  2. salt  = 16 byte di atas
  3. iters = 32768 + 32 = 32800  (KDF kunci utama 32768; nilai check diambil
             32 iterasi setelahnya)
  4. PswCheckValue = PBKDF2-HMAC-SHA256(pwd, salt, iters, dkLen=32)
             (PBKDF2 standar: U1 = HMAC(pwd, salt || 0x00000001),
              Uc = HMAC(pwd, U(c-1)), output = XOR U1..Uc)
  5. PswCheck (8 byte) = XOR-fold PswCheckValue:
             for i in 0..31: PswCheck[i % 8] ^= PswCheckValue[i]
  6. Bandingkan 8 byte hasil dengan PswCheck tersimpan. Jika sama -> password benar.

  Catatan implementasi: OpenSSL EVP_PBEKeyGen / BouncyCastle Pbkdf2 sudah
  menghasilkan U1..Un yang sama, jadi cukup dkLen=32, iter=32800.
  JANGAN gunakan iter=32768 (itu untuk kunci AES data, bukan untuk check).
  JANGAN lupa langkah XOR-fold (collapse) 32 byte -> 8 byte.

Kunci AES-256 data file (untuk ekstrak setelah password ketemu):
  Key = PBKDF2-HMAC-SHA256(pwd, salt_file, 2^lg2_count_file, dkLen=32)
  IV  = 16 byte dari encryption record di extra-area file (FHEXTRA_CRYPT)
  File terenkripsi memakai record extra-area berisi: Salt(16) | IV(16) | PswCheck(8)
  Cipher = AES-256-CBC.

Konteks arsitektur tambahan:
  - Pada arsip -hp, header CRYPT ada di ARSIP, dan seluruh header setelahnya
    terenkripsi. Password check di CRYPT memverifikasi password HEADER.
  - Salt per-file untuk data ada DI DALAM header yang terenkripsi, jadi data-file
    hash baru bisa diekstrak SETELAH password header ditemukan. Makna: setelah
    password header ketemu, parser harus bisa mendecrypt header (AES-256-CBC dengan
    Kunci & IV di atas), lalu membaca record FHEXTRA_CRYPT tiap file dan,
    bila password data berbeda dari password header, neksekusi serangan kedua.
  - Validator checksum: cocokkan checksum4 == sha256(PswCheck)[0..4]; kalau tidak cocok
    atau CRC header tidak cocok, file dianggap rusak.
  - Self-test WAJIB: aplikasi harus meng-embed test vector resmi hashcat
    (salt 74575567518807622265582327032280, lg2=15, PswCheck 9843834ed0f7c754,
    password "hashcat") dan menolak start bila verifier tidak menghasilkan match.
    Ini yang menjamin implementasi benar.

Mesin serangan — prioritas dan karakteristik:
  A. Dictionary + rule (PRIMARY): wordlist rockyou.txt / rockyou.txt.gz / custom,
     dengan aturan hashcat best64 / d3ad0ne / set aturan kustom.
     Wordlist bawaan: sertakan minimal Indonesian + English common password list.
  B. Mask / brute-force terkurasi: ?a?a?a?a?a?a?a? (7-8 huruf), plus
     ?u?l?d?s, dan pola umum Indonesia (nama + tahun, nama + angka).
  C. Serangan hybrid: wordlist + mask.

Performa (WAJIB):
  - Target: 32800 iterasi HMAC-SHA256 per kandidat. Di CPU saja ini mahal.
    - Implementasi worker native (C/C++/Rust via FFI), multi-thread, pakai
      SHA-NI + AVX2 bila ada; hindari alokasi per kandidat (buffer reuse).
    - Benchmark awal wajib: laporkan kandidat/detik/mode sebelum mulai serangan.
    - Estimasi: < 1 juta kandidat/detik realistis di CPU 16-core tanpa GPU.
    - Dukung hashcat sebagai opsi akselerasi (mode 13000 untuk RAR5; 23700/23800
      hanya untuk RAR3) bila binary tersedia dan GPU dideteksi.
  - SIMPAN PROGRESS: checkpoint (posisi kandidat + wordlist offset + ruleset) ke
    disk tiap N detik, resume-able setelah restart.
  - Rate limit: sediakan slider batas laju agar CPU tidak 100% when idle.

UI (WPF):
  - Panel kiri: file target, hash hasil ekstraksi (copyable, plus tombol
    "Salin untuk hashcat" yang menyalin baris $rar5$ di atas), info salt/iter/pswcheck.
  - Panel tengah: pilih wordlist, pilih ruleset, pilih mode serangan, tombol Mulai/Jeda/
    Hapus/Resume, progress bar + laju + ETA + kandidat ke-N.
  - Panel kanan: log + area hasil; ketika password ketemu -> tombol "Ekstrak Arsip"
    (output folder, progress, daftar file hasil).
  - Label UI memakai Bahasa Indonesia.
  - Tampilan warning jelas bila file bukan RAR / RAR korup / header tak terenkripsi
    (kasus RAR5 biasa: hash tetap bisa dibuat dari record FHEXTRA_CRYPT file).

Kualitas / rekayasa:
  - Tests unit: parser CRYPT header (verifikasi byte offset untuk file target), checksum4,
    verifier (test vector hashcat), deteksi -hp vs biasa, round-trip decrypt header.
  - Golden file: gunakan salinan D:\Unlocker-advanced\MOCK LOCATION.rar sebagai fixture
    read-only (jangan diubah / dihapus aslinya).
  - Jangan hardcode password/salt contoh; semua dari file.
  - Error handling jelas (file rusak, bukan RAR, header tidak terenkripsi).

Deliverable: proyek yang bisa di-build (dotnet build / runnable), plus:
  README_ID.md (cara pakai), dan file hash yang sudah diekstrak untuk file target.
```

## 3. Ringkasan facts untuk Anda (pemilik file)

File `MOCK LOCATION.rar` ternyata **bukan** sekadar "fitur nonaktif" — ini arsip RAR5 asli
dengan **header terenkripsi** (`-hp`):

| Item | Nilai |
|---|---|
| Format | RAR5, encryption version 0 (AES-256) |
| Header | terenkripsi (`-hp`), password check aktif |
| KDF | PBKDF2-HMAC-SHA256, 2^15 = 32768 iterasi |
| Salt | `a2d386c97411eb4d5b2dacab3bf64b2b` |
| PswCheck | `f3b722ed38f301d6` |
| IV header | `5f50f4f3acceb789637c06724e7cb77f` |
| Mode hashcat | **13000** (RAR5; mode 23700 = RAR3-p, bukan RAR5) |
| Mode John | `rar2john` |

Baris hash siap pakai (sudah diverifikasi CRC & checksum):

```
$rar5$16$a2d386c97411eb4d5b2dacab3bf64b2b$15$5f50f4f3acceb789637c06724e7cb77f$8$f3b722ed38f301d6
```

Perintah cepat bila Anda punya hashcat/JtR:

```bash
# hashcat (mode 13000 = RAR5, termasuk arsip -hp / header terenkripsi)
hashcat -m 13000 -a 0 hash.txt rockyou.txt

# john
python rar2john.py "MOCK LOCATION.rar" > hash.txt
john --format=rar5 hash.txt --wordlist=rockyou.txt
```

Yang sudah saya buat di folder ini (bisa dipakai sebagai acuan/uji aplikasi nanti):

- `tools/parse_rar5.py` — parser header RAR5 (membaca CRYPT, salt, iter, IV, pswcheck)
- `tools/verify_rar5.py` — **self-test MATCH** terhadap contoh hash resmi hashcat
- `tools/check_crc.py` — verifikasi CRC32 header RAR5 (cocok)
- `tools/check_csum.py` — verifikasi `checksum4 == sha256(PswCheck)[:4]` (cocok)
