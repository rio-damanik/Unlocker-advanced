# Arsitektur & Referensi Teknis

Dokumen pendamping untuk kontributor: alur data detail, format data, dan jebakan yang
sudah ditemukan (agar tidak diulang).

---

## 1. Format baris hash

```
$rar5$<saltLen>$<hexSalt>$<lg2>$<hexIV>$<pswCheckLen>$<hexPswCheck>
```

| Field         | Panjang                        | Contoh                             |
| ------------- | ------------------------------ | ---------------------------------- |
| `saltLen`     | desimal                        | `16`                               |
| `hexSalt`     | `2 × saltLen` hex              | `a2d386c97411eb4d5b2dacab3bf64b2b` |
| `lg2`         | desimal (iterasi = `1 << lg2`) | `15`                               |
| `hexIV`       | **32 hex (16 byte)**           | `5f50f4f3acceb789637c06724e7cb77f` |
| `pswCheckLen` | desimal                        | `8`                                |
| `hexPswCheck` | `2 × pswCheckLen` hex          | `f3b722ed38f301d6`                 |

`unlocker.hashcat_crack.validate_hash_line()` memeriksa bentuk ini **sebelum**
hashcat dijalankan, sehingga typo IV (33 hex) menghasilkan pesan jelas, bukan
`Separator unmatched`.

### Mode hashcat

| Prefix      | Mode      | Nama hashcat          |
| ----------- | --------- | --------------------- |
| `$rar5$`    | **13000** | RAR5                  |
| `$RAR3$*1*` | 23700     | RAR3-p (Uncompressed) |
| `$RAR$`     | 12500     | RAR3-hp               |

> Kesalahan paling umum: memakai `23700` untuk `$rar5$`. Pesannya selalu
> `Separator unmatched (expected '*')` lalu `No hashes loaded`.

---

## 2. Verifikasi PswCheck

```
iters = (1 << lg2) + 32          # contoh: 32768 + 32 = 32800
val32 = PBKDF2-HMAC-SHA256(password_utf8, salt, iters, dkLen=32)
check = xor_fold(val32)          # for i in 0..31: check[i % 8] ^= val32[i]
```

Test vector resmi hashcat (dipakai `selftest()` setiap start):

| Input    | Nilai                              |
| -------- | ---------------------------------- |
| password | `hashcat`                          |
| salt     | `74575567518807622265582327032280` |
| lg2      | 15                                 |
| PswCheck | `9843834ed0f7c754`                 |

---

## 3. Layout header `HEAD_CRYPT` RAR5

```
CRC32(4) | HeaderSize(vint) | HeaderType(vint)=4 | HeaderFlags(vint)
EncryptionVersion(vint) | EncryptionFlags(vint) | KDFcount(1 byte)
Salt(16) | PswCheck(8) | PswCheckChecksum(4)     -> body 31 byte, header 33 byte
```

Setelah header berakhir, **16 byte IV** mendahului blok header terenkripsi berikutnya.
Checksum terverifikasi: `checksum4 == sha256(PswCheck)[:4]`.

Catatan jujur: dekripsi rantai header terenkripsi (`list_files()` di `extract.py`)
belum menghasilkan daftar file yang benar untuk arsip `-hp`. Karena itu ekstraksi nyata
memakai UnRAR/7-Zip (`extract_archive()`).

---

## 4. Mesin hashcat ter-embed

`HashcatCracker` (`app/unlocker/hashcat_crack.py`):

1. `find_hashcat()` — urutan: `HASHCAT_PATH` → `dl\hashcat` di samping EXE →
   `hashcat\` → bundle `_MEIPASS` (terakhir, karena folder temp itu nama acak dan
   dihapus saat EXE keluar) → `PATH`.
2. `validate_hash_line()` — cek panjang salt/IV/PswCheck, hex valid.
3. `crack()` — menjalankan **binary asli** (tidak disalin; hashcat mencari DLL &
   `modules/` relatif terhadap exe-nya), dengan:
   - `--potfile-path` dan `--restore-file-path` **absolut** ke folder kerja
     (bundle read-only → tidak bisa menulis),
   - `--session unlocker --logfile-disable`,
   - stdout dibaca di thread terpisah, baris JSON status diteruskan ke `progress_cb`.
4. Hasil: password dibaca dari potfile (`hash:password`), `show()` memverifikasi lewat
   `--show`.

### Jebakan yang sudah ditemui

| Gejala                                    | Penyebab                           | Solusi                                   |
| ----------------------------------------- | ---------------------------------- | ---------------------------------------- |
| `exit -1073741515` (0xC0000135)           | DLL pendamping tidak ikut          | jalankan exe asli, jangan salin sebagian |
| `The specified module could not be found` | `modules/` tidak lengkap           | jangan salin sebagian modules            |
| Potfile tidak ditulis                     | cwd read-only (bundle)             | potfile/restore path absolut             |
| `--quiet` menelan output                  | hashcat hanya mencetak via potfile | baca potfile                             |
| Test hash sudah terpecahkan               | potfile global lama                | gunakan potfile sementara                |

---

## 5. Ekstraksi

`extract_archive(archive, password, outdir, log_cb)`:

- `find_rar_tool()` — `UNRAR_PATH` → `PATH` (`UnRAR.exe`, `7z.exe`) →
  `C:\Program Files\WinRAR\UnRAR.exe` → `C:\Program Files\7-Zip\7z.exe`
- UnRAR: `x -y -o+ -p<pw> <archive> <outdir>\`
- 7-Zip: `x -y -p<pw> -o<outdir> <archive>`
- Mengembalikan daftar file baru (snapshot sebelum vs sesudah).

---

## 6. Struktur paket

```
app/unlocker/
├── rar5.py           parser (Rar5Info, CryptHeader, hash_line)
├── verifier.py       PBKDF2 + xor_fold + selftest
├── attack.py         AttackEngine, Checkpoint, AttackResult
├── masks.py          generate_mask, mask_total
├── rules.py          apply_rule, load_rules, BUILTIN_RULES
├── hashcat_crack.py  HashcatCracker, validate_hash_line, main() CLI
├── extract.py        Rar5Extractor, extract_archive, find_rar_tool
├── gpu.py            eksperimen OpenCL (tidak dipakai GUI)
└── gui.py            UnlockerGUI, Card, main()
```
