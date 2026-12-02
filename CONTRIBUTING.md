# Panduan kontribusi

Terima kasih sudah tertarik membantu Unlocker-advanced!

## Alur kerja

1. **Fork** repo, lalu clone fork Anda.
2. Buat branch: `git checkout -b fix/nama-singkat`.
3. Tulis perubahan **kecil dan terfokus** (satu masalah = satu PR).
4. Jalankan test (lihat di bawah).
5. Commit dengan pesan jelas: `fix(hashcat): pilih mode 13000 untuk $rar5$`.
6. Buka Pull Request; jelaskan gejala, akar masalah, dan cara Anda memverifikasi.

## Menyiapkan lingkungan

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Test wajib sebelum PR

```powershell
python app\unlocker\verifier.py          # self-test verifier (test vector hashcat)
python tools\test_hashcat_format.py      # regresi mode hashcat
python -c "import sys;sys.path.insert(0,'app');import unlocker.gui"   # import bersih
```

`tools\test_hashcat_format.py` membutuhkan `dl\hashcat` (atau `HASHCAT_PATH`) dan
melewati (SKIP) bagian hashcat bila binary tidak ada.

## Aturan kode

- **Jangan mengarang fakta teknis.** Offset, algoritma, dan mode hashcat harus
  diverifikasi terhadap binary/data nyata; tulis di docstring bila belum terbukti.
- **Pesan error Bahasa Indonesia** dan spesifik (sebutkan field & nilai yang salah).
- **Jangan menulis di folder bundle** (`sys._MEIPASS` read-only) — gunakan path absolut
  ke folder kerja.
- **Jangan salin sebagian hashcat** (exe saja tanpa DLL/`modules/`) — jalankan binary asli.
- Sertakan test untuk setiap perbaikan bug.

## Gaya commit

| Prefix      | Contoh                                      |
| ----------- | ------------------------------------------- |
| `feat:`     | `feat(gui): tab Hashcat dengan progress`    |
| `fix:`      | `fix(hashcat): $rar5$ wajib mode 13000`     |
| `docs:`     | `docs(sdlc): matriks uji rilis`             |
| `refactor:` | `refactor(extract): pisahkan find_rar_tool` |
| `chore:`    | `chore(spec): upx=False`                    |

## Melaporkan bug

Sertakan:

- versi aplikasi (chip di header / `--version`),
- output hashcat bila relevan (`No hashes loaded`, `Separator unmatched`, dst.),
- langkah reproduksi,
- **jangan** melampirkan arsip atau password pribadi.
