# Catatan rilis — v1.0.0

**Unlocker-advanced v1.0.0** — pemulihan password arsip RAR, termasuk **RAR5 dengan
header terenkripsi (`-hp`)**.

## Unduhan

| Berkas                                                                                                                    | Ukuran  | Keterangan                                               |
| ------------------------------------------------------------------------------------------------------------------------- | ------- | -------------------------------------------------------- |
| [`Unlocker-advanced.exe`](https://github.com/<username>/Unlocker-advanced/releases/download/v1.0.0/Unlocker-advanced.exe) | ± 19 MB | Aplikasi utama (Windows x64). hashcat sudah di dalamnya. |
| `Unlocker-advanced.exe.sha256`                                                                                            | < 1 KB  | Checksum SHA-256 untuk verifikasi unduhan                |

Verifikasi unduhan (PowerShell):

```powershell
Get-FileHash .\Unlocker-advanced.exe -Algorithm SHA256
```

## Yang baru

- 🚀 **Hashcat ter-embed** — tidak perlu instal hashcat. Mode dipilih otomatis
  (`$rar5$` → `-m 13000`).
- 🐞 **Perbaikan bug utama** — `$rar5$` + `-m 23700` menyebabkan
  `Separator unmatched (expected '*')` / `No hashes loaded`. Sudah diperbaiki.
- 🖥️ **UI baru** — tema terang, header status, kartu info arsip, 3 tab
  (Serangan CPU / Hashcat / Log & Hasil).
- 📦 **Ekstrak arsip** langsung dari aplikasi (UnRAR / 7-Zip).
- ⌨️ **Mode terminal** — `Unlocker-advanced.exe --crack-hashcat`.
- 📚 Dokumentasi lengkap: README, SDLC, arsitektur, changelog.

## Cara pakai cepat

1. Unduh `Unlocker-advanced.exe`, taruh di folder bersama `dl\wordlists\rockyou.txt`
   (opsional; wordlist cadangan 100k sudah ada di dalam).
2. Jalankan → **Buka file .rar** → **Ekstrak hash**.
3. Tab **Hashcat (GPU)** → **Mulai hashcat**.
4. Password muncul di tab **Log & Hasil** → **Ekstrak arsip…**

## Catatan

- Wordlist `rockyou.txt` (133 MB) tidak dibundel; unduh terpisah dan taruh di
  `dl\wordlists\`.
- Ekstraksi membutuhkan WinRAR atau 7-Zip yang terpasang.
- Dekripsi header `-hp` native penuh direncanakan untuk v1.1.
- Gunakan hanya untuk arsip milik Anda sendiri.
