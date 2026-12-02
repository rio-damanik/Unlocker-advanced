# Cara mengunggah ke GitHub & membuat Release

Repo lokal sudah diinisialisasi (`git init -b main`) dan tag `v1.0.0` sudah dibuat.
Karena `gh` belum login di mesin ini, langkah berikut perlu Anda jalankan sendiri
(sekali saja).

## 1. Buat repo kosong di GitHub

Buka https://github.com/new

- **Repository name:** `Unlocker-advanced`
- **Visibility:** Public
- **Jangan** centang "Add a README", "Add .gitignore", atau "Choose a license"
  (file-nya sudah ada di repo lokal).

## 2. Hubungkan & push

```powershell
cd D:\Unlocker-advanced
git remote add origin https://github.com/<USERNAME>/Unlocker-advanced.git
git push -u origin main
git push origin v1.0.0
```

Ganti `<USERNAME>` dengan akun GitHub Anda.

## 3. Ganti placeholder di dokumentasi

```powershell
# README.md
(Get-Content README.md -Raw) -replace '<username>', 'USERNAME_ANDA' |
    Set-Content README.md -Encoding utf8

# docs/RELEASE_v1.0.0.md
(Get-Content docs\RELEASE_v1.0.0.md -Raw) -replace '<username>', 'USERNAME_ANDA' |
    Set-Content docs\RELEASE_v1.0.0.md -Encoding utf8
```

## 4. Buat Release

**Cara A — otomatis (GitHub Actions)**

Workflow `.github/workflows/build-release.yml` akan membangun EXE dari source
saat tag `v*` dipush, lalu melampirkan EXE + `.sha256` ke Release. Setelah
`git push origin v1.0.0`, buka tab **Actions** untuk melihat progres.

**Cara B — manual (pakai EXE yang sudah jadi)**

```powershell
gh auth login          # sekali saja
gh release create v1.0.0 `
    dist13\Unlocker-advanced.exe `
    dist13\Unlocker-advanced.exe.sha256 `
    --title "Unlocker-advanced v1.0.0" `
    --notes-file docs\RELEASE_v1.0.0.md
```

Atau lewat web: **Releases → Draft a new release → pilih tag `v1.0.0` → upload
`dist13\Unlocker-advanced.exe` dan `.sha256` → isi deskripsi dari
`docs/RELEASE_v1.0.0.md` → Publish**.

## 5. Rapikan halaman repo

Di **Settings → General**:

- **Description:** `Pemulihan password arsip RAR5 (termasuk header terenkripsi -hp) — hashcat ter-embed, UI Windows.`
- **Website:** (kosongkan atau isi halaman docs Anda)
- **Topics:** `rar`, `rar5`, `password-recovery`, `hashcat`, `pyinstaller`,
  `windows`, `python`, `tkinter`, `security`

Lalu **Settings → Pages** (opsional): pilih branch `main`, folder `/docs` bila ingin
dokumentasi tampil sebagai situs.

## 6. Hal yang TIDAK boleh di-commit

`.gitignore` sudah mengecualikan:

| Item                       | Ukuran  | Alasan                              |
| -------------------------- | ------- | ----------------------------------- |
| `dl/wordlists/rockyou.txt` | 133 MB  | batas GitHub 100 MB                 |
| `dl/hashcat/`              | 113 MB  | biner besar; cukup ter-embed di EXE |
| `dl/*.7z`                  | 100+ MB | arsip biner                         |
| `*.rar`                    | 2 GB    | arsip pribadi                       |
| `hashcat.pot`, `*.restore` | —       | hasil crack                         |

Wordlist cadangan `dl/wordlists/Pwdb_top-100000.txt` (± 1 MB) **ikut** di-commit
dan di-bundle ke EXE.
