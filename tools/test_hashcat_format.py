"""Self-test: baris hash RAR5 harus diterima hashcat mode 13000 (bukan 23700).

Mode 23700 di hashcat 8.1.0 = RAR3-p (Uncompressed), bukan RAR5. Baris $rar5$
hanya valid untuk mode 13000.
Jalankan: python tools/test_hashcat_format.py
"""
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HASHCAT = ROOT / "dl" / "hashcat" / "hashcat-8.1.0" / "hashcat.exe"
sys.path.insert(0, str(ROOT / "app"))

from unlocker.rar5 import parse_rar5  # noqa: E402
from unlocker.verifier import rar5_pswcheck  # noqa: E402

FAILED = 0


def check(label: str, ok: bool):
    global FAILED
    print(f"[{'OK ' if ok else 'FAIL'}] {label}")
    if not ok:
        FAILED += 1


def hash_mode_of(line: str) -> int:
    """Tebak mode hashcat dari prefix baris hash."""
    line = line.strip()
    if line.startswith("$rar5$"):
        return 13000
    if line.lower().startswith(("$rar3$", "$rar$")):
        return 23700
    raise ValueError(f"prefix hash tidak dikenal: {line[:16]}")


def hashcat_accepts(mode: int, line: str) -> tuple[bool, str]:
    """True bila hashcat mem-parse baris hash ini di mode tsb.

    Dipakai --show dengan potfile sementara berisi entri dummy: bila baris hash
    berhasil diparse, hashcat mencetak baris itu; bila gagal, tidak ada output.
    """
    with tempfile.NamedTemporaryFile("w", suffix=".pot", delete=False,
                                     encoding="ascii") as fh:
        fh.write(f"{line}:dummy\n")
        pot = fh.name
    try:
        proc = subprocess.run(
            [str(HASHCAT), "-m", str(mode), "--show", f"--potfile-path={pot}", line],
            capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=120,
        )
    finally:
        Path(pot).unlink(missing_ok=True)
    out = (proc.stdout + proc.stderr).strip()
    return ("No hashes loaded" not in out and line in out), out


def main():
    info = parse_rar5(ROOT / "MOCK LOCATION.rar")
    line = info.hash_line()
    check("hash_line memakai prefix $rar5$", bool(line) and line.startswith("$rar5$"))
    check("hash_mode_of($rar5$) == 13000", hash_mode_of(line) == 13000)

    if not HASHCAT.exists():
        print(f"[SKIP] hashcat tidak ditemukan di {HASHCAT}")
        return 0 if FAILED == 0 else 1

    # Kontrol negatif: $rar5$ dengan mode 23700 HARUS ditolak.
    ok23700, out23700 = hashcat_accepts(23700, line)
    check("-m 23700 menolak baris $rar5$ (sesuai harapan)", not ok23700)
    if "Separator unmatched" in out23700:
        print("       pesan hashcat: Separator unmatched (expected '*')")

    # Kontrol positif: mode 13000 harus mem-parse hash.
    ok13000, out13000 = hashcat_accepts(13000, line)
    check("-m 13000 menerima baris $rar5$", ok13000)

    # Regresi bug: PROMPT.md memakai IV typo (63377c... 33 hex) sehingga baris
    # hash berisi IV 16.5 byte.
    check("IV = 16 byte (32 hex)", len(info.first_iv) == 16)
    typo = line.replace(info.first_iv.hex(), "5f50f4f3acceb78963377c06724e7cb77f")
    check("baris hash dengan IV typo benar-benar berbeda dari aslinya", typo != line)
    ok_typo, _ = hashcat_accepts(13000, typo)
    check("IV 33 hex (typo PROMPT.md) ditolak hashcat mode 13000", not ok_typo)

    # PswCheck hasil verifier harus 8 byte.
    got = rar5_pswcheck("dummy", info.crypt.salt, info.crypt.lg2_count)
    check("verifier menghasilkan 8 byte PswCheck", len(got) == 8)

    print("\nHASIL:", "SEMUA LOLOS" if FAILED == 0 else f"{FAILED} gagal")
    return 0 if FAILED == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
