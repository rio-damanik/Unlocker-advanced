"""Verifikasi password RAR5 (native, tanpa hashcat).

PswCheck diturunkan dari PBKDF2-HMAC-SHA256 dengan iterasi 2^lg2 + 32,
lalu di-XOR-fold dari 32 byte menjadi 8 byte.

Algoritma ini diverifikasi terhadap test vector resmi hashcat.
"""
from __future__ import annotations

import hashlib
import hmac

# Test vector resmi hashcat (mode 13000, RAR5) dari wiki example_hashes.
SELFTEST_SALT = bytes.fromhex("74575567518807622265582327032280")
SELFTEST_CHECK = bytes.fromhex("9843834ed0f7c754")
SELFTEST_PASSWORD = "hashcat"
SELFTEST_LG2 = 15


def xor_fold(value: bytes) -> bytes:
    """XOR-fold 32 byte menjadi 8 byte (aturan RAR5 untuk PswCheck)."""
    out = bytearray(8)
    for i in range(32):
        out[i % 8] ^= value[i]
    return bytes(out)


def psw_check_value(password: str, salt: bytes, lg2_count: int) -> bytes:
    """Nilai PswCheck 32 byte (belum di-fold).

    Setara PBKDF2-HMAC-SHA256(password, salt, 2^lg2 + 32, dkLen=32).
    """
    iterations = (1 << lg2_count) + 32
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations, dklen=32
    )


def rar5_pswcheck(password: str, salt: bytes, lg2_count: int) -> bytes:
    """PswCheck 8 byte untuk sebuah password."""
    return xor_fold(psw_check_value(password, salt, lg2_count))


def verify_password(password: str, salt: bytes, lg2_count: int,
                    expected: bytes) -> bool:
    """True bila password menghasilkan PswCheck yang cocok."""
    return hmac.compare_digest(rar5_pswcheck(password, salt, lg2_count), expected)


def selftest() -> tuple[bool, str]:
    """Self-test wajib: aplikasi menolak start bila verifier salah.

    Menguji dua hal:
      1. test vector resmi hashcat menghasilkan PswCheck yang diharapkan
      2. password yang salah TIDAK menghasilkan match
    """
    got = rar5_pswcheck(SELFTEST_PASSWORD, SELFTEST_SALT, SELFTEST_LG2)
    if got != SELFTEST_CHECK:
        return False, (
            f"Self-test GAGAL: test vector resmi menghasilkan {got.hex()}, "
            f"harusnya {SELFTEST_CHECK.hex()}"
        )
    if verify_password("password", SELFTEST_SALT, SELFTEST_LG2, SELFTEST_CHECK):
        return False, "Self-test GAGAL: password salah dianggap benar"
    return True, (
        f"Self-test OK (test vector resmi hashcat: PswCheck={got.hex()})"
    )


if __name__ == "__main__":
    ok, msg = selftest()
    print(msg)
    raise SystemExit(0 if ok else 1)
