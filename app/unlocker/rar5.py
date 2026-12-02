"""Parser header RAR5 + ekstraksi hash kompatibel hashcat/JtR.

Menangani RAR5 dengan header terenkripsi (HEAD_CRYPT / -hp) maupun RAR5 biasa
(header tidak terenkripsi, data file terenkripsi).
"""
from __future__ import annotations

import binascii
import struct
from dataclasses import dataclass, field
from pathlib import Path

RAR5_SIGNATURE = b"\x52\x61\x72\x21\x1a\x07\x01\x00"
RAR4_SIGNATURE = b"\x52\x61\x72\x21\x1a\x07\x00"

HEAD_MAIN = 1
HEAD_FILE = 2
HEAD_SERVICE = 3
HEAD_CRYPT = 4
HEAD_ENDARC = 5

FLAG_EXTRA = 0x0001
FLAG_DATA = 0x0002
FLAG_SKIP_IF_UNKNOWN = 0x0004
FLAG_SPLIT_BEFORE = 0x0008
FLAG_SPLIT_AFTER = 0x0010
FLAG_CHILD = 0x0020
FLAG_INHERITED = 0x0040

CHFL_CRYPT_PSWCHECK = 0x0001
CHFL_CRYPT_HASHKEY = 0x0002

HSUB_TYPE_FHEXTRA_CRYPT = 0x03
HSUB_TYPE_FHEXTRA_TIME = 0x05


class RarError(Exception):
    """Arsip rusak / bukan RAR / tidak didukung."""


def read_vint(buf: bytes, pos: int) -> tuple[int, int]:
    """Baca variable-length integer RAR5. Return (nilai, posisi baru)."""
    value = 0
    shift = 0
    while True:
        if pos >= len(buf):
            raise RarError("vint terpotong di akhir buffer")
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
        if shift > 63:
            raise RarError("vint terlalu panjang")


def vint_size(value: int) -> int:
    """Jumlah byte untuk menyimpan `value` sebagai vint RAR5."""
    size = 1
    while value >= 0x80:
        value >>= 7
        size += 1
    return size


@dataclass
class CryptHeader:
    """Isi body header HEAD_CRYPT (arsip terenkripsi header)."""

    encryption_version: int
    encryption_flags: int
    lg2_count: int
    salt: bytes
    psw_check: bytes
    psw_check_checksum: bytes
    crc_stored: int
    header_size: int
    header_flags: int

    @property
    def iterations(self) -> int:
        return 1 << self.lg2_count

    @property
    def has_psw_check(self) -> bool:
        return bool(self.encryption_flags & CHFL_CRYPT_PSWCHECK)

    @property
    def check_total(self) -> int:
        return self.iterations + 32

    def checksum_ok(self) -> bool:
        """checksum4 == sha256(PswCheck)[0:4] — Aturan terverifikasi."""
        import hashlib

        return hashlib.sha256(self.psw_check).digest()[:4] == self.psw_check_checksum

    def hash_line(self, iv: bytes) -> str:
        """Baris hash $rar5$ format hashcat / John the Ripper."""
        return (
            f"$rar5${len(self.salt)}${self.salt.hex()}${self.lg2_count}$"
            f"{iv.hex()}${len(self.psw_check)}${self.psw_check.hex()}"
        )


@dataclass
class Rar5Info:
    """Ringkasan arsip RAR5 yang berhasil diparse."""

    path: Path
    size: int
    is_rar5: bool
    header_encrypted: bool
    crypt: CryptHeader | None = None
    first_iv: bytes | None = None
    first_encrypted_header_offset: int | None = None
    file_count: int = 0
    total_unpacked: int = 0
    warnings: list[str] = field(default_factory=list)

    def hash_line(self) -> str | None:
        if not self.crypt or not self.first_iv:
            return None
        return self.crypt.hash_line(self.first_iv)


def _parse_crypt_body(body: bytes, crc_stored: int, header_size: int,
                      header_flags: int) -> CryptHeader:
    pos = 0
    enc_ver, pos = read_vint(body, pos)
    enc_flags, pos = read_vint(body, pos)
    if pos >= len(body):
        raise RarError("body CRYPT tidak memuat KDF count")
    lg2 = body[pos]
    pos += 1
    salt = body[pos:pos + 16]
    pos += 16
    psw_check = body[pos:pos + 8]
    pos += 8
    psw_csum = body[pos:pos + 4]
    pos += 4
    if len(salt) != 16 or len(psw_check) != 8 or len(psw_csum) != 4:
        raise RarError("body CRYPT terpotong")
    return CryptHeader(
        encryption_version=enc_ver,
        encryption_flags=enc_flags,
        lg2_count=lg2,
        salt=salt,
        psw_check=psw_check,
        psw_check_checksum=psw_csum,
        crc_stored=crc_stored,
        header_size=header_size,
        header_flags=header_flags,
    )


def _crc32(data: bytes) -> int:
    return binascii.crc32(data) & 0xFFFFFFFF


def parse_rar5(path: str | Path) -> Rar5Info:
    """Parse arsip RAR5 dan kembalikan informasi header CRYPT bila ada."""
    path = Path(path)
    size = path.stat().st_size
    with path.open("rb") as fh:
        head = fh.read(8)
        if head == RAR4_SIGNATURE:
            raise RarError(
                "Ini arsip RAR4 (format lama). Modul ini menangani RAR5 saja."
            )
        if head != RAR5_SIGNATURE:
            raise RarError("Bukan file arsip RAR (signature tidak dikenal).")

        fh.seek(8)
        info = Rar5Info(
            path=path, size=size, is_rar5=True, header_encrypted=False
        )

        # Header pertama: MAIN, atau CRYPT bila header terenkripsi.
        raw = fh.read(64)
        if len(raw) < 6:
            raise RarError("Arsip terlalu pendek / rusak")
        crc_stored = struct.unpack("<I", raw[0:4])[0]
        size_len = 1
        while raw[3 + size_len] & 0x80:
            size_len += 1
        hsize, p = read_vint(raw, 4)
        htype, p = read_vint(raw, p)
        hflags, p = read_vint(raw, p)

        # HeaderSize menghitung dari byte tipe header sampai akhir header.
        # CRC32 mencakup field HeaderSize sendiri sampai akhir header.
        header_end = 12 + size_len + hsize
        covered = raw[4:header_end - 8]
        if _crc32(covered) != crc_stored:
            info.warnings.append(
                "CRC32 header CRYPT tidak cocok — arsip mungkin rusak."
            )

        if htype == HEAD_CRYPT:
            body = raw[p:p + hsize - (p - 5)]
            info.crypt = _parse_crypt_body(body, crc_stored, hsize, hflags)
            info.header_encrypted = True
            # IV mendahului setiap blok header terenkripsi berikutnya.
            iv_offset = header_end
            fh.seek(iv_offset)
            info.first_iv = fh.read(16)
            info.first_encrypted_header_offset = iv_offset
            if len(info.first_iv) != 16:
                raise RarError("Tidak bisa membaca IV header pertama")
        elif htype == HEAD_MAIN:
            info.header_encrypted = False
        else:
            raise RarError(
                f"Header pertama tipe {htype} tidak dikenali untuk RAR5."
            )

    return info


def quick_check(path: str | Path) -> dict:
    """Ringkasan cepat untuk ditampilkan di UI."""
    info = parse_rar5(path)
    return {
        "path": str(info.path),
        "size": info.size,
        "header_encrypted": info.header_encrypted,
        "salt": info.crypt.salt.hex() if info.crypt else None,
        "iterations": info.crypt.iterations if info.crypt else None,
        "lg2": info.crypt.lg2_count if info.crypt else None,
        "psw_check": info.crypt.psw_check.hex() if info.crypt else None,
        "psw_check_csum": info.crypt.psw_check_checksum.hex() if info.crypt else None,
        "checksum_ok": info.crypt.checksum_ok() if info.crypt else None,
        "iv": info.first_iv.hex() if info.first_iv else None,
        "hash_line": info.hash_line(),
        "warnings": info.warnings,
    }
