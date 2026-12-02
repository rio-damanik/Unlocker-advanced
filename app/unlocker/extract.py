"""Ekstraksi pasca-crack RAR5: dekripsi header, daftar file, ekstraksi isi.
AES-256-CBC lewat Windows BCrypt (bcrypt.dll via ctypes), tanpa paket eksternal.
"""
from __future__ import annotations

import sys
from pathlib import Path

# Pastikan 'unlocker' paket bisa diimpor saat dijalankan langsung
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import ctypes
import hashlib
import struct
from ctypes import POINTER, byref, c_void_p, c_ulong, c_long
from typing import Optional

from unlocker.rar5 import Rar5Info, HEAD_FILE, HEAD_ENDARC

BCRYPT_AES_ALGORITHM = "AES".encode("utf-16-le") + b"\x00\x00"
BCRYPT_CHAINING_MODE = "ChainingMode".encode("utf-16-le") + b"\x00\x00"
BCRYPT_CHAINING_MODE_CBC = "ChainingModeCBC".encode("utf-16-le") + b"\x00\x00"

NTSTATUS = c_long


class BCrypt:
    """Wrapper minimal untuk bcrypt.dll (AES-256-CBC)."""

    def __init__(self):
        self.dll = ctypes.WinDLL("bcrypt.dll")
        self._declare()
        self.h_algo = c_void_p(0)
        self.h_key = c_void_p(0)
        self.opened = False

    def _declare(self):
        d = self.dll
        d.BCryptOpenAlgorithmProvider.argtypes = [POINTER(c_void_p), c_void_p, c_void_p, c_ulong]
        d.BCryptOpenAlgorithmProvider.restype = NTSTATUS
        d.BCryptSetProperty.argtypes = [c_void_p, c_void_p, c_void_p, c_ulong, c_ulong]
        d.BCryptSetProperty.restype = NTSTATUS
        d.BCryptGenerateSymmetricKey.argtypes = [c_void_p, POINTER(c_void_p), c_void_p, c_ulong, c_void_p, c_ulong, c_ulong]
        d.BCryptGenerateSymmetricKey.restype = NTSTATUS
        d.BCryptDecrypt.argtypes = [c_void_p, c_void_p, c_ulong, c_void_p, c_void_p, c_ulong,
                                     c_void_p, c_ulong, POINTER(c_ulong), c_ulong]
        d.BCryptDecrypt.restype = NTSTATUS
        d.BCryptDestroyKey.argtypes = [c_void_p]
        d.BCryptDestroyKey.restype = NTSTATUS
        d.BCryptCloseAlgorithmProvider.argtypes = [c_void_p, c_ulong]
        d.BCryptCloseAlgorithmProvider.restype = NTSTATUS

    def _nt_ok(self, status: int, op: str):
        if status < 0:
            raise RuntimeError(f"{op} gagal dengan status NTSTATUS 0x{status & 0xFFFFFFFF:08X}")

    def open_aes(self):
        self._nt_ok(
            self.dll.BCryptOpenAlgorithmProvider(byref(self.h_algo), BCRYPT_AES_ALGORITHM, None, 0),
            "BCryptOpenAlgorithmProvider",
        )
        self._nt_ok(
            self.dll.BCryptSetProperty(self.h_algo, BCRYPT_CHAINING_MODE,
                                       BCRYPT_CHAINING_MODE_CBC, len(BCRYPT_CHAINING_MODE_CBC), 0),
            "BCryptSetProperty",
        )
        self.opened = True

    def set_key(self, key: bytes):
        if not self.opened:
            self.open_aes()
        key_buf = ctypes.create_string_buffer(key, len(key))
        self.h_key = c_void_p(0)
        self._nt_ok(
            self.dll.BCryptGenerateSymmetricKey(
                self.h_algo, byref(self.h_key), None, 0, key_buf, len(key), 0
            ),
            "BCryptGenerateSymmetricKey",
        )

    def decrypt(self, iv: bytes, ciphertext: bytes) -> bytes:
        iv_buf = ctypes.create_string_buffer(iv, len(iv))
        ct_buf = ctypes.create_string_buffer(ciphertext, len(ciphertext))
        pt_len = c_ulong(0)
        self._nt_ok(
            self.dll.BCryptDecrypt(self.h_key, ct_buf, len(ciphertext), None,
                                   iv_buf, len(iv), None, 0, byref(pt_len), 0),
            "BCryptDecrypt (size)",
        )
        pt_buf = ctypes.create_string_buffer(pt_len.value)
        self._nt_ok(
            self.dll.BCryptDecrypt(self.h_key, ct_buf, len(ciphertext), None,
                                   iv_buf, len(iv), pt_buf, pt_len.value,
                                   byref(pt_len), 0),
            "BCryptDecrypt",
        )
        return bytes(pt_buf[:pt_len.value])

    def close(self):
        if self.h_key:
            self.dll.BCryptDestroyKey(self.h_key)
            self.h_key = c_void_p(0)
        if self.h_algo and self.opened:
            self.dll.BCryptCloseAlgorithmProvider(self.h_algo, 0)
            self.h_algo = c_void_p(0)
            self.opened = False


def derive_key(password: str, salt: bytes, iterations: int, dklen: int = 32) -> bytes:
    """PBKDF2-HMAC-SHA256 (identik dengan verifier)."""
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations, dklen=dklen)


def aes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """AES-256-CBC decrypt via BCrypt."""
    bc = BCrypt()
    try:
        bc.set_key(key)
        return bc.decrypt(iv, ciphertext)
    finally:
        bc.close()


class EncryptedFile:
    """Info satu file dalam arsip RAR5 terenkripsi."""

    def __init__(self, name: str, unpacked_size: int, compressed_size: int,
                 offset: int, flags: int, salt: Optional[bytes] = None,
                 iv: Optional[bytes] = None):
        self.name = name
        self.unpacked_size = unpacked_size
        self.compressed_size = compressed_size
        self.offset = offset
        self.flags = flags
        self.salt = salt
        self.iv = iv


def _read_vint(buf: bytes, pos: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while True:
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7


class Rar5Extractor:
    """Dekripsi header RAR5 dan ekstraksi file setelah password diketahui."""

    def __init__(self, rar_info: Rar5Info, password: str):
        self.rar_info = rar_info
        self.password = password
        self.crypt = rar_info.crypt
        self.key = derive_key(password, self.crypt.salt, self.crypt.iterations)
        self.files: list[EncryptedFile] = []

    def _decrypt_block(self, iv: bytes, ciphertext: bytes) -> bytes:
        return aes_cbc_decrypt(self.key, iv, ciphertext)

    def list_files(self, archive_path: str | Path) -> list[EncryptedFile]:
        """Buka arsip, dekripsi rantai header terenkripsi, kumpulkan daftar file."""
        archive_path = Path(archive_path)
        self.files = []

        with archive_path.open("rb") as f:
            iv_offset = self.rar_info.first_encrypted_header_offset or 0
            f.seek(iv_offset)
            current_iv = f.read(16)
            if len(current_iv) != 16:
                raise RuntimeError("Tidak bisa membaca IV pertama")

            pos = iv_offset + 16

            while True:
                f.seek(pos)
                ciphertext = f.read(65536)
                if len(ciphertext) < 16:
                    break

                try:
                    plaintext = self._decrypt_block(current_iv, ciphertext)
                except Exception:
                    break

                if len(plaintext) < 10:
                    break

                # Parse header
                crc_stored = struct.unpack("<I", plaintext[0:4])[0]
                hsize, p = _read_vint(plaintext, 4)
                htype, p = _read_vint(plaintext, p)
                hflags, p = _read_vint(plaintext, p)

                if htype == HEAD_FILE:
                    self._parse_file_header(plaintext, p, hsize)
                elif htype == HEAD_ENDARC:
                    break

                # Blok terenkripsi berikutnya: IV + ciphertext (rata ke blok 16 byte)
                block_size = (hsize + 15) // 16 * 16
                pos = pos + block_size
                # IV untuk blok berikutnya ada segera setelah ciphertext blok ini
                f.seek(pos)
                current_iv = f.read(16)
                if len(current_iv) != 16:
                    break
                pos += 16

        return self.files

    def _parse_file_header(self, plaintext: bytes, body_start: int, hsize: int):
        pos = body_start
        try:
            fflags, pos = _read_vint(plaintext, pos)
            unp_size, pos = _read_vint(plaintext, pos)
            if fflags & 0x0002:
                pos += 4
            if fflags & 0x0004:
                pos += 4
            csize, pos = _read_vint(plaintext, pos)
            host, pos = _read_vint(plaintext, pos)
            nlen, pos = _read_vint(plaintext, pos)
            name = plaintext[pos:pos + nlen].decode("utf-8", errors="replace")
            pos += nlen

            self.files.append(EncryptedFile(
                name=name,
                unpacked_size=unp_size,
                compressed_size=csize,
                offset=0,
                flags=fflags,
                salt=self.crypt.salt,
                iv=None,
            ))
        except Exception:
            pass


def extract_list(rar_info: Rar5Info, password: str,
                 archive_path: str | Path) -> list[EncryptedFile]:
    ext = Rar5Extractor(rar_info, password)
    return ext.list_files(archive_path)


# --------------------------------------------------------------------------- alat eksternal
# Catatan jujur: dekripsi rantai header RAR5 -hp secara native (di atas) belum
# menghasilkan daftar file yang benar untuk arsip ini. Untuk ekstraksi nyata
# aplikasi memakai UnRAR / 7-Zip bila tersedia di mesin pengguna.
_RAR_TOOLS = (
    r"C:\Program Files\WinRAR\UnRAR.exe",
    r"C:\Program Files (x86)\WinRAR\UnRAR.exe",
    r"C:\Program Files\7-Zip\7z.exe",
    r"C:\Program Files (x86)\7-Zip\7z.exe",
)


def find_rar_tool() -> Optional[Path]:
    """Cari unrar/7z: env UNRAR_PATH, lalu PATH, lalu lokasi instalasi umum."""
    import os
    import shutil

    env = os.environ.get("UNRAR_PATH")
    if env and Path(env).is_file():
        return Path(env)
    for name in ("UnRAR.exe", "unrar.exe", "7z.exe"):
        hit = shutil.which(name)
        if hit:
            return Path(hit)
    for cand in _RAR_TOOLS:
        if Path(cand).is_file():
            return Path(cand)
    return None


def _snapshot(root: Path) -> set[Path]:
    if not root.exists():
        return set()
    return {p for p in root.rglob("*") if p.is_file()}


def extract_archive(archive_path: str | Path, password: str, outdir: str | Path,
                    log_cb=None) -> list[Path]:
    """Ekstrak arsip RAR terenkripsi memakai UnRAR/7z. Return daftar file hasil."""
    import subprocess

    archive_path = Path(archive_path)
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    tool = find_rar_tool()
    if tool is None:
        raise RuntimeError(
            "UnRAR/7-Zip tidak ditemukan. Pasang WinRAR atau 7-Zip, "
            "atau set variabel lingkungan UNRAR_PATH ke UnRAR.exe."
        )

    before = _snapshot(outdir)
    name = tool.name.lower()
    if name.startswith("7z"):
        args = [str(tool), "x", "-y", f"-p{password}", f"-o{outdir}", str(archive_path)]
    else:
        # UnRAR: x = extract with full path, -p<pw>, -o+ overwrite, -y assume yes
        args = [str(tool), "x", "-y", "-o+", f"-p{password}", str(archive_path),
                str(outdir) + "\\"]

    creation = 0x08000000 if hasattr(subprocess, "CREATE_NO_WINDOW") else 0
    proc = subprocess.run(args, capture_output=True, text=True, errors="replace",
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    out = ((proc.stdout or "") + (proc.stderr or "")).strip()
    if log_cb:
        for line in out.splitlines():
            if line.strip():
                log_cb(line.rstrip())
    if proc.returncode not in (0, 1):  # unrar: 1 = warning, tetap sukses sebagian
        raise RuntimeError(
            "Ekstraksi gagal (kode %d). Periksa password atau integritas arsip.\n%s"
            % (proc.returncode, out[-800:])
        )
    after = _snapshot(outdir)
    return sorted(after - before) or sorted(after)
