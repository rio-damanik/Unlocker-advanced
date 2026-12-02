"""Cracker hashcat yang di-embed di dalam EXE Unlocker-advanced.

Menggantikan skrip `crack_hashcat.bat` lama, dengan dua perbaikan penting:

1. GUI (screen-smart) — mode ini dipakai dari aplikasi: hashcat tetap dijalankan,
   tapi progress-nya dibaca dari `--status-json` jadi bisa ditampilkan di log &
   progress bar aplikasi, dan password langsung diteruskan ke panel Hasil.
2. Terminal — bisa dipakai tanpa GUI: `Unlocker-advanced.exe --crack-hashcat`.

PENTING soal mode hashcat:
  RAR5  ($rar5$...)  -> -m 13000  (termasuk arsip -hp / header terenkripsi)
  RAR3  ($RAR3$...)  -> -m 23700  (RAR3-p, Uncompressed)
  Mode 23700 BUKAN RAR5; memakai 23700 untuk $rar5$ menghasilkan
  "Separator unmatched (expected '*')" dan "No hashes loaded".
"""
from __future__ import annotations

import json
import os
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

EXE_NAME = "hashcat.exe"

# Konsol Windows (cp1252/cp437) tidak bisa mencetak em-dash & karakter non-ASCII.
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass


# --------------------------------------------------------------------------- lokasi
def _bundle_root() -> Optional[Path]:
    base = getattr(sys, "_MEIPASS", None)
    return Path(base) if base else None


def app_dir() -> Path:
    """Folder tempat EXE (frozen) atau paket ini (dari source) berada."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent.parent


def candidate_roots() -> list[Path]:
    """Urutan pencarian: folder pengguna dulu, folder sementara bundle terakhir.

    Hashcat & wordlist harus bisa ditulisi / dibaca dengan path stabil, jadi
    _MEIPASS (folder temp yang nama-nya acak dan dihapus saat EXE keluar) dipakai
    paling akhir.
    """
    roots: list[Path] = [app_dir(), app_dir().parent, Path.cwd()]
    meipass = _bundle_root()
    if meipass:
        roots.append(meipass)
    return roots


def find_hashcat() -> Optional[Path]:
    """Cari hashcat.exe: di samping EXE / folder dl/hashcat, lalu di bundle."""
    env = os.environ.get("HASHCAT_PATH")
    if env and Path(env).is_file():
        return Path(env)
    exe_name = "hashcat.exe" if os.name == "nt" else "hashcat.bin"
    for root in candidate_roots():
        for rel in (("dl", "hashcat"), ("hashcat",)):
            hc_dir = root.joinpath(*rel)
            if hc_dir.is_dir():
                hits = sorted(hc_dir.glob("**/" + exe_name), key=lambda p: len(p.parts))
                if hits:
                    return hits[0]
        if (root / exe_name).is_file():
            return root / exe_name
    which = shutil.which("hashcat")
    return Path(which) if which else None


def find_wordlist() -> Optional[Path]:
    """Wordlist: rockyou.txt (atau Pwdb_top-100000.txt) di samping EXE / bundle."""
    names = ("rockyou.txt", "Pwdb_top-100000.txt")
    for root in candidate_roots():
        for nm in names:
            for rel in (("dl", "wordlists", nm), ("wordlists", nm)):
                p = root.joinpath(*rel)
                if p.is_file():
                    return p
    return None


def writable_dir() -> Path:
    """Folder untuk hash.txt / potfile / sesi hashcat (di samping EXE bila bisa ditulis)."""
    for root in (app_dir(), Path(tempfile.gettempdir())):
        try:
            root.mkdir(parents=True, exist_ok=True)
            probe = root / ".unlocker_write_test"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink()
            return root
        except Exception:
            continue
    return Path(tempfile.gettempdir())


# --------------------------------------------------------------------------- mode
def mode_for_hash(hash_line: str) -> Optional[int]:
    """Mode hashcat untuk baris hash. None bila format tidak dikenali."""
    h = hash_line.strip()
    if h.startswith("$rar5$"):
        return 13000
    if h.lower().startswith("$rar3$"):
        return 23700
    if h.startswith("$RAR$"):
        return 12500
    return None


MODE_NAMES = {
    13000: "RAR5",
    23700: "RAR3-p (Uncompressed)",
    12500: "RAR3-hp",
}


def validate_hash_line(line: str) -> tuple[bool, str]:
    """Cek bentuk baris hash sebelum dijalankan (pesan error yang jelas & Indonesia)."""
    h = (line or "").strip()
    if not h:
        return False, "Hash masih kosong."
    mode = mode_for_hash(h)
    if mode is None:
        return False, ("Format hash tidak dikenali. RAR5 diawali $rar5$, "
                       "RAR3 diawali $RAR3$.")
    if mode == 13000:
        parts = h.split("$")
        # ['', 'rar5', saltLen, salt, lg2, iv, pswLen, pswcheck]
        if len(parts) != 8:
            return False, ("Baris $rar5$ harus berbentuk "
                           "$rar5$16$<salt>$<lg2>$<iv>$8$<pswcheck>.")
        try:
            salt_len = int(parts[2])
            psw_len = int(parts[6])
        except ValueError:
            return False, "Angka panjang salt/PswCheck pada hash tidak valid."
        if len(parts[3]) != salt_len * 2:
            return False, (f"Salt harus {salt_len} byte ({salt_len * 2} karakter hex), "
                           f"ini {len(parts[3])} karakter.")
        if len(parts[5]) != 32:
            return False, (f"IV harus 16 byte (32 karakter hex), ini {len(parts[5])} "
                           "karakter. Periksa lagi IV pada baris hash.")
        if len(parts[7]) != psw_len * 2:
            return False, f"PswCheck harus {psw_len} byte ({psw_len * 2} karakter hex)."
        try:
            bytes.fromhex(parts[3])
            bytes.fromhex(parts[5])
            bytes.fromhex(parts[7])
        except ValueError:
            return False, "Bagian salt/IV/PswCheck bukan hex yang valid."
    return True, f"OK - mode {mode} ({MODE_NAMES.get(mode, '?')})"


# --------------------------------------------------------------------------- hasil
@dataclass
class CrackResult:
    found: Optional[str] = None
    hash_line: str = ""
    mode: Optional[int] = None
    recovered: int = 0
    total: int = 0
    seconds: float = 0.0
    rate: float = 0.0
    stopped: bool = False
    status: str = ""
    log_tail: list[str] = field(default_factory=list)


def read_potfile_lines(potfile: Path) -> list[str]:
    try:
        return potfile.read_text(encoding="utf-8", errors="replace").splitlines()
    except Exception:
        return []


def password_from_potfile(potfile: Path, hash_line: str) -> Optional[str]:
    """Cari password untuk hash tertentu di potfile (format 'hash:password')."""
    target = hash_line.strip()
    for line in read_potfile_lines(potfile):
        if not line.strip():
            continue
        h, _, pw = line.partition(":")
        if h.strip() == target:
            return pw
    return None


class HashcatCracker:
    """Jalankan hashcat sebagai proses anak dan pantau progress-nya."""

    def __init__(self, hashcat: Optional[Path] = None,
                 workdir: Optional[Path] = None):
        self.hashcat = Path(hashcat) if hashcat else find_hashcat()
        self.workdir = Path(workdir) if workdir else writable_dir()
        self.proc: Optional[subprocess.Popen] = None
        self._stop = False
        self.log: list[str] = []

    # ---------------------------------------------------------------- util
    @property
    def available(self) -> bool:
        return bool(self.hashcat and self.hashcat.is_file())

    def version(self) -> str:
        if not self.available:
            return "tidak ditemukan"
        try:
            out = subprocess.run([str(self.hashcat), "--version"], capture_output=True,
                                 text=True, timeout=30, creationflags=_NO_WINDOW)
            return (out.stdout or out.stderr).strip().splitlines()[0]
        except Exception as exc:
            return f"gagal dibaca ({exc})"

    def _write_hash_file(self, hash_line: str) -> Path:
        path = self.workdir / "hash.txt"
        path.write_text(hash_line.strip() + "\n", encoding="utf-8")
        return path

    def _popen(self, args: list[str], cwd: Path, with_terminal: bool) -> subprocess.Popen:
        flags = 0 if with_terminal else _NO_WINDOW
        return subprocess.Popen(
            args, cwd=str(cwd), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace",
            bufsize=1, creationflags=flags,
        )

    # ---------------------------------------------------------------- eksekusi
    def crack(self, hash_line: str, wordlist: Path, *, rules: Optional[Path] = None,
              potfile: Optional[Path] = None, extra_args: Optional[list[str]] = None,
              progress_cb: Optional[Callable[[dict], None]] = None,
              timeout: Optional[float] = None) -> CrackResult:
        """Jalankan `hashcat -m <mode> -a 0 hash wordlist` dan pantau progress."""
        ok, msg = validate_hash_line(hash_line)
        mode = mode_for_hash(hash_line)
        result = CrackResult(hash_line=hash_line.strip(), mode=mode)
        if not ok:
            result.status = msg
            self.log.append("ERROR: " + msg)
            return result
        if not self.available:
            result.status = "hashcat.exe tidak ditemukan (lihat --info)."
            return result
        wordlist = Path(wordlist)
        if not wordlist.is_file():
            result.status = f"Wordlist tidak ditemukan: {wordlist}"
            return result

        # Salin ke folder kerja: hashcat menulis potfile/restore di cwd-nya, dan
        # folder bundle (_MEIPASS) tidak bisa ditulisi.
        work = Path(tempfile.mkdtemp(prefix="unlocker_hc_", dir=str(self.workdir)))
        try:
            # Jalankan binary ASLI (bukan salinan): hashcat mencari hashcat-8.1.dll,
            # liblzma/zlib/zstd.dll, modules/ dan OpenCL/ relatif terhadap exe-nya.
            # Menyalin sebagian ke folder lain membuatnya gagal dengan
            # "specified module could not be found" (0xC0000135).
            hc = self.hashcat

            pot = Path(potfile) if potfile else work / "hashcat.pot"
            hash_file = work / "hash.txt"
            hash_file.write_text(hash_line.strip() + "\n", encoding="utf-8")

            args = [str(hc), "-m", str(mode), "-a", "0", str(hash_file), str(wordlist),
                    "--potfile-path", str(pot),
                    "--restore-file-path", str(work / "hashcat.restore"),
                    "--session", "unlocker", "--logfile-disable", "--quiet",
                    "--status", "--status-json", "--status-timer", "1"]
            if rules:
                args += ["-r", str(rules)]
            if extra_args:
                args += list(extra_args)

            self.log.append("Perintah: " + " ".join(args))
            start = time.perf_counter()
            self._stop = False
            self.proc = self._popen(args, Path(hc).parent, with_terminal=False)
            q: "queue.Queue[Optional[str]]" = queue.Queue()

            def reader():
                assert self.proc is not None and self.proc.stdout is not None
                for line in self.proc.stdout:
                    q.put(line.rstrip())
                q.put(None)

            threading.Thread(target=reader, daemon=True).start()
            last_status = {}
            while True:
                try:
                    line = q.get(timeout=0.5)
                except queue.Empty:
                    if self._stop:
                        self._kill()
                    if timeout and (time.perf_counter() - start) > timeout:
                        self._kill()
                        result.status = "Timeout."
                        break
                    continue
                if line is None:
                    break
                if line.startswith("{"):
                    try:
                        last_status = json.loads(line)
                        last_status.setdefault("elapsed", time.perf_counter() - start)
                        if progress_cb:
                            progress_cb(last_status)
                        continue
                    except Exception:
                        pass
                self.log.append(line)

            self.proc.wait()
            result.seconds = time.perf_counter() - start
            result.rate = float(last_status.get("speed", 0) or 0)
            pw = password_from_potfile(pot, hash_line)
            result.found = pw
            shown = self.show(hash_line, potfile=pot, mode=mode)
            if shown:
                result.recovered, result.total = shown
            result.stopped = self._stop
            if pw:
                result.status = "Password ditemukan."
            elif self._stop:
                result.status = "Dihentikan pengguna."
            elif self.proc.returncode not in (0, 1):
                result.status = ("Hashcat keluar dengan kode "
                                 f"{self.proc.returncode}. Lihat log di atas.")
            else:
                result.status = "Hashcat selesai, password tidak ditemukan."
            result.log_tail = self.log[-40:]
            return result
        finally:
            self.proc = None
            shutil.rmtree(work, ignore_errors=True)

    def _kill(self):
        if self.proc and self.proc.poll() is None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=5)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass

    def stop(self):
        self._stop = True
        self._kill()

    def show(self, hash_line: str, potfile: Optional[Path] = None,
             mode: Optional[int] = None) -> Optional[tuple[int, int]]:
        """Kembalikan (recovered, total) dari `hashcat --show`, atau None."""
        if not self.available:
            return None
        mode = mode or mode_for_hash(hash_line)
        if mode is None:
            return None
        work = Path(tempfile.mkdtemp(prefix="unlocker_show_", dir=str(self.workdir)))
        try:
            hash_file = work / "hash.txt"
            hash_file.write_text(hash_line.strip() + "\n", encoding="utf-8")
            args = [str(self.hashcat), "-m", str(mode), str(hash_file), "--show",
                    "--potfile-path", str(potfile or (self.workdir / "hashcat.pot"))]
            out = subprocess.run(args, capture_output=True, text=True, timeout=120,
                                 cwd=str(work), creationflags=_NO_WINDOW)
            text = (out.stdout or "") + (out.stderr or "")
            # --show mencetak satu baris 'hash:password' per hash yang terpecahkan.
            hits = [ln for ln in text.splitlines()
                    if ln.strip().startswith("$") and ":" in ln]
            if not hits:
                return (0, 1)
            return (len(hits), 1)
        except Exception:
            return None
        finally:
            shutil.rmtree(work, ignore_errors=True)


if os.name == "nt":
    _NO_WINDOW = 0x08000000  # CREATE_NO_WINDOW
else:
    _NO_WINDOW = 0


# --------------------------------------------------------------------------- CLI
def main(argv: Optional[list[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    cr = HashcatCracker()
    print("=" * 60)
    print(" Unlocker-advanced - crack_hashcat (mode terminal)")
    print("=" * 60)
    print(f"hashcat : {cr.hashcat if cr.available else 'TIDAK DITEMUKAN'}")
    if cr.available:
        print(f"versi   : {cr.version()}")
    wl = find_wordlist()
    print(f"wordlist: {wl}")
    print()
    if not cr.available:
        print("Letakkan folder 'dl\\hashcat' di samping EXE, atau set HASHCAT_PATH.")
        return 2

    line = ""
    for a in argv:
        if a.startswith("$"):
            line = a
            break
    if not line:
        try:
            line = input("Masukkan hash ($rar5$... / $RAR3$...): ").strip()
        except EOFError:
            return 1
    ok, msg = validate_hash_line(line)
    print(msg)
    if not ok:
        return 1
    if wl is None:
        print("Wordlist rockyou.txt tidak ditemukan. Taruh di 'dl\\wordlists\\'.")
        return 2
    res = cr.crack(line, wl)
    for row in res.log_tail:
        print(row)
    print()
    if res.found:
        print(f"PASSWORD DITEMUKAN: {res.found}")
        return 0
    print("Tidak ditemukan.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
