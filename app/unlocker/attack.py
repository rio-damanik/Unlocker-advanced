"""Mesin serangan password RAR5: dictionary + rules, mask, brute-force.
Dukung multiprocessing dan checkpoint/resume.
"""
from __future__ import annotations

import itertools
import json
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor, wait, FIRST_COMPLETED
from pathlib import Path
from typing import Callable, Optional, Iterator

import multiprocessing as mp

# Pastikan 'unlocker' paket bisa diimpor saat dijalankan langsung
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from unlocker.verifier import rar5_pswcheck
from unlocker.masks import generate_mask, mask_total
from unlocker.rules import apply_rule, load_rules, BUILTIN_RULES

try:
    from unlocker.gpu import GpuCracker, OpenCLUnavailable
    _GPU_AVAILABLE = True
except Exception:
    _GPU_AVAILABLE = False


def _check_batch(batch: list[str], salt: bytes, lg2_count: int,
                 expected: bytes) -> tuple[Optional[str], int]:
    """Periksa satu batch kandidat. Return (password_yang_cocok atau None, jumlah_diperiksa)."""
    for cand in batch:
        if rar5_pswcheck(cand, salt, lg2_count) == expected:
            return cand, len(batch)
    return None, len(batch)


class Checkpoint:
    """Simpan/muat progres serangan ke file JSON."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.data: dict = {}
        self._load()

    def _load(self):
        try:
            if self.path.exists():
                self.data = json.loads(self.path.read_text(encoding="utf-8"))
        except Exception:
            self.data = {}

    def save(self, **kwargs):
        self.data.update(kwargs)
        self.data["timestamp"] = time.time()
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.data, indent=2), encoding="utf-8")
        tmp.replace(self.path)

    def get(self, key: str, default=None):
        return self.data.get(key, default)


class AttackResult:
    """Hasil serangan."""

    def __init__(self, found: Optional[str], checked: int,
                 elapsed: float, mode: str):
        self.found = found
        self.checked = checked
        self.elapsed = elapsed
        self.mode = mode
        self.rate = checked / elapsed if elapsed > 0 else 0.0


class AttackEngine:
    """Orkestrator serangan paralel dengan checkpoint."""

    def __init__(self, salt: bytes, lg2_count: int, psw_check: bytes,
                 num_workers: Optional[int] = None,
                 use_gpu: bool = False):
        self.salt = salt
        self.lg2_count = lg2_count
        self.psw_check = psw_check
        self.num_workers = num_workers or max(1, mp.cpu_count())
        self.use_gpu = use_gpu and _GPU_AVAILABLE
        self._gpu: Optional[GpuCracker] = None
        self.running = False
        self._stop = False
        self._paused = False
        self.found: Optional[str] = None
        self.checked = 0
        self.start_time = 0.0
        self.checkpoint: Optional[Checkpoint] = None

    # ---------- kontrol ----------
    def stop(self):
        self._stop = True

    def pause(self):
        self._paused = True

    def resume(self):
        self._paused = False

    # ---------- checkpoint ----------
    def _ckpt_save(self, **extra):
        if self.checkpoint:
            # 'checked' selalu diatur oleh _ckpt_save itu sendiri; hapus dari extra
            # jika caller juga melewatkannya, untuk menghindari duplikasi keyword.
            extra.pop("checked", None)
            extra.pop("mode", None)
            extra.pop("found", None)
            self.checkpoint.save(
                mode=self.checkpoint.get("mode"),
                checked=self.checked,
                found=self.found,
                **extra,
            )

    def _ensure_gpu(self):
        """Buat GpuCracker secara lazy jika GPU diaktifkan."""
        if self._gpu is None and self.use_gpu:
            self._gpu = GpuCracker(self.salt, self.lg2_count, self.psw_check)

    def _gpu_check_batch(self, batch: list[str]) -> tuple[Optional[str], int]:
        """Periksa batch via GPU. Return (match atau None, jumlah_diperiksa)."""
        self._ensure_gpu()
        if self._gpu is None:
            return None, len(batch)
        match = self._gpu.check(batch)
        return match, len(batch)

    # ---------- eksekusi batch paralel ----------
    def _run_batches(self, batch_gen: Iterator[list[str]],
                     progress_cb: Optional[Callable[[int, float, str], None]],
                     checkpoint_cb: Optional[Callable[[], None]] = None,
                     batch_size: int = 50) -> AttackResult:
        """Jalankan batch secara paralel via ProcessPoolExecutor (CPU) atau GPU."""
        self.start_time = time.perf_counter()
        last_report = self.start_time
        checked_total = 0

        if self.use_gpu:
            # GPU: jalankan secara sekuensial dengan batch besar (lebih efisien untuk GPU)
            self._ensure_gpu()
            if self._gpu is None:
                raise OpenCLUnavailable("GPU tidak tersedia untuk percepatan")
            for batch in batch_gen:
                if self._stop or self.found:
                    break
                match, n = self._gpu_check_batch(batch)
                checked_total += n
                self.checked = checked_total
                if match:
                    self.found = match
                    break
                if checkpoint_cb:
                    checkpoint_cb()
                now = time.perf_counter()
                if progress_cb and (now - last_report) >= 0.5:
                    elapsed = now - self.start_time
                    rate = checked_total / elapsed if elapsed > 0 else 0.0
                    progress_cb(checked_total, rate, "")
                    last_report = now
        else:
            # CPU: ProcessPoolExecutor
            with ProcessPoolExecutor(max_workers=self.num_workers) as ex:
                futures = {}
                for _ in range(self.num_workers * 2):
                    try:
                        batch = next(batch_gen)
                    except StopIteration:
                        break
                    fut = ex.submit(_check_batch, batch, self.salt,
                                    self.lg2_count, self.psw_check)
                    futures[fut] = batch

                while futures and not self._stop and not self.found:
                    done, _ = wait(futures, return_when=FIRST_COMPLETED, timeout=0.5)
                    for fut in list(done):
                        match, n = fut.result()
                        checked_total += n
                        self.checked = checked_total
                        del futures[fut]

                        if match:
                            self.found = match
                            break

                        try:
                            batch = next(batch_gen)
                            new_fut = ex.submit(_check_batch, batch, self.salt,
                                                self.lg2_count, self.psw_check)
                            futures[new_fut] = batch
                        except StopIteration:
                            pass

                        if checkpoint_cb:
                            checkpoint_cb()

                        now = time.perf_counter()
                        if progress_cb and (now - last_report) >= 0.5:
                            elapsed = now - self.start_time
                            rate = checked_total / elapsed if elapsed > 0 else 0.0
                            progress_cb(checked_total, rate, "")
                            last_report = now

                    if self.found:
                        break

        elapsed = time.perf_counter() - self.start_time
        return AttackResult(self.found, checked_total, elapsed, "")

    # ---------- mode dictionary ----------
    def attack_dictionary(self, wordlist_path: str | Path,
                          rules_path: Optional[str | Path] = None,
                          chunk_size: int = 50,
                          checkpoint_path: Optional[str | Path] = None,
                          progress_cb: Optional[Callable[[int, float, str], None]] = None,
                          resume: bool = False) -> AttackResult:
        """Serangan dictionary: baca wordlist, terapkan aturan (opsional)."""
        self.running = True
        self._stop = False
        self.found = None
        self.checked = 0

        if checkpoint_path:
            self.checkpoint = Checkpoint(checkpoint_path)
            if resume:
                start_line = int(self.checkpoint.get("wordlist_line", 0))
                rule_idx = int(self.checkpoint.get("rule_idx", 0))
                self.checked = int(self.checkpoint.get("checked", 0))
            else:
                start_line = 0
                rule_idx = 0
        else:
            start_line = 0
            rule_idx = 0

        rules = load_rules(rules_path) if rules_path else BUILTIN_RULES

        # GPU butuh batch besar untuk efisiensi (overhead transfer data per batch)
        effective_chunk = chunk_size
        if self.use_gpu:
            effective_chunk = max(chunk_size, 5000)

        def batches():
            nonlocal start_line, rule_idx
            with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as fh:
                for _ in range(start_line):
                    fh.readline()
                line_no = start_line
                batch = []  # Akumulasi di luar loop rule agar batch besar untuk GPU
                while not self._stop and not self.found:
                    line = fh.readline()
                    if not line:
                        break
                    word = line.strip()
                    if not word:
                        line_no += 1
                        continue
                    for ri in range(rule_idx, len(rules)):
                        rule_idx = ri
                        variants = apply_rule(word, rules[ri])
                        for v in variants:
                            batch.append(v)
                            if len(batch) >= effective_chunk:
                                yield batch
                                batch = []
                                self._ckpt_save(wordlist_line=line_no,
                                                rule_idx=rule_idx,
                                                checked=self.checked)
                    if batch:  # Sisa varian untuk kata ini
                        yield batch
                        batch = []
                        self._ckpt_save(wordlist_line=line_no,
                                        rule_idx=rule_idx,
                                        checked=self.checked)
                    line_no += 1
                    rule_idx = 0
                    self._ckpt_save(wordlist_line=line_no, rule_idx=0,
                                    checked=self.checked)

        def ckpt_cb():
            self._ckpt_save(wordlist_line=start_line, rule_idx=rule_idx)

        result = self._run_batches(batches(), progress_cb, ckpt_cb, effective_chunk)
        result.mode = "dictionary"
        self._ckpt_save(mode="dictionary", checked=self.checked,
                        wordlist_line=start_line, rule_idx=rule_idx)
        self.running = False
        return result

    # ---------- mode mask ----------
    def attack_mask(self, mask: str, chunk_size: int = 50,
                    checkpoint_path: Optional[str | Path] = None,
                    progress_cb: Optional[Callable[[int, float, str], None]] = None,
                    resume: bool = False) -> AttackResult:
        """Serangan mask (brute-force terkurasi)."""
        self.running = True
        self._stop = False
        self.found = None
        self.checked = 0

        if checkpoint_path:
            self.checkpoint = Checkpoint(checkpoint_path)
            if resume:
                mask_offset = int(self.checkpoint.get("mask_offset", 0))
                self.checked = int(self.checkpoint.get("checked", 0))
            else:
                mask_offset = 0
        else:
            mask_offset = 0

        # GPU butuh batch besar untuk efisiensi
        effective_chunk = chunk_size
        if self.use_gpu:
            effective_chunk = max(chunk_size, 5000)

        def batches():
            nonlocal mask_offset
            gen = generate_mask(mask)
            for _ in range(mask_offset):
                try:
                    next(gen)
                except StopIteration:
                    return
            pos = mask_offset
            batch = []
            for cand in gen:
                batch.append(cand)
                pos += 1
                if len(batch) >= chunk_size:
                    yield batch
                    mask_offset = pos
                    self._ckpt_save(mask_offset=mask_offset, checked=self.checked)
                    batch = []
            if batch:
                yield batch
                mask_offset = pos
                self._ckpt_save(mask_offset=mask_offset, checked=self.checked)

        def ckpt_cb():
            self._ckpt_save(mask_offset=mask_offset)

        result = self._run_batches(batches(), progress_cb, ckpt_cb, effective_chunk)
        result.mode = "mask"
        self._ckpt_save(mode="mask", checked=self.checked,
                        mask_offset=mask_offset)
        self.running = False
        return result

    # ---------- mode brute-force incremental ----------
    def attack_bruteforce(self, charset: str, min_len: int = 1, max_len: int = 8,
                          chunk_size: int = 50,
                          checkpoint_path: Optional[str | Path] = None,
                          progress_cb: Optional[Callable[[int, float, str], None]] = None,
                          resume: bool = False) -> AttackResult:
        """Serangan brute-force incremental (panjang 1..max_len)."""
        self.running = True
        self._stop = False
        self.found = None
        self.checked = 0

        if checkpoint_path:
            self.checkpoint = Checkpoint(checkpoint_path)
            if resume:
                length = int(self.checkpoint.get("bf_length", min_len))
                offset = int(self.checkpoint.get("bf_offset", 0))
                self.checked = int(self.checkpoint.get("checked", 0))
            else:
                length = min_len
                offset = 0
        else:
            length = min_len
            offset = 0

        # GPU butuh batch besar untuk efisiensi
        effective_chunk = chunk_size
        if self.use_gpu:
            effective_chunk = max(chunk_size, 5000)

        def batches():
            nonlocal length, offset
            while length <= max_len and not self._stop and not self.found:
                if offset > 0:
                    it = itertools.product(charset, repeat=length)
                    for _ in range(offset):
                        try:
                            next(it)
                        except StopIteration:
                            break
                    offset = 0
                else:
                    it = itertools.product(charset, repeat=length)

                batch = []
                for combo in it:
                    batch.append("".join(combo))
                    offset += 1
                    if len(batch) >= chunk_size:
                        yield batch
                        self._ckpt_save(bf_length=length, bf_offset=offset,
                                        checked=self.checked)
                        batch = []
                if batch:
                    yield batch
                    self._ckpt_save(bf_length=length, bf_offset=offset,
                                    checked=self.checked)
                length += 1
                offset = 0

        def ckpt_cb():
            self._ckpt_save(bf_length=length, bf_offset=offset)

        result = self._run_batches(batches(), progress_cb, ckpt_cb, effective_chunk)
        result.mode = "bruteforce"
        self._ckpt_save(mode="bruteforce", checked=self.checked,
                        bf_length=length, bf_offset=offset)
        self.running = False
        return result
