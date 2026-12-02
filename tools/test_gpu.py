"""Uji kernel OpenCL terhadap verifier CPU + test vector resmi hashcat."""
import sys, time
sys.path.insert(0, r"d:\Unlocker-advanced\app")

from unlocker.verifier import rar5_pswcheck, SELFTEST_SALT, SELFTEST_CHECK, SELFTEST_LG2, SELFTEST_PASSWORD
from unlocker.gpu import GpuCracker, OpenCLUnavailable

print("=== self-test CPU ===")
got = rar5_pswcheck(SELFTEST_PASSWORD, SELFTEST_SALT, SELFTEST_LG2)
print("expected", SELFTEST_CHECK.hex(), "got", got.hex(), "MATCH", got == SELFTEST_CHECK)

print("=== GPU ===")
try:
    gpu = GpuCracker(SELFTEST_SALT, SELFTEST_LG2, SELFTEST_CHECK)
except OpenCLUnavailable as exc:
    print("GPU tidak tersedia:", exc)
    raise SystemExit(1)

print("device:", gpu.device_name())

# 1. test vector resmi harus ditemukan
res = gpu.check([SELFTEST_PASSWORD, "wrongpassword", "hashca"])
print("test vector ->", repr(res), "OK" if res == SELFTEST_PASSWORD else "GAGAL")

# 2. konsistensi dengan CPU untuk 40 kandidat acak
import random, string
random.seed(1234)
cands = ["".join(random.choices(string.printable[:94], k=random.randint(1, 12))) for _ in range(40)]
cands += [SELFTEST_PASSWORD]
# tambahkan satu kandidat dengan password target tersembunyi
hidden = "RahasiaKuat2024!"
cands.insert(7, hidden)

# hitung target dari hidden untuk simulasi
salt = SELFTEST_SALT
target = rar5_pswcheck(hidden, salt, SELFTEST_LG2)
gpu2 = GpuCracker(salt, SELFTEST_LG2, target)
res2 = gpu2.check(cands)
print("hidden candidate ->", repr(res2), "OK" if res2 == hidden else "GAGAL")

# 3. benchmark
batch = ["".join(random.choices(string.ascii_lowercase, k=8)) for _ in range(20000)]
t0 = time.perf_counter()
gpu.check(batch)
dt = time.perf_counter() - t0
print(f"GPU: {len(batch)/dt:.0f} kandidat/detik ({dt:.2f} s untuk {len(batch)})")

# 4. konsistensi batch: 2000 kandidat, bandingkan dengan CPU
sample = ["".join(random.choices(string.ascii_letters + string.digits, k=random.randint(4, 10))) for _ in range(2000)]
tgt = rar5_pswcheck(sample[123], salt, SELFTEST_LG2)
g3 = GpuCracker(salt, SELFTEST_LG2, tgt)
r3 = g3.check(sample)
print("batch consistency ->", repr(r3), "OK" if r3 == sample[123] else "GAGAL")
