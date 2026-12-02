import hashlib, time, multiprocessing as mp

SALT = bytes.fromhex("a2d386c97411eb4d5b2dacab3bf64b2b")
ITERS = (1 << 15) + 32

def check(pwd: bytes) -> bytes:
    v = hashlib.pbkdf2_hmac("sha256", pwd, SALT, ITERS, dklen=32)
    out = bytearray(8)
    for i in range(32):
        out[i % 8] ^= v[i]
    return bytes(out)

def worker(n):
    t0 = time.perf_counter()
    for i in range(n):
        check(b"candidate%d" % i)
    return n / (time.perf_counter() - t0)

if __name__ == "__main__":
    r = worker(200)
    print(f"single core: {r:.1f} candidates/sec")
    cores = mp.cpu_count()
    with mp.Pool(cores) as p:
        rates = p.map(worker, [150] * cores)
    tot = sum(rates)
    print(f"{cores} processes: {tot:.1f} candidates/sec total")
    print(f"  -> rockyou (14.3M) approx {14300000/tot/3600:.2f} hours")
