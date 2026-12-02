import ctypes, ctypes.wintypes as wt, time, hashlib, multiprocessing as mp

bcrypt = ctypes.WinDLL("bcrypt.dll")

BCRYPT_SHA256_ALGORITHM = "SHA256"
BCRYPT_OBJECT_LENGTH = 8
BCRYPT_HASH_REUSABLE_FLAG = 0x00000008


def _bcrypt():
    bc = bcrypt
    bc.BCryptOpenAlgorithmProvider.argtypes = [ctypes.POINTER(wt.LPVOID), ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_ulong]
    bc.BCryptOpenAlgorithmProvider.restype = ctypes.c_long
    bc.BCryptGetProperty.argtypes = [wt.LPVOID, ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong), ctypes.c_ulong]
    bc.BCryptGetProperty.restype = ctypes.c_long
    bc.BCryptDeriveKeyPBKDF2.argtypes = [wt.LPVOID, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p, ctypes.c_ulong,
                                          ctypes.POINTER(ctypes.c_ulong), ctypes.c_char_p, ctypes.c_ulong]
    bc.BCryptDeriveKeyPBKDF2.restype = ctypes.c_long
    bc.BCryptDestroyKey.argtypes = [wt.LPVOID]
    bc.BCryptDestroyKey.restype = ctypes.c_long
    return bc


BC = _bcrypt()


class BcryptPBKDF2:
    def __init__(self):
        hProv = wt.LPVOID()
        st = BC.BCryptOpenAlgorithmProvider(ctypes.byref(hProv), BCRYPT_SHA256_ALGORITHM, None, 0)
        if st != 0:
            raise OSError(f"BCryptOpenAlgorithmProvider failed: 0x{st & 0xffffffff:08x}")
        self.hProv = hProv
        objlen = ctypes.c_ulong(0)
        reslen = ctypes.c_ulong(0)
        BC.BCryptGetProperty(hProv, "ObjectLength", ctypes.byref(objlen), ctypes.sizeof(objlen), ctypes.byref(reslen), 0)
        self.obj = ctypes.create_string_buffer(objlen.value)

    def derive(self, pwd: bytes, salt: bytes, iters: int, outlen: int) -> bytes:
        out = ctypes.create_string_buffer(outlen)
        BC.BCryptDeriveKeyPBKDF2(self.hProv, pwd, len(pwd), salt, len(salt),
                                 ctypes.byref(ctypes.c_ulong(iters)), out, outlen)
        return out.raw[:outlen]


SALT = bytes.fromhex("a2d386c97411eb4d5b2dacab3bf64b2b")
ITERS = (1 << 15) + 32


def fold(v: bytes) -> bytes:
    out = bytearray(8)
    for i in range(32):
        out[i % 8] ^= v[i]
    return bytes(out)


def check_bcrypt(pwd: bytes) -> bytes:
    d = BcryptPBKDF2()
    return fold(d.derive(pwd, SALT, ITERS, 32))


def check_hashlib(pwd: bytes) -> bytes:
    return fold(hashlib.pbkdf2_hmac("sha256", pwd, SALT, ITERS, 32))


def worker_bcrypt(n):
    d = BcryptPBKDF2()
    t0 = time.perf_counter()
    for i in range(n):
        fold(d.derive(b"cand%d" % i, SALT, ITERS, 32))
    return n / (time.perf_counter() - t0)


def worker_hashlib(n):
    t0 = time.perf_counter()
    for i in range(n):
        check_hashlib(b"cand%d" % i)
    return n / (time.perf_counter() - t0)


if __name__ == "__main__":
    # correctness: bcrypt vs hashlib must agree
    assert check_bcrypt(b"test") == check_hashlib(b"test")
    print("bcrypt == hashlib: OK")
    print(f"bcrypt  single core: {worker_bcrypt(300):.1f} cand/s")
    print(f"hashlib single core: {worker_hashlib(300):.1f} cand/s")
    cores = mp.cpu_count()
    with mp.Pool(cores) as p:
        rates = p.map(worker_bcrypt, [200] * cores)
    tot = sum(rates)
    print(f"bcrypt {cores} procs: {tot:.1f} cand/s -> rockyou {14300000/tot/3600:.2f} h")
