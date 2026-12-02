"""Verifikasi layout header CRYPT RAR5 + derivasi PswCheck (self-test vs contoh hashcat)."""
import hashlib, hmac, binascii, struct

PATH = r"d:\Unlocker-advanced\MOCK LOCATION.rar"

def crc32(data):
    return binascii.crc32(data) & 0xFFFFFFFF

# ---------- 1. Layout header CRYPT ----------
with open(PATH, "rb") as f:
    f.seek(8)
    blk = f.read(64)
crc_stored = struct.unpack("<I", blk[0:4])[0]
hsize = blk[4]                      # 33
htype = blk[5]                      # 4 = CRYPT
hflags = blk[6]
ver = blk[7]
encflags = blk[8]
lg2 = blk[9]
salt = blk[10:26]
pswcheck = blk[26:34]
csum4 = blk[34:38]

print("=== CRYPT header ===")
print(f"hsize={hsize} htype={htype} hflags=0x{hflags:04X} encver={ver} encflags=0x{encflags:04X} lg2={lg2}")
print(f"salt     = {salt.hex()}")
print(f"pswcheck = {pswcheck.hex()}")
print(f"csum(4)  = {csum4.hex()}")

# body = type..end ; CRC dihitung atas header_size byte + body (tanpa crc & tanpa size field)
for label, covered in (
    ("type+flags+body(0x0D..0x2D)", blk[5:38]),
    ("type+flags+body(0x0D..0x2E)", blk[5:39]),
):
    print(f"crc32 over {label} = 0x{crc32(covered):08X}  (stored 0x{crc_stored:08X})")

# ---------- 2. Derivasi PswCheck RAR5 ----------
def rar5_pswcheck(password: str, salt: bytes, lg2_count: int) -> bytes:
    """PBKDF2-HMAC-SHA256 gaya unrar: running XOR; tangkapan pada 2^n, +16, +32 iterasi."""
    pwd = password.encode("utf-8")
    total = (1 << lg2_count) + 32
    u = hmac.new(pwd, salt + b"\x00\x00\x00\x01", hashlib.sha256).digest()
    acc = bytearray(u)
    for i in range(2, total + 1):
        u = hmac.new(pwd, u, hashlib.sha256).digest()
        for j in range(32):
            acc[j] ^= u[j]
    psv = bytes(acc)
    out = bytearray(8)
    for i in range(32):
        out[i % 8] ^= psv[i]
    return bytes(out)

# ---------- 3. Self-test terhadap contoh resmi hashcat (mode 13000) ----------
# dari hashcat wiki example_hashes: password = "hashcat"
print("\n=== self-test (hashcat wiki example, mode 13000 RAR5) ===")
ex_salt = bytes.fromhex("74575567518807622265582327032280")
ex_check = bytes.fromhex("9843834ed0f7c754")
got = rar5_pswcheck("hashcat", ex_salt, 15)
print(f"expected {ex_check.hex()}  got {got.hex()}  MATCH={got == ex_check}")

# ---------- 4. Hash line untuk file target ----------
print("\n=== hash line file target (mode 13000 / RAR5) ===")
with open(PATH, "rb") as f:
    f.seek(0x2E)
    iv = f.read(16)
print(f"IV (header pertama terenkripsi) = {iv.hex()}")
print(f"$rar5$16${salt.hex()}${lg2}${iv.hex()}$8${pswcheck.hex()}")
