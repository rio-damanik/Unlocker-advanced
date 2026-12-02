import hashlib, struct, binascii

PATH = r"d:\Unlocker-advanced\MOCK LOCATION.rar"
with open(PATH, "rb") as f:
    f.seek(0x0C)
    body = f.read(32)   # 0x0C..0x2B

pswcheck = body[0x16:0x16+8]      # 0x22..0x29
csum4 = body[0x1E:0x1E+4]          # 0x2A..0x2D
print("pswcheck :", pswcheck.hex())
print("csum4    :", csum4.hex())

sha = hashlib.sha256(pswcheck).digest()
print("sha256(pswcheck)[:4] =", sha[:4].hex(), " MATCH(be) =", sha[:4] == csum4)
print("sha256(pswcheck)[28:]=", sha[28:].hex(), " MATCH(le-ish) =", sha[28:] == csum4)
print("crc32 big-endian     =", struct.pack(">I", binascii.crc32(pswcheck) & 0xFFFFFFFF).hex())
print("sha256 full          =", sha.hex())
