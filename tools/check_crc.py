import binascii, struct

PATH = r"d:\Unlocker-advanced\MOCK LOCATION.rar"
with open(PATH, "rb") as f:
    f.seek(0x08)
    blk = f.read(64)

crc_stored = struct.unpack("<I", blk[0:4])[0]
salt = blk[10:26]
pswcheck = blk[26:34]
csum4 = blk[34:38]

print("crc32 over 0x0C..0x2D (size vint + body) = 0x%08X  stored 0x%08X  MATCH=%s"
      % (binascii.crc32(blk[4:38]) & 0xFFFFFFFF, crc_stored,
         (binascii.crc32(blk[4:38]) & 0xFFFFFFFF) == crc_stored))
print("crc32 over pswcheck (8B)               = 0x%08X  stored csum4 = 0x%08X  MATCH=%s"
      % (binascii.crc32(pswcheck) & 0xFFFFFFFF,
         struct.unpack("<I", csum4)[0],
         (binascii.crc32(pswcheck) & 0xFFFFFFFF) == struct.unpack("<I", csum4)[0]))
