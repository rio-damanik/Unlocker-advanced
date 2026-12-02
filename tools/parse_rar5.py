import sys, hashlib, binascii

PATH = r"d:\Unlocker-advanced\MOCK LOCATION.rar"

def vint(f):
    v = 0
    shift = 0
    while True:
        b = f.read(1)
        if not b:
            raise EOFError
        b = b[0]
        v |= (b & 0x7F) << shift
        shift += 7
        if not (b & 0x80):
            return v

with open(PATH, "rb") as f:
    sig = f.read(8)
    print("signature:", binascii.hexlify(sig).decode())
    idx = 0
    while idx < 12:
        start = f.tell()
        crc = f.read(4)
        if len(crc) < 4:
            break
        try:
            hsize = vint(f)
        except EOFError:
            break
        htype = vint(f)
        hflags = vint(f)
        extra = 0
        data_size = 0
        if hflags & 0x0001:
            extra = vint(f)
        if hflags & 0x0002:
            data_size = vint(f)
        body_start = f.tell()
        names = {1: "MAIN", 2: "FILE", 3: "SERVICE", 4: "CRYPT", 5: "ENDARC"}
        print(f"\n-- header #{idx} @0x{start:X} crc={binascii.hexlify(crc).decode()} size={hsize} type={htype}({names.get(htype,'?')}) flags=0x{hflags:04X} extra={extra} data={data_size}")
        if htype == 1:
            arc_flags = vint(f)
            vol = vint(f)
            print(f"   archive flags={arc_flags} volume={vol}")
        elif htype == 4:
            enc_ver = vint(f)
            enc_flags = vint(f)
            kdf_count = vint(f)
            salt = f.read(16)
            iv = f.read(16)
            print(f"   crypt: version={enc_ver} enc_flags=0x{enc_flags:04X} kdf_count={kdf_count} (2^{kdf_count} iters)")
            print(f"   salt={binascii.hexlify(salt).decode()}")
            print(f"   iv  ={binascii.hexlify(iv).decode()}")
            if enc_flags & 0x0001:
                pswcheck = f.read(8)
                pswchk_val = f.read(12)
                print(f"   pswcheck={binascii.hexlify(pswcheck).decode()}")
                print(f"   pswcheckval={binascii.hexlify(pswchk_val).decode()}")
                print(f"   HAS_PSW_CHECK -> password verification possible")
            if enc_flags & 0x0002:
                print("   has quick open data")
        elif htype in (2, 3):
            fflags = vint(f)
            unp = vint(f)
            attr = vint(f)
            mtime = 0
            if fflags & 0x0002:
                mtime = int.from_bytes(f.read(4), "little")
            crc32 = 0
            if fflags & 0x0004:
                crc32 = int.from_bytes(f.read(4), "little")
            comp = vint(f)
            host = vint(f)
            nlen = vint(f)
            name = f.read(nlen).decode("utf-8", "replace")
            print(f"   flags=0x{fflags:04X} unpacked={unp} attr={attr} comp={comp} host={host} name={name!r}")
        # skip to end of header
        f.seek(body_start + extra)
        if data_size:
            f.seek(data_size, 1)
        idx += 1
        if idx > 10:
            break
