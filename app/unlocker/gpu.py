"""Akselerator GPU OpenCL untuk PBKDF2-HMAC-SHA256 gaya RAR5.

Menulis kernel sendiri (SHA-256 + HMAC + rantai PBKDF2) dan menjalankannya
lewat OpenCL.dll memakai ctypes. Tidak memerlukan hashcat/binary eksternal.

Yang dihitung kernel (identik dengan verifier CPU):
    U1    = HMAC(pwd, salt || 0x00000001)
    Ui    = HMAC(pwd, U(i-1))
    acc   = U1 xor U2 xor ... xor U_N     (N = 2^lg2 + 32)
    PswCheck = XOR-fold acc (32 byte) menjadi 8 byte
"""
from __future__ import annotations

import ctypes
from ctypes import POINTER, byref, c_char_p, c_int, c_ulong, c_uint, c_void_p
from pathlib import Path

CL_SUCCESS = 0
CL_DEVICE_TYPE_ALL = 0xFFFFFFFF
CL_DEVICE_TYPE_GPU = 4
CL_DEVICE_NAME = 0x102B
CL_DEVICE_TYPE = 0x1000
CL_DEVICE_MAX_COMPUTE_UNITS = 0x1002
CL_DEVICE_MAX_WORK_ITEM_SIZES = 0x100D
CL_DEVICE_MAX_WORK_GROUP_SIZE = 0x1001
CL_DEVICE_GLOBAL_MEM_SIZE = 0x101F
CL_DEVICE_LOCAL_MEM_SIZE = 0x1023
CL_DEVICE_COMPILER_AVAILABLE = 0x1032
CL_PLATFORM_NAME = 0x0902
CL_MEM_READ_WRITE = 1
CL_MEM_READ_ONLY = 4
CL_MEM_WRITE_ONLY = 2
CL_MEM_COPY_HOST_PTR = 16
CL_QUEUE_PROFILING_ENABLE = 1
CL_PROFILING_COMMAND_QUEUED = 0
CL_PROFILING_COMMAND_END = 1

MAX_PW = 128  # panjang maksimum password RAR (blok HMAC 64 byte, RAR batas 127)

KERNEL_SOURCE = r"""
#define Ch(x,y,z)  ((x & (y)) ^ (~x & (z)))
#define Maj(x,y,z) ((x & (y)) ^ (x & (z)) ^ (y & (z)))
#define BSIG0(x)  (rotr(x,2) ^ rotr(x,13) ^ rotr(x,22))
#define BSIG1(x)  (rotr(x,6) ^ rotr(x,11) ^ rotr(x,25))
#define SSIG0(x)  (rotr(x,7) ^ rotr(x,18) ^ (x >> 3))
#define SSIG1(x)  (rotr(x,17) ^ rotr(x,19) ^ (x >> 10))

inline uint rotr(uint x, int n) { return (x >> n) | (x << (32 - n)); }

inline uint ld_be(const uchar *b, uint i)
{
  return ((uint)b[4*i] << 24) | ((uint)b[4*i+1] << 16) |
         ((uint)b[4*i+2] << 8) | (uint)b[4*i+3];
}

inline uint bswap_u32(uint x)
{
  return ((x & 0x000000ffu) << 24) | ((x & 0x0000ff00u) << 8) |
         ((x & 0x00ff0000u) >> 8)  | ((x & 0xff000000u) >> 24);
}

__constant const uint K[64] = {
  0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
  0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
  0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
  0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
  0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
  0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
  0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
  0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

__constant const uint H0[8] = {
  0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
  0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
};

/* Satu blok 64 byte; state 8 kata di-update in-place. w berisi 16 kata
   dari pesan; scheduling ke 64 kata dilakukan di sini. */
inline void sha256_block(uint *st, const uint *w)
{
  uint ws[64];
  for (int i = 0; i < 16; i++) ws[i] = w[i];
  for (int i = 16; i < 64; i++)
    ws[i] = SSIG1(ws[i-2]) + ws[i-7] + SSIG0(ws[i-15]) + ws[i-16];

  uint a = st[0], b = st[1], c = st[2], d = st[3];
  uint e = st[4], f = st[5], g = st[6], h = st[7];

  for (int i = 0; i < 64; i++)
  {
    uint t1 = h + BSIG1(e) + Ch(e, f, g) + K[i] + ws[i];
    uint t2 = BSIG0(a) + Maj(a, b, c);
    h = g; g = f; f = e; e = d + t1;
    d = c; c = b; b = a; a = t1 + t2;
  }

  st[0] += a; st[1] += b; st[2] += c; st[3] += d;
  st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

/* HMAC-SHA256 dengan state ipad/opad yang sudah diprakomputasi.
   Pesan 32 byte -> tepat satu blok padding. */
inline void hmac_msg32(const uint *ist, const uint *ost, const uchar *msg,
                       const uint msgbytes, const uint inner_totalbits,
                       const uint outer_totalbits, uchar *out32)
{
  /* Inner: SHA256(key_xor_ipad || msg || padding) */
  uchar padded[64];
  for (int i = 0; i < 64; i++) padded[i] = 0u;
  for (uint i = 0; i < msgbytes; i++) padded[i] = msg[i];
  padded[msgbytes] = 0x80u;

  uint w[16];
  for (int i = 0; i < 16; i++) w[i] = ld_be(padded, (uint)i);
  w[15] = inner_totalbits;

  uint ist2[8], ost2[8];
  for (int i = 0; i < 8; i++) { ist2[i] = ist[i]; ost2[i] = ost[i]; }

  sha256_block(ist2, w);  // inner hash -> ist2

  uchar inner[32];
  for (int i = 0; i < 8; i++)
  {
    inner[4*i+0] = (uchar)(ist2[i] >> 24);
    inner[4*i+1] = (uchar)(ist2[i] >> 16);
    inner[4*i+2] = (uchar)(ist2[i] >> 8);
    inner[4*i+3] = (uchar)(ist2[i]);
  }

  /* Outer: SHA256(key_xor_opad || inner_digest || padding) */
  for (int i = 0; i < 16; i++) w[i] = 0u;
  for (int i = 0; i < 8; i++) w[i] = ld_be(inner, (uint)i);
  w[8] = 0x80000000u;   /* padding byte setelah inner_digest (posisi 32) */
  w[15] = outer_totalbits;

  uint ost3[8];
  for (int i = 0; i < 8; i++) ost3[i] = ost[i];

  sha256_block(ost3, w);  // outer hash -> ost3

  for (int i = 0; i < 8; i++)
  {
    out32[4*i+0] = (uchar)(ost3[i] >> 24);
    out32[4*i+1] = (uchar)(ost3[i] >> 16);
    out32[4*i+2] = (uchar)(ost3[i] >> 8);
    out32[4*i+3] = (uchar)(ost3[i]);
  }
}

/* Kata kunci HMAC dari password (blok 64 byte, di-XOR ipad/opad). */
inline void hmac_key_states(__private const uchar *pw, const uint pwlen,
                             uint *ist, uint *ost)
{
  uchar keyblock[64];
  uint keylen = pwlen;

  if (pwlen > 64)
  {
    /* kunci panjang -> hash dulu (blok 64 byte + 32 byte -> 1 blok) */
    uint st[8];
    for (int i = 0; i < 8; i++) st[i] = H0[i];
    uint w[16];
    for (int i = 0; i < 8; i++) w[i] = ld_be(pw, (uint)i);
    w[8] = 0x80000000u;
    for (int i = 9; i < 15; i++) w[i] = 0u;
    w[15] = (64u + pwlen) * 8u;
    sha256_block(st, w);
    uchar digest[32];
    for (int i = 0; i < 8; i++)
    {
      digest[4*i+0] = (uchar)(st[i] >> 24);
      digest[4*i+1] = (uchar)(st[i] >> 16);
      digest[4*i+2] = (uchar)(st[i] >> 8);
      digest[4*i+3] = (uchar)(st[i]);
    }
    for (int i = 0; i < 32; i++) keyblock[i] = digest[i];
    keylen = 32;
  }
  else
  {
    for (uint i = 0; i < pwlen; i++) keyblock[i] = pw[i];
  }
  for (uint i = keylen; i < 64; i++) keyblock[i] = 0;

  uint kw[16], iw[16], ow[16];
  for (int i = 0; i < 16; i++) kw[i] = ld_be(keyblock, (uint)i);
  for (int i = 0; i < 16; i++)
  {
    iw[i] = kw[i] ^ 0x36363636u;
    ow[i] = kw[i] ^ 0x5c5c5c5cu;
  }

  for (int i = 0; i < 8; i++) { ist[i] = H0[i]; ost[i] = H0[i]; }
  sha256_block(ist, iw);
  sha256_block(ost, ow);
}

__kernel void rar5_pbkdf2(
  __global const uchar *pw_chars,
  __global const uint  *pw_lens,
  __global const uchar *salt,
  const uint total_iter,
  const uint target_lo,
  const uint target_hi,
  const uint maxlen,
  __global uint *out_idx)
{
  uint gid = get_global_id(0);
  uint len = pw_lens[gid];
  if (len == 0 || len > maxlen) return;

  __global const uchar *pw = pw_chars + gid * maxlen;
  __private uchar pwbuf[128];
  for (uint i = 0; i < len; i++) pwbuf[i] = pw[i];

  uint ist[8], ost[8];
  hmac_key_states(pwbuf, len, ist, ost);

  /* U1 = HMAC(pwd, salt || 0x00000001) -> pesan 20 byte */
  uchar msg[32];
  for (int i = 0; i < 16; i++) msg[i] = salt[i];
  msg[16] = 0x00; msg[17] = 0x00; msg[18] = 0x00; msg[19] = 0x01;

  uchar u[32], acc[32], prev[32];
  hmac_msg32(ist, ost, msg, 20u, (64u + 20u) * 8u, (64u + 32u) * 8u, u);

  for (int i = 0; i < 32; i++) { acc[i] = u[i]; prev[i] = u[i]; }

  for (uint iter = 2u; iter <= total_iter; iter++)
  {
    hmac_msg32(ist, ost, prev, 32u, (64u + 32u) * 8u, (64u + 32u) * 8u, u);
    for (int i = 0; i < 32; i++)
    {
      acc[i] ^= u[i];
      prev[i] = u[i];
    }
  }

  /* XOR-fold 32 byte PBKDF2 output -> 8 byte PswCheck (langsung dari acc, tanpa hashing ulang) */
  uchar folded[8];
  for (int i = 0; i < 8; i++) folded[i] = 0u;
  for (int i = 0; i < 32; i++) folded[i % 8] ^= acc[i];

  /* bandingkan sebagai dua kata little-endian (mirip int.from_bytes(..., 'little') di Python) */
  uint lo = ((uint)folded[3] << 24) | ((uint)folded[2] << 16) | ((uint)folded[1] << 8) | (uint)folded[0];
  uint hi = ((uint)folded[7] << 24) | ((uint)folded[6] << 16) | ((uint)folded[5] << 8) | (uint)folded[4];

  if (lo == target_lo && hi == target_hi)
  {
    out_idx[atomic_inc(out_idx) + 1u] = gid;
  }
}
"""


class OpenCLUnavailable(RuntimeError):
    pass


def _load_opencl():
    try:
        return ctypes.CDLL("OpenCL.dll")
    except OSError as exc:  # pragma: no cover - tergantung mesin
        raise OpenCLUnavailable(f"OpenCL.dll tidak bisa dimuat: {exc}") from exc


class GpuCracker:
    """Mesin cracker PBKDF2 RAR5 berbasis OpenCL."""

    def __init__(self, salt: bytes, lg2_count: int, psw_check: bytes,
                 prefer_gpu: bool = True):
        self.salt = salt
        self.total_iter = (1 << lg2_count) + 32
        self.psw_check = psw_check
        self.target_lo = int.from_bytes(psw_check[0:4], "little")
        self.target_hi = int.from_bytes(psw_check[4:8], "little")
        self.cl = _load_opencl()
        self.device = None
        self.context = None
        self.queue = None
        self.kernel = None
        self._build(prefer_gpu)

    # ---------- setup ----------
    def _declare(self):
        cl = self.cl
        cl.clGetPlatformIDs.argtypes = [c_uint, POINTER(c_void_p), POINTER(c_uint)]
        cl.clGetPlatformIDs.restype = c_int
        cl.clGetDeviceIDs.argtypes = [c_void_p, c_ulong, c_uint, POINTER(c_void_p), POINTER(c_uint)]
        cl.clGetDeviceIDs.restype = c_int
        cl.clGetDeviceInfo.argtypes = [c_void_p, c_uint, c_ulong, c_void_p, POINTER(c_ulong)]
        cl.clGetDeviceInfo.restype = c_int
        cl.clGetPlatformInfo.argtypes = [c_void_p, c_uint, c_ulong, c_void_p, POINTER(c_ulong)]
        cl.clGetPlatformInfo.restype = c_int
        cl.clCreateContext.argtypes = [POINTER(c_void_p), c_uint, POINTER(c_void_p),
                                       c_void_p, c_void_p, POINTER(c_void_p)]
        cl.clCreateContext.restype = c_void_p
        cl.clCreateCommandQueue.argtypes = [c_void_p, c_void_p, c_ulong, POINTER(c_void_p)]
        cl.clCreateCommandQueue.restype = c_void_p
        cl.clCreateProgramWithSource.argtypes = [c_void_p, c_uint, POINTER(c_char_p),
                                                 POINTER(c_ulong), POINTER(c_void_p)]
        cl.clCreateProgramWithSource.restype = c_void_p
        cl.clBuildProgram.argtypes = [c_void_p, c_uint, POINTER(c_void_p), c_char_p,
                                      c_void_p, c_void_p]
        cl.clBuildProgram.restype = c_int
        cl.clGetProgramBuildInfo.argtypes = [c_void_p, c_void_p, c_uint, c_ulong,
                                             c_void_p, POINTER(c_ulong)]
        cl.clGetProgramBuildInfo.restype = c_int
        cl.clCreateKernel.argtypes = [c_void_p, c_char_p, POINTER(c_void_p)]
        cl.clCreateKernel.restype = c_void_p
        cl.clCreateBuffer.argtypes = [c_void_p, c_ulong, c_ulong, c_void_p, POINTER(c_void_p)]
        cl.clCreateBuffer.restype = c_void_p
        cl.clSetKernelArg.argtypes = [c_void_p, c_uint, c_ulong, c_void_p]
        cl.clSetKernelArg.restype = c_int
        cl.clEnqueueNDRangeKernel.argtypes = [c_void_p, c_void_p, c_uint, POINTER(c_ulong),
                                              POINTER(c_ulong), POINTER(c_ulong),
                                              c_uint, POINTER(c_void_p), POINTER(c_ulong)]
        cl.clEnqueueNDRangeKernel.restype = c_int
        cl.clEnqueueReadBuffer.argtypes = [c_void_p, c_void_p, c_uint, c_ulong, c_ulong,
                                           c_void_p, c_uint, POINTER(c_void_p),
                                           POINTER(c_ulong)]
        cl.clEnqueueReadBuffer.restype = c_int
        cl.clFinish.argtypes = [c_void_p]
        cl.clFinish.restype = c_int
        cl.clReleaseMemObject.argtypes = [c_void_p]
        cl.clReleaseKernel.argtypes = [c_void_p]
        cl.clReleaseCommandQueue.argtypes = [c_void_p]
        cl.clReleaseContext.argtypes = [c_void_p]
        cl.clEnqueueWriteBuffer.argtypes = [c_void_p, c_void_p, c_uint, c_ulong, c_ulong,
                                            c_void_p, c_uint, POINTER(c_void_p),
                                            POINTER(c_ulong)]
        cl.clEnqueueWriteBuffer.restype = c_int

    def _build(self, prefer_gpu: bool):
        self._declare()
        cl = self.cl

        count = c_uint(0)
        if cl.clGetPlatformIDs(0, None, byref(count)) != CL_SUCCESS or count.value == 0:
            raise OpenCLUnavailable("Tidak ada platform OpenCL di sistem ini")
        platforms = (c_void_p * count.value)()
        cl.clGetPlatformIDs(count, platforms, None)

        wanted = CL_DEVICE_TYPE_GPU if prefer_gpu else CL_DEVICE_TYPE_ALL
        device = None
        platform = None
        best_score = -1
        for pi in range(count.value):
            p = c_void_p(platforms[pi])
            dn = c_uint(0)
            if cl.clGetDeviceIDs(p, wanted, 0, None, byref(dn)) != CL_SUCCESS or dn.value == 0:
                continue
            devs = (c_void_p * dn.value)()
            cl.clGetDeviceIDs(p, wanted, dn.value, devs, None)
            for di in range(dn.value):
                d = c_void_p(devs[di])
                units = c_uint(0)
                cl.clGetDeviceInfo(d, CL_DEVICE_MAX_COMPUTE_UNITS, 4, byref(units), None)
                name = self._device_name(d)
                # Vendor diskret (NVIDIA/AMD) jauh lebih cepat untuk PBKDF2
                # daripada iGPU Intel; beri bobot besar bila vendor cocok.
                bonus = 1000 if any(
                    v in name.upper() for v in ("NVIDIA", "AMD", "RADEON")
                ) else 0
                score = units.value + bonus
                if score > best_score:
                    best_score = score
                    device = d
                    platform = p
        if device is None:
            raise OpenCLUnavailable("Tidak ada perangkat OpenCL yang cocok")
        self.device = device
        self.platform = platform
        max_wg = self._max_work_group(device)
        self.local_size = min(max_wg, 64)

        ctx_props = (c_void_p * 3)(c_void_p(0x1084), platform, c_void_p(0))
        dev_ptr = (c_void_p * 1)(device)
        ctx = cl.clCreateContext(ctx_props, 1, dev_ptr, None, None, None)
        if not ctx:
            raise OpenCLUnavailable("Gagal membuat OpenCL context")
        self.context = ctx

        queue = cl.clCreateCommandQueue(ctx, device, 0, None)
        if not queue:
            raise OpenCLUnavailable("Gagal membuat OpenCL command queue")
        self.queue = queue

        source = KERNEL_SOURCE.encode("utf-8")
        src_ptr = c_char_p(source)
        src_len = (c_ulong * 1)(len(source))
        program = cl.clCreateProgramWithSource(ctx, 1, byref(src_ptr), src_len, None)
        if not program:
            raise OpenCLUnavailable("Gagal membuat OpenCL program")
        dev_ptr = (c_void_p * 1)(device)
        rc = cl.clBuildProgram(program, 1, dev_ptr, b"", None, None)
        if rc != CL_SUCCESS:
            log = ctypes.create_string_buffer(8192)
            log_len = c_ulong(0)
            cl.clGetProgramBuildInfo(program, device, 0x1183, 8192,
                                     ctypes.cast(log, c_void_p), byref(log_len))
            raise OpenCLUnavailable(
                "OpenCL build gagal:\n" + log.value.decode(errors="ignore")
            )
        kernel = cl.clCreateKernel(program, b"rar5_pbkdf2", None)
        if not kernel:
            raise OpenCLUnavailable("Gagal membuat OpenCL kernel")
        self.kernel = kernel

        salt_buf = c_void_p(cl.clCreateBuffer(self.context, CL_MEM_READ_ONLY, 16, None, None))
        self.salt_buf = salt_buf
        self._write_buf(salt_buf, self.salt)
        out_buf = c_void_p(cl.clCreateBuffer(ctx, CL_MEM_WRITE_ONLY, 32, None, None))
        self.out_buf = out_buf

        cl.clSetKernelArg(self.kernel, 2, ctypes.sizeof(c_void_p), byref(salt_buf))
        cl.clSetKernelArg(self.kernel, 3, ctypes.sizeof(c_uint()), byref(c_uint(self.total_iter)))
        cl.clSetKernelArg(self.kernel, 4, ctypes.sizeof(c_uint()), byref(c_uint(self.target_lo)))
        cl.clSetKernelArg(self.kernel, 5, ctypes.sizeof(c_uint()), byref(c_uint(self.target_hi)))
        cl.clSetKernelArg(self.kernel, 6, ctypes.sizeof(c_uint()), byref(c_uint(MAX_PW)))
        cl.clSetKernelArg(self.kernel, 7, ctypes.sizeof(c_void_p), byref(out_buf))

    def _units(self, device) -> int:
        units = c_uint(0)
        self.cl.clGetDeviceInfo(device, CL_DEVICE_MAX_COMPUTE_UNITS, 4, byref(units), None)
        return units.value

    def _device_name(self, device) -> str:
        buf = ctypes.create_string_buffer(256)
        self.cl.clGetDeviceInfo(device, CL_DEVICE_NAME, 256,
                                ctypes.cast(buf, c_void_p), None)
        return buf.value.decode(errors="ignore")

    def _max_work_group(self, device) -> int:
        wg = c_uint(0)
        self.cl.clGetDeviceInfo(device, CL_DEVICE_MAX_WORK_GROUP_SIZE, 4, byref(wg), None)
        return wg.value or 1

    def _write_buf(self, buf: c_void_p, data: bytes):
        """Tulis data ke buffer OpenCL (blocking)."""
        host = ctypes.create_string_buffer(data, len(data))
        self.cl.clEnqueueWriteBuffer(self.queue, buf, 1, 0, len(data),
                                     ctypes.cast(host, c_void_p), 0, None, None)
        self.cl.clFinish(self.queue)

    def _make_buf(self, size: int, flags: int = CL_MEM_READ_ONLY) -> c_void_p:
        return c_void_p(self.cl.clCreateBuffer(self.context, flags, size, None, None))

    def device_name(self) -> str:
        buf = ctypes.create_string_buffer(256)
        self.cl.clGetDeviceInfo(self.device, CL_DEVICE_NAME, 256,
                                ctypes.cast(buf, c_void_p), None)
        return buf.value.decode(errors="ignore")

    # ---------- eksekusi ----------
    def check(self, candidates: list[str]) -> str | None:
        """Periksa daftar kandidat; return password yang cocok atau None."""
        if not candidates:
            return None
        n = len(candidates)
        chars = bytearray(n * MAX_PW)
        lens = (c_uint * n)()
        for i, cand in enumerate(candidates):
            raw = cand.encode("utf-8", "ignore")[:MAX_PW]
            if not raw:
                lens[i] = 0
                continue
            lens[i] = len(raw)
            chars[i * MAX_PW:i * MAX_PW + len(raw)] = raw

        cl = self.cl

        # out_buf[0] dipakai sebagai counter hit; reset ke 0
        zero = (c_uint * 1)(0)
        cl.clEnqueueWriteBuffer(self.queue, self.out_buf, 1, 0, 4,
                                ctypes.cast(zero, c_void_p), 0, None, None)

        def _dispatch(count: int) -> int:
            char_data = bytearray(count * MAX_PW)
            char_data[: len(chars)] = chars
            len_data = (c_uint * count)()
            for i in range(count):
                len_data[i] = lens[i] if i < n else 0
            cbuf = self._make_buf(len(char_data))
            self._write_buf(cbuf, bytes(char_data))
            lbuf = self._make_buf(ctypes.sizeof(len_data))
            self._write_buf(lbuf, ctypes.string_at(len_data, ctypes.sizeof(len_data)))
            cl.clSetKernelArg(self.kernel, 0, ctypes.sizeof(c_void_p), byref(cbuf))
            cl.clSetKernelArg(self.kernel, 1, ctypes.sizeof(c_void_p), byref(lbuf))
            gs = (c_ulong * 1)(count)
            ls = (c_ulong * 1)(self.local_size)
            rc = cl.clEnqueueNDRangeKernel(self.queue, self.kernel, 1, None,
                                           gs, ls, 0, None, None)
            if rc == CL_SUCCESS:
                cl.clFinish(self.queue)
                cl.clReleaseMemObject(cbuf)
                cl.clReleaseMemObject(lbuf)
            else:
                cl.clReleaseMemObject(cbuf)
                cl.clReleaseMemObject(lbuf)
            return rc

        padded = ((n + self.local_size - 1) // self.local_size) * self.local_size
        rc = _dispatch(padded)
        if rc != CL_SUCCESS:
            # Coba lagi tanpa work-group eksplisit (driver memilih sendiri).
            gs = (c_ulong * 1)(n)
            ls = (c_ulong * 1)(1)
            rc = cl.clEnqueueNDRangeKernel(self.queue, self.kernel, 1, None,
                                           gs, ls, 0, None, None)
            if rc != CL_SUCCESS:
                raise OpenCLUnavailable(
                    f"clEnqueueNDRangeKernel gagal (rc={rc})"
                )
            cl.clFinish(self.queue)

        hits = (c_uint * 8)()
        cl.clEnqueueReadBuffer(self.queue, self.out_buf, 1, 0, ctypes.sizeof(hits),
                               ctypes.cast(hits, c_void_p), 0, None, None)
        cl.clFinish(self.queue)

        count = min(hits[0], 7)
        for i in range(count):
            idx = hits[i + 1]
            if idx < n:
                return candidates[idx]
        return None

    def close(self):
        cl = self.cl
        for obj in (self.kernel, self.out_buf, getattr(self, "salt_buf", None),
                    self.queue, self.context):
            if not obj:
                continue
            try:
                if obj == self.kernel:
                    cl.clReleaseKernel(obj)
                elif obj in (self.queue,):
                    cl.clReleaseCommandQueue(obj)
                elif obj == self.context:
                    cl.clReleaseContext(obj)
                else:
                    cl.clReleaseMemObject(obj)
            except Exception:
                pass
