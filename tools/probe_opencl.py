import ctypes
from ctypes import c_void_p, c_int, c_uint, c_ulong, POINTER, byref

CL = ctypes.CDLL("OpenCL.dll")

CL.clGetPlatformIDs.argtypes = [c_uint, POINTER(c_void_p), POINTER(c_uint)]
CL.clGetPlatformIDs.restype = c_int
CL.clGetDeviceIDs.argtypes = [c_void_p, c_ulong, c_uint, POINTER(c_void_p), POINTER(c_uint)]
CL.clGetDeviceIDs.restype = c_int
CL.clGetDeviceInfo.argtypes = [c_void_p, c_uint, c_ulong, c_void_p, POINTER(c_ulong)]
CL.clGetDeviceInfo.restype = c_int
CL.clGetPlatformInfo.argtypes = [c_void_p, c_uint, c_ulong, c_void_p, POINTER(c_ulong)]
CL.clGetPlatformInfo.restype = c_int

CL_SUCCESS = 0
CL_DEVICE_TYPE_ALL = 0xFFFFFFFF
CL_DEVICE_NAME = 0x102B
CL_DEVICE_TYPE = 0x1000
CL_DEVICE_MAX_COMPUTE_UNITS = 0x1002
CL_PLATFORM_NAME = 0x0902
CL_DEVICE_MAX_WORK_GROUP_SIZE = 0x1001
CL_DEVICE_VERSION = 0x102F
CL_DRIVER_VERSION = 0x102D

n = c_uint(0)
if CL.clGetPlatformIDs(0, None, byref(n)) != CL_SUCCESS:
    raise SystemExit("clGetPlatformIDs failed")
platforms = (c_void_p * n.value)()
CL.clGetPlatformIDs(n, platforms, None)
print("platforms:", n.value)

for p in platforms:
    buf = ctypes.create_string_buffer(1024)
    CL.clGetPlatformInfo(p, CL_PLATFORM_NAME, 1024, ctypes.cast(buf, c_void_p), None)
    print("  platform:", buf.value.decode(errors="ignore"))

    dn = c_uint(0)
    rc = CL.clGetDeviceIDs(p, CL_DEVICE_TYPE_ALL, 0, None, byref(dn))
    if rc != CL_SUCCESS:
        print("   clGetDeviceIDs rc", rc)
        continue
    devs = (c_void_p * dn.value)()
    CL.clGetDeviceIDs(p, CL_DEVICE_TYPE_ALL, dn.value, devs, None)
    print("   devices:", dn.value)
    for d in devs:
        def info(code):
            b = ctypes.create_string_buffer(1024)
            CL.clGetDeviceInfo(d, code, 1024, ctypes.cast(b, c_void_p), None)
            return b.value.decode(errors="ignore")

        cu = c_uint(0)
        CL.clGetDeviceInfo(d, CL_DEVICE_MAX_COMPUTE_UNITS, 4, byref(cu), None)
        wg = c_uint(0)
        CL.clGetDeviceInfo(d, CL_DEVICE_MAX_WORK_GROUP_SIZE, 4, byref(wg), None)
        dtype = c_ulong(0)
        CL.clGetDeviceInfo(d, CL_DEVICE_TYPE, 4, byref(dtype), None)
        print("     name:", info(CL_DEVICE_NAME))
        print("     version:", info(CL_DEVICE_VERSION))
        print("     driver:", info(CL_DRIVER_VERSION))
        print("     type:", hex(dtype.value), "compute units:", cu.value,
              "max wg:", wg.value)
