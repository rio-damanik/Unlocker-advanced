import ctypes
from ctypes import wintypes

u = ctypes.windll.user32


class RECT(ctypes.Structure):
    _fields_ = [("left", wintypes.LONG), ("top", wintypes.LONG),
                ("right", wintypes.LONG), ("bottom", wintypes.LONG)]


r = RECT()
u.SystemParametersInfoW(0x0030, 0, ctypes.byref(r), 0)  # SPI_GETWORKAREA
print("GetSystemMetrics :", u.GetSystemMetrics(0), "x", u.GetSystemMetrics(1))
print("work area        :", r.left, r.top, "->", r.right, r.bottom,
      "=", r.right - r.left, "x", r.bottom - r.top)
