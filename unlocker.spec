# -*- mode: python ; coding: utf-8 -*-
#
# Build: python -m PyInstaller unlocker.spec --noconfirm
# Output: dist13\Unlocker-advanced.exe  (single-file)
#
# Apa yang dibundel:
#   * Paket 'unlocker' (pathex menunjuk ke 'app', bukan root proyek)
#   * hashcat ter-embed: hashcat.exe + DLL + modules (13000/23700/23800/12500)
#     + OpenCL + rules best66 → `crack_hashcat` sekarang ada DI DALAM EXE
#     (tab "Hashcat (GPU)" dan mode terminal `--crack-hashcat`)
#   * wordlist kecil (Pwdb_top-100000.txt) sebagai cadangan di bundle
#
# Apa yang dibaca dari folder di samping EXE (tidak dibundel, terlalu besar):
#   * dl\hashcat\hashcat-8.1.0\          → datan pendukung lengkap (opsional)
#   * dl\wordlists\rockyou.txt (133 MB)  → wordlist utama
#   Letakkan EXE di folder proyek (D:\Unlocker-advanced) atau salin 'dl' ke
#   sampingnya. Tanpa 'dl', hashcat & wordlist cadangan tetap berfungsi.
#
# upx=False: UPX merusak python3xx.dll / binary OpenCL dan membuat Tkinter atau
# kernel GPU gagal dimuat.

import os
from PyInstaller.utils.hooks import collect_submodules

block_cipher = None

ROOT = os.path.abspath(os.path.dirname(SPEC))
APP_DIR = os.path.join(ROOT, 'app')
HC_SRC = os.path.join(ROOT, 'dl', 'hashcat', 'hashcat-8.1.0')
WL_SRC = os.path.join(ROOT, 'dl', 'wordlists')

datas = []


def _add(path, dest):
    """Tambahkan file/folder ke datas bila ada (dest = path relatif di bundle)."""
    if os.path.exists(path):
        datas.append((path, dest))
    else:
        print(f"[unlocker.spec] WARNING: '{path}' tidak ditemukan, dilewati.")


# --- hashcat ter-embed -------------------------------------------------------
_add(os.path.join(HC_SRC, 'hashcat.exe'), 'dl/hashcat')
for name in sorted(os.listdir(HC_SRC)) if os.path.isdir(HC_SRC) else []:
    if name.lower().endswith('.dll'):
        _add(os.path.join(HC_SRC, name), 'dl/hashcat')
_add(os.path.join(HC_SRC, 'OpenCL'), 'dl/hashcat/OpenCL')
_add(os.path.join(HC_SRC, 'rules', 'best66.rule'), 'dl/hashcat/rules')

# modules: hanya mode yang relevan untuk RAR + base module
for mod in ('module_00000.dll', 'module_13000.dll', 'module_23700.dll',
            'module_23800.dll', 'module_12500.dll'):
    _add(os.path.join(HC_SRC, 'modules', mod), 'dl/hashcat/modules')

# --- wordlist cadangan -------------------------------------------------------
_add(os.path.join(WL_SRC, 'Pwdb_top-100000.txt'), 'dl/wordlists')

a = Analysis(
    ['app/unlocker/gui.py'],
    pathex=[APP_DIR, ROOT],
    binaries=[],
    datas=datas,
    hiddenimports=collect_submodules('unlocker') + [
        'tkinter',
        'tkinter.ttk',
        'tkinter.filedialog',
        'tkinter.messagebox',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='Unlocker-advanced',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=None,
)
