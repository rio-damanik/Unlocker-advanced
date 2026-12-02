"""GUI tkinter untuk Unlocker-advanced — pemulihan password arsip RAR5.

Tampilan: tema terang modern (Segoe UI, kartu putih, aksen biru) dengan
header, dua kolom, notebook (Serangan CPU / Hashcat GPU / Log & Hasil),
status bar, dan dialog hasil.

Fitur:
  * Buka arsip -> ekstrak hash $rar5$ -> salin untuk hashcat/JtR
  * Serangan CPU native (dictionary+rule / mask / brute-force) dengan checkpoint
  * Hashcat ter-embed (mode 13000 untuk RAR5) sebagai akselerasi GPU
  * Ekstrak arsip setelah password ditemukan (UnRAR / 7-Zip)
"""
from __future__ import annotations

import os
import queue
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Optional

import ctypes
from ctypes import wintypes

# Pastikan direktori 'app/' ada di path sehingga 'unlocker' paket bisa diimpor
# baik saat dijalankan langsung (python app/unlocker/gui.py) maupun saat di-build EXE.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import tkinter as tk
from tkinter import ttk, filedialog, messagebox

from unlocker.rar5 import parse_rar5, RarError
from unlocker.verifier import selftest
from unlocker.attack import AttackEngine
from unlocker import hashcat_crack
from unlocker.hashcat_crack import HashcatCracker, find_wordlist, validate_hash_line
from unlocker.extract import extract_archive, find_rar_tool

# ---------------------------------------------------------------- palet & font
BG = "#eef2f8"
CARD = "#ffffff"
BORDER = "#d6dde8"
INK = "#111827"
MUTED = "#6b7280"
ACCENT = "#2563eb"
ACCENT_DARK = "#1d4ed8"
OK = "#15803d"
WARN = "#b45309"
ERR = "#b91c1c"
HEADER = "#0f1e3d"
HEADER_SUB = "#93a4c4"

FONT = "Segoe UI"
F_BODY = (FONT, 9)
F_SMALL = (FONT, 8)
F_BOLD = (FONT, 9, "bold")
F_H2 = (FONT, 11, "bold")
F_MONO = ("Consolas", 9)
F_MONO_SM = ("Consolas", 8)

# ---------- single-instance lock (mencegah window ganda) ----------
_MUTEX_NAME = r"Local\UnlockerAdvancedRAR5_SingleInstance"
_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
_kernel32.CreateMutexW.restype = wintypes.HANDLE
_kernel32.GetLastError.argtypes = []
_kernel32.GetLastError.restype = wintypes.DWORD
ERROR_ALREADY_EXISTS = 183


def _try_single_instance() -> bool:
    """Return True jika ini instance pertama, False jika sudah ada yang jalan."""
    mutex = _kernel32.CreateMutexW(None, False, _MUTEX_NAME)
    if not mutex:
        return True
    if _kernel32.GetLastError() == ERROR_ALREADY_EXISTS:
        return False
    return True


class Card(tk.Frame):
    """Panel putih dengan judul, garis tepi tipis."""

    def __init__(self, parent, title: str, subtitle: str = "", **kw):
        super().__init__(parent, bg=CARD, highlightbackground=BORDER,
                         highlightthickness=1, bd=0, **kw)
        head = tk.Frame(self, bg=CARD)
        head.pack(fill=tk.X, padx=14, pady=(12, 0))
        tk.Label(head, text=title, bg=CARD, fg=INK, font=F_H2).pack(side=tk.LEFT)
        if subtitle:
            tk.Label(head, text=subtitle, bg=CARD, fg=MUTED, font=F_SMALL).pack(
                side=tk.LEFT, padx=(8, 0), pady=(3, 0))
        self.body = tk.Frame(self, bg=CARD)
        self.body.pack(fill=tk.BOTH, expand=True, padx=14, pady=(8, 14))


class UnlockerGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Unlocker-advanced — Pemulihan Password RAR5")
        self._fit_window()
        self.root.minsize(880, 560)
        self.root.configure(bg=BG)

        self.rar_info = None
        self.found_password: Optional[str] = None
        self.attack_thread: Optional[threading.Thread] = None
        self.attack_engine: Optional[AttackEngine] = None
        self.stop_event = threading.Event()
        self.progress_queue: "queue.Queue[str]" = queue.Queue()
        self.hashcat = HashcatCracker()
        self._hc_thread: Optional[threading.Thread] = None

        self._init_style()
        self._build_header()
        self._build_statusbar()  # dipack SEBELUM body agar selalu terlihat di bawah
        self._build_body()
        self.root.after(60, self._autosize)  # sesuaikan ke ukuran nyata widget
        self._run_selftest()
        self._poll_queue()

    # ------------------------------------------------------------------ style
    def _fit_window(self):
        """Tempatkan jendela di tengah layar (ukuran final ditentukan _autosize)."""
        try:
            sw = self.root.winfo_screenwidth()
            sh = self.root.winfo_screenheight()
        except Exception:
            sw, sh = 1280, 720
        self._screen = (sw, sh)
        self.root.geometry(f"1080x660+{max(0, (sw - 1080) // 2)}+{max(0, (sh - 720) // 2)}")

    def _autosize(self):
        """Set ukuran final jendela, dibatasi layar & taskbar.

        Catatan penting: jangan pakai `winfo_reqheight()` untuk tinggi — body memakai
        expand=True sehingga permintaannya bisa jauh melebihi layar. Tinggi dihitung
        dari ruang yang tersedia saja; konten di dalam body akan menyesuaikan.
        """
        self.root.update_idletasks()
        sw, sh = getattr(self, "_screen", (1280, 720))
        w = min(max(1000, 900), sw - 40)
        h = min(640, sh - 48)          # 48 px: taskbar
        h = max(560, h)
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - 48 - h) // 2)
        self.root.geometry(f"{w}x{h}+{x}+{y}")
        self.root.minsize(min(900, w), min(560, h))

    def _init_style(self):
        st = ttk.Style(self.root)
        try:
            st.theme_use("clam")
        except tk.TclError:
            pass
        st.configure(".", background=BG, foreground=INK, font=F_BODY)
        st.configure("TFrame", background=BG)
        st.configure("TLabel", background=BG, foreground=INK, font=F_BODY)
        st.configure("Card.TLabel", background=CARD, foreground=INK, font=F_BODY)
        st.configure("Muted.TLabel", background=CARD, foreground=MUTED, font=F_SMALL)
        st.configure("TCheckbutton", background=CARD, foreground=INK, font=F_BODY)
        st.map("TCheckbutton", background=[("active", CARD)])
        st.configure("TRadiobutton", background=CARD, foreground=INK, font=F_BODY)
        st.map("TRadiobutton", background=[("active", CARD)])
        st.configure("TButton", font=F_BODY, padding=(10, 5))
        st.configure("Accent.TButton", font=F_BOLD, padding=(12, 7),
                     background=ACCENT, foreground="white", borderwidth=0)
        st.map("Accent.TButton",
               background=[("active", ACCENT_DARK), ("disabled", "#9fb6e6")],
               foreground=[("disabled", "#eef2f8")])
        st.configure("Ghost.TButton", background="#f3f6fb", foreground=INK,
                     borderwidth=1, relief="solid")
        st.map("Ghost.TButton", background=[("active", "#e5ebf6")])
        st.configure("TEntry", fieldbackground="white", foreground=INK,
                     bordercolor=BORDER, lightcolor=BORDER, darkcolor=BORDER,
                     padding=4)
        st.configure("TCombobox", fieldbackground="white", padding=4)
        st.configure("TNotebook", background=BG, borderwidth=0, tabmargins=(0, 4, 0, 0))
        st.configure("TNotebook.Tab", font=F_BOLD, padding=(16, 8),
                     background="#dbe3f0", foreground="#42506b", borderwidth=0,
                     expand=(0, 0, 0, 0))
        st.map("TNotebook.Tab",
               background=[("selected", "#1e3a8a"), ("active", "#cddaf0")],
               foreground=[("selected", "white"), ("active", ACCENT)])
        st.configure("Thin.Horizontal.TProgressbar", troughcolor="#dfe6f1",
                     background=ACCENT, bordercolor="#dfe6f1", lightcolor=ACCENT,
                     darkcolor=ACCENT, thickness=10)
        st.configure("TSpinbox", fieldbackground="white", padding=3)

    # ------------------------------------------------------------------ header
    def _build_header(self):
        # Tinggi TIDAK dipatok: biarkan isi yang menentukan supaya teks tidak
        # terpotong pada DPI 125%/150% (font tkinter bersatuan poin).
        bar = tk.Frame(self.root, bg=HEADER)
        bar.pack(fill=tk.X, side=tk.TOP)

        left = tk.Frame(bar, bg=HEADER)
        left.pack(side=tk.LEFT, padx=20, pady=(12, 14))
        tk.Label(left, text="Unlocker-advanced", bg=HEADER, fg="white",
                 font=(FONT, 16, "bold")).pack(anchor=tk.W)
        tk.Label(left, text="Pemulihan password arsip RAR5  •  header terenkripsi (-hp)",
                 bg=HEADER, fg=HEADER_SUB, font=F_SMALL).pack(anchor=tk.W, pady=(4, 0))

        right = tk.Frame(bar, bg=HEADER)
        right.pack(side=tk.RIGHT, padx=20, pady=(12, 14))
        self.chip_self = tk.Label(right, text="self-test…", bg="#1e3a6b",
                                  fg="#cfe0ff", font=F_SMALL, padx=10, pady=3)
        self.chip_self.pack(side=tk.RIGHT, padx=(8, 0))
        self.chip_gpu = tk.Label(right, text="hashcat: cek…", bg="#1e3a6b",
                                 fg="#cfe0ff", font=F_SMALL, padx=10, pady=3)
        self.chip_gpu.pack(side=tk.RIGHT)

    # ------------------------------------------------------------------ body
    def _build_body(self):
        wrap = tk.Frame(self.root, bg=BG)
        wrap.pack(fill=tk.BOTH, expand=True, padx=12, pady=(12, 16))

        left = tk.Frame(wrap, bg=BG, width=400)
        left.pack(side=tk.LEFT, fill=tk.BOTH, expand=False)
        left.pack_propagate(False)
        self._build_left(left)

        right = tk.Frame(wrap, bg=BG)
        right.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(12, 0))
        self._build_right(right)

    def _build_left(self, parent):
        # --- kartu arsip
        c1 = Card(parent, "1 · Arsip RAR", "pilih file lalu ekstrak hash")
        c1.pack(fill=tk.X)
        row = tk.Frame(c1.body, bg=CARD)
        row.pack(fill=tk.X)
        ttk.Button(row, text="Buka file .rar", style="Accent.TButton",
                   command=self._pilih_file).pack(side=tk.LEFT)
        ttk.Button(row, text="Ekstrak hash", style="Ghost.TButton",
                   command=self._ekstrak_hash).pack(side=tk.LEFT, padx=(8, 0))

        self.info_grid = tk.Frame(c1.body, bg=CARD)
        self.info_grid.pack(fill=tk.X, pady=(10, 0))
        self.info_vars = {}
        fields = [
            ("file", "File"), ("size", "Ukuran"), ("type", "Format"),
            ("hp", "Header terenkripsi"), ("salt", "Salt (16 byte)"),
            ("iter", "Iterasi PBKDF2"), ("psw", "PswCheck"),
            ("csum", "Checksum"), ("iv", "IV header"),
        ]
        for i, (key, label) in enumerate(fields):
            tk.Label(self.info_grid, text=label, bg=CARD, fg=MUTED,
                     font=F_SMALL, anchor=tk.W).grid(row=i, column=0, sticky="w",
                                                     pady=1, padx=(0, 6))
            var = tk.StringVar(value="—")
            tk.Label(self.info_grid, textvariable=var, bg=CARD, fg=INK,
                     font=F_MONO_SM, anchor=tk.W).grid(row=i, column=1, sticky="w",
                                                       pady=1)
            self.info_vars[key] = var
        self.info_grid.columnconfigure(0, weight=0)
        self.info_grid.columnconfigure(1, weight=1)

        # --- kartu hash
        c2 = Card(parent, "2 · Hash", "siap dipakai hashcat / John the Ripper")
        c2.pack(fill=tk.BOTH, expand=True, pady=(12, 0))
        self.hash_text = tk.Text(c2.body, height=8, wrap=tk.CHAR, font=F_MONO,
                                 bg="#f7f9fd", fg=INK, bd=1, relief="solid",
                                 highlightthickness=0, padx=8, pady=6)
        self.hash_text.pack(fill=tk.BOTH, expand=True)
        self.hash_text.insert("1.0", "Belum ada hash. Buka arsip .rar lalu klik "
                                     "\"Ekstrak hash\".")
        self.hash_text.configure(state=tk.DISABLED)
        btns = tk.Frame(c2.body, bg=CARD)
        btns.pack(fill=tk.X, pady=(8, 0))
        ttk.Button(btns, text="Salin hash", style="Ghost.TButton",
                   command=self._salin_hash).pack(side=tk.LEFT)
        ttk.Button(btns, text="Pakai di tab Hashcat →", style="Ghost.TButton",
                   command=lambda: self._select_tab(1)).pack(side=tk.LEFT, padx=(8, 0))

    def _build_right(self, parent):
        self.notebook = ttk.Notebook(parent)
        self.notebook.pack(fill=tk.BOTH, expand=True)

        tab1 = tk.Frame(self.notebook, bg=BG)
        tab2 = tk.Frame(self.notebook, bg=BG)
        tab3 = tk.Frame(self.notebook, bg=BG)
        self.notebook.add(tab1, text="  Serangan CPU  ")
        self.notebook.add(tab2, text="  Hashcat (GPU)  ")
        self.notebook.add(tab3, text="  Log & Hasil  ")

        self._build_cpu_tab(tab1)
        self._build_hashcat_tab(tab2)
        self._build_log_tab(tab3)

    def _select_tab(self, index: int):
        self.notebook.select(index)

    # ------------------------------------------------------------------ tab CPU
    def _build_cpu_tab(self, parent):
        card = Card(parent, "Serangan CPU (native)", "PBKDF2-HMAC-SHA256, multi-core")
        card.pack(fill=tk.BOTH, expand=True)
        b = card.body

        mode_row = tk.Frame(b, bg=CARD)
        mode_row.pack(fill=tk.X)
        tk.Label(mode_row, text="Mode", bg=CARD, fg=MUTED, font=F_SMALL,
                 width=16, anchor=tk.W).pack(side=tk.LEFT)
        self.mode_var = tk.StringVar(value="dictionary")
        for txt, val in (("Dictionary + aturan", "dictionary"),
                         ("Mask", "mask"), ("Brute-force", "brute")):
            ttk.Radiobutton(mode_row, text=txt, variable=self.mode_var,
                            value=val).pack(side=tk.LEFT, padx=(0, 14))

        def field(label, var, browse=None):
            r = tk.Frame(b, bg=CARD)
            r.pack(fill=tk.X, pady=4)
            tk.Label(r, text=label, bg=CARD, fg=MUTED, font=F_SMALL, width=16,
                     anchor=tk.W).pack(side=tk.LEFT)
            ttk.Entry(r, textvariable=var).pack(side=tk.LEFT, fill=tk.X, expand=True)
            if browse:
                ttk.Button(r, text="…", width=3, style="Ghost.TButton",
                           command=browse).pack(side=tk.LEFT, padx=(6, 0))
            return r

        self.wordlist_var = tk.StringVar(value=self._default_wordlist())
        field("Wordlist", self.wordlist_var, self._pilih_wordlist)

        self.rules_var = tk.StringVar()
        r = tk.Frame(b, bg=CARD)
        r.pack(fill=tk.X, pady=4)
        tk.Label(r, text="Aturan (opsional)", bg=CARD, fg=MUTED, font=F_SMALL,
                 width=16, anchor=tk.W).pack(side=tk.LEFT)
        self.rules_combo = ttk.Combobox(r, textvariable=self.rules_var, values=[])
        self.rules_combo.pack(side=tk.LEFT, fill=tk.X, expand=True)
        ttk.Button(r, text="…", width=3, style="Ghost.TButton",
                   command=self._pilih_rules).pack(side=tk.LEFT, padx=(6, 0))

        self.mask_var = tk.StringVar(value="?u?l?l?l?d?d?d?d")
        field("Mask", self.mask_var)

        opt = tk.Frame(b, bg=CARD)
        opt.pack(fill=tk.X, pady=(6, 0))
        tk.Label(opt, text="Worker CPU", bg=CARD, fg=MUTED, font=F_SMALL,
                 width=16, anchor=tk.W).pack(side=tk.LEFT)
        self.worker_var = tk.IntVar(value=max(1, os.cpu_count() or 2))
        ttk.Spinbox(opt, from_=1, to=64, width=6,
                    textvariable=self.worker_var).pack(side=tk.LEFT)

        ctrl = tk.Frame(b, bg=CARD)
        ctrl.pack(fill=tk.X, pady=(14, 0))
        self.btn_start = ttk.Button(ctrl, text="Mulai serangan", style="Accent.TButton",
                                    command=self._mulai_serangan)
        self.btn_start.pack(side=tk.LEFT)
        self.btn_pause = ttk.Button(ctrl, text="Jeda", style="Ghost.TButton",
                                    command=self._jeda_serangan, state=tk.DISABLED)
        self.btn_pause.pack(side=tk.LEFT, padx=(8, 0))
        self.btn_resume = ttk.Button(ctrl, text="Lanjutkan", style="Ghost.TButton",
                                     command=self._lanjutkan_serangan, state=tk.DISABLED)
        self.btn_resume.pack(side=tk.LEFT, padx=(8, 0))
        self.btn_stop = ttk.Button(ctrl, text="Hentikan", style="Ghost.TButton",
                                   command=self._hentikan_serangan, state=tk.DISABLED)
        self.btn_stop.pack(side=tk.LEFT, padx=(8, 0))

        self.progress_var = tk.DoubleVar()
        self.progress_bar = ttk.Progressbar(b, variable=self.progress_var, maximum=100,
                                            style="Thin.Horizontal.TProgressbar")
        self.progress_bar.pack(fill=tk.X, pady=(14, 4))
        self.prog_label = tk.Label(b, text="Belum berjalan", bg=CARD, fg=MUTED,
                                   font=F_SMALL, anchor=tk.W)
        self.prog_label.pack(fill=tk.X)

    # ------------------------------------------------------------------ tab hashcat
    def _build_hashcat_tab(self, parent):
        card = Card(parent, "Hashcat ter-embed", "akselerasi GPU · mode 13000 untuk RAR5")
        card.pack(fill=tk.BOTH, expand=True)
        b = card.body

        info = tk.Frame(b, bg=CARD)
        info.pack(fill=tk.X)
        self.hc_info_var = tk.StringVar(value="Memeriksa hashcat…")
        tk.Label(info, textvariable=self.hc_info_var, bg=CARD, fg=MUTED,
                 font=F_SMALL, anchor=tk.W, justify=tk.LEFT).pack(fill=tk.X)

        tk.Label(b, text="Hash", bg=CARD, fg=MUTED, font=F_SMALL,
                 anchor=tk.W).pack(fill=tk.X, pady=(10, 2))
        self.hc_hash = tk.Text(b, height=6, wrap=tk.CHAR, font=F_MONO, bg="#f7f9fd",
                               fg=INK, bd=1, relief="solid", highlightthickness=0,
                               padx=8, pady=6)
        self.hc_hash.pack(fill=tk.X)

        def field(label, var, browse=None):
            r = tk.Frame(b, bg=CARD)
            r.pack(fill=tk.X, pady=(8, 0))
            tk.Label(r, text=label, bg=CARD, fg=MUTED, font=F_SMALL, width=16,
                     anchor=tk.W).pack(side=tk.LEFT)
            ttk.Entry(r, textvariable=var).pack(side=tk.LEFT, fill=tk.X, expand=True)
            if browse:
                ttk.Button(r, text="…", width=3, style="Ghost.TButton",
                           command=browse).pack(side=tk.LEFT, padx=(6, 0))

        self.hc_wordlist = tk.StringVar(value=find_wordlist() and str(find_wordlist()) or "")
        field("Wordlist", self.hc_wordlist, self._pilih_wordlist_hc)

        self.hc_rules = tk.StringVar()
        r = tk.Frame(b, bg=CARD)
        r.pack(fill=tk.X, pady=(8, 0))
        tk.Label(r, text="Aturan (opsional)", bg=CARD, fg=MUTED, font=F_SMALL,
                 width=16, anchor=tk.W).pack(side=tk.LEFT)
        self.hc_rules_combo = ttk.Combobox(r, textvariable=self.hc_rules, values=[])
        self.hc_rules_combo.pack(side=tk.LEFT, fill=tk.X, expand=True)
        ttk.Button(r, text="…", width=3, style="Ghost.TButton",
                   command=self._pilih_rules_hc).pack(side=tk.LEFT, padx=(6, 0))

        ctrl = tk.Frame(b, bg=CARD)
        ctrl.pack(fill=tk.X, pady=(16, 0))
        self.btn_hc_start = ttk.Button(ctrl, text="Mulai hashcat", style="Accent.TButton",
                                       command=self._mulai_hashcat)
        self.btn_hc_start.pack(side=tk.LEFT)
        self.btn_hc_stop = ttk.Button(ctrl, text="Hentikan", style="Ghost.TButton",
                                      command=self._hentikan_hashcat, state=tk.DISABLED)
        self.btn_hc_stop.pack(side=tk.LEFT, padx=(8, 0))
        ttk.Button(ctrl, text="Buka folder hashcat", style="Ghost.TButton",
                   command=self._buka_folder_hashcat).pack(side=tk.LEFT, padx=(8, 0))

        self.hc_progress = ttk.Progressbar(b, maximum=100,
                                           style="Thin.Horizontal.TProgressbar")
        self.hc_progress.pack(fill=tk.X, pady=(16, 4))
        self.hc_status = tk.Label(b, text="Siap.", bg=CARD, fg=MUTED, font=F_SMALL,
                                  anchor=tk.W, justify=tk.LEFT)
        self.hc_status.pack(fill=tk.X)

        note = ("Catatan: mode 23700 di hashcat adalah RAR3-p, BUKAN RAR5. "
                "Baris $rar5$ selalu memakai mode 13000 — aplikasi memilih mode "
                "secara otomatis.")
        tk.Label(b, text=note, bg=CARD, fg=WARN, font=F_SMALL, anchor=tk.W,
                 justify=tk.LEFT, wraplength=560).pack(fill=tk.X, pady=(12, 0))

    # ------------------------------------------------------------------ tab log
    def _build_log_tab(self, parent):
        card = Card(parent, "Log & Hasil")
        card.pack(fill=tk.BOTH, expand=True)
        b = card.body

        self.log_text = tk.Text(b, height=14, wrap=tk.WORD, font=F_MONO, bg="#f7f9fd",
                                fg="#1f2937", bd=1, relief="solid",
                                highlightthickness=0, padx=8, pady=6)
        self.log_text.pack(fill=tk.BOTH, expand=True)
        self.log("Aplikasi siap. Menjalankan self-test…")

        res = tk.Frame(b, bg=CARD)
        res.pack(fill=tk.X, pady=(10, 0))
        self.result_var = tk.StringVar(value="Belum ada hasil")
        self.result_label = tk.Label(res, textvariable=self.result_var, bg=CARD,
                                     fg=MUTED, font=(FONT, 12, "bold"), anchor=tk.W)
        self.result_label.pack(fill=tk.X)

        row = tk.Frame(b, bg=CARD)
        row.pack(fill=tk.X, pady=(8, 0))
        self.btn_extract = ttk.Button(row, text="Ekstrak arsip…", style="Accent.TButton",
                                      command=self._ekstrak_arsip, state=tk.DISABLED)
        self.btn_extract.pack(side=tk.LEFT)
        self.btn_copy_pw = ttk.Button(row, text="Salin password", style="Ghost.TButton",
                                      command=self._salin_password, state=tk.DISABLED)
        self.btn_copy_pw.pack(side=tk.LEFT, padx=(8, 0))
        ttk.Button(row, text="Bersihkan log", style="Ghost.TButton",
                   command=self._clear_log).pack(side=tk.RIGHT)

    def _build_statusbar(self):
        bar = tk.Frame(self.root, bg="#e3e9f3", height=28)
        bar.pack(fill=tk.X, side=tk.BOTTOM)
        bar.pack_propagate(False)
        self.status_var = tk.StringVar(value="Siap")
        tk.Label(bar, textvariable=self.status_var, bg="#e3e9f3", fg="#334155",
                 font=F_SMALL, anchor=tk.W).pack(side=tk.LEFT, padx=14)
        self.path_var = tk.StringVar(value="")
        tk.Label(bar, textvariable=self.path_var, bg="#e3e9f3", fg=MUTED,
                 font=F_SMALL, anchor=tk.E).pack(side=tk.RIGHT, padx=14)

    # ------------------------------------------------------------------ util
    def _default_wordlist(self) -> str:
        """Cari rockyou.txt: bundle EXE (_MEIPASS), samping EXE, satu level atas, cwd."""
        found = find_wordlist()
        return str(found) if found else ""

    def log(self, text: str):
        self.log_text.configure(state=tk.NORMAL)
        self.log_text.insert(tk.END, text + "\n")
        self.log_text.see(tk.END)
        self.log_text.configure(state=tk.DISABLED)

    def _clear_log(self):
        self.log_text.configure(state=tk.NORMAL)
        self.log_text.delete("1.0", tk.END)
        self.log_text.configure(state=tk.DISABLED)

    def _populate_rules(self):
        """Isi combobox aturan dari folder rules hashcat bila ada."""
        names: list[str] = []
        hc = self.hashcat.hashcat
        if hc:
            rules_dir = Path(hc).parent / "rules"
            if rules_dir.is_dir():
                names = sorted(p.name for p in rules_dir.glob("*.rule"))[:60]
        for combo in (getattr(self, "rules_combo", None),
                      getattr(self, "hc_rules_combo", None)):
            if combo is not None:
                combo.configure(values=[""] + names)

    # ------------------------------------------------------------------ self-test
    def _run_selftest(self):
        ok, msg = selftest()
        self.log(msg)
        if not ok:
            self.chip_self.configure(text="self-test GAGAL", bg="#7f1d1d", fg="#fecaca")
            messagebox.showerror("Self-test Gagal", msg)
            self.btn_start.configure(state=tk.DISABLED)
            self.btn_hc_start.configure(state=tk.DISABLED)
        else:
            self.chip_self.configure(text="self-test OK", bg="#14532d", fg="#bbf7d0")
            self.log("Self-test lolos. Verifier PswCheck sesuai test vector hashcat.")

        if self.hashcat.available:
            ver = self.hashcat.version()
            self.chip_gpu.configure(text=f"hashcat {ver}", bg="#14532d", fg="#bbf7d0")
            self.hc_info_var.set(f"hashcat: {self.hashcat.hashcat}\nversi: {ver}")
            self.log(f"hashcat ditemukan: {self.hashcat.hashcat} (versi {ver})")
            self._populate_rules()
        else:
            self.chip_gpu.configure(text="hashcat tidak ditemukan", bg="#7c2d12",
                                    fg="#fed7aa")
            self.hc_info_var.set("hashcat.exe tidak ditemukan. Taruh folder "
                                 "'dl\\hashcat' di samping EXE, atau set HASHCAT_PATH.")
            self.log("hashcat tidak ditemukan — tab Hashcat dinonaktifkan.")
            self.btn_hc_start.configure(state=tk.DISABLED)

        tool = find_rar_tool()
        self.log(f"Alat ekstraksi: {tool if tool else 'TIDAK ADA (pasang WinRAR / 7-Zip)'}")

    # ------------------------------------------------------------------ file
    def _pilih_file(self):
        path = filedialog.askopenfilename(
            title="Pilih arsip RAR",
            filetypes=[("Arsip RAR", "*.rar"), ("Semua file", "*.*")])
        if path:
            self._load_rar(path)

    def _load_rar(self, path: str):
        try:
            self.rar_info = parse_rar5(path)
        except RarError as exc:
            messagebox.showerror("Kesalahan RAR", str(exc))
            self.log(f"Kesalahan: {exc}")
            return
        info = self.rar_info
        self.path_var.set(str(info.path))
        self.status_var.set(f"Dimuat: {info.path.name}")
        self.log(f"File dimuat: {info.path}")
        self.log(f"Ukuran: {info.size:,} byte · header terenkripsi: {info.header_encrypted}")
        self._refresh_info()
        if info.hash_line():
            self._set_hash(info.hash_line())
        for w in info.warnings:
            self.log(f"Peringatan: {w}")

    def _refresh_info(self):
        info = self.rar_info
        if not info:
            return
        v = self.info_vars
        v["file"].set(info.path.name)
        v["size"].set(f"{info.size:,} byte")
        v["type"].set("RAR5" if info.is_rar5 else "bukan RAR5")
        v["hp"].set("ya (-hp)" if info.header_encrypted else "tidak")
        if info.crypt:
            c = info.crypt
            v["salt"].set(c.salt.hex())
            v["iter"].set(f"{c.iterations:,}  (2^{c.lg2_count})")
            v["psw"].set(c.psw_check.hex())
            v["csum"].set("OK" if c.checksum_ok() else "TIDAK COCOK")
        if info.first_iv:
            v["iv"].set(info.first_iv.hex())

    def _set_hash(self, line: str):
        for widget in (self.hash_text, self.hc_hash):
            widget.configure(state=tk.NORMAL)
            widget.delete("1.0", tk.END)
            widget.insert("1.0", line)
            widget.configure(state=tk.DISABLED if widget is self.hash_text else tk.NORMAL)
        _ok, msg = validate_hash_line(line)
        self.log(f"Hash: {line}")
        self.log(f"Validasi: {msg}")

    def _ekstrak_hash(self):
        if not self.rar_info:
            messagebox.showwarning("Peringatan", "Pilih file RAR terlebih dahulu.")
            return
        hl = self.rar_info.hash_line()
        if not hl:
            messagebox.showwarning(
                "Peringatan",
                "Tidak ada hash yang bisa diekstrak. Pastikan arsip RAR5 memakai "
                "header terenkripsi (-hp).")
            return
        self._set_hash(hl)
        self.root.clipboard_clear()
        self.root.clipboard_append(hl)
        self.status_var.set("Hash diekstrak & disalin ke clipboard")
        self.log("Hash disalin ke clipboard.")
        messagebox.showinfo("Hash siap", "Hash berhasil diekstrak dan disalin:\n\n" + hl)

    def _salin_hash(self):
        line = self.hash_text.get("1.0", tk.END).strip()
        if not line or line.startswith("Belum ada hash"):
            messagebox.showwarning("Peringatan", "Belum ada hash. Buka arsip dulu.")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(line)
        self.status_var.set("Hash disalin ke clipboard")

    def _salin_password(self):
        if not self.found_password:
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(self.found_password)
        self.status_var.set("Password disalin ke clipboard")

    def _pilih_wordlist(self):
        path = filedialog.askopenfilename(
            title="Pilih wordlist",
            filetypes=[("Text files", "*.txt"), ("Semua file", "*.*")])
        if path:
            self.wordlist_var.set(path)

    def _pilih_wordlist_hc(self):
        path = filedialog.askopenfilename(
            title="Pilih wordlist",
            filetypes=[("Text files", "*.txt"), ("Semua file", "*.*")])
        if path:
            self.hc_wordlist.set(path)

    def _pilih_rules(self):
        path = filedialog.askopenfilename(
            title="Pilih file aturan",
            filetypes=[("Rule files", "*.rule"), ("Text files", "*.txt"),
                       ("Semua file", "*.*")])
        if path:
            self.rules_var.set(path)

    def _pilih_rules_hc(self):
        path = filedialog.askopenfilename(
            title="Pilih file aturan",
            filetypes=[("Rule files", "*.rule"), ("Text files", "*.txt"),
                       ("Semua file", "*.*")])
        if path:
            self.hc_rules.set(path)

    def _buka_folder_hashcat(self):
        if not self.hashcat.available:
            messagebox.showinfo("Hashcat", "hashcat.exe tidak ditemukan.")
            return
        subprocess.Popen(["explorer", "/select,", str(self.hashcat.hashcat)])

    # ------------------------------------------------------------------ CPU attack
    def _mulai_serangan(self):
        if not self.rar_info or not self.rar_info.crypt:
            messagebox.showwarning("Peringatan",
                                   "Pilih arsip RAR5 dengan header terenkripsi dulu.")
            return
        mode = self.mode_var.get()
        salt = self.rar_info.crypt.salt
        lg2 = self.rar_info.crypt.lg2_count
        psw_check = self.rar_info.crypt.psw_check
        self.attack_engine = AttackEngine(salt, lg2, psw_check,
                                          num_workers=self.worker_var.get(),
                                          use_gpu=False)
        self.stop_event.clear()
        self.found_password = None
        self.btn_extract.configure(state=tk.DISABLED)
        self.btn_copy_pw.configure(state=tk.DISABLED)
        self.result_var.set("Serangan berjalan…")
        self.result_label.configure(fg=MUTED)
        self.btn_start.configure(state=tk.DISABLED)
        self.btn_pause.configure(state=tk.NORMAL)
        self.btn_stop.configure(state=tk.NORMAL)
        self.progress_var.set(0)
        self.prog_label.configure(text="Menyiapkan…")
        self.status_var.set(f"Serangan CPU ({mode}) berjalan")
        self.log(f"=== Mulai serangan CPU: {mode} · worker {self.worker_var.get()} ===")

        def progress_cb(checked: int, rate: float, _):
            self.progress_queue.put(f"PROGRESS|{checked}|{rate:.0f}|0")

        def run_attack():
            try:
                cp = str(Path(tempfile.gettempdir()) / "unlocker_advanced_checkpoint.json")
                if mode == "dictionary":
                    wl = self.wordlist_var.get()
                    if not wl or not Path(wl).exists():
                        self.progress_queue.put(
                            "ERROR|Wordlist belum dipilih atau tidak ada. Klik '…' "
                            "di samping Wordlist.")
                        return
                    res = self.attack_engine.attack_dictionary(
                        wl, self.rules_var.get() or None,
                        progress_cb=progress_cb, checkpoint_path=cp)
                elif mode == "mask":
                    res = self.attack_engine.attack_mask(
                        self.mask_var.get(), progress_cb=progress_cb,
                        checkpoint_path=cp)
                else:
                    res = self.attack_engine.attack_bruteforce(
                        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
                        min_len=1, max_len=8, progress_cb=progress_cb,
                        checkpoint_path=cp)
                self.progress_queue.put(
                    f"DONE|{res.found}|{res.checked}|{res.elapsed:.1f}|{res.rate:.0f}")
            except Exception as exc:
                self.progress_queue.put(f"ERROR|{exc}")

        self.attack_thread = threading.Thread(target=run_attack, daemon=True)
        self.attack_thread.start()

    def _jeda_serangan(self):
        if self.attack_engine:
            self.attack_engine.pause()
            self.btn_pause.configure(state=tk.DISABLED)
            self.btn_resume.configure(state=tk.NORMAL)
            self.log("Serangan dijeda.")

    def _lanjutkan_serangan(self):
        if self.attack_engine:
            self.attack_engine.resume()
            self.btn_pause.configure(state=tk.NORMAL)
            self.btn_resume.configure(state=tk.DISABLED)
            self.log("Serangan dilanjutkan.")

    def _hentikan_serangan(self):
        self.stop_event.set()
        if self.attack_engine:
            self.attack_engine.stop()
        self.btn_start.configure(state=tk.NORMAL)
        self.btn_pause.configure(state=tk.DISABLED)
        self.btn_stop.configure(state=tk.DISABLED)
        self.btn_resume.configure(state=tk.DISABLED)
        self.log("Serangan dihentikan oleh pengguna.")
        self.status_var.set("Serangan dihentikan")

    # ------------------------------------------------------------------ hashcat
    def _mulai_hashcat(self):
        line = self.hc_hash.get("1.0", tk.END).strip()
        ok, msg = validate_hash_line(line)
        if not ok:
            messagebox.showwarning("Hash tidak valid", msg)
            self.log(f"Hashcat tidak dijalankan: {msg}")
            return
        wl = self.hc_wordlist.get()
        if not wl or not Path(wl).is_file():
            messagebox.showwarning("Wordlist", "Wordlist belum dipilih atau tidak ada.")
            return
        if not self.hashcat.available:
            messagebox.showerror("Hashcat", "hashcat.exe tidak ditemukan.")
            return

        self.btn_hc_start.configure(state=tk.DISABLED)
        self.btn_hc_stop.configure(state=tk.NORMAL)
        self.hc_progress.configure(mode="indeterminate")
        self.hc_progress.start(12)
        self.hc_status.configure(text=f"Menjalankan hashcat (mode "
                                      f"{hashcat_crack.mode_for_hash(line)})…",
                                 fg=MUTED)
        self.status_var.set("Hashcat berjalan")
        self.log("=== Hashcat ===")
        self.log(f"Hash : {line}")
        self.log(f"Mode : {hashcat_crack.mode_for_hash(line)} "
                 f"({hashcat_crack.MODE_NAMES.get(hashcat_crack.mode_for_hash(line))})")
        self.log(f"WL   : {wl}")
        rules = self.hc_rules.get() or None
        if rules:
            self.log(f"Rules: {rules}")

        def run():
            try:
                res = self.hashcat.crack(line, Path(wl), rules=Path(rules) if rules else None)
                for row in res.log_tail:
                    self.progress_queue.put("HCLOG|" + row)
                self.progress_queue.put(
                    f"HCDONE|{res.found or ''}|{res.status}|{res.seconds:.1f}")
            except Exception as exc:
                self.progress_queue.put(f"HCDONE||Kesalahan: {exc}|0")

        self._hc_thread = threading.Thread(target=run, daemon=True)
        self._hc_thread.start()

    def _hentikan_hashcat(self):
        self.hashcat.stop()
        self.log("Permintaan hentikan hashcat dikirim.")
        self.hc_status.configure(text="Menghentikan…", fg=WARN)

    def _hc_finished(self, found: str, status: str, seconds: str):
        self.hc_progress.stop()
        self.hc_progress.configure(mode="determinate")
        self.hc_progress["value"] = 100 if found else 0
        self.btn_hc_start.configure(state=tk.NORMAL)
        self.btn_hc_stop.configure(state=tk.DISABLED)
        self.hc_status.configure(text=f"{status} ({seconds} s)",
                                 fg=OK if found else MUTED)
        self.log(f"Hashcat selesai: {status} ({seconds} s)")
        if found:
            self._set_found(found, source="hashcat")
        else:
            self.result_var.set("Hashcat selesai — password tidak ditemukan")
            self.status_var.set("Selesai")

    # ------------------------------------------------------------------ queue
    def _poll_queue(self):
        try:
            while True:
                msg = self.progress_queue.get_nowait()
                parts = msg.split("|")
                kind = parts[0]
                if kind == "PROGRESS":
                    checked = int(parts[1])
                    rate = float(parts[2])
                    self.progress_var.set(min(checked % 1000, 100))
                    self.prog_label.configure(
                        text=f"{checked:,} kandidat diperiksa · {rate:,.0f} c/s")
                    self.status_var.set(f"{checked:,} kandidat · {rate:,.0f} c/s")
                elif kind == "DONE":
                    found = parts[1] if parts[1] not in ("None", "") else None
                    checked = int(parts[2])
                    elapsed = float(parts[3])
                    rate = float(parts[4])
                    self._serangan_selesai(found, checked, elapsed, rate)
                elif kind == "HCLOG":
                    self.log(msg.split("|", 1)[1])
                elif kind == "HCDONE":
                    self._hc_finished(parts[1], parts[2], parts[3])
                elif kind == "ERROR":
                    self.log(f"Kesalahan: {parts[1]}")
                    self.prog_label.configure(text="Kesalahan")
                    self.status_var.set("Kesalahan")
                    self.btn_start.configure(state=tk.NORMAL)
                    self.btn_pause.configure(state=tk.DISABLED)
                    self.btn_stop.configure(state=tk.DISABLED)
                    self.btn_resume.configure(state=tk.DISABLED)
                elif kind == "EXTRACT":
                    self.log(msg.split("|", 1)[1])
                elif kind == "EXDONE":
                    self._extract_done(parts[1], int(parts[2]) if parts[2].isdigit() else 0)
                elif kind == "EXERR":
                    self.log(f"Ekstraksi gagal: {parts[1]}")
                    self.status_var.set("Ekstraksi gagal")
                    messagebox.showerror("Ekstraksi gagal", parts[1])
                    self.btn_extract.configure(state=tk.NORMAL)
        except queue.Empty:
            pass
        self.root.after(120, self._poll_queue)

    def _serangan_selesai(self, found: Optional[str], checked: int,
                          elapsed: float, rate: float):
        self.btn_start.configure(state=tk.NORMAL)
        self.btn_pause.configure(state=tk.DISABLED)
        self.btn_stop.configure(state=tk.DISABLED)
        self.btn_resume.configure(state=tk.DISABLED)
        self.progress_var.set(100 if found else 0)
        if found:
            self.prog_label.configure(
                text=f"{checked:,} kandidat · {rate:,.0f} c/s · {elapsed:.1f} s")
            self.log(f"*** PASSWORD DITEMUKAN: {found} ***")
            self.log(f"Diperiksa {checked:,} kandidat dalam {elapsed:.1f} s "
                     f"({rate:,.0f} c/s)")
            self._set_found(found, source="CPU")
        else:
            self.prog_label.configure(text=f"{checked:,} kandidat · tanpa hasil")
            self.result_var.set(f"Tidak ditemukan ({checked:,} kandidat)")
            self.result_label.configure(fg=MUTED)
            self.log(f"Serangan selesai tanpa hasil. Dicek {checked:,} kandidat.")
            self.status_var.set("Selesai — tidak ditemukan")

    def _set_found(self, password: str, source: str):
        self.found_password = password
        self.result_var.set(f"Password ditemukan: {password}")
        self.result_label.configure(fg=OK)
        self.btn_extract.configure(state=tk.NORMAL)
        self.btn_copy_pw.configure(state=tk.NORMAL)
        self.status_var.set(f"Password ditemukan ({source})")
        self.root.clipboard_clear()
        self.root.clipboard_append(password)
        self.log("Password disalin ke clipboard.")
        messagebox.showinfo("Berhasil", f"Password ditemukan ({source}):\n\n{password}\n\n"
                                       "Sudah disalin ke clipboard.")

    # ------------------------------------------------------------------ ekstrak
    def _ekstrak_arsip(self):
        if not self.found_password or not self.rar_info:
            messagebox.showwarning("Peringatan", "Password belum ditemukan.")
            return
        if find_rar_tool() is None:
            messagebox.showerror(
                "Alat ekstraksi tidak ada",
                "UnRAR / 7-Zip tidak ditemukan. Pasang WinRAR atau 7-Zip, "
                "atau set variabel lingkungan UNRAR_PATH ke UnRAR.exe.")
            return
        outdir = filedialog.askdirectory(title="Pilih folder tujuan ekstraksi")
        if not outdir:
            return
        self.btn_extract.configure(state=tk.DISABLED)
        self.status_var.set("Mengekstrak arsip…")
        self.log(f"Ekstraksi ke: {outdir}")
        archive = str(self.rar_info.path)
        pw = self.found_password

        def run():
            try:
                files = extract_archive(
                    archive, pw, outdir,
                    log_cb=lambda s: self.progress_queue.put("EXTRACT|" + s))
                self.progress_queue.put(f"EXDONE|{outdir}|{len(files)}")
            except Exception as exc:
                self.progress_queue.put(f"EXERR|{exc}")

        threading.Thread(target=run, daemon=True).start()

    def _extract_done(self, outdir: str, count: int):
        self.btn_extract.configure(state=tk.NORMAL)
        self.status_var.set(f"Ekstraksi selesai — {count} file")
        self.log(f"Ekstraksi selesai: {count} file di {outdir}")
        if messagebox.askyesno("Ekstraksi selesai",
                               f"{count} file diekstrak ke:\n{outdir}\n\nBuka folder?"):
            subprocess.Popen(["explorer", outdir])

    def run(self):
        self.root.mainloop()


def _attach_console():
    """Siapkan stdout/stderr untuk mode CLI pada EXE yang dibuild console=False.

    EXE windowed tidak punya konsol; kita menempel ke konsol pemanggil (cmd /
    PowerShell) atau membuat konsol baru supaya output terlihat.
    """
    def _usable(stream) -> bool:
        try:
            return stream is not None and stream.fileno() >= 0
        except Exception:
            return False

    if _usable(sys.stdout) and _usable(sys.stdin):
        return
    try:
        _kernel32.AttachConsole(-1)  # ATTACH_PARENT_PROCESS
    except Exception:
        pass
    try:
        out = open("CONOUT$", "w", encoding="utf-8", errors="replace", buffering=1)
        sys.stdout, sys.stderr = out, out
        sys.stdin = open("CONIN$", "r", encoding="utf-8", errors="replace")
        return
    except Exception:
        pass
    try:
        _kernel32.AllocConsole()
        out = open("CONOUT$", "w", encoding="utf-8", errors="replace", buffering=1)
        sys.stdout, sys.stderr = out, out
        sys.stdin = open("CONIN$", "r", encoding="utf-8", errors="replace")
    except Exception:
        pass


def main():
    import multiprocessing as mp
    mp.freeze_support()

    # DPI awareness: tanpa ini Windows menskalakan jendela dan ukuran widget
    # (tk dipanggil dengan Skalierung 125%) sehingga jendela melebar keluar layar.
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            pass

    # Mode terminal: Unlocker-advanced.exe --crack-hashcat [hash]
    if any(a.lower() in ("--crack-hashcat", "--cli", "-cli") for a in sys.argv[1:]):
        _attach_console()
        try:
            code = hashcat_crack.main()
        except SystemExit as exc:
            code = exc.code or 0
        if sys.stdin and sys.stdin.isatty() and "--no-pause" not in sys.argv:
            try:
                input("\nTekan Enter untuk menutup…")
            except Exception:
                pass
        raise SystemExit(code)

    if not _try_single_instance():
        messagebox.showwarning(
            "Sudah berjalan",
            "Unlocker-advanced sudah berjalan. Tutup jendela lain dulu.")
        return
    root = tk.Tk()
    UnlockerGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
