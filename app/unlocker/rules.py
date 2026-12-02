"""Mesin aturan gaya hashcat (subset) untuk kandidat dari wordlist.

Format aturan: satu baris = satu aturan, setiap aksi dipisah spasi.
Aksi yang didukung:

  :        tanpa perubahan
  ^        kapitalisasi huruf pertama
  ^a/^b/^c  kapitalisasi huruf pertama / semua / toggle
  l/u      seluruh huruf kecil / besar
  t        toggle case
  r        reverse
  d        duplikasi string (dd = 3x)
  f        reflect (bolak-balik)
  $X       tambahkan karakter literal X
  ^X       prepended X
  sXY      ganti kemunculan pertama X dengan Y
  SXY      ganti semua kemunculan X dengan Y
  [        duplikasi karakter sebelum posisi saat ini (harus dipakai setelah aksi lain)
  ]        duplikasi karakter terakhir
  {        rotasi karakter ke kiri
  }        rotasi karakter ke kanan
  D        duplikasi seluruh string
  X        tukar posisi karakter pertama dan terakhir
  z        truncate (hapus karakter terakhir)
  Z        hapus karakter pertama
  ?        kosongkan string
  !        hapus semua karakter
  @        tukar case seluruh string
  &        jalan semua aturan sebelumnya (tak didukung -> dilewati)
  #X       truncate ke panjang X
  *        lewati baris ini
"""
from __future__ import annotations

import string

LOWER = string.ascii_lowercase
UPPER = string.ascii_uppercase
DIGITS = string.digits
SPECIAL = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~ "
ALL = LOWER + UPPER + DIGITS + SPECIAL


def _toggle(text: str) -> str:
    return text.swapcase()


def _capitalize(text: str) -> str:
    return text[:1].upper() + text[1:]


def apply_action(word: str, action: str) -> str:
    """Terapkan satu aksi aturan ke sebuah kata."""
    if not action:
        return word
    op = action[0]
    rest = action[1:]

    if op == ":":
        return word
    if op == "^":
        if not rest:
            return _capitalize(word)
        kind = rest.lower()
        if kind == "a":
            return _capitalize(word)
        if kind == "b":
            return word.upper()
        if kind == "c":
            return _toggle(word)
        if kind == "2":
            return word[:1].upper() + word[1:].lower() if word else word
        if kind == "3":
            return word[:1].upper() + word[1:]
        # ^<huruf> -> prepend karakter itu
        return rest + word
    if op == "l":
        return word.lower()
    if op == "u":
        return word.upper()
    if op == "t":
        return _toggle(word)
    if op == "r":
        return word[::-1]
    if op == "d":
        return word * 2
    if op == "f":
        return word + word[::-1]
    if op == "$":
        return word + rest
    if op == "s" and len(rest) >= 2:
        return word.replace(rest[0], rest[1], 1)
    if op == "S" and len(rest) >= 2:
        return word.replace(rest[0], rest[1])
    if op == "[":
        return word + word[-1:] if word else word
    if op == "]":
        return word + word[:1] if word else word
    if op == "{":
        return word[1:] + word[:1] if word else word
    if op == "}":
        return word[-1:] + word[:-1] if word else word
    if op == "D":
        return word * 2
    if op == "X":
        return word[::-1] if len(word) < 2 else word[-1] + word[1:-1] + word[0]
    if op == "z":
        return word[:-1]
    if op == "Z":
        return word[1:]
    if op == "?":
        return ""
    if op == "!":
        return ""
    if op == "@":
        return _toggle(word)
    if op == "#" and rest.isdigit():
        return word[: int(rest)]
    if op == "&":
        return word
    return word


def apply_rule(word: str, rule: str) -> list[str]:
    """Terapkan satu baris aturan; hasil bisa beberapa kandidat."""
    if rule.strip() == "*":
        return []
    words = [word]
    for action in rule.split():
        nxt = []
        for w in words:
            nxt.append(apply_action(w, action))
        words = nxt
    return words


def load_rules(path: str) -> list[str]:
    """Baca file aturan; baris kosong dan komentar diabaikan."""
    rules = []
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            line = line.rstrip("\n").rstrip("\r")
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            rules.append(line)
    return rules


# Aturan bawaan yang sering efektif untuk arsip RAR.
BUILTIN_RULES: list[str] = [
    ":", "^", "^a", "^b", "^c", "l", "u", "t", "r", "d", "f", "D",
    "$", "$0", "$1", "$2", "$3", "$4", "$5", "$6", "$7", "$8", "$9",
    "^$", "^$0", "^$1", "^$2", "^$3", "^$9",
    "l$", "u$", "t$", "l^", "u^", "l^$", "u^$", "t^$",
    "$0$0", "$0$1", "$1$1", "$9$9",
    "l$0", "u$0", "l$1", "u$1", "l$9", "u$9", "l^$0", "u^$0",
    "^a$0", "^a$1", "^a$9",
    "[", "]", "z", "{", "}",
]
