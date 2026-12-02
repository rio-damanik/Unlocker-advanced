"""Generator mask gaya hashcat (?l ?u ?d ?s ?a ?b, literal, ?1..?9 grup)."""
from __future__ import annotations

import itertools
import string

CHARSETS = {
    "l": string.ascii_lowercase,
    "u": string.ascii_uppercase,
    "d": string.digits,
    "s": " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~",
    "a": string.ascii_lowercase + string.ascii_uppercase + string.digits + " !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~",
    "b": string.ascii_lowercase + string.ascii_uppercase,
    "h": "0123456789abcdefABCDEF",
    "H": "0123456789ABCDEF",
}


class MaskError(ValueError):
    pass


def _tokenize(mask: str) -> list[str]:
    """Pecah mask menjadi token: '?x' atau karakter literal."""
    tokens = []
    i = 0
    while i < len(mask):
        ch = mask[i]
        if ch == "?":
            if i + 1 >= len(mask):
                raise MaskError("Mask berakhir dengan '?' tanpa penanda charset")
            tokens.append("?" + mask[i + 1])
            i += 2
        else:
            tokens.append(ch)
            i += 1
    return tokens


def parse_mask(mask: str) -> list[list[str]]:
    """Ubah mask jadi daftar grup charset.

    Setiap grup = daftar himpunan karakter. Grup kosong = satu literal.
    Token '?N' merujuk grup ke-N (1-based) sebagai satu karakter dari grup itu.
    """
    tokens = _tokenize(mask)
    groups: list[list[str]] = []
    for tok in tokens:
        if tok == "?":
            raise MaskError("Mask '?' tanpa penanda")
        kind = tok[1]
        if kind.isdigit():
            idx = int(kind)
            if idx < 1 or idx > 9:
                raise MaskError(f"Referensi grup ?{idx} di luar rentang")
            if idx > len(groups):
                raise MaskError(f"Grup ?{idx} dipakai sebelum didefinisikan")
            groups.append([groups[idx - 1]])
        elif kind in CHARSETS:
            groups.append([CHARSETS[kind]])
        else:
            raise MaskError(f"Charset tidak dikenal: ?{kind}")
    return groups


def mask_size(groups: list[list[str]]) -> int:
    total = 1
    for group in groups:
        n = 1
        for option in group:
            n *= len(option)
        total *= n
    return total


def generate_mask(mask: str, limit: int | None = None):
    """Hasilkan kandidat dari mask secara lazy (generator)."""
    groups = parse_mask(mask)
    if not groups:
        yield ""
        return
    options = []
    for group in groups:
        if len(group) == 1:
            options.append(group[0])
        else:
            merged = "".join(group)
            options.append(merged)
    produced = 0
    for combo in itertools.product(*options):
        yield "".join(combo)
        produced += 1
        if limit is not None and produced >= limit:
            return


def mask_total(mask: str) -> int:
    groups = parse_mask(mask)
    if not groups:
        return 1
    total = 1
    for group in groups:
        n = 1
        for option in group:
            n *= len(option)
        total *= n
    return total
