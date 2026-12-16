"""Shim kecepatan untuk Ascon-AEAD128 (diverifikasi terhadap KAT resmi).

Ciphertext, tag, dan aturan autentikasi identik dengan src/vendor/ascon.py;
hanya pemrosesan blok yang ditulis ulang untuk benchmark. Lihat
tests/test_ascon_kat.py (KAT resmi) dan tests/test_ascon_shim.py (ekuivalensi).

shortcut: batas pesan 64 MB untuk mencegah overflow penjumlahan panjang (64-bit),
upgrade ke implementasi resmi bila perlu panjang lebih besar.
"""

from __future__ import annotations

import struct

MASK = (1 << 64) - 1
_MAX_PLAINTEXT = 1 << 26
_TWO_Q = struct.Struct("<QQ")


def _permute(s: list[int], rounds: int) -> None:
    s0, s1, s2, s3, s4 = s
    for r in range(12 - rounds, 12):
        s2 ^= 0xF0 - r * 0x10 + r * 0x1
        s0 ^= s4
        s4 ^= s3
        s2 ^= s1
        t0 = (~s0 & MASK) & s1
        t1 = (~s1 & MASK) & s2
        t2 = (~s2 & MASK) & s3
        t3 = (~s3 & MASK) & s4
        t4 = (~s4 & MASK) & s0
        s0 ^= t1
        s1 ^= t2
        s2 ^= t3
        s3 ^= t4
        s4 ^= t0
        s1 ^= s0
        s0 ^= s4
        s3 ^= s2
        s2 ^= MASK
        s0 ^= _rotr(s0, 19) ^ _rotr(s0, 28)
        s1 ^= _rotr(s1, 61) ^ _rotr(s1, 39)
        s2 ^= _rotr(s2, 1) ^ _rotr(s2, 6)
        s3 ^= _rotr(s3, 10) ^ _rotr(s3, 17)
        s4 ^= _rotr(s4, 7) ^ _rotr(s4, 41)
    s[:] = [s0 & MASK, s1 & MASK, s2 & MASK, s3 & MASK, s4 & MASK]


def _rotr(x: int, r: int) -> int:
    return (x >> r) | ((x << (64 - r)) & MASK)


def _init(key: bytes, nonce: bytes) -> list[int]:
    block = bytes([1, 0, 0x8C, 0x80, 0x00, 0x10, 0, 0]) + key + nonce
    s = list(_TWO_Q.unpack_from(block, 0)) + list(_TWO_Q.unpack_from(block, 16))
    s.append(int.from_bytes(block[32:], "little"))
    _permute(s, 12)
    k0, k1 = _TWO_Q.unpack_from(key, 0)
    s[3] ^= k0
    s[4] ^= k1
    return s


def _absorb_ad(s: list[int], ad: bytes) -> None:
    if ad:
        padded = ad + b"\x01" + b"\x00" * (16 - len(ad) % 16 - 1)
        for i in range(0, len(padded), 16):
            s[0] ^= int.from_bytes(padded[i:i + 8], "little")
            s[1] ^= int.from_bytes(padded[i + 8:i + 16], "little")
            _permute(s, 8)
    s[4] ^= 1 << 63


def _finalize(s: list[int], key: bytes) -> bytes:
    s[2] ^= int.from_bytes(key[0:8], "little")
    s[3] ^= int.from_bytes(key[8:16], "little")
    _permute(s, 12)
    s[3] ^= int.from_bytes(key[0:8], "little")
    s[4] ^= int.from_bytes(key[8:16], "little")
    return _TWO_Q.pack(s[3], s[4])


def encrypt(key: bytes, nonce: bytes, ad: bytes, plaintext: bytes) -> bytes:
    if len(plaintext) > _MAX_PLAINTEXT:
        raise ValueError("plaintext melebihi batas shim")
    s = _init(key, nonce)
    _absorb_ad(s, ad)
    s0, s1, s2, s3, s4 = s
    out = bytearray()
    pad = plaintext + b"\x01" + b"\x00" * (16 - len(plaintext) % 16 - 1)
    n = len(pad) - 16
    for i in range(0, n, 16):
        s0 ^= int.from_bytes(pad[i:i + 8], "little")
        s1 ^= int.from_bytes(pad[i + 8:i + 16], "little")
        out += _TWO_Q.pack(s0, s1)
        st = [s0, s1, s2, s3, s4]
        _permute(st, 8)
        s0, s1, s2, s3, s4 = st
    last = pad[n:]
    s0 ^= int.from_bytes(last[:8], "little")
    s1 ^= int.from_bytes(last[8:], "little")
    keep = len(plaintext) - n
    out += _TWO_Q.pack(s0, s1)[:keep]
    s[:] = [s0, s1, s2, s3, s4]
    return bytes(out) + _finalize(s, key)


def decrypt(key: bytes, nonce: bytes, ad: bytes, ciphertext: bytes) -> bytes | None:
    if len(ciphertext) < 16:
        return None
    body = ciphertext[:-16]
    if len(body) > _MAX_PLAINTEXT:
        raise ValueError("ciphertext melebihi batas shim")
    s = _init(key, nonce)
    _absorb_ad(s, ad)
    s0, s1, s2, s3, s4 = s
    out = bytearray()
    cpad = body + b"\x00" * (16 - len(body) % 16)
    full = len(cpad) - 16
    for i in range(0, full, 16):
        c0 = int.from_bytes(cpad[i:i + 8], "little")
        c1 = int.from_bytes(cpad[i + 8:i + 16], "little")
        out += _TWO_Q.pack(s0 ^ c0, s1 ^ c1)
        st = [c0, c1, s2, s3, s4]
        _permute(st, 8)
        s0, s1, s2, s3, s4 = st
    keep = len(body) - full
    last = cpad[full:full + 16]
    c0 = int.from_bytes(last[:8], "little")
    c1 = int.from_bytes(last[8:], "little")
    out += _TWO_Q.pack(s0 ^ c0, s1 ^ c1)[:keep]
    pad = 0x01 << (8 * keep)
    cmask0 = ~((1 << (8 * keep)) - 1) & MASK if keep < 8 else 0
    cmask1 = ~((1 << (8 * (keep - 8))) - 1) & MASK if keep > 8 else MASK
    s0 = (s0 & cmask0) ^ c0 ^ (pad & MASK)
    s1 = (s1 & (MASK if keep <= 8 else cmask1)) ^ (c1 if keep > 8 else 0) ^ ((pad >> 64) & MASK)
    s[:] = [s0, s1, s2, s3, s4]
    tag = _finalize(s, key)
    return bytes(out) if tag == ciphertext[-16:] else None
