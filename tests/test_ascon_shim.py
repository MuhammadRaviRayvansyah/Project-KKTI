"""Ekuivalensi shim benchmark dengan implementasi vendor pyascon (KAT resmi)."""

import os

import aead  # noqa: F401  (memasang path vendor)
import ascon
import ascon_fast


def test_shim_encrypt_matches_vendor_and_kat_style_lengths():
    for size in (0, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 100, 1000):
        key = os.urandom(16)
        nonce = os.urandom(16)
        aad = os.urandom(size % 23)
        pt = os.urandom(size)
        vendor = ascon.ascon_encrypt(key, nonce, aad, pt, variant="Ascon-AEAD128")
        shim = ascon_fast.encrypt(key, nonce, aad, pt)
        assert shim == vendor
        assert ascon_fast.decrypt(key, nonce, aad, vendor) == pt


def test_shim_rejects_tamper_and_wrong_inputs():
    key = os.urandom(16)
    nonce = os.urandom(16)
    pt = os.urandom(257)
    ct = ascon_fast.encrypt(key, nonce, b"ad", pt)
    assert ascon_fast.decrypt(key, nonce, b"ad", ct) == pt
    assert ascon_fast.decrypt(key, os.urandom(16), b"ad", ct) is None
    assert ascon_fast.decrypt(key, nonce, b"ad2", ct) is None
    bad = bytearray(ct)
    bad[-1] ^= 1
    assert ascon_fast.decrypt(key, nonce, b"ad", bytes(bad)) is None
    assert ascon_fast.decrypt(key, nonce, b"ad", ct[:-1]) is None
    assert ascon_fast.decrypt(key, nonce, b"ad", ct[:15]) is None
