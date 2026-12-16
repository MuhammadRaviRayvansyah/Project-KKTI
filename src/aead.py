"""Antarmuka seragam AEAD: AES-256-GCM, ChaCha20-Poly1305, Ascon-AEAD128."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

sys.path.insert(0, str(Path(__file__).resolve().parent / "vendor"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import ascon  # noqa: E402,F401
import ascon_fast  # noqa: E402


class AuthenticationError(Exception):
    """Dekripsi ditolak: kunci/nonce salah, ciphertext atau tag diubah."""


@dataclass(frozen=True)
class Algorithm:
    name: str
    key_len: int
    nonce_len: int
    tag_len: int
    encrypt: Callable[[bytes, bytes, bytes, bytes], bytes]
    decrypt: Callable[[bytes, bytes, bytes, bytes], bytes]


def _aes_encrypt(key: bytes, nonce: bytes, pt: bytes, aad: bytes) -> bytes:
    return AESGCM(key).encrypt(nonce, pt, aad)


def _aes_decrypt(key: bytes, nonce: bytes, ct: bytes, aad: bytes) -> bytes:
    return AESGCM(key).decrypt(nonce, ct, aad)


def _chacha_encrypt(key: bytes, nonce: bytes, pt: bytes, aad: bytes) -> bytes:
    return ChaCha20Poly1305(key).encrypt(nonce, pt, aad)


def _chacha_decrypt(key: bytes, nonce: bytes, ct: bytes, aad: bytes) -> bytes:
    return ChaCha20Poly1305(key).decrypt(nonce, ct, aad)


def _ascon_encrypt(key: bytes, nonce: bytes, pt: bytes, aad: bytes) -> bytes:
    return ascon_fast.encrypt(key, nonce, aad, pt)


def _ascon_decrypt(key: bytes, nonce: bytes, ct: bytes, aad: bytes) -> bytes:
    result = ascon_fast.decrypt(key, nonce, aad, ct)
    if result is None:
        raise InvalidTag
    return result


ALGORITHMS: dict[str, Algorithm] = {
    "AES-256-GCM": Algorithm("AES-256-GCM", 32, 12, 16, _aes_encrypt, _aes_decrypt),
    "ChaCha20-Poly1305": Algorithm("ChaCha20-Poly1305", 32, 12, 16, _chacha_encrypt, _chacha_decrypt),
    "Ascon-AEAD128": Algorithm("Ascon-AEAD128", 16, 16, 16, _ascon_encrypt, _ascon_decrypt),
}


def derive_key(master_key: bytes, algorithm: str) -> bytes:
    """Turunkan subkunci per algoritma dari kunci master acak (HKDF-SHA256)."""
    alg = ALGORITHMS[algorithm]
    if len(master_key) < 32:
        raise ValueError("kunci master minimal 32 byte")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=alg.key_len,
        salt=None,
        info=f"aead-bench:{algorithm}".encode(),
    ).derive(master_key)


def new_master_key() -> bytes:
    return os.urandom(32)


def new_nonce(algorithm: str) -> bytes:
    return os.urandom(ALGORITHMS[algorithm].nonce_len)


def encrypt(algorithm: str, key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    alg = ALGORITHMS[algorithm]
    if len(key) != alg.key_len:
        raise ValueError(f"{algorithm}: kunci harus {alg.key_len} byte")
    if len(nonce) != alg.nonce_len:
        raise ValueError(f"{algorithm}: nonce harus {alg.nonce_len} byte")
    return alg.encrypt(key, nonce, plaintext, aad)


def decrypt(algorithm: str, key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes = b"") -> bytes:
    alg = ALGORITHMS[algorithm]
    if len(key) != alg.key_len:
        raise ValueError(f"{algorithm}: kunci harus {alg.key_len} byte")
    if len(nonce) != alg.nonce_len:
        raise ValueError(f"{algorithm}: nonce harus {alg.nonce_len} byte")
    try:
        return alg.decrypt(key, nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise AuthenticationError(f"{algorithm}: autentikasi gagal") from exc
