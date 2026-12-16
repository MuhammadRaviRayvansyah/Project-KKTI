import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import aead  # noqa: E402


@pytest.fixture
def master():
    return aead.new_master_key()


@pytest.fixture
def keys(master):
    return {name: aead.derive_key(master, name) for name in aead.ALGORITHMS}


@pytest.fixture
def sample():
    return os.urandom(4096)


def test_normal_roundtrip(keys, sample):
    for name in aead.ALGORITHMS:
        nonce = aead.new_nonce(name)
        ct = aead.encrypt(name, keys[name], nonce, sample)
        assert len(ct) == len(sample) + aead.ALGORITHMS[name].tag_len
        assert aead.decrypt(name, keys[name], nonce, ct) == sample


def test_normal_with_aad(keys, sample):
    aad = b"rujukan-puskesmas-001"
    for name in aead.ALGORITHMS:
        nonce = aead.new_nonce(name)
        ct = aead.encrypt(name, keys[name], nonce, sample, aad)
        assert aead.decrypt(name, keys[name], nonce, ct, aad) == sample
        with pytest.raises(aead.AuthenticationError):
            aead.decrypt(name, keys[name], nonce, ct, aad + b"x")


def test_empty_plaintext(keys):
    for name in aead.ALGORITHMS:
        nonce = aead.new_nonce(name)
        ct = aead.encrypt(name, keys[name], nonce, b"")
        assert aead.decrypt(name, keys[name], nonce, ct) == b""


def test_wrong_key_rejected(keys, sample):
    for name, alg in aead.ALGORITHMS.items():
        nonce = aead.new_nonce(name)
        ct = aead.encrypt(name, keys[name], nonce, sample)
        wrong = os.urandom(alg.key_len)
        with pytest.raises(aead.AuthenticationError):
            aead.decrypt(name, wrong, nonce, ct)


def test_wrong_nonce_rejected(keys, sample):
    for name, alg in aead.ALGORITHMS.items():
        nonce = aead.new_nonce(name)
        ct = aead.encrypt(name, keys[name], nonce, sample)
        wrong = os.urandom(alg.nonce_len)
        with pytest.raises(aead.AuthenticationError):
            aead.decrypt(name, keys[name], wrong, ct)


def test_key_nonce_length_checked(keys, sample):
    for name, alg in aead.ALGORITHMS.items():
        with pytest.raises(ValueError):
            aead.encrypt(name, b"\x00" * (alg.key_len - 1), aead.new_nonce(name), sample)
        with pytest.raises(ValueError):
            aead.encrypt(name, keys[name], b"\x00" * (alg.nonce_len - 1), sample)


def test_subkeys_differ_per_algorithm(master):
    derived = [aead.derive_key(master, name) for name in aead.ALGORITHMS]
    assert len({d for d in derived}) == 3
    assert [len(d) for d in derived] == [32, 32, 16]


def test_nonces_unique(keys, sample):
    for name in aead.ALGORITHMS:
        nonces = {aead.new_nonce(name) for _ in range(100)}
        assert len(nonces) == 100


def test_flip_one_ciphertext_byte_rejected(keys, sample):
    for name in aead.ALGORITHMS:
        nonce = aead.new_nonce(name)
        ct = bytearray(aead.encrypt(name, keys[name], nonce, sample))
        ct[0] ^= 0x01
        with pytest.raises(aead.AuthenticationError):
            aead.decrypt(name, keys[name], nonce, bytes(ct))


def test_flip_one_tag_byte_rejected(keys, sample):
    for name, alg in aead.ALGORITHMS.items():
        nonce = aead.new_nonce(name)
        ct = bytearray(aead.encrypt(name, keys[name], nonce, sample))
        ct[-1] ^= 0x80
        assert len(ct) == len(sample) + alg.tag_len
        with pytest.raises(aead.AuthenticationError):
            aead.decrypt(name, keys[name], nonce, bytes(ct))


def test_truncated_tag_rejected(keys, sample):
    for name in aead.ALGORITHMS:
        nonce = aead.new_nonce(name)
        ct = aead.encrypt(name, keys[name], nonce, sample)
        with pytest.raises(aead.AuthenticationError):
            aead.decrypt(name, keys[name], nonce, ct[:-1])


def test_rc4_tamper_silent_vs_aead_rejected(keys, sample):
    from cryptography.hazmat.decrepit.ciphers.algorithms import ARC4
    from cryptography.hazmat.primitives.ciphers import Cipher, modes

    rc4_key = os.urandom(16)
    rc4_nonce = os.urandom(16)
    enc = Cipher(ARC4(rc4_key), mode=None).encryptor()
    rc4_ct = bytearray(enc.update(rc4_nonce + sample) + enc.finalize())
    rc4_ct[-1] ^= 0x01
    dec = Cipher(ARC4(rc4_key), mode=None).decryptor()
    rc4_pt = dec.update(bytes(rc4_ct)) + dec.finalize()
    assert rc4_pt != rc4_nonce + sample
    assert rc4_pt[16:] != sample

    for name in aead.ALGORITHMS:
        nonce = aead.new_nonce(name)
        ct = bytearray(aead.encrypt(name, keys[name], nonce, sample))
        ct[-1] ^= 0x01
        with pytest.raises(aead.AuthenticationError):
            aead.decrypt(name, keys[name], nonce, bytes(ct))
