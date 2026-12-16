"""Uji KAT resmi Ascon-AEAD128 terhadap shim benchmark (dan vendor pyascon).

Sumber vektor: ascon/ascon-c, crypto_aead/asconaead128/LWC_AEAD_KAT_128_128.txt
commit 446347f21b209f3921c65ece70027c366cbe1693.
"""

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KAT_FILE = ROOT / "tests" / "data" / "LWC_AEAD_KAT_128_128.txt"


def parse_kat(path: Path) -> list[dict[str, bytes]]:
    vectors: list[dict[str, bytes]] = []
    current: dict[str, bytes] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            if current:
                vectors.append(current)
                current = {}
            continue
        if line.startswith("Count"):
            continue
        key, value = line.split("=", 1)
        current[key.strip()] = bytes.fromhex(value.strip())
    if current:
        vectors.append(current)
    return vectors


def test_kat_file_present():
    assert KAT_FILE.is_file(), "KAT resmi ascon-c belum disalin ke tests/data/"
    assert len(parse_kat(KAT_FILE)) == 1089


def test_ascon_aead128_known_answer_vectors_vendor_and_shim():
    import sys
    sys.path.insert(0, str(ROOT / "src" / "vendor"))
    sys.path.insert(0, str(ROOT / "src"))
    import ascon
    import ascon_fast

    vectors = parse_kat(KAT_FILE)
    for i, v in enumerate(vectors, start=1):
        ct = ascon.ascon_encrypt(v["Key"], v["Nonce"], v["AD"], v["PT"], variant="Ascon-AEAD128")
        assert ct == v["CT"], f"Count {i}: vendor ciphertext+tag tidak cocok"
        assert ascon_fast.encrypt(v["Key"], v["Nonce"], v["AD"], v["PT"]) == v["CT"], f"Count {i}: shim ciphertext+tag tidak cocok"
        pt = ascon.ascon_decrypt(v["Key"], v["Nonce"], v["AD"], v["CT"], variant="Ascon-AEAD128")
        assert pt == v["PT"], f"Count {i}: vendor plaintext tidak cocok"
        assert ascon_fast.decrypt(v["Key"], v["Nonce"], v["AD"], v["CT"]) == v["PT"], f"Count {i}: shim plaintext tidak cocok"
