"""Membuat data sintetis (bukan data pasien) berukuran 1 KB, 1 MB, 10 MB."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

SIZES = {
    "1KB": 1_000,
    "1MB": 1_000_000,
    "10MB": 10_000_000,
}

HEADER = b"DATA SINTETIS UNTUK BENCHMARK AEAD - BUKAN DATA PASIEN\n"


def generate(size_bytes: int) -> bytes:
    """Isi pseudo-acak deterministik dari CSPRNG sekali pakai + header tetap."""
    body = os.urandom(size_bytes - len(HEADER))
    return HEADER + body


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="data", help="direktori keluaran")
    args = parser.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for label, size in SIZES.items():
        path = out / f"synthetic_{label}.bin"
        path.write_bytes(generate(size))
        print(f"{path}: {path.stat().st_size} byte")


if __name__ == "__main__":
    main()
