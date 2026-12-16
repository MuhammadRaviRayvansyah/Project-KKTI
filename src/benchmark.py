"""Benchmark AEAD: 3 algoritma x 3 ukuran x 10 ulangan.

Ukuran berkas memakai byte desimal: 1 KB = 1.000 byte, 1 MB = 1.000.000 byte,
1 MB/s = 1.000.000 byte per detik. Pembuatan kunci, nonce, dan I/O berkas di
luar pengukuran; yang diukur hanya pemanggilan enkripsi dan dekripsi.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import platform
import random
import statistics
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import aead  # noqa: E402
from generate_data import SIZES  # noqa: E402

RAW_FIELDS = [
    "algorithm", "size_label", "size_bytes", "rep", "operation",
    "time_ns", "throughput_MBps", "sha256_ok", "ciphertext_sha256",
]
SUMMARY_FIELDS = [
    "algorithm", "size_label", "size_bytes", "operation", "n",
    "mean_ns", "stdev_ns", "mean_throughput_MBps",
]


def measure(fn, *args) -> tuple[int, object]:
    start = time.perf_counter_ns()
    result = fn(*args)
    elapsed = time.perf_counter_ns() - start
    return elapsed, result


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def run_benchmark(sizes: dict[str, int], reps: int, raw_path: Path, summary_path: Path,
                  seed: int | None = None) -> list[dict]:
    rng = random.Random(seed)
    master = aead.new_master_key()
    keys = {name: aead.derive_key(master, name) for name in aead.ALGORITHMS}
    plaintexts = {label: os.urandom(size) for label, size in sizes.items()}
    hashes = {label: sha256(data) for label, data in plaintexts.items()}

    for name in aead.ALGORITHMS:
        nonce = aead.new_nonce(name)
        ct = aead.encrypt(name, keys[name], nonce, plaintexts[next(iter(sizes))])
        aead.decrypt(name, keys[name], nonce, ct)

    rows: list[dict] = []
    for rep in range(1, reps + 1):
        order = list(aead.ALGORITHMS)
        rng.shuffle(order)
        for name in order:
            for label, size in sizes.items():
                data = plaintexts[label]
                nonce = aead.new_nonce(name)
                enc_ns, ct = measure(aead.encrypt, name, keys[name], nonce, data)
                dec_ns, pt = measure(aead.decrypt, name, keys[name], nonce, ct)
                ok = sha256(pt) == hashes[label]
                ct_hash = sha256(ct)
                for operation, elapsed in (("encrypt", enc_ns), ("decrypt", dec_ns)):
                    rows.append({
                        "algorithm": name,
                        "size_label": label,
                        "size_bytes": size,
                        "rep": rep,
                        "operation": operation,
                        "time_ns": elapsed,
                        "throughput_MBps": round(size / (elapsed / 1e9) / 1e6, 4),
                        "sha256_ok": ok,
                        "ciphertext_sha256": ct_hash,
                    })

    raw_path.parent.mkdir(parents=True, exist_ok=True)
    with raw_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=RAW_FIELDS)
        writer.writeheader()
        writer.writerows(rows)

    summary: list[dict] = []
    for name in aead.ALGORITHMS:
        for label, size in sizes.items():
            for operation in ("encrypt", "decrypt"):
                times = [r["time_ns"] for r in rows
                         if r["algorithm"] == name and r["size_label"] == label and r["operation"] == operation]
                mean = statistics.mean(times)
                summary.append({
                    "algorithm": name,
                    "size_label": label,
                    "size_bytes": size,
                    "operation": operation,
                    "n": len(times),
                    "mean_ns": round(mean, 1),
                    "stdev_ns": round(statistics.stdev(times), 1) if len(times) > 1 else 0.0,
                    "mean_throughput_MBps": round(size / (mean / 1e9) / 1e6, 4),
                })
    with summary_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=SUMMARY_FIELDS)
        writer.writeheader()
        writer.writerows(summary)
    return rows


def _powershell(query: str) -> str:
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command", query],
            capture_output=True, text=True, timeout=20,
        )
        return out.stdout.strip()
    except Exception:
        return ""


def collect_device() -> dict:
    import cryptography
    import matplotlib
    import pytest

    ram_bytes = _powershell("(Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory")
    return {
        "cpu_name": _powershell("(Get-CimInstance Win32_Processor).Name"),
        "cpu_cores_logical": os.cpu_count(),
        "ram_gb": round(int(ram_bytes) / 1e9, 1) if ram_bytes.isdigit() else None,
        "os": f"{platform.system()} {platform.release()} ({platform.version()})",
        "os_caption": _powershell("(Get-CimInstance Win32_OperatingSystem).Caption"),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "cryptography": cryptography.__version__,
        "matplotlib": matplotlib.__version__,
        "pytest": pytest.__version__,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sizes", nargs="+", default=list(SIZES), choices=list(SIZES))
    parser.add_argument("--reps", type=int, default=10)
    parser.add_argument("--out", default=str(ROOT / "results"))
    args = parser.parse_args()
    out = Path(args.out)
    sizes = {label: SIZES[label] for label in args.sizes}
    rows = run_benchmark(sizes, args.reps, out / "raw.csv", out / "summary.csv")
    device = collect_device()
    (out / "device.json").write_text(json.dumps(device, indent=2), encoding="utf-8")
    failed = sum(1 for r in rows if not r["sha256_ok"])
    print(f"{len(rows)} baris mentah ditulis ke {out / 'raw.csv'}; verifikasi SHA-256 gagal: {failed}")


if __name__ == "__main__":
    main()
