"""Grafik throughput (skala log) dan waktu rata-rata dengan error bar dari results/summary.csv."""

from __future__ import annotations

import argparse
import csv
from collections import defaultdict
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
ORDER = ["AES-256-GCM", "ChaCha20-Poly1305", "Ascon-AEAD128"]
SIZE_ORDER = ["1KB", "1MB", "10MB"]


def load_summary(path: Path) -> dict:
    data = defaultdict(dict)
    with path.open(encoding="utf-8") as f:
        for row in csv.DictReader(f):
            data[(row["operation"], row["algorithm"])][row["size_label"]] = {
                "mean_ns": float(row["mean_ns"]),
                "stdev_ns": float(row["stdev_ns"]),
                "mean_throughput_MBps": float(row["mean_throughput_MBps"]),
            }
    return data


def _stdev_throughput(entry: dict) -> float:
    # throughput = bytes / waktu; galat relatif sama dengan galat waktu
    if entry["mean_ns"] == 0:
        return 0.0
    return entry["mean_throughput_MBps"] * entry["stdev_ns"] / entry["mean_ns"]


def plot(summary_path: Path, out_dir: Path) -> list[Path]:
    data = load_summary(summary_path)
    out_dir.mkdir(parents=True, exist_ok=True)
    outputs: list[Path] = []
    for operation in ("encrypt", "decrypt"):
        fig, (ax_tp, ax_t) = plt.subplots(1, 2, figsize=(11, 4.5))
        for alg in ORDER:
            series = [data[(operation, alg)][s] for s in SIZE_ORDER]
            x = [s["mean_throughput_MBps"] for s in series]
            y = list(range(len(SIZE_ORDER)))
            ax_tp.errorbar(x, y, xerr=[_stdev_throughput(s) for s in series],
                           marker="o", capsize=4, label=alg)
            ax_t.errorbar([s["mean_ns"] / 1e6 for s in series], y,
                          xerr=[s["stdev_ns"] / 1e6 for s in series],
                          marker="o", capsize=4, label=alg)
        ax_tp.set_xscale("log")
        ax_t.set_xscale("log")
        for ax, title, xlabel in (
            (ax_tp, "Throughput", "Throughput (MB/s, skala log; 1 MB = 1.000.000 byte)"),
            (ax_t, "Waktu", "Waktu rata-rata (ms, skala log)"),
        ):
            ax.set_yticks(range(len(SIZE_ORDER)))
            ax.set_yticklabels(SIZE_ORDER)
            ax.set_xlabel(xlabel)
            ax.set_title(f"{title} - {operation}")
            ax.grid(True, which="both", alpha=0.3)
            ax.legend(fontsize=8)
        fig.suptitle(f"Benchmark AEAD ({operation}), error bar = simpangan baku sampel (n=10)")
        fig.tight_layout()
        path = out_dir / f"benchmark_{operation}.png"
        fig.savefig(path, dpi=150)
        plt.close(fig)
        outputs.append(path)
    return outputs


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--summary", default=str(ROOT / "results" / "summary.csv"))
    parser.add_argument("--out", default=str(ROOT / "results"))
    args = parser.parse_args()
    for path in plot(Path(args.summary), Path(args.out)):
        print(path)


if __name__ == "__main__":
    main()
