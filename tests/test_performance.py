import csv

import benchmark


def test_performance_matrix_complete(tmp_path):
    sizes = {"1KB": 1_000, "1MB": 1_000_000}
    rows = benchmark.run_benchmark(sizes, 10, tmp_path / "raw.csv", tmp_path / "summary.csv", seed=42)
    assert len(rows) == 3 * len(sizes) * 10 * 2

    with (tmp_path / "raw.csv").open(encoding="utf-8") as f:
        raw = list(csv.DictReader(f))
    assert len(raw) == len(rows)
    for alg in ("AES-256-GCM", "ChaCha20-Poly1305", "Ascon-AEAD128"):
        for label in sizes:
            for op in ("encrypt", "decrypt"):
                subset = [r for r in raw if r["algorithm"] == alg and r["size_label"] == label and r["operation"] == op]
                assert sorted(int(r["rep"]) for r in subset) == list(range(1, 11))
    assert all(r["sha256_ok"] == "True" for r in raw)
    assert all(int(r["time_ns"]) > 0 for r in raw)

    with (tmp_path / "summary.csv").open(encoding="utf-8") as f:
        summary = list(csv.DictReader(f))
    assert len(summary) == 3 * len(sizes) * 2
    assert all(r["n"] == "10" for r in summary)


def test_algorithm_order_is_shuffled(tmp_path):
    seen_first = set()
    for seed in range(6):
        rows = benchmark.run_benchmark({"1KB": 1_000}, 1, tmp_path / f"r{seed}.csv", tmp_path / f"s{seed}.csv", seed=seed)
        seen_first.add(rows[0]["algorithm"])
    assert len(seen_first) > 1
