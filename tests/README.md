# Hasil Pengujian

Semua baris "Hasil aktual" di bawah diambil dari eksekusi nyata di komputer ini
(`results/test_log.txt`, 18 uji, seluruhnya lulus).

Perangkat uji: Intel Core i7-12650H (16 thread logis), RAM 16,9 GB, Windows 11 Pro
10.0.26300, Python 3.12.0, cryptography 51.0.1, matplotlib 3.11.2, pytest 9.2.0
(detail di `results/device.json`).

| No | Skenario | Hasil diharapkan | Hasil aktual | Status | Bukti |
|----|----------|------------------|--------------|--------|-------|
| 1 | Dekripsi normal = data asli (AES-256-GCM, ChaCha20-Poly1305, Ascon-AEAD128) | `plaintext == original` untuk ketiga algoritma | Sesuai: ciphertext 16 byte lebih panjang dari plaintext (tag), `decrypt == original` pada ketiga algoritma | Lulus | `tests/test_aead.py::test_normal_roundtrip` |
| 2 | Dekripsi normal dengan associated data (AAD) | AAD di-verifikasi; AAD berbeda ditolak | Sesuai: AAD sama diterima, AAD berbeda memicu `AuthenticationError` | Lulus | `tests/test_aead.py::test_normal_with_aad` |
| 2a | Plaintext kosong | ciphertext hanya berisi tag, dekripsi mengembalikan `b""` | Sesuai | Lulus | `tests/test_aead.py::test_empty_plaintext` |
| 3 | Kunci salah | dekripsi ditolak | Sesuai: `AuthenticationError` pada ketiga algoritma | Lulus | `tests/test_aead.py::test_wrong_key_rejected` |
| 4 | Nonce salah | dekripsi ditolak | Sesuai: `AuthenticationError` pada ketiga algoritma | Lulus | `tests/test_aead.py::test_wrong_nonce_rejected` |
| 5 | Ubah 1 byte ciphertext | dekripsi ditolak | Sesuai: `AuthenticationError` pada ketiga algoritma | Lulus | `tests/test_aead.py::test_flip_one_ciphertext_byte_rejected` |
| 6 | Ubah 1 byte tag | dekripsi ditolak | Sesuai: `AuthenticationError` pada ketiga algoritma | Lulus | `tests/test_aead.py::test_flip_one_tag_byte_rejected` |
| 6a | Tag dipotong | dekripsi ditolak | Sesuai | Lulus | `tests/test_aead.py::test_truncated_tag_rejected` |
| 7 | RC4 vs AEAD | RC4 diam-diam menghasilkan data berubah; AEAD menolak | Sesuai: RC4 (`cryptography.hazmat.decrepit.ciphers.algorithms.ARC4`) mendekripsi tanpa peringatan tetapi plaintext berbeda; ketiga AEAD melempar `AuthenticationError` | Lulus | `tests/test_aead.py::test_rc4_tamper_silent_vs_aead_rejected` |
| 8 | Parameter kripto | panjang kunci/nonce divalidasi; subkunci berbeda antar algoritma; nonce unik | Sesuai: `ValueError` untuk panjang salah, 3 subkunci berbeda, 100 nonce Ascon unik | Lulus | `tests/test_aead.py::test_key_nonce_length_checked`, `test_subkeys_differ_per_algorithm`, `test_nonces_unique` |
| 9 | Known-answer test Ascon-AEAD128 | 1.089 vektor resmi ascon-c cocok | Sesuai: 1.089/1.089 vektor cocok untuk enkripsi dan dekripsi, baik pada implementasi vendor pyascon maupun shim benchmark | Lulus | `tests/test_ascon_kat.py::test_ascon_aead128_known_answer_vectors_vendor_and_shim` |
| 10 | Ekuivalensi shim benchmark vs pyascon | ciphertext, tag, dan aturan autentikasi identik | Sesuai pada panjang 0, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 100, 1.000 byte; tag rusak, AAD berbeda, dan ciphertext terpotong semuanya ditolak | Lulus | `tests/test_ascon_shim.py` |
| 11 | Matriks performa | 3 algoritma x 2 ukuran x 10 ulangan x 2 operasi = 120 baris lengkap di CSV, semua SHA-256 cocok, urutan algoritma diacak tiap ulangan | Sesuai: 120 baris, `rep` 1..10 lengkap untuk tiap kombinasi, `sha256_ok` semua True, urutan awal berbeda antar-seed | Lulus | `tests/test_performance.py` |
| 12 | Benchmark penuh (di luar pytest) | 3 algoritma x 3 ukuran x 10 ulangan = 180 baris di `results/raw.csv`, 9 baris ringkasan | Sesuai: 180 baris, 9 baris `results/summary.csv`, verifikasi SHA-256 gagal 0 | Lulus | `results/raw.csv`, `results/summary.csv`, `results/benchmark_log.txt` |

Catatan sumber vektor KAT: `ascon/ascon-c`, path `crypto_aead/asconaead128/LWC_AEAD_KAT_128_128.txt`,
commit `446347f21b209f3921c65ece70027c366cbe1693`. SHA-256 berkas tersebut:
`BBBC34692FE05E5FDA0A3B025585622AB3E3747495E5E3655B29AAE8C2A4BD33`.
