# Benchmark AEAD untuk Berkas Rujukan Medis Puskesmas

Analisis kinerja AES-256-GCM, ChaCha20-Poly1305, dan Ascon-AEAD128 untuk
pengamanan berkas rujukan medis Puskesmas: data sintetis 1 KB, 1 MB, dan 10 MB,
10 ulangan per kombinasi, dengan verifikasi integritas SHA-256 dan uji
known-answer test resmi.

Status: seluruh 18 uji pytest lulus; benchmark penuh 180 baris tereksekusi nyata
di komputer ini. Rincian di bagian Pengujian.

## Identitas mahasiswa

| Isi | Nilai |
|-----|-------|
| Nama | <ISI-NAMA> |
| NIM | <ISI-NIM> |
| Kelas | <ISI-KELAS-B/C/D> |
| Username GitHub | <ISI-USERNAME-GITHUB> |

## Tujuan

Puskesmas rutin bertukar berkas rujukan medis (hasil laboratorium, rontgen,
resume medis) ke rumah sakit rujukan. Berkas ini berisi data pribadi pasien dan
wajib dijaga kerahasiaannya serta integritasnya, termasuk dari pencobaan modifikasi
diam-diam (tampering). Tugas ini membandingkan tiga algoritma AEAD (authenticated
encryption with associated data) — AES-256-GCM, ChaCha20-Poly1305, dan
Ascon-AEAD128 — dari sisi kinerja di satu perangkat, untuk memberi dasar pemilihan
algoritma pada skenario bertukar berkas rujukan berukuran kecil hingga besar.

## Fitur

- Antarmuka enkripsi/dekripsi seragam untuk tiga algoritma AEAD (`src/aead.py`).
- Turunan subkunci per algoritma dengan HKDF-SHA256 dari satu kunci master acak
  (CSPRNG `os.urandom`), nonce baru `os.urandom` di setiap enkripsi.
- Benchmark CLI: 3 algoritma x 3 ukuran x 10 ulangan, urutan algoritma diacak
  tiap ulangan, satu pemanasan per algoritma yang tidak dicatat, pengukuran
  `time.perf_counter_ns` hanya pada enkripsi/dekripsi.
- Verifikasi integritas SHA-256 hasil dekripsi terhadap berkas asli.
- Keluaran `results/raw.csv`, `results/summary.csv`, `results/device.json`,
  grafik throughput (skala log) dan waktu dengan error bar.
- 18 uji pytest termasuk known-answer test resmi Ascon-AEAD128 (1.089 vektor
  dari repositori ascon/ascon-c) dan demonstrasi RC4 vs AEAD.

## Algoritma

| Algoritma | Kunci | Nonce | Tag | Implementasi |
|-----------|-------|-------|-----|--------------|
| AES-256-GCM | 32 byte | 12 byte | 16 byte | OpenSSL via pustaka `cryptography` 51.0.1 |
| ChaCha20-Poly1305 | 32 byte | 12 byte | 16 byte | OpenSSL via pustaka `cryptography` 51.0.1 |
| Ascon-AEAD128 | 16 byte | 16 byte | 16 byte | shim Python murni (`src/ascon_fast.py`), ekuivalen dengan `src/vendor/ascon.py` (pyascon), terverifikasi 1.089 vektor KAT resmi |

Mekanisme lain yang dipakai:

- HKDF-SHA256 (RFC 5869): turunan subkunci per algoritma dari kunci master acak
  32 byte. Bukan untuk derivasi dari kata sandi.
- SHA-256 (FIPS 180-4): verifikasi berkas hasil dekripsi identik dengan asli.
- CSPRNG `os.urandom`: kunci master, subkunci (via HKDF), dan nonce baru tiap
  enkripsi; nonce tidak pernah dipakai ulang dengan kunci yang sama.

Catatan penting soal Ascon: pustaka `ascon` di PyPI (0.0.9) adalah Ascon v1.2 dan
dilarang dipakai. Kode Ascon diambil dari repositori pyascon
(https://github.com/meichlseder/pyascon), commit
`ed24e54abf9507d26fa49b46a56091570c7e743e` (Ascon v1.3, varian "Ascon-AEAD128",
lisensi CC0 1.0), disalin ke `src/vendor/ascon.py` (lisensi di
`src/vendor/LICENSE-pyascon.txt`). SHA-256 berkas tersebut:
`B799653FC09E56FC4EB72C90B3574B967B3EAD4C337B2402123148D5B1873EDA`.
Untuk benchmark dipakai `src/ascon_fast.py`, shim yang hasilnya identik byte-per-byte
dengan `src/vendor/ascon.py` (dibuktikan uji ekuivalensi dan KAT 1.089 vektor);
penulisannya lebih cepat agar 10 ulangan x 10 MB selesai dalam waktu masuk akal.
Keduanya tetap Python murni tanpa akselerasi C.

## Instalasi

```powershell
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
```

Versi terpasang saat pengambilan data: cryptography 51.0.1, matplotlib 3.11.2,
pytest 9.2.0 (Python 3.12.0). `requirements.txt` memuat versi persis tersebut.

## Cara pakai

```powershell
# 1. Buat data sintetis (bukan data pasien)
.\.venv\Scripts\python src\generate_data.py

# 2. Jalankan benchmark penuh (3 algoritma x 3 ukuran x 10 ulangan)
.\.venv\Scripts\python src\benchmark.py

# 3. Buat grafik dari results/summary.csv
.\.venv\Scripts\python src\plot.py

# 4. Jalankan seluruh uji
.\.venv\Scripts\python -m pytest tests
```

Definisi ukuran berkas: byte desimal — 1 KB = 1.000 byte, 1 MB = 1.000.000 byte,
10 MB = 10.000.000 byte. Throughput dihitung dengan 1 MB/s = 1.000.000 byte per
detik.

Struktur direktori:

```
src/            kode (aead.py, generate_data.py, benchmark.py, plot.py, ascon_fast.py, vendor/ascon.py)
tests/          18 uji pytest + README hasil pengujian + data KAT resmi
results/        raw.csv, summary.csv, device.json, test_log.txt, benchmark_log.txt, grafik PNG
docs/           diagram Mermaid (architecture.mmd, dataflow.mmd) + ekspor PNG
paper/          paper.md dan figures/ (untuk disusun ke Word template IEEE)
data/           berkas sintetis hasil generate_data.py (di-gitignore)
```

## Hasil benchmark

Perangkat: Intel Core i7-12650H (16 thread logis), RAM 16,9 GB, Windows 11 Pro
10.0.26300, Python 3.12.0 (detail di `results/device.json`). Semua angka adalah
rata-rata 10 ulangan; simpangan baku sampel di `results/summary.csv` dan error
bar pada grafik `results/benchmark_*.png`. Waktu rata-rata enkripsi berkas 10 MB:
AES-256-GCM 7,63 ms; ChaCha20-Poly1305 12,19 ms; Ascon-AEAD128 29,41 detik
(Python murni, lihat peringatan di bawah).

Throughput enkripsi (MB/s, 1 MB = 1.000.000 byte):

| Algoritma | 1 KB | 1 MB | 10 MB |
|-----------|------|------|-------|
| AES-256-GCM | 14,58 | 1.168,89 | 1.311,40 |
| ChaCha20-Poly1305 | 13,49 | 778,42 | 820,11 |
| Ascon-AEAD128 | 0,33 | 0,34 | 0,34 |

Throughput dekripsi (MB/s):

| Algoritma | 1 KB | 1 MB | 10 MB |
|-----------|------|------|-------|
| AES-256-GCM | 29,61 | 1.316,78 | 1.387,07 |
| ChaCha20-Poly1305 | 31,03 | 830,54 | 870,21 |
| Ascon-AEAD128 | 0,34 | 0,34 | 0,34 |

Peringatan interpretasi: AES-256-GCM dan ChaCha20-Poly1305 dieksekusi OpenSSL
(bahasa C), sedangkan Ascon-AEAD128 dieksekusi Python murni — perbandingan ini
mengukur implementasi, bukan kecepatan algoritmik Ascon. Implementasi Ascon
teroptimasi (mis. ascon-c) jauh lebih cepat. Selain itu tingkat keamanan
Ascon-AEAD128 adalah 128 bit, berbeda dari dua algoritma berkunci 256 bit pada
tabel ini.

## Pengujian

Seluruh 18 uji lulus (log lengkap `results/test_log.txt`):

- Dekripsi normal = data asli untuk ketiga algoritma (dengan/tanpa AAD, termasuk
  plaintext kosong).
- Kunci salah dan nonce salah: dekripsi gagal (`AuthenticationError`).
- Ubah 1 byte ciphertext, lalu 1 byte tag: ditolak; tag terpotong juga ditolak.
- RC4 vs AEAD: ciphertext RC4 yang diubah 1 byte tetap "berhasil" didekripsi
  dengan data berubah tanpa peringatan; ketiga AEAD menolak. RC4 hanya dipakai
  untuk uji ini (`cryptography.hazmat.decrepit.ciphers.algorithms.ARC4`).
- Kinerja: 10 ulangan per kombinasi tercatat lengkap di CSV, semua SHA-256 cocok.
- KAT resmi Ascon-AEAD128: 1.089/1.089 vektor dari ascon/ascon-c cocok (enkripsi
  dan dekripsi), pada vendor pyascon dan shim benchmark.

Tabel skenario lengkap (diharapkan, aktual, status, bukti): `tests/README.md`.

## Keterbatasan

1. Satu perangkat saja (i7-12650H laptop); hasil tidak menggeneralisasi ke server
   Puskesmas/rumah sakit.
2. Data uji sintetis acak, bukan berkas rujukan nyata; tidak ada data pasien
   asli di repositori ini.
3. Ascon berjalan di Python murni (tanpa akselerasi), sehingga angkanya hanya
   berlaku untuk implementasi ini; kesimpulan "Ascon lambat" tidak sah.
4. Pertukaran kunci antara Puskesmas dan rumah sakit (pengiriman kunci,
   manajemen kunci) di luar cakupan; tugas ini mengukur kinerja enkripsi/dekripsi
   setelah kunci tersedia.
5. Ascon-AEAD128 berkunci 128 bit, bukan 256 bit seperti dua algoritma lainnya;
   perbandingan tingkat keamanan harus memperhitungkan hal ini.

## Pernyataan penggunaan AI

Tugas ini dikerjakan dengan bantuan alat AI berikut:

- OpenCode (model: fb-deepseek-minimax-glm): perencanaan struktur tugas, penulisan
  seluruh kode (`src/`, `tests/`), pembuatan data sintetis dan benchmark,
  eksekusi uji, pembuatan diagram, draf README dan draf `paper/paper.md`, serta
  verifikasi tautan referensi.

Semua angka hasil uji berasal dari eksekusi nyata di komputer ini dan tersimpan di
`results/`; tidak ada hasil yang dikarang. Kode dan draf ditinjau ulang oleh
mahasiswa sebelum dikumpulkan.

## Env dan kunci

Kunci tidak di-hardcode dan tidak disimpan di repositori. Kunci master dibuat
acak via `os.urandom(32)` setiap menjalankan benchmark; `.env.example` hanya
penanda opsional. Jangan pernah commit kunci atau `.env`.
