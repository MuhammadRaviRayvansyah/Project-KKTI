---
name: tugas4-aead-benchmark
description: Mengerjakan Tugas 4 Kriptografi (Topik 3, level Standar), yaitu benchmark AES-256-GCM, ChaCha20-Poly1305, dan Ascon-AEAD128 untuk berkas rujukan medis, lengkap dengan pengujian, README, diagram, dan paper IEEE.
---

# Tugas 4: Benchmark AEAD untuk Berkas Rujukan Medis

Judul: Analisis Kinerja AES-256-GCM, ChaCha20-Poly1305, dan Ascon-AEAD128 untuk Pengamanan Berkas Rujukan Medis Puskesmas
Bahasa: semua tulisan (README, diagram, tabel uji, paper) memakai bahasa Indonesia. Judul paper sama dengan judul di atas.
Batas waktu: Jumat, 18 Desember 2026 23:59 WITA.

## Data mahasiswa
Minta sekali di awal jika belum diberikan: nama, NIM (huruf besar), kelas (B/C/D), username GitHub.
Repositori: https://github.com/unram-if/kkti26-<b|c|d>

## Aturan wajib
1. Jangan pernah mengarang hasil uji, waktu, spesifikasi perangkat, atau referensi. Semua angka di README dan paper harus berasal dari file di `results/` hasil eksekusi nyata di komputer ini.
2. Jika sesuatu gagal, laporkan apa adanya. Status uji ditulis sesuai hasil aktual.
3. Kerja hanya di branch NIM. Jangan push ke `main`, merge, menghapus branch/tag, atau membaca branch mahasiswa lain.
4. Tanya persetujuan sebelum `git push` dan sebelum membuat tag.
5. Commit bertahap per tahap dengan pesan jelas. Jangan memanipulasi tanggal commit.
6. Dilarang: ECB, kunci hardcoded, nonce dipakai ulang dengan kunci yang sama, data pasien asli, commit kunci atau `.env`.

## Tahap 1: Persiapan
- Clone repositori kelas, `git switch -c <NIM>`, pakai template yang ada.
- Buat virtual environment. Pasang `cryptography`, `matplotlib`, `pytest`; tulis versi persis di `requirements.txt`.
- Ascon: JANGAN `pip install ascon` (paket PyPI 0.0.9 adalah Ascon v1.2). Salin `ascon.py` dari https://github.com/meichlseder/pyascon ke `src/vendor/`, periksa dan sertakan lisensinya, catat URL dan hash commit di README. Pakai varian "Ascon-AEAD128".
- Lengkapi `.gitignore` dan `.env.example`.

## Tahap 2: Kode (`src/`)
- `aead.py`: antarmuka seragam encrypt/decrypt.
  - AES-256-GCM: kunci 32 byte, nonce 12 byte.
  - ChaCha20-Poly1305: kunci 32 byte, nonce 12 byte.
  - Ascon-AEAD128: kunci 16 byte, nonce 16 byte.
  - Kunci dan nonce dari `os.urandom`; nonce baru di setiap enkripsi.
- `kdf.py` tidak diperlukan. Tiga mekanisme yang dipakai: AEAD, SHA-256 (verifikasi berkas), dan CSPRNG. Sebagai penguat, turunkan subkunci per algoritma dengan HKDF-SHA256 dari kunci master acak.
- `generate_data.py`: data sintetis 1 KB, 1 MB, 10 MB.
- `benchmark.py`: CLI. 3 algoritma x 3 ukuran x 10 ulangan.
  - Ukur enkripsi dan dekripsi terpisah dengan `time.perf_counter_ns`.
  - Satu kali pemanasan yang tidak dicatat; acak urutan algoritma tiap ulangan.
  - Pembuatan kunci, nonce, dan I/O berkas di luar pengukuran.
  - Cek SHA-256 hasil dekripsi sama dengan asli.
  - Simpan `results/raw.csv`, `results/summary.csv` (rata-rata, simpangan baku sampel, throughput MB/s dengan 1 MB = 1.000.000 byte), `results/device.json` (CPU, RAM, OS, versi Python dan pustaka).
  - Jelaskan di README definisi ukuran berkas yang dipakai.
- `plot.py`: grafik throughput (skala log) dan waktu, dengan error bar.

## Tahap 3: Pengujian (`tests/`)
Gunakan pytest. Skenario:
1. Normal: dekripsi = data asli untuk ketiga algoritma.
2. Kunci salah dan nonce salah: dekripsi gagal.
3. Ubah 1 byte ciphertext, lalu 1 byte tag: ditolak.
4. RC4 vs AEAD: ubah 1 byte ciphertext RC4, tunjukkan dekripsi "berhasil" dengan data berubah tanpa peringatan; AEAD menolak. RC4 diimpor dari `cryptography.hazmat.decrepit.ciphers.algorithms.ARC4`, hanya untuk uji ini.
5. Kinerja: 10 ulangan per kombinasi tercatat lengkap di CSV.
Tambahan: uji Ascon terhadap known-answer test resmi dari https://github.com/ascon/ascon-c (folder Ascon-AEAD128). Ambil berkasnya, jangan membuat vektor uji sendiri. Jika tidak cocok, berhenti dan laporkan.

Simpan log ke `results/test_log.txt`. Isi tabel di `tests/README.md`: skenario, hasil diharapkan, hasil aktual, lulus/gagal, bukti.

## Tahap 4: Dokumentasi
- `docs/`: diagram arsitektur dan alur data (Mermaid, plus ekspor PNG untuk paper).
- `README.md` mengikuti template: tujuan, fitur, algoritma, instalasi, cara pakai, pengujian, keterbatasan, nama/NIM, pernyataan penggunaan AI (alat: OpenCode beserta nama model, dan Claude; sebutkan bagian yang dibantu, termasuk perencanaan, kode, pengujian, dan draf paper).

## Tahap 5: Paper (`paper/paper.md`)
- Tulis seluruh paper di `paper/paper.md` dalam bahasa Indonesia. Jangan membuat LaTeX atau PDF; mahasiswa menyusunnya di Word dengan template IEEE Conference dua kolom (maksimal 4 halaman termasuk referensi). Targetkan sekitar 2.300 kata.
- Tabel ditulis dalam Markdown, gambar PNG di `paper/figures/`, referensi bernomor gaya IEEE [1], [2].
- Susunan: Abstrak (150-200 kata) + 3-5 kata kunci; Pendahuluan; Penelitian Terkait; Metode yang Diusulkan (tabel aset-ancaman-mekanisme, arsitektur, parameter); Hasil dan Pembahasan; Kesimpulan; Referensi.
- Wajib: 1 diagram arsitektur, 1 tabel hasil uji, grafik, URL https://github.com/unram-if/kkti26-<kelas>/tree/<NIM>-v1.0.
- Minimal 8 referensi. Buka dan periksa setiap referensi secara daring sebelum dicantumkan. Kandidat: NIST SP 800-38D, NIST SP 800-232, NIST FIPS 197, RFC 8439, RFC 5116, RFC 5869, RFC 7465, NIST FIPS 180-4.
- Pembahasan harus menyatakan:
  - Ascon di sini Python murni, sedangkan AES dan ChaCha20 memakai OpenSSL, sehingga hasil tidak boleh disimpulkan sebagai "Ascon lambat".
  - Tingkat keamanan Ascon-AEAD128 (128 bit) berbeda dari dua algoritma berkunci 256 bit.
  - Keterbatasan: satu perangkat, data sintetis, pertukaran kunci puskesmas-rumah sakit di luar cakupan.

## Penutup
Laporkan:
- Checklist semua ketentuan: terpenuhi atau belum.
- Setelah disetujui: push branch, `git tag <NIM>-v1.0`, `git push origin <NIM>-v1.0`.
- Tugas manual: isi Pendaftaran Topik.xlsx, susun paper di Word, simpan sebagai FinalProject_<NIM>.pdf, unggah ke Berajah, baca ulang kode dan paper.
- Ringkasan penjelasan tiap bagian kode dan parameter kripto serta 10 pertanyaan demo beserta jawabannya, simpan di luar repositori.