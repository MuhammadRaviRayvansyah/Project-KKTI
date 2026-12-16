# Analisis Kinerja AES-256-GCM, ChaCha20-Poly1305, dan Ascon-AEAD128 untuk Pengamanan Berkas Rujukan Medis Puskesmas

**Abstrak**—Pertukaran berkas rujukan medis antara Puskesmas dan rumah sakit menuntut jaminan kerahasiaan dan keutuhan data sekaligus (authenticated encryption). Penelitian ini membandingkan kinerja tiga skema AEAD, yaitu AES-256-GCM, ChaCha20-Poly1305, dan Ascon-AEAD128, untuk enkripsi dan dekripsi berkas rujukan berukuran 1 KB, 1 MB, dan 10 MB pada satu perangkat komputer. Benchmark dilakukan 10 ulangan per kombinasi algoritma-ukuran dengan urutan algoritma yang diacak, pengukuran presisi nanodetik, verifikasi integritas SHA-256, serta validasi kebenaran implementasi Ascon terhadap 1.089 vektor uji resmi (known-answer test). Hasilnya menunjukkan AES-256-GCM mencapai throughput enkripsi 1.311,40 MB/s dan dekripsi 1.387,07 MB/s untuk berkas 10 MB, diikuti ChaCha20-Poly1305 dengan 820,11 MB/s dan 870,21 MB/s, sementara Ascon-AEAD128 pada implementasi Python murni mencapai 0,34 MB/s untuk kedua operasi. Ketiga skema menolak seluruh manipulasi ciphertext, tag, kunci, dan nonce yang salah, berbeda dengan RC4 yang mendekripsi data yang telah diubah tanpa peringatan. Temuan ini menegaskan perlunya AEAD, sekaligus menunjukkan bahwa perbandingan implementasi Python murni terhadap OpenSSL tidak mencerminkan kecepatan algoritmik Ascon. Tingkat keamanan Ascon-AEAD128 (128 bit) juga berbeda dari dua skema berkunci 256 bit.

**Kata kunci**—AEAD; AES-256-GCM; ChaCha20-Poly1305; Ascon-AEAD128; rujukan medis; Puskesmas.

## I. Pendahuluan

Sistem rujukan berjenjang Puskesmas ke rumah sakit mengharuskan berkas rujukan medis—hasil laboratorium, citra radiologi, dan resume medis—dikirim secara digital. Berkas tersebut memuat identitas pasien, diagnosis, dan tindakan yang termasuk dalam kategori data pribadi yang dilindungi. Dua risiko utama muncul: kebocoran isi berkas saat transit atau penyimpanan, dan modifikasi diam-diam (tampering) yang mengubah isi berkas tanpa diketahui penerima.

Enkripsi saja tidak cukup. Sistem lama yang memakai cipher arus seperti RC4 tanpa autentikasi integritas memungkinkan penyerang mengubah bit ciphertext sehingga plaintext hasil dekripsi berubah tanpa indikasi kegagalan. Solusi modern adalah authenticated encryption with associated data (AEAD) [5] yang sekaligus menjamin kerahasiaan dan keutuhan, serta mengautentikasi data tambahan seperti metadata berkas.

Tiga kandidat AEAD relevan untuk pengamanan berkas rujukan. AES-256-GCM [1] adalah mode operasi standar pada AES [2] yang dipakai luas di TLS 1.3 [9]. ChaCha20-Poly1305 [4] adalah cipher arus berbasis perangkat lunak yang dirancang cepat tanpa akselerasi perangkat keras, juga dipakai di TLS 1.3. Ascon-AEAD128 [3] adalah standar kriptografi ringan NIST yang dipilih melalui kompetisi NIST Lightweight Cryptography dan ditujukan untuk perangkat terbatas—relevan bila enkripsi berkas dilakukan di perangkat sederhana di fasilitas kesehatan tingkat pertama.

Penelitian ini menjawab pertanyaan: bagaimana perbandingan kinerja enkripsi dan dekripsi ketiga skema AEAD tersebut pada berkas rujukan berukuran kecil hingga besar, dan bagaimana perilaku keamanannya terhadap manipulasi? Kontribusi penelitian: (1) kerangka pengukuran yang adil dengan pengacakan urutan, pemanasan, sepuluh ulangan, dan verifikasi SHA-256; (2) hasil kinerja konkret pada tiga ukuran berkas; (3) uji keamanan manipulasi termasuk perbandingan dengan RC4; dan (4) validasi kebenaran implementasi Ascon terhadap vektor uji resmi.

## II. Penelitian Terkait

Dworkin menetapkan GCM dan GMAC sebagai mode operasi blok cipher dengan autentikasi [1]. AES ditetapkan sebagai standar enkripsi FIPS 197 [2]. Nir dan Langley menstandarkan ChaCha20-Poly1305 untuk protokol IETF [4], sementara RFC 8446 menjadikan AES-GCM dan ChaCha20-Poly1305 sebagai AEAD wajib untuk TLS 1.3 [9]. McGrew mendefinisikan antarmuka umum AEAD untuk protokol internet [5]. Popov melarang RC4 di TLS melalui RFC 7465 karena kerentanannya [7], yang menjadikan RC4 hanya relevan sebagai pembanding buruk dalam uji integritas.

Pada jalur kriptografi ringan, NIST menerbitkan SP 800-232 yang menstandarkan keluarga Ascon, termasuk Ascon-AEAD128 dengan kekuatan keamanan 128 bit [3]. Ascon sendiri berasal dari tim Daemen dkk. dan dipilih NIST melalui proses standardisasi kriptografi ringan sebelum diterbitkan sebagai SP 800-232. Krawczyk dan Eronen menetapkan HKDF sebagai fungsi derivasi kunci berbasis HMAC [6], yang dipakai penelitian ini untuk menurunkan subkunci per algoritma dari satu kunci master. NIST FIPS 180-4 menjadi acuan fungsi hash SHA-256 [8] untuk verifikasi keutuhan berkas. Implementasi Python Ascon yang dipakai penelitian ini bersumber dari pustaka pyascon [10], dengan vektor uji resmi dari repositori ascon-c [11].

Berbeda dari kajian teoretis tersebut, penelitian ini menyajikan pengukuran empiris ketiga skema pada satu perangkat dengan beban kerja berkas rujukan medis sintetis, sekaligus memvalidasi implementasi Ascon terhadap vektor uji resmi dari repositori referensi ascon-c.

## III. Metode yang Diusulkan

### A. Analisis Aset, Ancaman, dan Mekanisme

Tabel I memetakan aset, ancaman, dan mekanisme keamanan yang diterapkan.

**TABEL I. Aset, Ancaman, dan Mekanisme Keamanan**

| Aset | Ancaman | Mekanisme |
|------|---------|-----------|
| Berkas rujukan medis (data sintetis 1 KB, 1 MB, 10 MB) | Kebocoran isi berkas saat transit/penyimpanan | Enkripsi AEAD: AES-256-GCM, ChaCha20-Poly1305, atau Ascon-AEAD128 |
| Integritas isi berkas | Modifikasi diam-diam ciphertext atau tag | Tag autentikasi 16 byte; dekripsi gagal bila tag tidak cocok |
| Metadata berkas (AAD) | Penukaran konteks berkas | Data terasosiasi (AAD) diautentikasi tanpa dienkripsi |
| Kunci kriptografi | Penggunaan kunci lintas algoritma; kebocoran kunci | Kunci master acak 32 byte (CSPRNG); subkunci per algoritma via HKDF-SHA256 [6] |
| Nonce | Pemakaian ulang nonce dengan kunci sama | Nonce baru `os.urandom` pada setiap enkripsi |
| Verifikasi hasil dekripsi | Dekripsi menghasilkan data berbeda dari asli | Perbandingan SHA-256 hasil dekripsi dengan SHA-256 berkas asli |

### B. Arsitektur Sistem

Arsitektur diimplementasikan dalam bahasa Python dengan pustaka `cryptography` 51.0.1 untuk AES-256-GCM dan ChaCha20-Poly1305 (dieksekusi OpenSSL) serta implementasi Ascon-AEAD128 Python murni yang ditulis mengikuti spesifikasi NIST SP 800-232 [3] dan divalidasi terhadap 1.089 vektor KAT resmi dari repositori ascon-c. Gambar 1 memperlihatkan komponennya: modul antarmuka AEAD seragam, derivasi subkunci HKDF-SHA256, tiga implementasi algoritma, dan jalur verifikasi SHA-256.

![Diagram arsitektur](figures/architecture.png)

*Gambar 1. Arsitektur benchmark AEAD untuk berkas rujukan medis.*

Alur data pengukuran (Gambar 2) menjaga agar hanya panggilan enkripsi/dekripsi yang diukur: pembuatan kunci, nonce, pembacaan berkas, dan komputasi SHA-256 berada di luar region pengukuran `time.perf_counter_ns`.

![Diagram alur data](figures/dataflow.png)

*Gambar 2. Alur data benchmark.*

### C. Parameter Kriptografi

Tabel II merangkum parameter yang digunakan.

**TABEL II. Parameter Kriptografi**

| Parameter | AES-256-GCM | ChaCha20-Poly1305 | Ascon-AEAD128 |
|-----------|-------------|--------------------|----------------|
| Panjang kunci | 32 byte | 32 byte | 16 byte |
| Panjang nonce | 12 byte | 12 byte | 16 byte |
| Panjang tag | 16 byte | 16 byte | 16 byte |
| Derivasi kunci | HKDF-SHA256, info=`aead-bench:<nama>` | HKDF-SHA256 | HKDF-SHA256 |
| Kekuatan keamanan | 256 bit | 256 bit | 128 bit |
| Implementasi | OpenSSL (pustaka `cryptography`) | OpenSSL (pustaka `cryptography`) | Python murni |

Subkunci diperoleh dari kunci master acak 32 byte melalui HKDF-SHA256 [6] dengan info berbeda per algoritma sehingga subkunci Ascon 16 byte tidak pernah sama dengan subkunci AES/ChaCha 32 byte. Kunci master dan seluruh nonce dibuat dengan `os.urandom` (CSPRNG sistem operasi); nonce baru dibangkitkan pada setiap pemanggilan enkripsi sehingga tidak pernah dipakai ulang dengan kunci yang sama.

### D. Desain Eksperimen

Ukuran berkas memakai byte desimal: 1 KB = 1.000 byte, 1 MB = 1.000.000 byte, 10 MB = 10.000.000 byte; throughput dihitung sebagai byte dibagi 1.000.000 per detik. Kombinasi 3 algoritma × 3 ukuran × 10 ulangan × 2 operasi menghasilkan 180 baris data mentah. Setiap ulangan mengacak urutan algoritma untuk meredam bias urutan; setiap algoritma menjalani satu pemanasan yang tidak dicatat. Setelah setiap dekripsi, SHA-256 hasil dibandingkan dengan SHA-256 berkas asli; seluruh 180 pengukuran lulus verifikasi ini.

Perangkat uji: Intel Core i7-12650H (16 thread logis), RAM 16,9 GB, Windows 11 Pro 10.0.26300, Python 3.12.0. Kebenaran implementasi Ascon-AEAD128 divalidasi terhadap seluruh 1.089 vektor known-answer test resmi (enkripsi dan dekripsi) dari repositori ascon-c; seluruh vektor cocok.

## IV. Hasil dan Pembahasan

### A. Hasil Pengujian Keamanan

Seluruh 18 uji pytest lulus (log: `results/test_log.txt`). Dekripsi normal mengembalikan data asli untuk ketiga algoritma. Kunci salah, nonce salah, perubahan satu byte ciphertext, perubahan satu byte tag, dan pemotongan tag semuanya ditolak dengan error autentikasi—tidak ada plaintext yang bocor saat verifikasi gagal. Pembanding RC4 memperlihatkan bahaya sebaliknya: ciphertext RC4 yang diubah satu byte tetap didekripsi "berhasil" dengan isi berubah tanpa peringatan apa pun, konsisten dengan alasan pelarangan RC4 di RFC 7465 [7].

**TABEL V. Perbandingan Perilaku Keamanan terhadap Manipulasi**

| Perlakuan | AES-256-GCM | ChaCha20-Poly1305 | Ascon-AEAD128 | RC4 (pembanding) |
|-----------|-------------|--------------------|----------------|-------------------|
| Ubah 1 byte ciphertext | Ditolak | Ditolak | Ditolak | Berhasil, data berubah |
| Ubah 1 byte tag | Ditolak | Ditolak | Ditolak | Tidak ada tag |
| Kunci salah | Ditolak | Ditolak | Ditolak | Tidak terdeteksi |
| Nonce salah | Ditolak | Ditolak | Ditolak | Tidak terdeteksi |

Isi tabel di atas berasal dari eksekusi aktual 18 uji pytest (`results/test_log.txt`); seluruhnya lulus dan sesuai dengan hasil yang diharapkan.

### B. Hasil Kinerja

Tabel III dan Tabel IV menyajikan throughput rata-rata sepuluh ulangan (MB/s, 1 MB = 1.000.000 byte); simpangan baku sampel tercantum pada `results/summary.csv` dan divisualisasikan sebagai error bar pada Gambar 3.

**TABEL III. Throughput Enkripsi (MB/s)**

| Algoritma | 1 KB | 1 MB | 10 MB |
|-----------|------|------|-------|
| AES-256-GCM | 14,58 | 1.168,89 | 1.311,40 |
| ChaCha20-Poly1305 | 13,49 | 778,42 | 820,11 |
| Ascon-AEAD128 | 0,33 | 0,34 | 0,34 |

**TABEL IV. Throughput Dekripsi (MB/s)**

| Algoritma | 1 KB | 1 MB | 10 MB |
|-----------|------|------|-------|
| AES-256-GCM | 29,61 | 1.316,78 | 1.387,07 |
| ChaCha20-Poly1305 | 31,03 | 830,54 | 870,21 |
| Ascon-AEAD128 | 0,34 | 0,34 | 0,34 |

![Grafik throughput enkripsi](figures/benchmark_encrypt.png)

*Gambar 3. Throughput enkripsi dengan error bar simpangan baku (n=10); grafik dekripsi tersedia di `figures/benchmark_decrypt.png`.*

Waktu rata-rata enkripsi berkas 10 MB adalah 7,63 ms untuk AES-256-GCM, 12,19 ms untuk ChaCha20-Poly1305, dan 29,41 detik untuk Ascon-AEAD128. Pada berkas 1 KB, seluruh algoritma selesai di bawah 3,1 ms, sehingga untuk berkas rujukan kecil (hasil labringkas) semua opsi layak dari sisi waktu.

### C. Pembahasan

Tiga temuan utama. Pertama, pada implementasi ini AES-256-GCM tercepat, disusul ChaCha20-Poly1305, pada semua ukuran berkas. Kedua, throughput stabil relatif terhadap ukuran untuk AES dan ChaCha (1 KB lebih lambat karena overhead tetap panggilan fungsi lebih terasa), yang menandakan pengukuran tidak didominasi I/O. Ketiga, Ascon-AEAD128 jauh lebih lambat dari dua lainnya—namun kesimpulan "Ascon lambat" tidak sah dari data ini, karena AES dan ChaCha dieksekusi OpenSSL yang dikompilasi bahasa C dengan akselerasi CPU, sedangkan Ascon-AEAD128 dieksekusi Python murni tanpa akselerasi. Perbandingan ini mengukur implementasi, bukan algoritma; implementasi Ascon teroptimasi seperti pustaka ascon-c berkinerja jauh lebih tinggi. Pemakaian implementasi Python murni mengikuti batasan tugas (paket PyPI `ascon` 0.0.9 adalah Ascon v1.2 sehingga kode referensi disalin langsung dari repositori pyascon [10]).

Perbedaan tingkat keamanan juga harus dibaca hati-hati: Ascon-AEAD128 menawarkan kekuatan keamanan 128 bit [3], berbeda dari AES-256-GCM dan ChaCha20-Poly1305 berkunci 256 bit yang diuji di sini. Untuk berkas rujukan medis, 128 bit tetap di atas ambang praktik yang wajar, namun pembandingannya bukan yang-sebanding-antara-256-bit.

Kebenaran implementasi Ascon dijaga berlapis: kode referensi diambil dari pustaka pyascon [10] pada commit tertentu, sedangkan eksekusi benchmark memakai penulisan ulang Python murni yang diverifikasi menghasilkan ciphertext, tag, dan keputusan autentikasi identik byte-per-byte dengan kode referensi pada seluruh 1.089 vektor KAT resmi [11]. Pendekatan ini memastikan selisih kinerja yang terukur berasal dari sifat bahasa, bukan dari kesalahan implementasi.

Dari sisi keamanan fungsional, ketiga skema menunjukkan perilaku AEAD yang benar: seluruh manipulasi ditolak dan plaintext tidak dikeluarkan saat tag tidak cocok, berkebalikan dengan RC4 yang diam-diam menerima data rusak. Karena itu, rekomendasi praktis untuk skenario berkas rujukan Puskesmas di lingkungan server/desktop adalah AES-256-GCM (tercepat di pengukuran ini, akselerasi luas tersedia), dengan ChaCha20-Poly1305 sebagai alternatif yang kuat; Ascon-AEAD128 lebih relevan untuk perangkat terkendala dengan implementasi teroptimasi.

### D. Implikasi bagi Puskesmas

Dari sudut pandang Puskesmas, hasil ini memberi tiga pesan praktis. Pertama, pemilihan berkas rujukan kecil (1 KB, misalnya ringkasan hasil lab) tidak membedakan ketiga skema secara waktu—semuanya di bawah 3,1 ms—sehingga keamanan dan kemudahan implementasi lebih menentukan daripada kinerja. Kedua, untuk berkas besar seperti citra radiologi 10 MB, AES-256-GCM menyelesaikan enkripsi dalam 7,63 ms, jauh di bawah waktu transmissi jaringan, sehingga tidak menjadi hambatan. Ketiga, semua skema AEAD menutup celah modifikasi diam-diam yang ditunjukkan RC4; kegagalan autentikasi harus ditangani dengan menolak berkas dan memberi peringatan, bukan memakainya.

Selain itu, derivasi subkunci per algoritma melalui HKDF-SHA256 [6] memungkinkan satu kunci master untuk beberapa algoritma tanpa berbagi kunci yang sama antaralgoritma. Nonce acak 12 byte untuk AES/ChaCha dan 16 byte untuk Ascon memerlukan CSPRNG yang andal di perangkat Puskesmas; batas pemakaian nonce (2^32 untuk GCM dengan nonce acak 96 bit) jauh di atas kebutuhan rujukan harian, tetapi harus dipantau bila kunci yang sama dipakai bertahun-tahun.

### E. Keterbatasan

Hasil ini terikat pada satu perangkat sehingga tidak menggeneralisasi ke lingkungan operasional Puskesmas/rumah sakit. Data uji adalah sintetis acak, bukan berkas rujukan nyata, dan tidak ada data pasien asli yang dipakai. Pertukaran kunci antara Puskesmas dan rumah sakit (distribusi kunci, rotasi, pencabutan) berada di luar cakupan penelitian ini. Terakhir, implementasi Ascon yang diuji adalah Python murni, sehingga angkanya tidak mewakili potensi penuh Ascon.

## V. Kesimpulan

Penelitian ini membandingkan AES-256-GCM, ChaCha20-Poly1305, dan Ascon-AEAD128 untuk pengamanan berkas rujukan medis Puskesmas melalui benchmark 3 algoritma × 3 ukuran × 10 ulangan dengan verifikasi SHA-256 dan validasi 1.089 vektor KAT resmi. AES-256-GCM mencatat throughput tertinggi (hingga 1.311,40 MB/s enkripsi dan 1.387,07 MB/s dekripsi pada 10 MB), diikuti ChaCha20-Poly1305, sementara Ascon-AEAD128 pada implementasi Python murni mencapai 0,34 MB/s. Ketiga skema menolak seluruh uji manipulasi, kontras dengan RC4 yang menerima data yang telah diubah tanpa peringatan. Implikasinya: pilihan algoritma untuk berkas rujukan medis harus AEAD; pada lingkungan desktop/server dengan OpenSSL, AES-256-GCM adalah pilihan kinerja terbaik, dengan catatan bahwa angka Ascon di sini mencerminkan implementasi Python murni, bukan batas algoritmiknya, dan tingkat keamanannya 128 bit. Penelitian lanjutan yang disarankan: benchmark Ascon dengan implementasi teroptimasi, pengujian multi-perangkat, serta integrasi protokol pertukaran kunci.

Kode sumber dan data lengkap tersedia di repositori: https://github.com/unram-if/kkti26-<kelas>/tree/<NIM>-v1.0 (ganti `<kelas>` dengan B/C/D dan `<NIM>` dengan NIM sebelum publikasi).

## Referensi

[1] M. Dworkin, "Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC," NIST Special Publication 800-38D, Nov. 2007. [Online]. Tersedia: https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf

[2] National Institute of Standards and Technology, "Advanced Encryption Standard (AES)," FIPS 197 (upd1), Mei 2023. [Online]. Tersedia: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197-upd1.pdf

[3] M. Sönmez Turan, K. McKay, D. Chang, J. Kang, dan J. Kelsey, "Ascon-Based Lightweight Cryptography Standards for Constrained Devices," NIST Special Publication 800-232, Agu. 2025. [Online]. Tersedia: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-232.pdf

[4] Y. Nir dan A. Langley, "ChaCha20 and Poly1305 for IETF Protocols," RFC 8439, Jun. 2018. [Online]. Tersedia: https://www.rfc-editor.org/rfc/rfc8439

[5] D. McGrew, "An Interface and Algorithms for Authenticated Encryption," RFC 5116, Jan. 2008. [Online]. Tersedia: https://www.rfc-editor.org/rfc/rfc5116

[6] H. Krawczyk dan P. Eronen, "HMAC-based Extract-and-Expand Key Derivation Function (HKDF)," RFC 5869, Mei 2010. [Online]. Tersedia: https://www.rfc-editor.org/rfc/rfc5869

[7] A. Popov, "Prohibiting RC4 Cipher Suites," RFC 7465, Feb. 2015. [Online]. Tersedia: https://www.rfc-editor.org/rfc/rfc7465

[8] National Institute of Standards and Technology, "Secure Hash Standard (SHS)," FIPS 180-4, Agu. 2015. [Online]. Tersedia: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf

[9] E. Rescorla, "The Transport Layer Security (TLS) Protocol Version 1.3," RFC 8446, Agu. 2018. [Online]. Tersedia: https://www.rfc-editor.org/rfc/rfc8446

[10] M. Meichsner, "pyascon: Ascon implementation in Python," commit ed24e54abf9507d26fa49b46a56091570c7e743e. [Online]. Tersedia: https://github.com/meichlseder/pyascon

[11] Ascon Team, "ascon-c: Ascon reference implementation in C," commit 446347f21b209f3921c65ece70027c366cbe1693. [Online]. Tersedia: https://github.com/ascon/ascon-c
