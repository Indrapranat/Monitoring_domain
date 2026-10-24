# Skenario Black Box Testing

Isi kolom **Hasil aktual** dan **Status** saat pengujian manual. Kolom *Otomatis* menunjukkan
skenario yang juga diuji oleh test otomatis di `tests/` (jalankan
`env\Scripts\python.exe -m unittest discover -s tests -v`).

| ID | Fitur | Skenario | Langkah / input | Hasil yang diharapkan | Otomatis | Hasil aktual | Status |
|---|---|---|---|---|:-:|---|:-:|
| BB-01 | Login | Login dengan akun benar | Username & password valid | Masuk ke dashboard, muncul pesan "Login berhasil" | – | | |
| BB-02 | Login | Login dengan password salah | Password salah | Tetap di halaman login, pesan "Login gagal" | ✓ | | |
| BB-03 | Login | Pembatasan percobaan login | 6x password salah berturut-turut | Percobaan ke-6 ditolak, pesan "Terlalu banyak percobaan" | ✓ | | |
| BB-04 | Login | Akses halaman tanpa login | Buka `/dashboard` tanpa login | Diarahkan ke halaman login | ✓ | | |
| BB-05 | Login | Registrasi publik ditutup | Buka `/register` | Halaman tidak ditemukan (404) | ✓ | | |
| BB-06 | Domain | Tambah domain valid | URL `www.contoh.ac.id` | Domain tersimpan dengan `http://`, langsung dicek dan mendapat status | – | | |
| BB-07 | Domain | Tambah domain duplikat | URL yang sudah terdaftar | Ditolak, pesan "Domain sudah terdaftar" | – | | |
| BB-08 | Domain | Tambah domain kosong | URL kosong | Form menolak (validasi wajib diisi) | – | | |
| BB-09 | Domain | Edit URL domain | Ubah URL lalu simpan | URL berubah dan domain dicek ulang | – | | |
| BB-10 | Domain | Hapus domain | Klik hapus → konfirmasi | Domain beserta riwayat, insiden, dan log hilang | – | | |
| BB-11 | Monitoring | Cek sekarang | Klik "Cek sekarang" | Semua domain dicek, kolom "Cek" diperbarui | – | | |
| BB-12 | Klasifikasi | Website normal | Situs uji mode `normal` | Status **Normal**, aturan R05 | ✓ | | |
| BB-13 | Klasifikasi | Website lambat | Situs uji mode `lambat` (4 dtk) | Status **Warning**, aturan R04 | ✓ | | |
| BB-14 | Klasifikasi | Halaman tidak ditemukan | Situs uji mode `error404` | Status **Warning**, aturan R03 | ✓ | | |
| BB-15 | Klasifikasi | Server error | Situs uji mode `error500` | Status **Critical**, aturan R02 | ✓ | | |
| BB-16 | Klasifikasi | Website mati / timeout | Situs uji mode `mati` atau `timeout` | Status **Critical**, aturan R01 | ✓ | | |
| BB-17 | Insiden | Gangguan sesaat tidak memicu alarm | Situs uji error 1x lalu normal | Tidak ada insiden & tidak ada notifikasi | ✓ | | |
| BB-18 | Insiden | Gangguan terkonfirmasi | Situs uji error ≥ 3 cek berturut-turut | Insiden terbuka, notifikasi Telegram CRITICAL | ✓ | | |
| BB-19 | Insiden | Eskalasi | Warning lalu Critical | Notifikasi Telegram "ESKALASI" | ✓ | | |
| BB-20 | Insiden | Pemulihan | Situs uji kembali normal | Insiden ditutup, notifikasi Telegram "PULIH" | ✓ | | |
| BB-21 | Aturan | Ubah ambang aturan | R04: ubah 3000 → 2000 ms | Simulator dengan 2500 ms menghasilkan Warning | ✓ | | |
| BB-22 | Aturan | Nonaktifkan aturan | Toggle R04 nonaktif | Aturan tidak dipakai saat klasifikasi | ✓ | | |
| BB-23 | Aturan | Tambah aturan baru | R06: respons > 8000 ms → Critical | Domain dengan respons 9 dtk menjadi Critical | ✓ | | |
| BB-24 | Aturan | Simulator | Kode 404, respons 100 ms | Kesimpulan Warning, aturan R03 | ✓ | | |
| BB-25 | Aturan | Validasi kategori | Aturan keamanan memakai metrik "Kode HTTP" | Ditolak dengan pesan kategori tidak sesuai | – | | |
| BB-26 | Laporan | Filter tanggal | Pilih rentang 7 hari | Tabel per domain sesuai rentang | ✓ | | |
| BB-27 | Laporan | Unduh CSV | Klik "Unduh CSV" | File CSV terunduh dan bisa dibuka di Excel | ✓ | | |
| BB-28 | Telegram | Pesan uji | Menu user → "Kirim pesan uji" | Pesan masuk ke chat Telegram | – | | |
| BB-29 | Log agent | Aktifkan agent | Edit domain → "Aktifkan log agent" | Token & perintah pemasangan tampil | ✓ | | |
| BB-30 | Log agent | Token salah | Agent dengan token salah | Server menolak (401), agent berhenti | ✓ | | |
| BB-31 | Keamanan | Brute force | ≥ 10 POST `/login` dari satu IP dalam 5 menit | Kejadian S01 + notifikasi Telegram | ✓ | | |
| BB-32 | Keamanan | Flood request | ≥ 120 request dari satu IP dalam 1 menit | Kejadian S03 + notifikasi Telegram | ✓ | | |
| BB-33 | Keamanan | SQL injection | `/produk?id=1' OR '1'='1` | Kejadian S04 + notifikasi Telegram | ✓ | | |
| BB-34 | Keamanan | Trafik normal | Pengunjung biasa, 1–3x salah password | Tidak ada kejadian | ✓ | | |
| BB-35 | Keamanan | Notifikasi tidak berulang | Serangan berlanjut dari IP yang sama | Satu kejadian diperbarui, tanpa notifikasi baru (cooldown) | ✓ | | |
