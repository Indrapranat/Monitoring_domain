# Hasil Evaluasi Sistem Monitoring Multi-Domain

Dijalankan: 24/10/2026 23:07 · Bagian: B

Parameter: interval cek 60 dtk, timeout request 10 dtk, konfirmasi insiden 3x.

### Basis aturan saat evaluasi

- `R01` Website tidak dapat diakses → Critical: Jenis error ≠ Tidak ada error
- `R02` Server error (5xx) → Critical: Kode HTTP antara 500–599
- `R03` Client error (4xx) → Warning: Kode HTTP antara 400–499
- `R04` Respons lambat → Warning: Kode HTTP antara 200–399 DAN Waktu respons (ms) > 3000
- `R05` Website sehat → Normal: Kode HTTP antara 200–399 DAN Waktu respons (ms) ≤ 3000
- `S01` Indikasi brute force login → Critical: Percobaan login per IP (5 menit) ≥ 10
- `S02` Akses ditolak berulang → Warning: Respons 401/403 per IP (5 menit) ≥ 20
- `S03` Flood request → Critical: Request per IP (1 menit) ≥ 120
- `S04` Indikasi SQL injection → Critical: Request berpola SQL injection per IP (5 menit) ≥ 1

## Bagian B — Kecepatan notifikasi

Gangguan (HTTP 500) disuntikkan ke situs uji yang dipantau aplikasi yang sedang berjalan (interval cek 60 dtk, konfirmasi 3x berturut-turut).

- Notifikasi berhasil: **3/3**
- Rata-rata latensi gangguan → notifikasi Telegram: **173.5 detik**
- Rata-rata latensi cek gagal pertama → notifikasi: 121.7 detik
- Rata-rata latensi situs pulih → notifikasi pemulihan: 58.1 detik
- Batas teoretis: antara 120 dan 180 dtk (menunggu 3 cek) + waktu kirim Telegram.

| Percobaan | Gangguan mulai | Notifikasi terkirim | Latensi deteksi (dtk) | Latensi pemulihan (dtk) |
|---:|---|---|---:|---:|
| 1 | 22:56:06 | 22:58:49 | 162.4 | 58.0 |
| 2 | 22:59:51 | 23:02:49 | 177.8 | 58.5 |
| 3 | 23:03:51 | 23:06:52 | 180.3 | 57.9 |
