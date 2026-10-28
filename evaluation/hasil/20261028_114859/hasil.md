# Hasil Evaluasi Sistem Monitoring Multi-Domain

Dijalankan: 28/10/2026 11:49 · Bagian: A, C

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

## Bagian A — Akurasi klasifikasi gangguan

80 pengecekan HTTP sungguhan ke situs uji (10 per skenario).

**Akurasi: 100.00%**

| Skenario (fault injection) | Label aktual | Benar | Aturan terpicu |
|---|---|---:|---|
| normal | Normal | 10/10 | R05 |
| lambat_ringan | Normal | 10/10 | R05 |
| lambat | Warning | 10/10 | R04 |
| error404 | Warning | 10/10 | R03 |
| error500 | Critical | 10/10 | R02 |
| error503 | Critical | 10/10 | R02 |
| timeout | Critical | 10/10 | R01 |
| mati | Critical | 10/10 | R01 |

### Confusion matrix

| Aktual \ Prediksi | Normal | Warning | Critical |
|---|---:|---:|---:|
| **Normal** | 20 | 0 | 0 |
| **Warning** | 0 | 20 | 0 |
| **Critical** | 0 | 0 | 40 |

### Presisi, recall, F1 per kelas

| Kelas | TP | FP | FN | Presisi | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| Normal | 20 | 0 | 0 | 100.00% | 100.00% | 100.00% |
| Warning | 20 | 0 | 0 | 100.00% | 100.00% | 100.00% |
| Critical | 40 | 0 | 0 | 100.00% | 100.00% | 100.00% |

## Bagian C — Deteksi indikasi serangan

Trafik disimulasikan ke situs uji; access log dikirim log agent (interval 2 dtk) dan dianalisis aturan keamanan S01–S04 (SQL injection: OWASP CRS 4.30.0, PL2). Prioritas dari model ML (Decision Tree). Penilaian per IP.

- Akurasi per IP (serangan vs normal): **93.33%**
- Presisi per jenis serangan (IP + aturan): **100.00%** · Recall: **83.33%**
- Rata-rata latensi serangan dimulai → notifikasi Telegram: **3.2 detik**

| IP | Skenario | Diharapkan | Terdeteksi | Hasil | Rule CRS | Prioritas ML | Latensi notifikasi |
|---|---|---|---|---|---:|---|---:|
| `10.10.0.1` | Pengunjung normal | - | - | benar | — | - | — |
| `10.10.0.2` | Pengunjung normal | - | - | benar | — | - | — |
| `10.10.0.3` | Pengunjung normal | - | - | benar | — | - | — |
| `10.10.0.4` | Pengunjung normal | - | - | benar | — | - | — |
| `10.10.0.5` | Pengunjung normal | - | - | benar | — | - | — |
| `10.10.0.6` | Pengunjung normal | - | - | benar | — | - | — |
| `10.10.0.7` | Pengunjung normal | - | - | benar | — | - | — |
| `10.10.0.8` | Pengunjung normal | - | - | benar | — | - | — |
| `10.10.0.50` | Pengunjung aktif (60 request/menit) | - | - | benar | — | - | — |
| `10.10.0.51` | Salah password 3x (wajar) | - | - | benar | — | - | — |
| `203.0.113.11` | Brute force login (20x) | S01 | S01 | benar | — | S01:P2 | 1.5 dtk |
| `203.0.113.22` | Flood request (200 request) | S03 | S03 | benar | — | S03:P2 | 2.4 dtk |
| `203.0.113.33` | SQL injection (5 payload) | S04 | S04 | benar | 22 | S04:P1 | 3.0 dtk |
| `203.0.113.44` | Gabungan brute force + SQLi | S01,S04 | S01,S04 | benar | 14 | S01:P3, S04:P1 | 4.0 dtk |
| `203.0.113.55` | Brute force pelan (8x, di bawah ambang) | S01 | - | SALAH | — | - | — |

### Confusion matrix per IP

| Aktual \ Prediksi | Serangan | Normal |
|---|---:|---:|
| **Serangan** | 4 | 1 |
| **Normal** | 0 | 10 |

| Kelas | TP | FP | FN | Presisi | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| Serangan | 4 | 0 | 1 | 100.00% | 80.00% | 88.89% |
| Normal | 10 | 1 | 0 | 90.91% | 100.00% | 95.24% |
