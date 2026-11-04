# Evaluasi Sistem (Iterasi 5)

Perangkat untuk menjawab **Tujuan Penelitian 3** (akurasi deteksi/klasifikasi dan kecepatan
notifikasi) dan **Tujuan 4** (deteksi indikasi serangan), serta bahan Bab 4.

| File | Kegunaan |
|---|---|
| `situs_uji.py` | Website uji yang kondisinya bisa diatur (normal, lambat, 404, 500, 503, timeout, mati) dan menulis access log |
| `run_evaluation.py` | Menjalankan pengujian A, B, C dan menulis laporan ke `hasil/<tanggal_jam>/hasil.md` |
| `black_box_testing.md` | 35 skenario Black Box Testing (tabel siap diisi) |
| `sus/kuesioner_sus.md` | Kuesioner System Usability Scale + tugas untuk responden |
| `sus/sus_score.py` | Menghitung skor SUS dari `sus/jawaban_sus.csv` |

## Menjalankan

1. Jalankan aplikasi dengan `run.bat` (MySQL dan aplikasi monitoring harus menyala).
2. Dari root project:

```
env\Scripts\python.exe evaluation\run_evaluation.py --parts A C        # ±3 menit
env\Scripts\python.exe evaluation\run_evaluation.py --parts B --trials 3   # ±15 menit
```

| Bagian | Yang diukur | Metode |
|---|---|---|
| A | Akurasi klasifikasi Normal/Warning/Critical | Fault injection 8 skenario × 10 sampel → confusion matrix, presisi, recall, F1 |
| B | Kecepatan notifikasi | Situs uji dibuat error 500 → waktu sampai notifikasi Telegram & notifikasi pemulihan |
| C | Akurasi deteksi serangan | 10 IP normal + 5 IP penyerang (brute force, flood, SQLi, gabungan, brute force pelan) |

Catatan:
- Bagian B dan C mengirim **notifikasi Telegram sungguhan**. Itu memang yang diukur.
- Situs uji di port 8081 didaftarkan otomatis sebagai domain `http://127.0.0.1:8081`
  beserta token agent. Hapus dari dashboard setelah evaluasi selesai jika tidak diperlukan.
- Skenario "brute force pelan" (8 percobaan, di bawah ambang 10) sengaja disertakan untuk
  menunjukkan keterbatasan aturan berbasis ambang. Hasil *false negative* di sini wajar
  dan layak dibahas di skripsi.
- Hasil Bagian B bergantung pada `CHECK_INTERVAL_SECONDS` dan `CONFIRM_CHECKS` di `.env`.
  Batas teoretisnya antara (CONFIRM_CHECKS − 1) × interval dan CONFIRM_CHECKS × interval,
  ditambah waktu kirim Telegram.
