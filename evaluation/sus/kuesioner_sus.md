# Kuesioner System Usability Scale (SUS)

Untuk: administrator/pengelola website yang mencoba **Sistem Monitoring Multi-Domain**.

Sebelum mengisi, responden diminta menyelesaikan tugas berikut tanpa bantuan:

1. Login ke dashboard.
2. Menambahkan satu domain baru.
3. Menemukan domain yang berstatus **Critical** dan membuka riwayatnya.
4. Melihat daftar insiden dan menjelaskan penyebab salah satu insiden.
5. Mengubah ambang "Respons lambat" pada aturan R04 menjadi 2000 ms.
6. Mengunduh laporan 7 hari terakhir dalam format CSV.
7. Membuka halaman Keamanan dan menyebutkan IP yang terdeteksi melakukan brute force.

Beri tanda pada setiap pernyataan: **1** = Sangat tidak setuju · **2** = Tidak setuju ·
**3** = Netral · **4** = Setuju · **5** = Sangat setuju.

| No | Pernyataan | 1 | 2 | 3 | 4 | 5 |
|---:|---|:-:|:-:|:-:|:-:|:-:|
| 1 | Saya berpikir akan sering menggunakan sistem ini. | ☐ | ☐ | ☐ | ☐ | ☐ |
| 2 | Saya merasa sistem ini terlalu rumit padahal bisa dibuat lebih sederhana. | ☐ | ☐ | ☐ | ☐ | ☐ |
| 3 | Saya merasa sistem ini mudah digunakan. | ☐ | ☐ | ☐ | ☐ | ☐ |
| 4 | Saya membutuhkan bantuan orang teknis untuk dapat menggunakan sistem ini. | ☐ | ☐ | ☐ | ☐ | ☐ |
| 5 | Saya merasa fitur-fitur dalam sistem ini terintegrasi dengan baik. | ☐ | ☐ | ☐ | ☐ | ☐ |
| 6 | Saya merasa ada terlalu banyak ketidakkonsistenan dalam sistem ini. | ☐ | ☐ | ☐ | ☐ | ☐ |
| 7 | Saya rasa kebanyakan orang akan cepat belajar menggunakan sistem ini. | ☐ | ☐ | ☐ | ☐ | ☐ |
| 8 | Saya merasa sistem ini sangat merepotkan untuk digunakan. | ☐ | ☐ | ☐ | ☐ | ☐ |
| 9 | Saya merasa sangat percaya diri menggunakan sistem ini. | ☐ | ☐ | ☐ | ☐ | ☐ |
| 10 | Saya perlu mempelajari banyak hal sebelum dapat menggunakan sistem ini. | ☐ | ☐ | ☐ | ☐ | ☐ |

## Cara menghitung

Masukkan jawaban ke `jawaban_sus.csv` (satu baris per responden), lalu jalankan:

```
env\Scripts\python.exe evaluation\sus\sus_score.py evaluation\sus\jawaban_sus.csv
```

Rumus per responden: pernyataan ganjil = skor − 1, pernyataan genap = 5 − skor,
jumlahkan lalu kalikan 2,5 (rentang 0–100). Skor rata-rata ≥ 68 berada di atas rata-rata;
≥ 70 dianggap *acceptable* (Bangor dkk., 2008).
