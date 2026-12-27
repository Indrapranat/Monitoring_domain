# Monitoring Domain

Sistem monitoring multi-domain untuk deteksi gangguan website dengan Rule-Based System
(Python/Flask, MySQL/SQLite, notifikasi Telegram).

## Menjalankan (Windows)

### Cara 1 (disarankan, ada XAMPP): lewat localhost

1. **Ekstrak** zip ke `C:\xampp\htdocs\monitoring_domain` (jangan dari dalam zip).
2. Buka XAMPP Control Panel, lalu **Start Apache** (MySQL dinyalakan otomatis bila perlu).
3. Buka **http://localhost/monitoring_domain/** di browser.

Halaman itu menyalakan aplikasi sendiri tanpa jendela (pertama kali ±1–2 menit untuk memasang
komponen, ada kemajuan yang terlihat), lalu membuka dashboard. Klik tombol kuning **Akses Cepat**
untuk masuk. Lain kali, alamat yang sama langsung membuka dashboard.

Panel kontrol (status, mulai ulang, hentikan, **Perbarui aplikasi** dari GitHub): **http://localhost/monitoring_domain/?panel=1**.
Jika tidak jalan, buka **http://localhost/monitoring_domain/?cek=1**: diagnosa otomatis yang menunjukkan syarat mana yang gagal (Python, internet, izin folder, dsb.) beserta cara memperbaikinya.
Alamat ini hanya bisa dibuka dari komputer itu sendiri.

Catatan: Apache harus dijalankan dari XAMPP Control Panel (bukan sebagai service Windows)
agar Python terbaca. Jika Python belum terpasang, halaman akan menampilkan petunjuknya.

### Cara 2 (tanpa Apache): run.bat

Klik dua kali **`run.bat`** di folder project. Jika Windows memblokir (layar biru SmartScreen),
klik *More info → Run anyway*. Jendela hitam yang muncul adalah servernya; tutup untuk menghentikan.

Saat pertama kali dijalankan, `run.bat` akan (butuh internet, ±1–3 menit):

- mencari Python 3.9+ (jika tidak ada, menawarkan pemasangan Python 3.12 lewat winget);
- membuat virtual environment `env/` dan memasang dependensi. Versi yang sudah teruji
  dipasang lebih dulu; jika tidak cocok dengan Python di laptop ini (misalnya Python lebih
  baru), otomatis dipasang versi terbaru yang kompatibel;
- membuat file `.env` dengan kunci rahasia baru;
- menyiapkan database (lihat di bawah).

Selanjutnya `run.bat` langsung menjalankan aplikasi. Jika `env/` rusak atau Python
diganti, venv dibuat ulang otomatis.

macOS/Linux: `chmod +x run.sh && ./run.sh`.

## Database

| Kondisi di laptop | Yang terjadi |
|---|---|
| Ada XAMPP (MySQL) | MySQL dinyalakan bila perlu. Jika database `monitoring_domain` belum ada, dibuat dan diisi dari `database/monitoring_domain.sql` |
| Database `monitoring_domain` sudah ada | Dipakai apa adanya (tidak ditimpa) |
| Tidak ada MySQL / gagal login | Otomatis memakai `database/monitoring_domain.sqlite` (data yang sama, tanpa XAMPP) |

Pilihan yang terpakai disimpan di `DATABASE_URL` dalam `.env`.

## Telegram

Jika zip dibuat dengan `make_release.py --with-telegram`, `.env` sudah berisi token dan
chat ID sehingga notifikasi langsung aktif. Jika tidak, notifikasi nonaktif sampai
`TELEGRAM_TOKEN` dan `TELEGRAM_CHAT_ID` di `.env` diisi (token dari @BotFather), lalu
aplikasi dijalankan ulang. Uji lewat menu user → *Kirim pesan uji*.

## Opsi run.bat

| Perintah | Kegunaan |
|---|---|
| `run.bat --reinstall` | Pasang ulang semua dependensi |
| `run.bat --sqlite` | Paksa memakai SQLite |
| `run.bat --setup-only` | Siapkan saja tanpa menjalankan |
| `run.bat --no-browser` | Jangan buka browser otomatis |

Pengaturan deteksi di `.env`: `CRS_PARANOIA_LEVEL` (1–4, bawaan 2) menentukan seberapa ketat rule OWASP CRS untuk SQL injection.

## Masalah umum

| Gejala | Solusi |
|---|---|
| "Python tidak ditemukan" padahal sudah dipasang | Tutup jendela, buka lagi `run.bat` (PATH baru terbaca setelah jendela baru) |
| Dependensi gagal dipasang | Periksa internet, lalu `run.bat --reinstall` |
| Port 5000 dipakai aplikasi lain | Otomatis pindah ke 5001, 5002, dst. (lihat alamat di jendela hitam) |
| Halaman localhost/monitoring_domain menampilkan "gagal" | Baca pesan di halaman itu; biasanya Python belum terpasang. Pasang Python 3.12 (centang Add to PATH), start ulang Apache dari Control Panel, buka lagi alamatnya |
| Ingin memakai MySQL padahal sedang SQLite | Nyalakan XAMPP, ubah `DATABASE_URL=mysql+pymysql://root:@localhost/monitoring_domain` di `.env` |
| Tombol Akses Cepat tidak ada | Pastikan `DEV_MODE=true` di `.env` |

## Menu Pengujian

Menu **Pengujian** di dashboard menjalankan simulasi serangan, pencarian bug, dan uji beban, lalu menyediakan laporan Word dan CSV untuk diunduh. Syaratnya MySQL XAMPP menyala dan halaman dibuka dari komputer yang menjalankan aplikasi. Pengujian memakai database terpisah `monitoring_uji` dan Telegram tiruan, serta hanya menyerang server uji di 127.0.0.1.

Lewat terminal: `env\Scripts\python.exe evaluation\ketahanan\uji_ketahanan.py` (tambahkan `--bagian C` untuk uji serangan saja). Hasil tersimpan di `evaluation/hasil/ketahanan_<waktu>/`.

## Struktur

| Folder | Isi |
|---|---|
| `app/` | Aplikasi Flask (`app.py`), rule engine (`rules.py`), deteksi SQLi OWASP CRS (`security.py`, `data/crs/`), prioritas ML Decision Tree (`priority.py`, `data/priority/`), template |
| `agent/` | Log agent untuk deteksi serangan (dipasang di server website yang dipantau) |
| `evaluation/` | Situs uji, skrip evaluasi, Black Box Testing, kuesioner SUS, hasil evaluasi |
| `tests/` | Test otomatis: `env\Scripts\python.exe -m unittest discover -s tests -v` |
| `database/` | Dump MySQL dan salinan SQLite |
| `scripts/` | `bootstrap.py` (dipanggil run.bat), `make_release.py` (membuat zip ini) |

Mode pengembangan (`DEV_MODE=true`) menampilkan tombol Akses Cepat tanpa password.
Matikan (`DEV_MODE=false`) sebelum dipakai di server sungguhan.

## Memperbarui aplikasi (dari GitHub)

Pemasangan awal: pasang [Git for Windows](https://git-scm.com/download/win), lalu

```
cd C:\xampp\htdocs
git clone https://github.com/Indrapranat/Monitoring_domain.git monitoring_domain
```

Buat `.env` dengan token Telegram sendiri (atau salin dari `.env.example`; `run.bat` membuatnya otomatis).
Setiap ada pembaruan: buka **http://localhost/monitoring_domain/?panel=1** lalu klik
**Perbarui aplikasi**, atau jalankan `git pull` di folder project lalu mulai ulang aplikasi.
Dependensi baru dan perubahan tabel database diterapkan otomatis; `.env` dan data tidak tersentuh.

Instalasi baru otomatis terisi 14 domain UNDIPA (`app/data/seed_domains.json`) sebagai daftar awal. Hanya sekali dan hanya bila daftar domain kosong; nonaktifkan dengan `SEED_DOMAINS=false` di `.env`.
