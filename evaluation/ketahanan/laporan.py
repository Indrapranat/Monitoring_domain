"""Menyusun laporan Word dari hasil pengujian. Bug hanya dicantumkan bila skenarionya benar-benar gagal."""
import os
import platform
import subprocess
from datetime import datetime

import lingkungan as L
from catatan import BATAS, GAGAL, LULUS
from docx_sederhana import Dokumen

NAMA_KELOMPOK = {'C': 'C. Ketahanan terhadap serangan', 'B': 'B. Pencarian bug', 'A': 'A. Beban dan limit'}


def awalan(*prefix):
    return lambda b: b['id'].startswith(prefix)


def id_(*ids):
    return lambda b: b['id'] in ids


BUG = [  # (keparahan, temuan, pencocok skenario, saran perbaikan)
    ('Tinggi', 'SQL injection lolos bila ditaruh setelah karakter ke-512: URL dipotong sebelum diperiksa rule CRS.',
     lambda b: 'karakter ke-512' in b['skenario'], 'Periksa URL utuh dengan CRS; potong hanya saat menyimpan ke database.'),
    ('Tinggi', 'Notifikasi pembukaan insiden tidak pernah dikirim ulang bila Telegram gagal sekali; pesan pemulihannya juga tidak terkirim.',
     id_('B-02'), 'Kirim ulang pada pengecekan berikutnya selama notified_at masih kosong.'),
    ('Sedang', 'Serangan di awal satu kiriman log tidak terhitung bila IP yang sama mengirim request lain beberapa menit kemudian. '
     'Terjadi saat satu kiriman mencakup waktu panjang, mis. agent mengejar log setelah sempat mati.',
     awalan('C6-'), 'Evaluasi jendela waktu di setiap kelompok waktu dalam kiriman, bukan hanya di request terakhir.'),
    ('Sedang', 'Satu baris log bertanggal tidak wajar (tahun 1969/9999) membuat API error 500; log agent mengulang terus sehingga deteksi '
     'serangan domain itu berhenti. Pemicu: log rusak atau jam server salah.',
     awalan('B-04'), 'Lewati baris yang tanggalnya tidak bisa dikonversi (tangkap OverflowError/OSError).'),
    ('Sedang', 'SQL injection pada posisi atau penyamaran tertentu tidak terdeteksi (lihat skenario bukti).',
     lambda b: b['id'].startswith('C8-') and 'karakter ke-512' not in b['skenario'],
     'Tinjau rule CRS yang relevan, tingkat paranoia, decode tambahan, dan pemeriksaan header; catat sisanya sebagai batasan.'),
    ('Sedang', 'Percobaan login pada alamat tertentu tidak dikenali sebagai login sehingga brute force lolos.',
     lambda b: b['id'].startswith('C3-0') and b['id'] not in ('C3-09',), 'Pola alamat login dapat diatur per domain (mis. /masuk, ?page=login).'),
    ('Sedang', 'Alarm palsu brute force: login berhasil banyak pengguna di balik satu IP kampus, atau alamat yang hanya mengandung kata "auth".',
     id_('C3-09', 'C3-10'), 'Hitung hanya login gagal (status/penanda), dan cocokkan nama segmen alamat secara utuh.'),
    ('Sedang', 'URL wajar ditandai sebagai SQL injection (alarm palsu).',
     awalan('C9-'), 'Pengecualian per rule/domain, atau turunkan prioritas bila hanya satu rule lemah yang cocok.'),
    ('Sedang', 'Website yang naik-turun membuka banyak insiden dan mengirim banyak notifikasi (flapping).',
     id_('B-01'), 'Tutup insiden hanya setelah beberapa kali Normal berturut-turut.'),
    ('Sedang', 'Log agent mengirim ulang kiriman yang sudah berhasil sehingga data akses tersimpan dobel.',
     id_('B-03'), 'Simpan posisi baca setiap satu kiriman berhasil, bukan setelah semuanya.'),
    ('Sedang', 'Kiriman log bersamaan menghasilkan kejadian serangan dan notifikasi dobel.',
     id_('B-06'), 'Kunci per domain saat deteksi, atau batasan unik di database.'),
    ('Sedang', 'Aplikasi menerima request berukuran sangat besar tanpa login.',
     id_('C11-05'), 'Pasang batas ukuran request (MAX_CONTENT_LENGTH).'),
    ('Sedang', 'Pemrosesan log melewati batas tunggu agent atau gagal pada jumlah besar.',
     lambda b: b['id'].startswith(('A3-', 'A4')) and b['status'] == GAGAL, 'Proses deteksi per kelompok IP dengan satu query agregat.'),
    ('Rendah', 'Formulir tambah domain menerima masukan yang bukan alamat website.',
     awalan('B-07'), 'Validasi nama host sebelum disimpan.'),
    ('Rendah', 'Masukan tidak valid pada form atau alamat menyebabkan error server (500).',
     id_('B-08', 'B-09', 'B-11a', 'B-11b', 'B-12a', 'B-12b', 'B-13'), 'Validasi tipe dan rentang nilai; tampilkan pesan kesalahan.'),
    ('Rendah', 'Aturan dengan nilai bukan angka diterima dan diam-diam tidak pernah berlaku.',
     id_('B-10'), 'Validasi nilai sesuai metrik saat aturan disimpan.'),
]


def _perintah(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=30, cwd=L.ROOT).stdout.strip()
    except Exception:
        return '-'


def spesifikasi():
    ps = ("$c=Get-CimInstance Win32_Processor;$s=Get-CimInstance Win32_ComputerSystem;$o=Get-CimInstance Win32_OperatingSystem;"
          "\"$($c.Name.Trim()) ($($c.NumberOfCores) core / $($c.NumberOfLogicalProcessors) thread)|$([math]::Round($s.TotalPhysicalMemory/1GB,1)) GB|$($o.Caption)\"")
    bagian = (_perintah(['powershell', '-NoProfile', '-Command', ps]) or '-|-|-').split('|') + ['-', '-']
    import flask
    mysql = _perintah([r'C:\xampp\mysql\bin\mysqld.exe', '--version'])
    return [['Prosesor', bagian[0]], ['RAM', bagian[1]], ['Sistem operasi', bagian[2]], ['Python', platform.python_version()],
            ['Flask', getattr(flask, '__version__', '3.x')], ['Database', mysql.split('Ver ')[-1].split(' for')[0] if 'Ver ' in mysql else 'MariaDB (XAMPP)'],
            ['Server aplikasi', 'Server bawaan Flask (multi-thread), 1 proses'],
            ['Versi kode (git)', _perintah(['git', 'log', '-1', '--format=%h %s'])[:90]],
            ['Konfigurasi', 'cek tiap 60 dtk · timeout 10 dtk · 10 pekerja paralel · konfirmasi 3x · OWASP CRS PL2']]


def grafik(baris, indeks):
    nilai = [float(b[indeks]) for b in baris]
    puncak = max(nilai) or 1
    return [list(b) + ['█' * max(1, round(20 * v / puncak))] for b, v in zip(baris, nilai)]


def titik_batas(rekap):
    t = rekap.tabel
    hasil = []

    def tbl(awal):
        return next((v['baris'] for k, v in t.items() if k.startswith(awal)), [])

    def ada(aspek, nilai):
        hasil.append([aspek, nilai])
    if tbl('C1 '):
        kena = [r[0] for r in tbl('C1 ') if r[1] == 'Ya']
        lolos = [r[0] for r in tbl('C1 ') if r[1] == 'Tidak']
        ada('Brute force dari 1 IP', f'mulai terdeteksi pada {min(kena)} percobaan/5 menit; {max(lolos)} percobaan masih lolos' if kena and lolos else '-')
        lolos = [r[0] for r in tbl('C2 ') if r[3] == BATAS]
        ada('Brute force dibagi banyak IP', f'100 percobaan lolos total bila dibagi ke {min(lolos)} IP atau lebih' if lolos else 'selalu terdeteksi pada rentang uji')
        kena = [r[0] for r in tbl('C4 ') if r[1] == 'Ya']
        ada('Flood dari 1 IP', f'mulai terdeteksi pada {min(kena)} request/menit' if kena else 'tidak terdeteksi')
        lolos = [r[0] for r in tbl('C5 ') if r[3] == BATAS]
        ada('Flood dibagi banyak IP', f'2.000 request/menit lolos total bila dibagi ke {min(lolos)} IP atau lebih' if lolos else 'selalu terdeteksi pada rentang uji')
        sql = tbl('C8 ')
        ada('SQL injection', f'{sum(r[2] == "Ya" for r in sql)} dari {len(sql)} variasi terdeteksi ({sum(r[4] == GAGAL for r in sql)} gagal, {sum(r[4] == BATAS for r in sql)} di luar jangkauan data log)')
        palsu = tbl('C9 ')
        ada('Alarm palsu SQL injection', f'{sum(r[1] == "Ya" for r in palsu)} dari {len(palsu)} URL wajar')
    for awal, aspek, satuan, kol, status_kol in (('A1 ', 'Domain sehat per putaran 60 dtk', 'domain', 0, 4),
                                                  ('A2 ', 'Domain mati serentak per putaran 60 dtk', 'domain', 0, 4),
                                                  ('A3 ', 'Satu kiriman log selesai dalam 15 dtk', 'baris', 0, 3),
                                                  ('A4a', 'IP berbeda per kiriman dalam 15 dtk', 'IP', 0, 4),
                                                  ('A4b', 'IP penyerang serentak dalam 15 dtk', 'IP', 0, 4),
                                                  ('A5 ', 'Pengguna bersamaan (p95 <= 3 dtk)', 'pengguna', 0, 6),
                                                  ('A6 ', 'Ukuran riwayat dengan semua halaman <= 3 dtk', 'baris', 0, 6)):
        r = tbl(awal)
        if not r:
            continue
        if awal == 'A3 ':
            r = [x for x in r if x[1] == 200]
        aman = [x[kol] for x in r if x[status_kol] == LULUS]
        lewat = [x[kol] for x in r if x[status_kol] != LULUS]
        teks = (f'aman sampai {aman[-1]} {satuan}' if aman else 'tidak ada ukuran yang memenuhi')
        teks += f'; batas terlampaui pada {lewat[0]} {satuan}' if lewat else ' (batas belum tercapai pada rentang uji)'
        if awal == 'A4a' and aman:
            teks += f' ({r[len(aman) - 1][2]} dtk pada {aman[-1]} IP)'
        ada(aspek, teks)
        if awal == 'A6 ' and lewat:
            hari = lambda n: round(int(str(n).replace('.', '')) / (14 * 1440))
            ada('Arti ukuran riwayat untuk 14 domain', f'dicek tiap 60 dtk = 20.160 baris/hari: {aman[-1] if aman else 0} baris = {hari(aman[-1]) if aman else 0} hari, '
                f'{lewat[0]} baris = {hari(lewat[0])} hari (retensi bawaan aplikasi 90 hari, bila menyala 24 jam)')
    if rekap.info.get('memori_server_mb'):
        ada('Puncak memori server selama uji beban', f'{rekap.info["memori_server_mb"]} MB')
    return hasil


def daftar_bug(rekap):
    """[keparahan, temuan, bukti, saran, status] hanya untuk skenario yang benar-benar gagal."""
    bug = []
    for keparahan, temuan, cocok, saran in BUG:
        bukti = [b['id'] for b in rekap.baris if cocok(b) and b['status'] == GAGAL]
        if bukti:
            teks = ', '.join(bukti[:6]) + (f' (+{len(bukti) - 6})' if len(bukti) > 6 else '')
            bug.append([keparahan, temuan, teks, saran, 'Belum diperbaiki'])
    # kegagalan di luar daftar di atas tetap dicantumkan, tidak boleh hilang dari laporan
    for b in rekap.baris:
        if b['status'] == GAGAL and not any(cocok(b) for _, _, cocok, _ in BUG):
            bug.append(['Sedang', f'{b["skenario"]}: {b["aktual"]}', b['id'], 'Perlu ditelusuri lebih lanjut.', 'Belum diperbaiki'])
    urut = {'Tinggi': 0, 'Sedang': 1, 'Rendah': 2}
    bug.sort(key=lambda r: urut[r[0]])
    return bug


def susun(rekap, gambar, folder):
    d = Dokumen()
    d.judul('Laporan Pengujian Ketahanan Sistem Monitoring Multi-Domain', 0)
    d.paragraf(f'Pengujian beban, pencarian bug, dan ketahanan terhadap serangan · {datetime.now():%d/%m/%Y %H:%M} · '
               f'durasi {rekap.info.get("durasi_menit")} menit · mode {rekap.info.get("mode")}', warna='5B6478')

    d.judul('1. Ringkasan Rekapitulasi')
    ringkas = []
    for k in ('C', 'B', 'A'):
        r = [b for b in rekap.baris if b['kelompok'] == k]
        if r:
            ringkas.append([NAMA_KELOMPOK[k], len(r)] + [sum(b['status'] == s for b in r) for s in (LULUS, GAGAL, BATAS)])
    ringkas.append(['Total', len(rekap.baris)] + [sum(b['status'] == s for b in rekap.baris) for s in (LULUS, GAGAL, BATAS)])
    d.tabel(['Kelompok pengujian', 'Skenario', 'Lulus', 'Gagal', 'Batas'], ringkas, [40, 12, 12, 12, 12], 10,
            'Tabel 1. Rekapitulasi hasil seluruh skenario')
    d.butir('Lulus: perilaku sistem sesuai harapan.')
    d.butir('Gagal: ditemukan bug, atau serangan lolos / alarm palsu yang seharusnya bisa ditangani.')
    d.butir('Batas: titik ketahanan yang berasal dari rancangan (nilai ambang aturan, kapasitas, atau data yang tidak tercatat di access log).')
    if rekap.info.get('galat_penguji'):
        d.paragraf('PERHATIAN: pengujian berhenti sebelum selesai karena galat pada penguji; hasil tidak lengkap.', True, warna='B00020')

    batas = titik_batas(rekap)
    if batas:
        d.tabel(['Aspek', 'Titik batas yang ditemukan'], batas, [35, 65], 9.5, 'Tabel 2. Batas ketahanan sistem')

    bug = daftar_bug(rekap)
    d.judul('2. Daftar Bug dan Kelemahan yang Ditemukan')
    if bug:
        d.tabel(['No', 'Keparahan', 'Temuan', 'Bukti (ID skenario)', 'Saran perbaikan', 'Status'],
                [[f'BUG-{i:02d}'] + r for i, r in enumerate(bug, 1)], [8, 10, 34, 13, 25, 10], 9,
                f'Tabel 3. {len(bug)} temuan (direproduksi oleh pengujian, belum diperbaiki)')
    else:
        d.paragraf('Tidak ada bug yang direproduksi pada pengujian ini.')

    d.halaman_baru()
    d.judul('3. Lingkungan dan Metode Pengujian')
    d.tabel(['Komponen', 'Keterangan'], spesifikasi(), [25, 75], 9, 'Tabel 4. Spesifikasi lingkungan uji')
    d.butir('Pengujian dijalankan otomatis oleh skrip Python (evaluation/ketahanan/uji_ketahanan.py) sehingga dapat diulang.')
    d.butir('Seluruh beban dan serangan diarahkan ke server lokal (127.0.0.1). Domain asli tidak diserang maupun dibebani.')
    d.butir('Memakai database terpisah (monitoring_uji); data operasional tidak berubah. Pengiriman Telegram diganti pencatat tiruan.')
    d.butir('Serangan disimulasikan sebagai baris access log yang dikirim ke API log agent, jalur yang sama dengan pemakaian nyata.')

    d.judul('Keterbatasan pengujian', 2)
    d.butir('Pembangkit beban, server aplikasi, dan database berjalan pada laptop yang sama; angka kapasitas bergantung pada perangkat.')
    d.butir('Server yang diuji adalah server bawaan Flask, bukan server produksi.')
    d.butir('Telegram ditiru; pada pemakaian nyata setiap notifikasi menambah waktu kirim melalui internet.')
    d.butir('Serangan berupa simulasi baris log buatan, bukan serangan nyata terhadap server web yang dilindungi.')
    d.butir('Angka berasal dari satu kali putaran pengujian; pengulangan dapat menghasilkan selisih waktu.')
    if rekap.info.get('ulang_soket'):
        d.butir(f'Penguji mengulang {rekap.info["ulang_soket"]} kali pembukaan koneksi yang ditolak Windows (WinError 10048) '
                'akibat banyaknya koneksi uji dari laptop yang sama; request tersebut belum sampai ke aplikasi.')

    nomor_bab = 4
    for k in ('C', 'B', 'A'):
        r = [b for b in rekap.baris if b['kelompok'] == k]
        if not r:
            continue
        d.halaman_baru()
        d.judul(f'{nomor_bab}. {NAMA_KELOMPOK[k][3:]}')
        nomor_bab += 1
        d.tabel(['ID', 'Skenario', 'Masukan', 'Hasil diharapkan', 'Hasil aktual', 'Status'],
                [[b['id'], b['skenario'], b['masukan'], b['harapan'], b['aktual'], b['status']] for b in r],
                [8, 24, 20, 17, 23, 8], 8.5, f'Skenario kelompok {k}')
        for nama, isi in rekap.tabel.items():
            if not nama.startswith(k):
                continue
            kolom, baris = isi['kolom'], isi['baris']
            if nama.startswith(('A1', 'A2', 'A3', 'A4')) and baris:
                idx = 1 if nama.startswith(('A1', 'A2')) else 2
                kolom, baris = kolom + ['Grafik waktu'], grafik(baris, idx)
            elif nama.startswith('A5') and baris:
                kolom, baris = kolom + ['Grafik p95'], grafik(baris, 3)
            elif nama.startswith('A6') and baris:
                kolom, baris = kolom + ['Grafik terlama'], [list(b) + ['█' * max(1, round(20 * max(b[1:6]) / (max(max(x[1:6]) for x in isi['baris']) or 1)))] for b in isi['baris']]
            d.tabel(kolom, baris, ukuran=8.5, keterangan=nama[nama.index(' ') + 1:] + f' ({nama.split()[0]})')

    if gambar:
        d.halaman_baru()
        d.judul(f'{nomor_bab}. Bukti Tangkapan Layar')
        nomor_bab += 1
        for i, (path, ket) in enumerate(gambar, 1):
            d.sisipkan_gambar(path, 21, f'Gambar {i}. {ket}')

    path = os.path.join(folder, 'Laporan_Pengujian_Ketahanan.docx')
    d.simpan(path)
    return path
