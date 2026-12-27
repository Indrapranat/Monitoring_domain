"""Bagian A: beban dan limit kapasitas."""
import statistics
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta

import requests

import lingkungan as L
from catatan import BATAS, GAGAL, LULUS

K = 'A'
BATAS_SIKLUS = 60    # detik: satu putaran cek harus selesai sebelum putaran berikutnya
BATAS_AGENT = 15     # detik: timeout kirim pada log agent
BATAS_HALAMAN = 3    # detik

UKURAN = {
    'penuh': dict(sehat=[14, 50, 100, 200, 500], mati=[10, 30, 50, 60, 70, 100], batch=[100, 500, 1000, 2500, 5000, 5001],
                  ip=[10, 100, 500, 1000, 2500, 5000], penyerang=[10, 100, 500, 1000], klien=[1, 10, 25, 50, 100],
                  riwayat=[20000, 100000, 500000, 1800000]),
    'cepat': dict(sehat=[14, 50], mati=[10], batch=[100, 5001], ip=[10, 100], penyerang=[10], klien=[1, 5],
                  riwayat=[20000]),
}


def ribu(n):
    return f'{n:,}'.replace(',', '.')


def jumlah_domain(m, rekap, target, daftar, jalur, id_, judul):
    hasil = []
    for n in daftar:
        L.kosongkan(m)
        m.db.session.add_all(m.Domain(nomor=i + 1, nama=f'{target}/{jalur}?d={i}', status='Normal', fail_streak=0)
                             for i in range(n))
        m.db.session.commit()
        t = time.perf_counter()
        m.check_all_domains()
        detik = time.perf_counter() - t
        m.db.session.rollback()
        tercatat = m.DomainHistory.query.count()
        salah = m.DomainHistory.query.filter((m.DomainHistory.status != 'Normal') if jalur == 'ok'
                                             else (m.DomainHistory.status != 'Critical')).count()
        status = GAGAL if tercatat != n or salah else (LULUS if detik <= BATAS_SIKLUS else BATAS)
        hasil.append([n, round(detik, 1), tercatat, salah, status])
        rekap.catat(f'{id_}-{n}', K, f'{judul}: {n} domain', f'{n} domain target lokal', f'selesai <= {BATAS_SIKLUS} dtk, semua tercatat',
                    f'{detik:.1f} dtk, {tercatat} tercatat, {salah} salah klasifikasi', status)
    return hasil


def ukuran_kiriman(m, rekap, daftar):
    L.kosongkan(m)
    L.buat_domain(m)
    hasil = []
    for n in daftar:
        L.kosongkan(m, ('security_events', 'access_logs'))
        lines = []
        for i in range(20):
            lines += L.deret(n // 20 + (1 if i < n % 20 else 0), 3000, ip=f'192.0.2.{i + 1}', path='/berita')
        kode, _, detik = L.kirim(lines)
        if n > 5000:
            status, harapan = (LULUS if kode == 413 else GAGAL), 'ditolak 413 (batas 5.000)'
        else:
            status, harapan = (GAGAL if kode != 200 else (LULUS if detik <= BATAS_AGENT else BATAS)), f'HTTP 200 <= {BATAS_AGENT} dtk'
        hasil.append([ribu(n), kode, round(detik, 2), status])
        rekap.catat(f'A3-{n}', K, f'Kiriman log {ribu(n)} baris', '20 IP wajar', harapan, f'HTTP {kode}, {detik:.2f} dtk', status)
    return hasil


def banyak_ip(m, rekap, daftar, menyerang, id_, judul):
    L.kosongkan(m)
    L.buat_domain(m)
    hasil = []
    for n in daftar:
        L.kosongkan(m, ('security_events', 'access_logs'))
        path = "/p?id=1'%20UNION%20SELECT%20user,pass%20FROM%20users--" if menyerang else '/berita'
        waktu = datetime.now() - timedelta(seconds=30)
        lines = [L.baris_log(ip=f'10.{100 + i // 62500}.{(i // 250) % 250}.{i % 250 + 1}', ts=waktu, path=path) for i in range(n)]
        kode, body, detik = L.kirim(lines)
        m.db.session.rollback()
        kejadian = m.SecurityEvent.query.count()
        lengkap = not menyerang or kejadian == n
        status = GAGAL if kode != 200 or not lengkap else (LULUS if detik <= BATAS_AGENT else BATAS)
        hasil.append([ribu(n), kode, round(detik, 2), kejadian, status])
        rekap.catat(f'{id_}-{n}', K, f'{judul}: {ribu(n)} IP', f'1 request per IP', f'HTTP 200 <= {BATAS_AGENT} dtk',
                    f'HTTP {kode}, {detik:.2f} dtk, {ribu(kejadian)} kejadian', status)
    return hasil


def isi_riwayat(m, domains, total, mulai_dari):
    from sqlalchemy import insert
    now = datetime.now()
    per = total // len(domains)
    paket = []
    for idx, d in enumerate(domains):
        for i in range(mulai_dari // len(domains), per):
            paket.append(dict(domain_id=d, status='Normal' if i % 97 else 'Critical', http_status='200', response_time_ms=300 + i % 500,
                              error_type='none', rule_code='R05', timestamp=now - timedelta(seconds=60 * i + idx)))
            if len(paket) >= 20000:
                m.db.session.execute(insert(m.DomainHistory), paket)
                m.db.session.commit()
                paket = []
    if paket:
        m.db.session.execute(insert(m.DomainHistory), paket)
        m.db.session.commit()
    m.db.session.remove()


def siapkan_14_domain(m, target):
    L.kosongkan(m)
    for i in range(14):
        L.buat_domain(m, f'{target}/ok?d={i}', i + 1, token=f'beban{i}')
    return [d.id for d in m.Domain.query.order_by(m.Domain.id)]


def pengguna_bersamaan(m, rekap, target, sesi, daftar):
    ids = siapkan_14_domain(m, target)
    isi_riwayat(m, ids, 14 * 1440, 0)
    kuki = sesi.cookies.get_dict()
    hasil = []
    for n in daftar:
        def klien(_):
            waktu, galat = [], 0
            for _i in range(4):
                t = time.perf_counter()
                try:
                    r = requests.get(L.BASE + '/api/live', cookies=kuki, timeout=120, allow_redirects=False)
                    galat += r.status_code != 200
                except requests.RequestException:
                    galat += 1
                waktu.append(time.perf_counter() - t)
            return waktu, galat
        with ThreadPoolExecutor(n) as pool:
            keluaran = list(pool.map(klien, range(n)))
        waktu = sorted(w for k, _ in keluaran for w in k)
        galat = sum(g for _, g in keluaran)
        p50, p95 = statistics.median(waktu), waktu[max(0, int(len(waktu) * 0.95) - 1)]
        status = GAGAL if galat else (LULUS if p95 <= BATAS_HALAMAN else BATAS)
        hasil.append([n, len(waktu), round(p50, 2), round(p95, 2), round(max(waktu), 2), galat, status])
        rekap.catat(f'A5-{n}', K, f'{n} pengguna membuka Monitor Langsung bersamaan', f'{len(waktu)} request, 14 domain',
                    f'p95 <= {BATAS_HALAMAN} dtk tanpa error', f'median {p50:.2f} dtk, p95 {p95:.2f} dtk, {galat} error', status)
    return hasil


def riwayat_besar(m, rekap, target, sesi, daftar):
    ids = siapkan_14_domain(m, target)
    hasil, sudah = [], 0
    tgl = lambda hari: (datetime.now() - timedelta(days=hari)).strftime('%Y-%m-%d')
    halaman = [('Monitor Langsung (API)', '/api/live'), ('Ringkasan', '/dashboard'), ('Riwayat 1 domain', f'/domain-history/{ids[0]}'),
               ('Laporan 7 hari', '/reports'), ('Laporan 90 hari', f'/reports?start={tgl(90)}&end={tgl(0)}')]
    for total in daftar:
        isi_riwayat(m, ids, total, sudah)
        sudah = total
        ukur, buruk = [], []
        for nama, path in halaman:
            t = time.perf_counter()
            try:
                r = sesi.get(L.BASE + path, timeout=300, allow_redirects=False)
                kode = r.status_code
            except requests.RequestException:
                kode = 0
            detik = time.perf_counter() - t
            ukur.append(round(detik, 2))
            if kode != 200:
                buruk.append(f'{nama}: HTTP {kode}')
            elif detik > BATAS_HALAMAN:
                buruk.append(f'{nama} {detik:.1f} dtk')
        status = GAGAL if any('HTTP' in b for b in buruk) else (BATAS if buruk else LULUS)
        hasil.append([ribu(total), *ukur, status])
        rekap.catat(f'A6-{total}', K, f'Riwayat {ribu(total)} baris (14 domain)', '5 halaman diukur', f'tiap halaman <= {BATAS_HALAMAN} dtk',
                    '; '.join(buruk) if buruk else f'terlama {max(ukur)} dtk', status)
    return hasil


def jalankan(m, rekap, target, sesi, mode):
    u = UKURAN[mode]

    def simpan(nama, kolom, baris):
        rekap.buat_tabel(nama, kolom).extend(baris)

    simpan('A1 Kapasitas pengecekan: semua domain sehat', ['Jumlah domain', 'Durasi 1 putaran (dtk)', 'Tercatat', 'Salah klasifikasi', 'Status'],
           jumlah_domain(m, rekap, target, u['sehat'], 'ok', 'A1', 'Domain sehat'))
    simpan('A2 Kapasitas pengecekan: semua domain tidak merespons', ['Jumlah domain', 'Durasi 1 putaran (dtk)', 'Tercatat', 'Salah klasifikasi', 'Status'],
           jumlah_domain(m, rekap, target, u['mati'], 'gantung', 'A2', 'Domain tidak merespons'))
    simpan('A3 Ukuran satu kiriman log agent', ['Baris', 'HTTP', 'Waktu proses (dtk)', 'Status'], ukuran_kiriman(m, rekap, u['batch']))
    simpan('A4a Banyak IP wajar dalam satu kiriman', ['Jumlah IP', 'HTTP', 'Waktu proses (dtk)', 'Kejadian', 'Status'],
           banyak_ip(m, rekap, u['ip'], False, 'A4a', 'IP wajar'))
    simpan('A4b Serangan serentak dari banyak IP (tiap IP SQL injection)', ['Jumlah IP', 'HTTP', 'Waktu proses (dtk)', 'Kejadian tercatat', 'Status'],
           banyak_ip(m, rekap, u['penyerang'], True, 'A4b', 'IP penyerang'))
    simpan('A5 Pengguna bersamaan pada Monitor Langsung', ['Pengguna', 'Request', 'Median (dtk)', 'p95 (dtk)', 'Terlama (dtk)', 'Error', 'Status'],
           pengguna_bersamaan(m, rekap, target, sesi, u['klien']))
    simpan('A6 Waktu buka halaman terhadap ukuran riwayat (detik)', ['Baris riwayat', 'Monitor Langsung', 'Ringkasan', 'Riwayat domain', 'Laporan 7 hari', 'Laporan 90 hari', 'Status'],
           riwayat_besar(m, rekap, target, sesi, u['riwayat']))
