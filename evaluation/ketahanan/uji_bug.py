"""Bagian B: pencarian bug (gangguan, masukan aneh, kondisi bersamaan)."""
import argparse
import os
import sys
import tempfile
import urllib.error
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta

import requests

import lingkungan as L
from catatan import GAGAL, LULUS

sys.path.insert(0, os.path.join(L.ROOT, 'agent'))
import log_agent  # noqa: E402

K = 'B'
HIDUP = {'status_code': 200, 'response_time_ms': 300, 'error_type': 'none'}
MATI = {'status_code': None, 'response_time_ms': None, 'error_type': 'timeout'}


def cek(m, domain, facts, menit):
    m.record_check(domain, facts, m.load_rules(), now=datetime.now() - timedelta(minutes=60 - menit))
    m.db.session.commit()


def alur_insiden(m, rekap, pesan):
    L.kosongkan(m)
    d = L.buat_domain(m)
    pesan.clear()
    menit = 0
    for _ in range(5):
        for facts in (MATI, MATI, MATI, HIDUP):
            cek(m, d, facts, menit)
            menit += 1
    jumlah = m.Incident.query.count()
    rekap.catat('B-01', K, 'Website naik-turun (flapping)', 'pola 3x mati lalu 1x hidup, diulang 5 kali (20 menit)',
                '1 gangguan, sedikit notifikasi', f'{jumlah} insiden terpisah, {len(pesan)} pesan Telegram',
                GAGAL if jumlah > 1 else LULUS)

    L.kosongkan(m)
    d = L.buat_domain(m)
    asli, terkirim, percobaan = m.send_telegram_notification, [], []

    def telegram_sempat_gagal(teks):
        percobaan.append(teks)
        if len(percobaan) == 1:
            return False  # internet putus tepat saat insiden dibuka
        terkirim.append(teks)
        return True
    m.send_telegram_notification = telegram_sempat_gagal
    try:
        for i in range(25):
            cek(m, d, MATI, i)
    finally:
        m.send_telegram_notification = asli
    inc = m.Incident.query.one()
    rekap.catat('B-02', K, 'Telegram gagal saat insiden dibuka', 'kirim pertama gagal, setelahnya internet normal; mati 25 cek',
                'notifikasi dikirim ulang', f'{len(terkirim)} pesan diterima admin; notified_at '
                f'{"terisi" if inc.notified_at else "kosong"}', LULUS if terkirim else GAGAL)


def log_agent_dan_ingest(m, rekap):
    L.kosongkan(m)
    L.buat_domain(m)
    folder = tempfile.mkdtemp(prefix='uji-agent-')

    def argumen(log, nama):
        return argparse.Namespace(server=L.BASE, token=L.TOKEN, log=log, interval=0,
                                  state=os.path.join(folder, nama), from_start=True, once=True)
    log = os.path.join(folder, 'access.log')
    with open(log, 'w', encoding='utf-8') as f:
        f.write('\n'.join(L.deret(2500, 200, ip='192.0.2.10', path='/berita')) + '\n')
    asli, panggilan = log_agent.send, []

    def kirim_putus_di_tengah(*a, **k):
        panggilan.append(1)
        if len(panggilan) == 2:
            raise urllib.error.URLError('jaringan putus (simulasi)')
        return asli(*a, **k)
    log_agent.send = kirim_putus_di_tengah
    try:
        log_agent.run(argumen(log, 'state1.json'))
    finally:
        log_agent.send = asli
    log_agent.run(argumen(log, 'state1.json'))
    m.db.session.rollback()
    n = m.AccessLog.query.filter_by(ip='192.0.2.10').count()
    rekap.catat('B-03', K, 'Jaringan putus di tengah pengiriman log agent', '2.500 baris, gagal pada kiriman ke-2 dari 3, lalu dicoba lagi',
                'tersimpan 2.500 baris', f'tersimpan {n:,} baris ({n - 2500:,} dobel)'.replace(',', '.'), LULUS if n == 2500 else GAGAL)

    for id_, tahun in (('B-04a', '1969'), ('B-04b', '9999')):
        ip = '192.0.2.40' if tahun == '1969' else '192.0.2.41'
        aneh = f'{ip} - - [01/Jan/{tahun}:00:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "x"' if tahun == '1969' else \
            f'{ip} - - [31/Dec/{tahun}:23:59:59 +0000] "GET / HTTP/1.1" 200 1 "-" "x"'
        kode, _, _ = L.kirim([L.baris_log(ip=ip), aneh, L.baris_log(ip=ip, path='/setelahnya')])
        m.db.session.rollback()
        simpan = m.AccessLog.query.filter_by(ip=ip).count()
        rekap.catat(id_, K, f'Satu baris log bertanggal tahun {tahun}', '2 baris normal + 1 baris tanggal ekstrem',
                    'baris aneh dilewati, API 200', f'API membalas {kode}; {simpan} baris tersimpan',
                    LULUS if kode == 200 else GAGAL)

    log = os.path.join(folder, 'racun.log')
    with open(log, 'w', encoding='utf-8') as f:
        f.write('192.0.2.50 - - [01/Jan/1969:00:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "x"\n')
        f.write(L.baris_log(ip='192.0.2.51', path="/p?id=1'%20UNION%20SELECT%201,2--") + '\n')
    for _ in range(3):
        log_agent.run(argumen(log, 'state2.json'))
    rules = L.aturan_terpicu(m, '192.0.2.51')
    rekap.catat('B-04c', K, 'Dampak baris tersebut pada log agent', 'log berisi baris tanggal 1969 lalu serangan SQLi; agent dicoba 3x',
                'serangan tetap terdeteksi', 'serangan terdeteksi' if rules else 'agent macet: serangan sesudahnya tidak pernah diproses',
                LULUS if rules else GAGAL)

    sampah = ['', '   ', 'bukan log', '\x00\x01\x02�', 'x' * 200000, 12345, None, {'a': 1},
              '999.999.999.999 - - [bukan tanggal] "GET / HTTP/1.1" 200 1', L.baris_log(ip='192.0.2.60', path='/%00%ff%zz'),
              L.baris_log(ip='192.0.2.61', path='/emoji?q=%F0%9F%98%80', ua='\U0001F600' * 50)]
    kode, body, _ = L.kirim(sampah)
    rekap.catat('B-05', K, 'Baris log rusak/biner/sangat panjang', f'{len(sampah)} baris acak, 1 baris 200.000 karakter, emoji, byte nol',
                'diabaikan, API 200', f'API membalas {kode}' + (f', {body.get("parsed")} baris dikenali' if body and 'parsed' in body else ''),
                LULUS if kode == 200 else GAGAL)

    ulang = []
    for putaran in range(3):
        ip = f'192.0.2.{70 + putaran}'
        lines = L.deret(12, 100, ip=ip, method='POST', path='/login')
        with ThreadPoolExecutor(10) as pool:
            list(pool.map(lambda _: L.kirim(lines), range(10)))
        m.db.session.rollback()
        ulang.append(m.SecurityEvent.query.filter_by(ip=ip, rule_code='S01').count())
    rekap.catat('B-06', K, '10 kiriman log bersamaan untuk serangan yang sama', '10 request paralel, diulang 3 putaran',
                '1 kejadian per serangan', f'jumlah kejadian per putaran: {", ".join(map(str, ulang))}',
                LULUS if max(ulang) <= 1 else GAGAL)


def masukan_aneh(m, rekap, sesi):
    L.kosongkan(m)
    token = L.token_csrf(sesi)

    def post(path, data):
        return sesi.post(L.BASE + path, data={**data, 'csrf_token': token}, timeout=120, allow_redirects=False)

    kasus = [('B-07a', 'URL kosong "http://"', 'http://'), ('B-07b', 'Teks biasa berspasi', 'ini bukan domain'),
             ('B-07c', 'Skema javascript:', 'javascript:alert(1)'), ('B-07d', 'Tag script sebagai nama domain', '<script>alert(1)</script>'),
             ('B-07e', 'URL 300 karakter', 'http://' + 'a' * 300 + '.com')]
    for id_, nama, nilai in kasus:
        L.kosongkan(m, ('security_events', 'access_logs', 'incidents', 'domain_history', 'domains'))
        r = post('/add_domain', {'nama': nilai})
        m.db.session.rollback()
        tersimpan = m.Domain.query.count()
        if r.status_code >= 500:
            hasil, status = f'error server {r.status_code}', GAGAL
        elif tersimpan:
            hasil, status = 'DITERIMA dan disimpan sebagai domain', GAGAL
        else:
            hasil, status = 'ditolak dengan pesan', LULUS
        rekap.catat(id_, K, f'Tambah domain: {nama}', nilai[:40], 'ditolak', hasil, status)
    if m.Domain.query.count():
        html = sesi.get(L.BASE + '/dashboard', timeout=120).text
        assert '<script>alert(1)</script>' not in html

    L.kosongkan(m, ('security_events', 'access_logs', 'incidents', 'domain_history', 'domains'))
    r = post('/add_domain', {'nama': 'http://127.0.0.1:9', 'nomor': 'abc'})
    rekap.catat('B-08', K, 'Nomor urut bukan angka', 'nomor = abc', 'ditolak', f'HTTP {r.status_code}, '
                f'{m.Domain.query.count()} tersimpan', LULUS if r.status_code < 500 else GAGAL)

    aturan = dict(code='R90', name='uji', severity='Warning', category='availability', metric='response_time_ms', op='gt',
                  value='100', priority='50')
    r = post('/rules/new', {**aturan, 'priority': 'abc'})
    rekap.catat('B-09', K, 'Prioritas aturan bukan angka', 'priority = abc', 'ditolak dengan pesan', f'HTTP {r.status_code}',
                LULUS if r.status_code < 500 else GAGAL)
    r = post('/rules/new', {**aturan, 'code': 'R91', 'value': 'abc'})
    m.db.session.rollback()
    ada = m.Rule.query.filter_by(code='R91').count()
    rekap.catat('B-10', K, 'Nilai kondisi aturan bukan angka', 'Waktu respons > "abc"', 'ditolak dengan pesan',
                'diterima; aturan tidak akan pernah cocok' if ada else 'ditolak', GAGAL if ada else LULUS)
    m.Rule.query.filter(m.Rule.code.in_(['R90', 'R91'])).delete()
    m.db.session.commit()

    for id_, nama, path in (('B-11a', 'Laporan dengan tanggal 9999-12-31', '/reports?start=9999-12-31&end=9999-12-31'),
                            ('B-11b', 'Laporan dengan tanggal asal', '/reports?start=abc&end=%27'),
                            ('B-12a', 'Simulator ML dengan nilai tak hingga', '/priority?simulate=1&kind=sqli&hits=inf'),
                            ('B-12b', 'Simulator ML dengan nilai bukan angka', '/priority?simulate=1&kind=sqli&hits=nan'),
                            ('B-13', 'Riwayat domain yang tidak ada', '/domain-history/999999')):
        r = sesi.get(L.BASE + path, timeout=120, allow_redirects=False)
        rekap.catat(id_, K, nama, path, 'tidak error', f'HTTP {r.status_code}', LULUS if r.status_code < 500 else GAGAL)


def pengecekan_bersamaan(m, rekap, target):
    L.kosongkan(m)
    for i in range(20):
        L.buat_domain(m, f'{target}/ok?d={i}', i + 1, token=f't{i}')
    with ThreadPoolExecutor(5) as pool:
        list(pool.map(lambda _: m.check_all_domains(), range(5)))
    m.db.session.rollback()
    n = m.DomainHistory.query.count()
    rekap.catat('B-14', K, '5 pengecekan semua domain dipicu bersamaan', '20 domain, 5 thread', 'tidak ada pengecekan dobel',
                f'{n} riwayat untuk 20 domain', LULUS if n == 20 else GAGAL)


def database_putus(m, rekap, mulai_server):
    L.kosongkan(m)
    L.buat_domain(m)
    proxy = L.ProxyDatabase()
    server = mulai_server(L.PORT_SERVER_PROXY, L.DB_URL.replace(':3306', f':{L.PORT_PROXY_DB}'), 'server_proxy.log')
    base = f'http://127.0.0.1:{L.PORT_SERVER_PROXY}'
    sesi = L.sesi_login(base)
    awal = sesi.get(base + '/api/live', timeout=60).status_code
    proxy.putus()

    def coba(fn):
        try:
            return fn()
        except requests.RequestException as e:
            return type(e).__name__
    saat = coba(lambda: sesi.get(base + '/api/live', timeout=30).status_code)
    ingest = coba(lambda: L.kirim([L.baris_log()], base=base, timeout=30)[0])
    proxy.pulih()
    sesudah = coba(lambda: sesi.get(base + '/api/live', timeout=60).status_code)
    ingest2 = coba(lambda: L.kirim([L.baris_log()], base=base, timeout=60)[0])
    server.terminate()
    ok = awal == 200 and sesudah == 200 and ingest2 == 200 and server is not None
    rekap.catat('B-15', K, 'Koneksi database putus lalu pulih', f'sebelum={awal}; saat putus: halaman={saat}, log agent={ingest}',
                'aplikasi tetap hidup dan pulih sendiri', f'setelah pulih: halaman={sesudah}, log agent={ingest2}', LULUS if ok else GAGAL)


def jalankan(m, rekap, pesan, sesi, target, mulai_server):
    alur_insiden(m, rekap, pesan)
    log_agent_dan_ingest(m, rekap)
    masukan_aneh(m, rekap, sesi)
    pengecekan_bersamaan(m, rekap, target)
    database_putus(m, rekap, mulai_server)
