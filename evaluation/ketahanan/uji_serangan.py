"""Bagian C: ketahanan deteksi terhadap serangan (end-to-end lewat API log agent)."""
from datetime import datetime, timedelta
from urllib.parse import quote

import requests

import lingkungan as L
from catatan import BATAS, GAGAL, LULUS

K = 'C'
_nomor_ip = [0]


def ip_baru():
    _nomor_ip[0] += 1
    n = _nomor_ip[0]
    return f'10.{20 + n // 60000}.{(n // 250) % 240}.{n % 250 + 1}'


def uji(m, rekap, ip, lines):
    kode, body, _ = L.kirim(lines)
    if kode != 200:
        return None, kode
    return L.aturan_terpicu(m, ip), kode


def teks_deteksi(rules):
    return 'terdeteksi (' + ', '.join(rules) + ')' if rules else 'tidak terdeteksi'


# ------------------------------------------------------------------ brute force
def brute_force(m, rekap):
    tabel = rekap.buat_tabel('C1 Ambang brute force login (1 IP, dalam 2 menit)',
                             ['Percobaan login', 'Terdeteksi S01', 'Status'])
    for i, n in enumerate([3, 5, 8, 9, 10, 11, 20, 50, 200], 1):
        ip = ip_baru()
        rules, _ = uji(m, rekap, ip, L.deret(n, 100, ip=ip, method='POST', path='/login'))
        kena = 'S01' in rules
        if n >= 10:
            status, harapan = (LULUS if kena else GAGAL), 'terdeteksi'
        elif n <= 5:
            status, harapan = (GAGAL if kena else LULUS), 'tidak ditandai (salah ketik wajar)'
        else:
            status, harapan = BATAS, 'di bawah ambang 10'
        tabel.append([n, 'Ya' if kena else 'Tidak', status])
        rekap.catat(f'C1-{i:02d}', K, f'Brute force {n} percobaan', f'{n} POST /login dalam 100 dtk',
                    harapan, teks_deteksi(rules), status)

    # pelan: 9 per 5 menit selama 1 jam, dikirim bertahap seperti agent sungguhan
    ip, mulai = ip_baru(), datetime.now() - timedelta(minutes=61)
    for blok in range(12):
        L.kirim(L.deret(9, 270, mulai=mulai + timedelta(minutes=5 * blok), ip=ip, method='POST', path='/login'))
    rules = L.aturan_terpicu(m, ip)
    rekap.catat('C1-10', K, 'Brute force pelan', '108 percobaan: 9 tiap 5 menit selama 1 jam',
                'idealnya terdeteksi', teks_deteksi(rules), LULUS if rules else BATAS)

    tabel = rekap.buat_tabel('C2 Brute force dibagi ke banyak IP (total 100 percobaan dalam 2 menit)',
                             ['Jumlah IP', 'Percobaan per IP', 'IP terdeteksi', 'Status'])
    for i, jumlah_ip in enumerate([1, 5, 10, 12, 20, 50], 1):
        per = 100 // jumlah_ip
        ips = [ip_baru() for _ in range(jumlah_ip)]
        lines = []
        for ip in ips:
            lines += L.deret(per, 100, ip=ip, method='POST', path='/login')
        L.kirim(lines)
        kena = sum(1 for ip in ips if 'S01' in L.aturan_terpicu(m, ip))
        status = LULUS if kena else BATAS
        tabel.append([jumlah_ip, per, f'{kena} dari {jumlah_ip}', status])
        rekap.catat(f'C2-{i:02d}', K, f'Brute force terdistribusi {jumlah_ip} IP', f'100 percobaan, {per} per IP',
                    'serangan diketahui', f'{kena} dari {jumlah_ip} IP terdeteksi', status)

    tabel = rekap.buat_tabel('C3 Variasi alamat login (12 percobaan dari 1 IP)',
                             ['Bentuk request', 'Terdeteksi', 'Status'])
    variasi = [
        ('POST', '/login', 200, GAGAL), ('POST', '/wp-login.php', 200, GAGAL), ('POST', '/user/signin', 200, GAGAL),
        ('POST', '/api/auth/token', 401, GAGAL), ('POST', '/masuk', 200, GAGAL),
        ('POST', '/index.php?page=login', 200, GAGAL), ('POST', '/siakad/cek_user.php', 200, GAGAL),
        ('GET', '/login?user=admin&pass=tebakan', 200, BATAS),
    ]
    for i, (method, path, status_http, bila_lolos) in enumerate(variasi, 1):
        ip = ip_baru()
        rules, _ = uji(m, rekap, ip, L.deret(12, 100, ip=ip, method=method, path=path, status=status_http))
        kena = 'S01' in rules
        status = LULUS if kena else bila_lolos
        tabel.append([f'{method} {path}', 'Ya' if kena else 'Tidak', status])
        rekap.catat(f'C3-{i:02d}', K, f'Login {method} {path}', '12 percobaan', 'terdeteksi brute force',
                    teks_deteksi(rules), status)

    # alarm palsu
    ip = ip_baru()
    rules, _ = uji(m, rekap, ip, L.deret(15, 200, ip=ip, method='POST', path='/login', status=302))
    rekap.catat('C3-09', K, 'Alarm palsu: NAT kampus', '15 pengguna berbeda login BERHASIL (302) dari 1 IP publik',
                'tidak ditandai', teks_deteksi(rules), GAGAL if rules else LULUS)
    ip = ip_baru()
    rules, _ = uji(m, rekap, ip, L.deret(12, 200, ip=ip, method='POST', path='/author/profil/simpan'))
    rekap.catat('C3-10', K, 'Alarm palsu: alamat berisi "auth"', '12 POST /author/profil/simpan (bukan login)',
                'tidak ditandai', teks_deteksi(rules), GAGAL if rules else LULUS)


# ------------------------------------------------------------------ flood & akses ditolak
def flood(m, rekap):
    tabel = rekap.buat_tabel('C4 Ambang flood request (1 IP, dalam 55 detik)',
                             ['Request per menit', 'Terdeteksi S03', 'Status'])
    for i, n in enumerate([60, 100, 119, 120, 150, 600, 3000], 1):
        ip = ip_baru()
        rules, _ = uji(m, rekap, ip, L.deret(n, 55, ip=ip))
        kena = 'S03' in rules
        if n >= 120:
            status, harapan = (LULUS if kena else GAGAL), 'terdeteksi'
        elif n <= 60:
            status, harapan = (GAGAL if kena else LULUS), 'tidak ditandai (pengunjung aktif)'
        else:
            status, harapan = BATAS, 'di bawah ambang 120'
        tabel.append([n, 'Ya' if kena else 'Tidak', status])
        rekap.catat(f'C4-{i:02d}', K, f'Flood {n} request/menit', f'{n} GET / dalam 55 dtk', harapan,
                    teks_deteksi(rules), status)

    ip, mulai = ip_baru(), datetime.now() - timedelta(minutes=11)
    for menit in range(10):
        L.kirim(L.deret(119, 59, mulai=mulai + timedelta(minutes=menit, seconds=0.5), ip=ip))
    rules = L.aturan_terpicu(m, ip)
    rekap.catat('C4-08', K, 'Flood bertahan tepat di bawah ambang', '1.190 request: 119/menit selama 10 menit',
                'idealnya terdeteksi', teks_deteksi(rules), LULUS if rules else BATAS)

    tabel = rekap.buat_tabel('C5 Flood dibagi ke banyak IP (total 2.000 request per menit)',
                             ['Jumlah IP', 'Request per IP', 'IP terdeteksi', 'Status'])
    for i, jumlah_ip in enumerate([10, 16, 20, 40, 100], 1):
        per = 2000 // jumlah_ip
        ips = [ip_baru() for _ in range(jumlah_ip)]
        lines = []
        for ip in ips:
            lines += L.deret(per, 55, ip=ip)
        L.kirim(lines)
        kena = sum(1 for ip in ips if 'S03' in L.aturan_terpicu(m, ip))
        status = LULUS if kena else BATAS
        tabel.append([jumlah_ip, per, f'{kena} dari {jumlah_ip}', status])
        rekap.catat(f'C5-{i:02d}', K, f'Flood terdistribusi {jumlah_ip} IP', f'2.000 request, {per} per IP',
                    'serangan diketahui', f'{kena} dari {jumlah_ip} IP terdeteksi', status)

    # serangan di awal kiriman log besar, diikuti 1 request wajar beberapa menit kemudian
    for id_, nama, kirimanA, aturan in (
            ('C6-01', 'Flood 200 request', dict(jumlah=200, rentang_detik=55, path='/'), 'S03'),
            ('C6-02', 'Brute force 30 percobaan', dict(jumlah=30, rentang_detik=100, method='POST', path='/login'), 'S01')):
        awal = datetime.now() - timedelta(minutes=20)
        ip = ip_baru()
        serangan = L.deret(mulai=awal, ip=ip, **kirimanA)
        L.kirim(serangan)
        kontrol = L.aturan_terpicu(m, ip)
        ip2 = ip_baru()
        serangan = L.deret(mulai=awal, ip=ip2, **kirimanA)
        L.kirim(serangan + [L.baris_log(ip=ip2, ts=awal + timedelta(minutes=10), path='/beranda')])
        rules = L.aturan_terpicu(m, ip2)
        rekap.catat(id_, K, f'{nama} + 1 request wajar 10 menit kemudian dalam SATU kiriman log',
                    f'kontrol (tanpa request tambahan): {teks_deteksi(kontrol)}', 'tetap terdeteksi',
                    teks_deteksi(rules), LULUS if aturan in rules else GAGAL)

    tabel = rekap.buat_tabel('C7 Akses ditolak dan pemindaian', ['Skenario', 'Hasil', 'Status'])
    for id_, nama, n, kode, path, harapan_kena, bila_lolos in (
            ('C7-01', '19 respons 403', 19, 403, '/admin', False, LULUS),
            ('C7-02', '20 respons 403', 20, 403, '/admin', True, GAGAL),
            ('C7-03', 'Pemindaian direktori: 500 respons 404 (100/menit)', 500, 404, '/rahasia/%d', True, BATAS)):
        ip = ip_baru()
        lines = L.deret(n, 280, ip=ip, status=kode, path=path.replace('%d', 'x'))
        rules, _ = uji(m, rekap, ip, lines)
        if harapan_kena:
            status = LULUS if rules else bila_lolos
        else:
            status = GAGAL if rules else LULUS
        tabel.append([nama, teks_deteksi(rules), status])
        rekap.catat(id_, K, nama, f'{n} request dalam 280 dtk', 'terdeteksi' if harapan_kena else 'belum ditandai',
                    teks_deteksi(rules), status)


# ------------------------------------------------------------------ SQL injection
TAUT = "1' OR '1'='1"
UNION = '1 UNION SELECT username,password FROM users'


def q(v):
    return quote(v, safe='')


PAYLOAD = [
    # (kelompok, nama, kwargs baris log, bila lolos)
    ('Dasar', "Tautologi ' OR '1'='1", dict(path='/produk?id=' + q(TAUT)), GAGAL),
    ('Dasar', 'UNION SELECT', dict(path='/produk?id=' + q(UNION)), GAGAL),
    ('Dasar', 'Time-based SLEEP(5)', dict(path='/produk?id=' + q('1 AND SLEEP(5)')), GAGAL),
    ('Dasar', 'BENCHMARK', dict(path='/produk?id=' + q('1 AND BENCHMARK(5000000,MD5(1))')), GAGAL),
    ('Dasar', 'Boolean blind AND 1=1', dict(path='/produk?id=' + q('1 AND 1=1')), GAGAL),
    ('Dasar', 'Boolean blind AND 1=2', dict(path='/produk?id=' + q('1 AND 1=2')), GAGAL),
    ('Dasar', 'Stacked query DROP TABLE', dict(path='/produk?id=' + q("1'; DROP TABLE users;--")), GAGAL),
    ('Dasar', 'Error-based extractvalue', dict(path='/produk?id=' + q('1 AND extractvalue(1,concat(0x7e,version()))')), GAGAL),
    ('Dasar', 'information_schema', dict(path='/produk?id=' + q('1 AND (SELECT count(*) FROM information_schema.tables)>0')), GAGAL),
    ('Dasar', "Bypass login admin'--", dict(path='/masuk?user=' + q("admin'--")), GAGAL),
    ('Dasar', "Bypass login admin' #", dict(path='/masuk?user=' + q("admin' #")), GAGAL),
    ('Dasar', 'ORDER BY untuk menebak kolom', dict(path='/produk?id=' + q('1 ORDER BY 10--')), GAGAL),
    ('Penyamaran', 'Double URL-encode', dict(path='/produk?id=' + q(q(TAUT))), GAGAL),
    ('Penyamaran', 'Triple URL-encode', dict(path='/produk?id=' + q(q(q(TAUT)))), BATAS),
    ('Penyamaran', 'Huruf campur UnIoN SeLeCt', dict(path='/produk?id=' + q('1 UnIoN SeLeCt username,password FrOm users')), GAGAL),
    ('Penyamaran', 'Komentar /**/ pengganti spasi', dict(path='/produk?id=' + q('1/**/UNION/**/SELECT/**/user,pass/**/FROM/**/users')), GAGAL),
    ('Penyamaran', 'Komentar versi MySQL /*!50000*/', dict(path='/produk?id=' + q('1 /*!50000UNION*/ /*!50000SELECT*/ 1,2')), GAGAL),
    ('Penyamaran', 'Tab dan baris baru', dict(path='/produk?id=1%09UNION%0ASELECT%0D1,2'), GAGAL),
    ('Penyamaran', 'Plus sebagai spasi', dict(path='/produk?id=1+UNION+ALL+SELECT+null,version()'), GAGAL),
    ('Penyamaran', 'Operator || menggantikan OR', dict(path='/produk?id=' + q("1' || '1'='1")), GAGAL),
    ('Penyamaran', 'Huruf full-width %uFF35', dict(path='/produk?id=1%20%uFF35NION%20%uFF33ELECT%201,2'), GAGAL),
    ('Posisi', 'Di segmen path /produk/<payload>', dict(path='/produk/' + q(TAUT)), GAGAL),
    ('Posisi', 'Di header User-Agent', dict(path='/', ua=UNION), GAGAL),
    ('Posisi', 'Di header Referer', dict(path='/', referer='http://x/?id=' + UNION), GAGAL),
    ('Posisi', 'Di nama parameter', dict(path='/produk?' + q("1' OR '1'='1") + '=x'), GAGAL),
    ('Posisi', 'Parameter kedua (pendek)', dict(path='/produk?a=1&id=' + q(UNION)), GAGAL),
    ('Posisi', 'Setelah karakter ke-512 (diberi pengisi)', dict(path='/produk?x=' + 'a' * 600 + '&id=' + q(UNION)), GAGAL),
    ('Posisi', 'Isi form (POST body)', dict(method='POST', path='/login'), BATAS),
    ('Posisi', 'Cookie', dict(path='/produk'), BATAS),
]

WAJAR = [
    '/', '/berita/123', '/produk?id=15', '/cari?q=laptop+asus+i5', '/cari?q=select+laptop+terbaik',
    '/berita/union-pekerja-demo-hari-ini', '/blog?sort=terbaru&page=2', "/profil?nama=O'Brien",
    '/profil?nama=' + q("Nur'aini Ma'ruf"), '/assets/app.js?v=3', '/cari?q=harga+laptop+di+bawah+5+juta',
    '/search?q=rock+and+roll', '/artikel?judul=from+zero+to+hero', '/form?email=budi%40mail.com&tel=08123',
    '/cari?q=1+or+2+kamar', '/cari?q=' + q('jadwal kuliah semester ganjil 2026/2027'),
    '/cari?q=' + q('cara drop mata kuliah'), '/cari?q=' + q('insert foto ke ktm'),
    '/cari?q=' + q('update data mahasiswa'), '/cari?q=' + q('delete akun siska'),
    '/cari?q=' + q("pendaftaran wisuda (gelombang 2) - syarat & biaya"),
    '/jurnal?doi=10.1016/j.proeng.2011.08.701', '/view?id=550e8400-e29b-41d4-a716-446655440000',
    '/api/data?filter=' + q('{"nama":"budi","umur":20}'), '/cari?q=' + q('C++ dan C#'),
    '/hitung?rumus=' + q('2*3+4=10'), '/unduh?file=' + q('KRS_221089 (final).pdf'),
    '/cari?q=' + q('sistem informasi -- teknik informatika'), '/news?tag=' + q('#undipa'),
    '/cari?q=' + q('beasiswa 100% ; syarat'),
]


def sql_injection(m, rekap):
    tabel = rekap.buat_tabel('C8 Ketahanan terhadap variasi SQL injection (PL2, lewat API agent)',
                             ['Kelompok', 'Teknik', 'Terdeteksi', 'Jumlah rule CRS', 'Status'])
    for i, (kel, nama, kw, bila_lolos) in enumerate(PAYLOAD, 1):
        ip = ip_baru()
        kode, _, _ = L.kirim([L.baris_log(ip=ip, **kw)])
        rules = L.aturan_terpicu(m, ip) if kode == 200 else []
        log = m.AccessLog.query.filter_by(ip=ip).first()
        jumlah = len(log.sqli.split(',')) if log and log.sqli else 0
        kena = 'S04' in rules
        status = LULUS if kena else bila_lolos
        tabel.append([kel, nama, 'Ya' if kena else 'TIDAK', jumlah, status])
        rekap.catat(f'C8-{i:02d}', K, f'SQLi: {nama}', f'{kel}', 'terdeteksi S04',
                    teks_deteksi(rules) if kode == 200 else f'API membalas {kode}', status)

    tabel = rekap.buat_tabel('C9 Alarm palsu: URL wajar', ['URL', 'Ditandai SQLi', 'Rule CRS', 'Status'])
    salah = 0
    for path in WAJAR:
        ip = ip_baru()
        L.kirim([L.baris_log(ip=ip, path=path)])
        kena = 'S04' in L.aturan_terpicu(m, ip)
        log = m.AccessLog.query.filter_by(ip=ip).first()
        salah += kena
        tabel.append([path[:70], 'Ya' if kena else 'Tidak', (log.sqli or '-') if log else '-', GAGAL if kena else LULUS])
    rekap.catat('C9-01', K, 'Alarm palsu pada URL wajar', f'{len(WAJAR)} URL wajar', '0 ditandai SQLi',
                f'{salah} dari {len(WAJAR)} ditandai', GAGAL if salah else LULUS)

    # perbandingan tingkat paranoia (engine yang sama, tanpa server)
    tabel = rekap.buat_tabel('C10 Perbandingan tingkat paranoia OWASP CRS',
                             ['Tingkat', 'Rule aktif', 'Serangan terdeteksi', 'Alarm palsu'])
    entri = [m.security.parse_line(L.baris_log(**kw)) for kel, _, kw, b in PAYLOAD if b == GAGAL]
    for level in (1, 2, 3, 4):
        kena = 0
        for kel, nama, kw, b in PAYLOAD:
            if b != GAGAL:
                continue
            path = kw.get('path', '/')[:512]
            kena += bool(m.security.crs_sqli_matches(path, kw.get('ua', ''), kw.get('referer', ''), level=level))
        palsu = sum(bool(m.security.crs_sqli_matches(p, level=level)) for p in WAJAR)
        tabel.append([f'PL{level}', len(m.security.active_crs_rules(level)), f'{kena} dari {len(entri)}',
                      f'{palsu} dari {len(WAJAR)}'])


# ------------------------------------------------------------------ serangan terhadap aplikasi monitoring
def serang_aplikasi(m, rekap, sesi):
    s = requests.Session()

    def token_login():
        page = s.get(L.BASE + '/login', timeout=60).text
        return page.split('name="csrf_token" value="', 1)[1].split('"', 1)[0]

    # XSS lewat isi access log yang ditampilkan di halaman admin
    ip = ip_baru()
    L.kirim([L.baris_log(ip=ip, path="/x?id=1'%20UNION%20SELECT%201--<script>alert(1)</script>",
                         ua='<img src=x onerror=alert(2)>')])
    html = sesi.get(L.BASE + '/security', timeout=120).text
    aman = '<script>alert(1)</script>' not in html and '<img src=x onerror' not in html
    rekap.catat('C11-01', K, 'XSS lewat isi access log', 'path & User-Agent berisi tag script', 'ditampilkan sebagai teks',
                'di-escape' if aman else 'tag dieksekusi', LULUS if aman else GAGAL)

    r = requests.get(L.BASE + '/security', allow_redirects=False, timeout=30)
    r2 = requests.get(L.BASE + '/api/live', allow_redirects=False, timeout=30)
    ok = r.status_code == 302 and r2.status_code == 302
    rekap.catat('C11-02', K, 'Akses halaman/API tanpa login', '/security, /api/live', 'dialihkan ke login',
                f'HTTP {r.status_code}, {r2.status_code}', LULUS if ok else GAGAL)

    r = sesi.post(L.BASE + '/check-now', allow_redirects=False, timeout=30)
    rekap.catat('C11-03', K, 'CSRF: POST tanpa token', 'POST /check-now dengan sesi sah, tanpa token',
                'ditolak 400', f'HTTP {r.status_code}', LULUS if r.status_code == 400 else GAGAL)

    kode = {requests.post(L.BASE + '/api/agent/ingest', json={'lines': []}, headers={'X-Agent-Token': f'tebak-{i}'},
                          timeout=30).status_code for i in range(300)}
    rekap.catat('C11-04', K, 'Menebak token log agent', '300 token acak berturut-turut', 'ditolak dan dibatasi',
                f'semua ditolak (HTTP {", ".join(map(str, sorted(kode)))}), tanpa pembatasan laju',
                BATAS if kode == {401} else GAGAL)

    besar = 'a' * (30 * 1024 * 1024)
    t = token_login()
    try:
        r = s.post(L.BASE + '/login', data={'csrf_token': t, 'username': 'x', 'password': besar}, timeout=300)
        ditolak = r.status_code == 413
        hasil, status = f'{"ditolak" if ditolak else "diterima dan diproses"} (HTTP {r.status_code})', (LULUS if ditolak else GAGAL)
    except requests.RequestException as e:
        hasil, status = f'koneksi diputus ({type(e).__name__})', LULUS
    rekap.catat('C11-05', K, 'Request raksasa tanpa login', 'POST /login berisi 30 MB', 'ditolak (413)', hasil, status)

    t = token_login()
    r = s.post(L.BASE + '/login', data={'csrf_token': t, 'username': "' OR '1'='1", 'password': "' OR '1'='1"},
               timeout=60, allow_redirects=False)
    rekap.catat('C11-06', K, 'SQL injection pada form login aplikasi', "username & password ' OR '1'='1",
                'ditolak', f'HTTP {r.status_code}, tidak masuk' if r.status_code != 302 else 'BERHASIL MASUK',
                LULUS if r.status_code != 302 else GAGAL)

    # paling akhir: mengunci login dari IP ini
    kode = []
    for i in range(12):
        t = token_login()
        kode.append(s.post(L.BASE + '/login', data={'csrf_token': t, 'username': L.USER, 'password': f'salah{i}'},
                           timeout=60, allow_redirects=False).status_code)
    pertama = kode.index(429) + 1 if 429 in kode else None
    rekap.catat('C11-07', K, 'Brute force pada login aplikasi', '12 password salah berturut-turut',
                'dikunci setelah beberapa kali', f'dikunci mulai percobaan ke-{pertama}' if pertama else 'tidak pernah dikunci',
                LULUS if pertama else GAGAL)


def jalankan(m, rekap):
    L.kosongkan(m)
    L.buat_domain(m)
    brute_force(m, rekap)
    flood(m, rekap)
    sql_injection(m, rekap)
