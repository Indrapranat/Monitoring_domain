"""Pengujian beban, bug, dan ketahanan serangan; menghasilkan laporan Word + CSV.

    env\\Scripts\\python.exe evaluation\\ketahanan\\uji_ketahanan.py              # penuh
    env\\Scripts\\python.exe evaluation\\ketahanan\\uji_ketahanan.py --cepat      # ukuran kecil, untuk mencoba
    env\\Scripts\\python.exe evaluation\\ketahanan\\uji_ketahanan.py --bagian C   # hanya bagian tertentu

Prasyarat: MySQL XAMPP menyala. Aman: memakai database `monitoring_uji` (dibuat ulang),
Telegram tiruan, dan hanya menyerang server lokal (lihat lingkungan.py).
"""
import argparse
import csv
import json
import os
import subprocess
import sys
import time
import traceback
from datetime import datetime

import lingkungan as L

INSTANCE = L.siapkan_env()
import laporan  # noqa: E402
import uji_beban  # noqa: E402
import uji_bug  # noqa: E402
import uji_serangan  # noqa: E402
from catatan import GAGAL, Rekap  # noqa: E402

PYTHON = sys.executable


def database_baru():
    import pymysql
    assert L.DB_NAME == 'monitoring_uji'
    conn = pymysql.connect(host='127.0.0.1', user='root', password='', autocommit=True)
    with conn.cursor() as cur:
        cur.execute(f'DROP DATABASE IF EXISTS `{L.DB_NAME}`')
        cur.execute(f'CREATE DATABASE `{L.DB_NAME}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci')
    conn.close()


def hapus_database():
    import pymysql
    conn = pymysql.connect(host='127.0.0.1', user='root', password='', autocommit=True)
    with conn.cursor() as cur:
        cur.execute(f'DROP DATABASE IF EXISTS `{L.DB_NAME}`')
    conn.close()


def puncak_memori_mb(pid):
    """Puncak pemakaian memori proses server (Windows)."""
    try:
        import ctypes
        from ctypes import wintypes

        class Info(ctypes.Structure):
            _fields_ = [('cb', wintypes.DWORD), ('faults', wintypes.DWORD)] + \
                       [(n, ctypes.c_size_t) for n in ('puncak', 'kini', 'a', 'b', 'c', 'd', 'e', 'f')]
        k32 = ctypes.WinDLL('kernel32', use_last_error=True)
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD]
        h = k32.OpenProcess(0x1000 | 0x0010, False, pid)
        info = Info()
        info.cb = ctypes.sizeof(info)
        ok = k32.K32GetProcessMemoryInfo(h, ctypes.byref(info), info.cb)
        k32.CloseHandle(h)
        return round(info.puncak / 1048576) if ok else None
    except Exception:
        return None


def tangkap_layar(m, hasil, path_url, nama):
    """Render halaman admin dari database uji lalu foto dengan Edge headless (bukti)."""
    edge = r'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
    if not os.path.isfile(edge):
        return None
    c = m.app.test_client()
    c.post('/login', data={'username': L.USER, 'password': L.PASSWORD})
    page = c.get(path_url).get_data(as_text=True)
    css = open(os.path.join(L.ROOT, 'app', 'static', 'css', 'admin.css'), encoding='utf-8').read()
    page = page.replace("pref = localStorage.getItem('theme') || 'system';", "pref = 'light';") \
               .replace('<link rel="stylesheet" href="/static/css/admin.css">', f'<style>{css}</style>')
    html = os.path.join(hasil, nama + '.html')
    png = os.path.join(hasil, nama + '.png')
    with open(html, 'w', encoding='utf-8') as f:
        f.write(page)
    try:
        subprocess.run([edge, '--headless=new', '--disable-gpu', '--hide-scrollbars', '--virtual-time-budget=9000',
                        '--window-size=1500,1050', f'--screenshot={png}', 'file:///' + html.replace('\\', '/')],
                       timeout=60, capture_output=True)
    except subprocess.TimeoutExpired:
        pass
    os.remove(html)
    return png if os.path.isfile(png) else None


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--cepat', action='store_true')
    p.add_argument('--bagian', nargs='+', choices=['A', 'B', 'C'], default=['A', 'B', 'C'])
    p.add_argument('--simpan-db', action='store_true', help='jangan hapus database uji setelah selesai')
    p.add_argument('--nama', help='nama folder hasil di evaluation/hasil (dipakai halaman Pengujian)')
    args = p.parse_args()
    if not L.port_terbuka(3306):
        sys.exit('MySQL belum menyala. Start MySQL di XAMPP lalu jalankan lagi.')
    for port in (L.PORT_SERVER, L.PORT_SERVER_PROXY, L.PORT_PROXY_DB):
        if L.port_terbuka(port):
            sys.exit(f'Port {port} sedang dipakai.')

    nama = os.path.basename(args.nama or 'ketahanan_' + datetime.now().strftime('%Y%m%d_%H%M%S'))
    hasil = os.path.join(L.ROOT, 'evaluation', 'hasil', nama)
    os.makedirs(hasil)
    mulai = time.time()
    if os.name == 'nt':  # cegah laptop sleep di tengah pengukuran; berlaku hanya selama proses ini hidup
        import ctypes
        ctypes.windll.kernel32.SetThreadExecutionState(0x80000000 | 0x00000001)
    database_baru()
    m, pesan = L.muat_aplikasi()
    m.init_db()
    with m.app.app_context():
        from werkzeug.security import generate_password_hash
        m.db.session.add(m.User(username=L.USER, password=generate_password_hash(L.PASSWORD, method='pbkdf2:sha256')))
        m.db.session.commit()

    proses, berkas = [], []

    def mulai_server(port, db_url, nama_log):
        pid_file = os.path.join(INSTANCE, f'server{port}.pid')
        log = open(os.path.join(hasil, nama_log), 'w', encoding='utf-8')
        berkas.append(log)
        pr = subprocess.Popen([PYTHON, os.path.join(L.HERE, 'server_uji.py'), str(port), pid_file, db_url],
                              stdout=log, stderr=subprocess.STDOUT, cwd=L.HERE,
                              env={**os.environ, 'PYTHONIOENCODING': 'utf-8'})
        proses.append(pr)
        L.tunggu_port(port, 90)
        pr.pid_asli = int(open(pid_file).read())
        return pr

    rekap = Rekap()
    rekap.berkas_progres = os.path.join(hasil, 'progres.jsonl')
    gambar = []
    target_server, target = L.mulai_target()
    try:
        server = mulai_server(L.PORT_SERVER, L.DB_URL, 'server_uji.log')
        m.app.config['WTF_CSRF_ENABLED'] = False  # hanya untuk tangkapan layar di proses penguji
        with m.app.app_context():
            sesi = L.sesi_login()
            if 'C' in args.bagian:
                uji_serangan.jalankan(m, rekap)
                for url, nama, ket in (('/security?range=30d', 'bukti_keamanan', 'Halaman Keamanan setelah simulasi serangan'),
                                       ('/crs', 'bukti_crs', 'Rule OWASP CRS yang terpicu selama simulasi')):
                    png = tangkap_layar(m, hasil, url, nama)
                    if png:
                        gambar.append((png, ket))
            if 'B' in args.bagian:
                uji_bug.jalankan(m, rekap, pesan, sesi, target, mulai_server)
            if 'A' in args.bagian:
                uji_beban.jalankan(m, rekap, target, sesi, 'cepat' if args.cepat else 'penuh')
                rekap.info['memori_server_mb'] = puncak_memori_mb(server.pid_asli)
            if 'C' in args.bagian:
                L.kosongkan(m)
                L.buat_domain(m)
                uji_serangan.serang_aplikasi(m, rekap, sesi)
    except Exception:
        traceback.print_exc()
        rekap.info['galat_penguji'] = traceback.format_exc()[-1500:]
    finally:
        for pr in proses:
            pr.kill()
        # venv Windows: proses python asli adalah anak dari peluncur
        for nama in os.listdir(INSTANCE):
            if nama.endswith('.pid'):
                subprocess.run(['taskkill', '/PID', open(os.path.join(INSTANCE, nama)).read(), '/T', '/F'], capture_output=True)
        target_server.shutdown()
        for f in berkas:
            f.close()

    rekap.info['ulang_soket'] = len(L.ULANG_SOKET)
    rekap.info['durasi_menit'] = round((time.time() - mulai) / 60, 1)
    rekap.info['mode'] = ('cepat' if args.cepat else 'penuh') + ' · bagian ' + ''.join(sorted(args.bagian))
    with open(os.path.join(hasil, 'data.json'), 'w', encoding='utf-8') as f:
        json.dump({'info': rekap.info, 'baris': rekap.baris, 'tabel': rekap.tabel,
                   'bug': laporan.daftar_bug(rekap), 'batas': laporan.titik_batas(rekap),
                   'gambar': [(os.path.basename(g), k) for g, k in gambar]}, f, ensure_ascii=False, indent=1)
    with open(os.path.join(hasil, 'rekapitulasi.csv'), 'w', newline='', encoding='utf-8-sig') as f:
        w = csv.DictWriter(f, fieldnames=['id', 'kelompok', 'skenario', 'masukan', 'harapan', 'aktual', 'status'])
        w.writeheader()
        w.writerows(rekap.baris)
    docx = laporan.susun(rekap, gambar, hasil)
    if not args.simpan_db:
        hapus_database()
    gagal = sum(b['status'] == GAGAL for b in rekap.baris)
    print(f'\nSelesai {rekap.info["durasi_menit"]} menit: {len(rekap.baris)} skenario, {gagal} gagal.\nLaporan: {docx}')


if __name__ == '__main__':
    main()
