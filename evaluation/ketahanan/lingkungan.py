"""Lingkungan uji terisolasi untuk pengujian beban, bug, dan ketahanan serangan.

Aman terhadap data asli:
  - database MySQL terpisah `monitoring_uji` (dibuat ulang setiap pengujian),
  - notifikasi Telegram diganti pencatat tiruan (tidak ada pesan terkirim),
  - folder instance/ (model, logo) dialihkan ke folder sementara,
  - semua target hanya 127.0.0.1; domain asli tidak pernah dihubungi.
"""
import os
import socket
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
HERE = os.path.dirname(os.path.abspath(__file__))
DB_NAME = 'monitoring_uji'
DB_URL = f'mysql+pymysql://root:@127.0.0.1:3306/{DB_NAME}'
PORT_SERVER = 5055
PORT_SERVER_PROXY = 5056
PORT_PROXY_DB = 3399
BASE = f'http://127.0.0.1:{PORT_SERVER}'
TOKEN = 'token-uji-ketahanan'
USER, PASSWORD = 'penguji', 'sandi-uji-12345'
ULANG_SOKET = []  # satu isian per ulang-coba, dicantumkan di laporan


def _pasang_ulang_soket():
    """Windows sesekali gagal membuka soket baru ke 127.0.0.1 (WinError 10048) setelah ribuan koneksi uji.
    Request belum terkirim sehingga aman diulang. Hanya berlaku untuk request penguji ke server uji."""
    from requests.adapters import HTTPAdapter
    asli = HTTPAdapter.send

    def kirim_dengan_ulang(self, request, *a, **k):
        for ke in range(60):
            try:
                return asli(self, request, *a, **k)
            except requests.ConnectionError as e:
                ke_server_uji = request.url.startswith((BASE, f'http://127.0.0.1:{PORT_SERVER_PROXY}'))
                if ke == 59 or not ke_server_uji or 'WinError 10048' not in str(e):
                    raise
                ULANG_SOKET.append(1)
                time.sleep(0.5)
    HTTPAdapter.send = kirim_dengan_ulang


_pasang_ulang_soket()


def siapkan_env(db_url=DB_URL, instance=None):
    """Pasang variabel lingkungan SEBELUM aplikasi di-import (mengalahkan isi .env)."""
    instance = instance or os.environ.get('UJI_INSTANCE') or tempfile.mkdtemp(prefix='uji-ketahanan-')
    os.environ.update({
        'UJI_INSTANCE': instance, 'DATABASE_URL': db_url, 'TELEGRAM_TOKEN': '', 'TELEGRAM_CHAT_ID': '',
        'DEV_MODE': 'false', 'SECRET_KEY': 'kunci-khusus-pengujian', 'SEED_DOMAINS': 'false',
        'CHECK_INTERVAL_SECONDS': '60', 'REQUEST_TIMEOUT_SECONDS': '10', 'CONFIRM_CHECKS': '3',
        'MAX_WORKERS': '10', 'CRS_PARANOIA_LEVEL': '2', 'SECURITY_COOLDOWN_MINUTES': '10',
    })
    return instance


def muat_aplikasi():
    """Import app.py dalam lingkungan uji. Return (modul app, daftar pesan Telegram tiruan)."""
    import logging
    sys.path.insert(0, os.path.join(ROOT, 'app'))
    import app as m
    assert m.app.config['SQLALCHEMY_DATABASE_URI'].endswith(DB_NAME), 'database uji tidak terpasang'
    assert not m.TELEGRAM_TOKEN, 'Telegram harus nonaktif saat pengujian'
    instance = os.environ['UJI_INSTANCE']
    m.INSTANCE_DIR = instance
    m.PRIORITY_MODEL_FILE = os.path.join(instance, 'priority_model.joblib')
    m.logos.CACHE_DIR = os.path.join(instance, 'logos')
    pesan = []

    def telegram_tiruan(message):
        pesan.append(message)
        return True
    m.send_telegram_notification = telegram_tiruan
    logging.getLogger().setLevel(logging.CRITICAL)
    return m, pesan


def port_terbuka(port):
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=0.5):
            return True
    except OSError:
        return False


def tunggu_port(port, detik=40):
    batas = time.time() + detik
    while time.time() < batas:
        if port_terbuka(port):
            return
        time.sleep(0.3)
    raise RuntimeError(f'Port {port} tidak siap')


# ------------------------------------------------------------------ situs target lokal
class _Target(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path.startswith('/gantung'):
            time.sleep(15)  # melebihi timeout aplikasi (10 detik)
        try:
            self.send_response(200)
            self.send_header('Content-Length', '2')
            self.end_headers()
            self.wfile.write(b'ok')
        except OSError:
            pass


class _TargetServer(ThreadingHTTPServer):
    request_queue_size = 512
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


def mulai_target():
    server = _TargetServer(('127.0.0.1', 0), _Target)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f'http://127.0.0.1:{server.server_port}'


# ------------------------------------------------------------------ proxy database (untuk uji putus koneksi)
class ProxyDatabase:
    def __init__(self, port=PORT_PROXY_DB):
        self.port, self.aktif, self.koneksi = port, True, []
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(('127.0.0.1', port))
        self.sock.listen(100)
        threading.Thread(target=self._terima, daemon=True).start()

    def _terima(self):
        while True:
            try:
                klien, _ = self.sock.accept()
            except OSError:
                return
            if not self.aktif:
                klien.close()
                continue
            hulu = socket.create_connection(('127.0.0.1', 3306))
            self.koneksi += [klien, hulu]
            for a, b in ((klien, hulu), (hulu, klien)):
                threading.Thread(target=self._salin, args=(a, b), daemon=True).start()

    @staticmethod
    def _salin(a, b):
        try:
            while data := a.recv(65536):
                b.sendall(data)
        except OSError:
            pass
        for s in (a, b):
            try:
                s.close()
            except OSError:
                pass

    def putus(self):
        self.aktif = False
        for s in self.koneksi:
            try:
                s.shutdown(socket.SHUT_RDWR)
                s.close()
            except OSError:
                pass
        self.koneksi = []

    def pulih(self):
        self.aktif = True


# ------------------------------------------------------------------ alat bantu data & HTTP
def kosongkan(m, tabel=('priority_labels', 'security_events', 'access_logs', 'incidents', 'domain_history', 'domains')):
    from sqlalchemy import text
    m.db.session.rollback()
    m.db.session.execute(text('SET FOREIGN_KEY_CHECKS=0'))
    for t in tabel:
        m.db.session.execute(text(f'TRUNCATE TABLE {t}'))
    m.db.session.execute(text('SET FOREIGN_KEY_CHECKS=1'))
    m.db.session.commit()
    m.db.session.remove()


def buat_domain(m, url='http://127.0.0.1:9/uji', nomor=1, token=TOKEN):
    d = m.Domain(nomor=nomor, nama=url, status='Normal', fail_streak=0, agent_token=token)
    m.db.session.add(d)
    m.db.session.commit()
    return d


def baris_log(ip='198.51.100.1', ts=None, method='GET', path='/', status=200, ua='Mozilla/5.0', referer='-'):
    stamp = (ts or datetime.now()).astimezone().strftime('%d/%b/%Y:%H:%M:%S %z')
    return f'{ip} - - [{stamp}] "{method} {path} HTTP/1.1" {status} 512 "{referer}" "{ua}"'


def deret(jumlah, rentang_detik, mulai=None, **kw):
    """Sejumlah baris log berjarak merata dalam rentang waktu tertentu."""
    mulai = mulai or (datetime.now() - timedelta(seconds=rentang_detik + 5))
    langkah = rentang_detik / max(1, jumlah)
    return [baris_log(ts=mulai + timedelta(seconds=i * langkah), **kw) for i in range(jumlah)]


def kirim(lines, token=TOKEN, base=BASE, timeout=900):
    """POST ke API agent. Return (kode_http, json|None, detik)."""
    t = time.perf_counter()
    try:
        r = requests.post(base + '/api/agent/ingest', json={'lines': lines}, headers={'X-Agent-Token': token},
                          timeout=timeout)
    except requests.RequestException as e:
        return 0, {'error': type(e).__name__}, time.perf_counter() - t
    try:
        body = r.json()
    except ValueError:
        body = None
    return r.status_code, body, time.perf_counter() - t


def aturan_terpicu(m, ip):
    m.db.session.rollback()
    return sorted({e.rule_code for e in m.SecurityEvent.query.filter_by(ip=ip)})


def sesi_login(base=BASE):
    s = requests.Session()
    page = s.get(base + '/login', timeout=30).text
    token = page.split('name="csrf_token" value="', 1)[1].split('"', 1)[0]
    r = s.post(base + '/login', data={'csrf_token': token, 'username': USER, 'password': PASSWORD},
               timeout=120, allow_redirects=False)
    assert r.status_code == 302, f'login penguji gagal ({r.status_code})'
    return s


def token_csrf(sesi, path='/add_domain', base=BASE):
    page = sesi.get(base + path, timeout=300).text
    return page.split('<meta name="csrf-token" content="', 1)[1].split('"', 1)[0]
