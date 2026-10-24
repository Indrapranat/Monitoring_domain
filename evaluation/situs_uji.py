"""Situs uji untuk evaluasi (Iterasi 5).

Website kecil yang kondisinya bisa diubah (fault injection) dan menulis access log
format "combined" seperti Apache, sehingga bisa dipantau monitoring dan log agent.

    python evaluation/situs_uji.py --port 8081 --log evaluation/situs_uji_access.log

Ubah kondisi (hanya dari localhost):
    http://127.0.0.1:8081/__mode?set=error500

Mode: normal, lambat_ringan (2 dtk), lambat (4 dtk), error404, error500, error503,
      timeout (diam 15 dtk), mati (koneksi diputus tanpa respons).
Header X-Forwarded-For dipakai sebagai IP klien di log, agar simulasi bisa
meniru banyak pengunjung/penyerang dari satu komputer.
"""
import argparse
import json
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

MODES = {
    'normal': {},
    'lambat_ringan': {'delay': 2},
    'lambat': {'delay': 4},
    'error404': {'status': 404},
    'error500': {'status': 500},
    'error503': {'status': 503},
    'timeout': {'delay': 15},
    'mati': {'drop': True},
}

PAGE = """<!doctype html><html lang="id"><head><meta charset="utf-8"><title>{title}</title></head>
<body><h1>{title}</h1>{body}<p><a href="/">Beranda</a> · <a href="/produk?id=1">Produk</a> ·
<a href="/berita/1">Berita</a> · <a href="/login">Login</a></p></body></html>"""


class TestSiteHandler(BaseHTTPRequestHandler):
    server_version = 'SitusUji/1.0'
    state = {'mode': 'normal'}
    log_path = 'situs_uji_access.log'
    log_lock = threading.Lock()

    def log_message(self, *args):  # matikan log bawaan ke stderr
        pass

    def do_GET(self):
        self.handle_request('GET')

    def do_POST(self):
        length = int(self.headers.get('Content-Length') or 0)
        self.rfile.read(length)
        self.handle_request('POST')

    def handle_request(self, method):
        url = urlparse(self.path)
        if url.path == '/__mode':
            if self.client_address[0] not in ('127.0.0.1', '::1'):
                return self.reply(403, 'forbidden', log=False)
            mode = parse_qs(url.query).get('set', [None])[0]
            if mode in MODES:
                self.state['mode'] = mode
            return self.reply(200, json.dumps({'mode': self.state['mode']}), 'application/json', log=False)

        fault = MODES[self.state['mode']]
        if fault.get('drop'):
            self.close_connection = True
            return  # tidak menulis respons apa pun -> klien menerima koneksi terputus
        if fault.get('delay'):
            time.sleep(fault['delay'])
        if fault.get('status'):
            return self.reply(fault['status'], PAGE.format(title=f"Error {fault['status']}", body=''))

        if url.path == '/':
            return self.reply(200, PAGE.format(title='Situs Uji', body='<p>Halaman beranda.</p>'))
        if url.path == '/login' and method == 'GET':
            return self.reply(200, PAGE.format(title='Login', body='<form method="post"><input name="u">'
                                               '<input name="p" type="password"><button>Masuk</button></form>'))
        if url.path == '/login':
            # Seperti banyak aplikasi web: login gagal tetap HTTP 200 dengan pesan error
            return self.reply(200, PAGE.format(title='Login', body='<p>Username atau password salah.</p>'))
        if url.path in ('/produk', '/cari') or url.path.startswith('/berita/'):
            return self.reply(200, PAGE.format(title='Konten', body=f'<p>{url.query[:50]}</p>'))
        return self.reply(404, PAGE.format(title='Tidak ditemukan', body=''))

    def reply(self, status, body, content_type='text/html; charset=utf-8', log=True):
        data = body.encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        if log:
            self.write_access_log(status, len(data))

    def write_access_log(self, status, size):
        ip = (self.headers.get('X-Forwarded-For') or self.client_address[0]).split(',')[0].strip()
        stamp = datetime.now().astimezone().strftime('%d/%b/%Y:%H:%M:%S %z')
        referer = self.headers.get('Referer', '-')
        agent = (self.headers.get('User-Agent') or '-').replace('"', "'")
        line = (f'{ip} - - [{stamp}] "{self.command} {self.path} {self.request_version}" '
                f'{status} {size} "{referer}" "{agent}"\n')
        with self.log_lock, open(self.log_path, 'a', encoding='utf-8') as f:
            f.write(line)


def main():
    parser = argparse.ArgumentParser(description='Situs uji untuk evaluasi monitoring.')
    parser.add_argument('--port', type=int, default=8081)
    parser.add_argument('--log', default='evaluation/situs_uji_access.log')
    parser.add_argument('--mode', default='normal', choices=MODES)
    args = parser.parse_args()

    TestSiteHandler.log_path = args.log
    TestSiteHandler.state['mode'] = args.mode
    open(args.log, 'a').close()  # pastikan file log ada sebelum log agent dijalankan
    server = ThreadingHTTPServer(('127.0.0.1', args.port), TestSiteHandler)
    server.daemon_threads = True
    print(f"Situs uji berjalan di http://127.0.0.1:{args.port} (mode {args.mode}), log: {args.log}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == '__main__':
    main()
