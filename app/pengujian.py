"""Menjalankan skrip pengujian (evaluation/ketahanan) dari halaman web dan membaca hasilnya.

Pengujian berjalan sebagai proses terpisah dengan database `monitoring_uji`, Telegram tiruan,
dan sasaran yang terkunci ke 127.0.0.1. Modul ini tidak menerima alamat atau argumen bebas
dari pengguna: hanya jenis pengujian dari daftar JENIS.
"""
import json
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
SKRIP = os.path.join(ROOT, 'evaluation', 'ketahanan', 'uji_ketahanan.py')
HASIL = os.path.join(ROOT, 'evaluation', 'hasil')
INSTANCE = os.path.join(ROOT, 'instance')
BERKAS_STATUS = os.path.join(INSTANCE, 'pengujian.json')
BERKAS_LOG = os.path.join(INSTANCE, 'pengujian.log')
NAMA_FOLDER = re.compile(r'ketahanan_\d{8}_\d{6}\Z')
UNDUHAN = {'laporan': 'Laporan_Pengujian_Ketahanan.docx', 'csv': 'rekapitulasi.csv'}
PORT_UJI = (5055, 5056, 3399)
STATUS_UJI = ('Lulus', 'Gagal', 'Batas')
NAMA_KELOMPOK = {'C': 'Serangan', 'B': 'Bug', 'A': 'Beban'}

JENIS = {
    'serangan': dict(nama='Uji Serangan', bagian=['C'], ikon='bi-shield-exclamation', lama='± 1 menit',
                     ket='Brute force, flood, SQL injection, alarm palsu, dan serangan ke aplikasi ini sendiri.'),
    'bug': dict(nama='Cari Bug', bagian=['B'], ikon='bi-bug', lama='± 1 menit',
                ket='Masukan tidak wajar, Telegram gagal, jaringan dan database diputus.'),
    'beban': dict(nama='Uji Beban', bagian=['A'], ikon='bi-speedometer2', lama='± 8 menit',
                  ket='Ratusan domain, ribuan baris log, banyak pengguna, dan jutaan baris riwayat.'),
    'semua': dict(nama='Pengujian Lengkap', bagian=['C', 'B', 'A'], ikon='bi-clipboard2-check', lama='± 9 menit',
                  ket='Ketiga pengujian sekaligus dalam satu laporan. Dipakai sebagai bukti resmi.'),
}
PERKIRAAN = {'C': 81, 'B': 23, 'A': 36}  # jumlah skenario, untuk batang progres
PERKIRAAN_A_CEPAT = 11

_kunci = threading.Lock()
_proses = None


def _port_terbuka(port):
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(('127.0.0.1', port)) == 0


def kendala():
    """Alasan pengujian belum bisa dijalankan, atau None."""
    if not os.path.isfile(SKRIP):
        return 'Skrip pengujian (evaluation/ketahanan) tidak ditemukan.'
    if not _port_terbuka(3306):
        return 'MySQL belum menyala. Start MySQL di XAMPP Control Panel, lalu muat ulang halaman ini.'
    terpakai = [str(p) for p in PORT_UJI if _port_terbuka(p)]
    if terpakai:
        return f'Port uji {", ".join(terpakai)} sedang dipakai (mungkin pengujian lain masih berjalan dari terminal).'
    return None


def _proses_hidup(pid):
    if _proses is not None and _proses.pid == pid:
        return _proses.poll() is None
    if os.name == 'nt':
        import ctypes
        k32 = ctypes.windll.kernel32
        handle = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        kode = ctypes.c_ulong()
        k32.GetExitCodeProcess(handle, ctypes.byref(kode))
        k32.CloseHandle(handle)
        return kode.value == 259  # STILL_ACTIVE
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _baca_json(path):
    try:
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def _tulis_status(status):
    os.makedirs(INSTANCE, exist_ok=True)
    with open(BERKAS_STATUS, 'w', encoding='utf-8') as f:
        json.dump(status, f)


def _berjalan(status):
    return bool(status and not status.get('selesai') and _proses_hidup(status['pid']))


def mulai(jenis, cepat=False):
    """Jalankan pengujian di latar belakang. Return pesan kendala, atau None bila berhasil dimulai."""
    global _proses
    if jenis not in JENIS:
        return 'Jenis pengujian tidak dikenal.'
    with _kunci:
        if _berjalan(_baca_json(BERKAS_STATUS)):
            return 'Masih ada pengujian yang berjalan. Tunggu selesai atau hentikan dulu.'
        alasan = kendala()
        if alasan:
            return alasan
        nama = 'ketahanan_' + datetime.now().strftime('%Y%m%d_%H%M%S')
        if os.path.exists(os.path.join(HASIL, nama)):
            return 'Tunggu sebentar lalu coba lagi.'
        bagian = JENIS[jenis]['bagian']
        cepat = bool(cepat) and 'A' in bagian
        perintah = [sys.executable, '-u', SKRIP, '--nama', nama, '--bagian', *bagian] + (['--cepat'] if cepat else [])
        # variabel milik server Flask yang sedang berjalan tidak boleh diwariskan ke server uji
        env = {k: v for k, v in os.environ.items() if not k.startswith(('WERKZEUG_', 'UJI_'))}
        env['PYTHONIOENCODING'] = 'utf-8'
        os.makedirs(INSTANCE, exist_ok=True)
        opsi = {'creationflags': subprocess.CREATE_NO_WINDOW} if os.name == 'nt' else {'start_new_session': True}
        with open(BERKAS_LOG, 'wb') as log:
            _proses = subprocess.Popen(perintah, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                       cwd=ROOT, env=env, **opsi)
        _tulis_status({'pid': _proses.pid, 'nama': nama, 'jenis': jenis, 'cepat': cepat, 'mulai': time.time()})
    return None


def hentikan():
    """Hentikan pengujian beserta server uji turunannya. Return True bila ada yang dihentikan."""
    with _kunci:
        status = _baca_json(BERKAS_STATUS)
        if not _berjalan(status):
            return False
        if os.name == 'nt':
            subprocess.run(['taskkill', '/PID', str(status['pid']), '/T', '/F'], capture_output=True)
        else:
            os.killpg(status['pid'], signal.SIGTERM)
        if _proses is not None and _proses.pid == status['pid']:
            _proses.wait(timeout=15)
        status.update(selesai=True, dihentikan=True)
        _tulis_status(status)
    return True


def _baris_progres(nama):
    baris = []
    try:
        with open(os.path.join(HASIL, nama, 'progres.jsonl'), encoding='utf-8') as f:
            for teks in f:
                try:
                    baris.append(json.loads(teks))
                except ValueError:
                    pass  # baris yang sedang ditulis
    except OSError:
        pass
    return baris


def hitung(baris):
    return {s: sum(b['status'] == s for b in baris) for s in STATUS_UJI}


def keadaan():
    """Keadaan pengujian terakhir yang dimulai dari web, untuk dipantau halaman."""
    status = _baca_json(BERKAS_STATUS)
    if not status:
        return {'ada': False, 'berjalan': False}
    berjalan = _berjalan(status)
    folder = os.path.join(HASIL, status['nama'])
    hasil_ada = not berjalan and os.path.isfile(os.path.join(folder, 'data.json'))
    gagal_jalan = not berjalan and not hasil_ada and not status.get('dihentikan')
    baris = _baris_progres(status['nama'])
    bagian = JENIS[status['jenis']]['bagian']
    perkiraan = sum(PERKIRAAN_A_CEPAT if b == 'A' and status.get('cepat') else PERKIRAAN[b] for b in bagian)
    log = []
    if gagal_jalan:
        try:
            with open(BERKAS_LOG, encoding='utf-8', errors='replace') as f:
                log = [t.rstrip()[:300] for t in f.readlines()[-12:]]
        except OSError:
            pass
    return {
        'ada': True, 'berjalan': berjalan, 'hasil_ada': hasil_ada, 'gagal_jalan': gagal_jalan,
        'dihentikan': bool(status.get('dihentikan')), 'nama': status['nama'],
        'jenis': JENIS[status['jenis']]['nama'], 'durasi': int(time.time() - status['mulai']) if berjalan else None,
        'selesai': len(baris), 'perkiraan': max(perkiraan, len(baris)), 'jumlah': hitung(baris),
        'kelompok': NAMA_KELOMPOK.get(baris[-1]['kelompok']) if baris else None,
        'terbaru': [{k: b[k] for k in ('id', 'skenario', 'aktual', 'status')} for b in reversed(baris[-12:])],
        'log': log,
    }


def muat(nama):
    """Isi data.json satu hasil pengujian, atau None."""
    if not nama or not NAMA_FOLDER.match(nama):
        return None
    folder = os.path.join(HASIL, nama)
    data = _baca_json(os.path.join(folder, 'data.json'))
    if data is None:
        return None
    info = data.get('info', {})
    bagian = [k for k in ('C', 'B', 'A') if any(b['kelompok'] == k for b in data['baris'])]
    try:
        waktu = datetime.strptime(nama, 'ketahanan_%Y%m%d_%H%M%S')
    except ValueError:
        return None
    data.update(
        nama=nama, waktu=waktu, jumlah=hitung(data['baris']), durasi=info.get('durasi_menit'),
        galat=bool(info.get('galat_penguji')), cakupan=' + '.join(NAMA_KELOMPOK[k] for k in bagian) or '-',
        cepat=str(info.get('mode', '')).startswith('cepat'),
        unduhan=[j for j, f in UNDUHAN.items() if os.path.isfile(os.path.join(folder, f))])
    data.setdefault('bug', [])
    data.setdefault('batas', [])
    return data


def riwayat(batas=20):
    try:
        daftar = sorted((n for n in os.listdir(HASIL) if NAMA_FOLDER.match(n)), reverse=True)
    except OSError:
        return []
    hasil = []
    for nama in daftar:
        data = muat(nama)
        if data:
            hasil.append(data)
        if len(hasil) >= batas:
            break
    return hasil


def bandingkan(lama, baru):
    """Perbedaan status per skenario antara dua hasil (mis. sebelum dan sesudah perbaikan)."""
    sebelum = {b['id']: b for b in lama['baris']}
    sesudah = {b['id']: b for b in baru['baris']}
    bersama = [i for i in sesudah if i in sebelum]
    berubah = [{'id': i, 'skenario': sesudah[i]['skenario'], 'sebelum': sebelum[i]['status'], 'sesudah': sesudah[i]['status'],
                'aktual_sebelum': sebelum[i]['aktual'], 'aktual_sesudah': sesudah[i]['aktual']}
               for i in bersama if sebelum[i]['status'] != sesudah[i]['status']]
    return {
        'bersama': len(bersama), 'berubah': berubah,
        'diperbaiki': sum(b['sebelum'] == 'Gagal' for b in berubah),
        'memburuk': sum(b['sesudah'] == 'Gagal' for b in berubah),
        'tidak_dibandingkan': len(set(sebelum) ^ set(sesudah)),
    }
