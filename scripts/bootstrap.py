"""Pemasang & peluncur otomatis Monitoring Domain (dipanggil oleh run.bat / run.sh).

Tahap 1 (Python sistem, pustaka standar saja):
  - cek versi Python (minimal 3.9)
  - buat virtual environment `env/`, atau buat ulang jika rusak/beda versi Python
  - pasang dependensi: versi teruji (requirements-lock.txt), jika gagal pakai versi
    terbaru yang kompatibel (requirements.txt) -> aman untuk Python yang lebih baru
  - buat `.env` dari `.env.example` dengan SECRET_KEY acak
Tahap 2 (Python di dalam env/):
  - MySQL/XAMPP tersedia -> nyalakan bila perlu, buat & isi database dari database/monitoring_domain.sql
  - tidak tersedia -> pakai salinan SQLite database/monitoring_domain.sqlite
  - pilih port kosong, buka browser, jalankan aplikasi

Opsi: --setup-only (siapkan saja, jangan jalankan), --reinstall (pasang ulang dependensi),
      --sqlite (paksa SQLite), --no-browser.
"""
import hashlib
import os
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
import webbrowser

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
VENV = os.path.join(ROOT, 'env')
WINDOWS = os.name == 'nt'
VENV_PY = os.path.join(VENV, 'Scripts' if WINDOWS else 'bin', 'python.exe' if WINDOWS else 'python')
STAMP = os.path.join(VENV, '.deps-stamp')
ENV_FILE = os.path.join(ROOT, '.env')
SQL_DUMP = os.path.join(ROOT, 'database', 'monitoring_domain.sql')
SQLITE_DB = os.path.join(ROOT, 'database', 'monitoring_domain.sqlite')
MIN_PYTHON = (3, 9)
IMPORT_CHECK = 'import flask, flask_sqlalchemy, flask_wtf, sqlalchemy, pymysql, apscheduler, requests, dotenv, sklearn'


def say(msg):
    print(f"[setup] {msg}", flush=True)


def fail(msg):
    print(f"\n[GAGAL] {msg}\n", flush=True)
    sys.exit(1)


def run(cmd, **kwargs):
    return subprocess.run(cmd, cwd=ROOT, **kwargs).returncode == 0


# ------------------------------------------------------------------
# Tahap 1: Python, venv, dependensi, .env
# ------------------------------------------------------------------
def deps_fingerprint():
    h = hashlib.sha256(sys.version.encode())
    for name in ('requirements.txt', 'requirements-lock.txt'):
        with open(os.path.join(ROOT, name), 'rb') as f:
            h.update(f.read())
    return h.hexdigest()


def venv_healthy():
    """venv ada, bisa dijalankan, dan dibuat dari versi Python yang sama."""
    if not os.path.isfile(VENV_PY):
        return False
    try:
        out = subprocess.run([VENV_PY, '-c', 'import sys; print(sys.version_info[:2])'],
                             capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return out.returncode == 0 and out.stdout.strip() == str(sys.version_info[:2])


def ensure_venv():
    if venv_healthy():
        return
    if os.path.exists(VENV):
        say("Virtual environment lama tidak cocok/rusak, dibuat ulang...")
        shutil.rmtree(VENV, ignore_errors=True)
    say(f"Membuat virtual environment (Python {sys.version.split()[0]})...")
    if not run([sys.executable, '-m', 'venv', VENV]):
        fail("Gagal membuat virtual environment. Pastikan Python terpasang lengkap (dengan modul venv).")


def install_deps(force=False):
    fingerprint = deps_fingerprint()
    if not force and os.path.isfile(STAMP) and open(STAMP).read() == fingerprint:
        if run([VENV_PY, '-c', IMPORT_CHECK], capture_output=True):
            return  # sudah terpasang dan tidak ada perubahan
    say("Memasang dependensi (butuh internet, sekali saja)...")
    run([VENV_PY, '-m', 'pip', 'install', '--disable-pip-version-check', '-q', '--upgrade', 'pip'])
    pip = [VENV_PY, '-m', 'pip', 'install', '--disable-pip-version-check', '-q']
    ok = run(pip + ['-r', 'requirements-lock.txt']) and run([VENV_PY, '-c', IMPORT_CHECK], capture_output=True)
    if not ok:
        say("Versi teruji tidak cocok dengan Python/OS ini, memasang versi terbaru yang kompatibel...")
        ok = run(pip + ['--upgrade', '-r', 'requirements.txt']) and run([VENV_PY, '-c', IMPORT_CHECK])
    if not ok:
        fail("Dependensi gagal dipasang. Periksa koneksi internet, lalu jalankan lagi: run.bat --reinstall")
    with open(STAMP, 'w') as f:
        f.write(fingerprint)
    say("Dependensi siap.")


def read_env():
    values = {}
    if os.path.isfile(ENV_FILE):
        with open(ENV_FILE, encoding='utf-8') as f:
            for line in f:
                if '=' in line and not line.lstrip().startswith('#'):
                    key, value = line.split('=', 1)
                    values[key.strip()] = value.split(' #')[0].strip()
    return values


def set_env_value(key, value):
    lines, found = [], False
    if os.path.isfile(ENV_FILE):
        with open(ENV_FILE, encoding='utf-8') as f:
            lines = f.read().splitlines()
    for i, line in enumerate(lines):
        if line.split('=', 1)[0].strip() == key and not line.lstrip().startswith('#'):
            lines[i] = f"{key}={value}"
            found = True
    if not found:
        lines.append(f"{key}={value}")
    with open(ENV_FILE, 'w', encoding='utf-8') as f:
        f.write('\n'.join(lines) + '\n')


def ensure_env_file():
    if os.path.isfile(ENV_FILE):
        return
    say("Membuat .env dari .env.example ...")
    shutil.copyfile(os.path.join(ROOT, '.env.example'), ENV_FILE)
    set_env_value('SECRET_KEY', secrets.token_hex(32))
    # Placeholder Telegram dikosongkan: aplikasi berjalan tanpa notifikasi sampai diisi
    for key in ('TELEGRAM_TOKEN', 'TELEGRAM_CHAT_ID'):
        if read_env().get(key, '').startswith('isi_'):
            set_env_value(key, '')


def stage1(args):
    if sys.version_info < MIN_PYTHON:
        fail(f"Butuh Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]} atau lebih baru (terpasang {sys.version.split()[0]}).")
    say(f"Python {sys.version.split()[0]} di {sys.executable}")
    ensure_venv()
    install_deps(force='--reinstall' in args)
    ensure_env_file()
    # Lanjut ke tahap 2 memakai Python di dalam venv
    try:
        sys.exit(subprocess.call([VENV_PY, os.path.abspath(__file__), '--stage2'] + args, cwd=ROOT))
    except KeyboardInterrupt:
        sys.exit(0)


# ------------------------------------------------------------------
# Tahap 2: database & menjalankan aplikasi (di dalam venv)
# ------------------------------------------------------------------
def port_open(host, port, timeout=1.0):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def start_xampp_mysql(host, port):
    if not WINDOWS:
        return False
    xampp = os.environ.get('XAMPP_DIR', r'C:\xampp')
    starter = os.path.join(xampp, 'mysql_start.bat')
    if not os.path.isfile(starter):
        return False
    say(f"Menyalakan MySQL XAMPP ({xampp}) ...")
    subprocess.Popen(['cmd', '/c', 'start', '"MySQL XAMPP"', '/min', starter], cwd=xampp)
    for _ in range(30):
        time.sleep(1)
        if port_open(host, port):
            return True
    return False


def import_sql_dump(connection_args, database):
    import pymysql
    conn = pymysql.connect(**connection_args, charset='utf8mb4', autocommit=True)
    with conn.cursor() as cur:
        cur.execute(f"CREATE DATABASE IF NOT EXISTS `{database}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")
        cur.execute(f"USE `{database}`")
        statement = []
        with open(SQL_DUMP, encoding='utf-8') as f:
            for line in f:
                if not statement and (line.startswith('--') or not line.strip()):
                    continue
                statement.append(line)
                if line.rstrip().endswith(';'):
                    cur.execute(''.join(statement))
                    statement = []
    conn.close()


def use_sqlite(reason):
    say(f"{reason} -> memakai database SQLite bawaan (tanpa XAMPP).")
    if not os.path.isfile(SQLITE_DB):
        say("Salinan SQLite tidak ada; database kosong akan dibuat otomatis.")
        os.makedirs(os.path.dirname(SQLITE_DB), exist_ok=True)
    set_env_value('DATABASE_URL', 'sqlite:///database/monitoring_domain.sqlite')  # relatif ke folder project
    say("Untuk kembali ke MySQL nanti: ubah DATABASE_URL di .env menjadi "
        "mysql+pymysql://root:@localhost/monitoring_domain")


def ensure_database(force_sqlite=False):
    from sqlalchemy.engine import make_url

    url_text = read_env().get('DATABASE_URL') or 'mysql+pymysql://root:@localhost/monitoring_domain'
    if force_sqlite:
        return use_sqlite("Opsi --sqlite dipakai")
    url = make_url(url_text)
    if url.get_backend_name() == 'sqlite':
        say(f"Database: SQLite ({url.database})")
        if not os.path.isfile(os.path.join(ROOT, url.database or '')) and not os.path.isfile(url.database or ''):
            say("File SQLite belum ada; database kosong akan dibuat otomatis.")
        return
    if url.get_backend_name() != 'mysql':
        return

    host, port = url.host or 'localhost', url.port or 3306
    if not port_open(host, port) and not start_xampp_mysql(host, port):
        return use_sqlite("MySQL tidak ditemukan/tidak menyala")

    import pymysql
    connection_args = {'host': host, 'port': port, 'user': url.username or 'root', 'password': url.password or ''}
    try:
        conn = pymysql.connect(**connection_args)
    except pymysql.err.OperationalError as e:
        return use_sqlite(f"Tidak bisa login ke MySQL ({e.args[-1]})")
    with conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=%s AND table_name='domains'",
                    (url.database,))
        exists = cur.fetchone()[0] > 0
    conn.close()

    if exists:
        say(f"Database MySQL '{url.database}' sudah ada, dipakai apa adanya.")
    elif os.path.isfile(SQL_DUMP):
        say(f"Membuat database MySQL '{url.database}' dari database/monitoring_domain.sql ...")
        import_sql_dump(connection_args, url.database)
        say("Data berhasil di-import.")
    else:
        say(f"Database '{url.database}' akan dibuat kosong oleh aplikasi.")


def free_port(preferred):
    for port in range(preferred, preferred + 20):
        if not port_open('127.0.0.1', port, timeout=0.3):
            return port
    fail(f"Port {preferred}-{preferred + 19} terpakai semua.")


def stage2(args):
    ensure_database(force_sqlite='--sqlite' in args)
    if '--setup-only' in args:
        say("Persiapan selesai (--setup-only).")
        return 0

    env = dict(os.environ)
    preferred = int(read_env().get('PORT') or 5000)
    port = free_port(preferred)
    if port != preferred:
        say(f"Port {preferred} sedang dipakai, memakai port {port}.")
    env['PORT'] = str(port)
    url = f"http://127.0.0.1:{port}/"

    if '--no-browser' not in args:
        def open_browser():
            for _ in range(60):
                if port_open('127.0.0.1', port, timeout=0.5):
                    webbrowser.open(url)
                    return
                time.sleep(1)
        threading.Thread(target=open_browser, daemon=True).start()

    print(f"\n  Aplikasi berjalan di {url}  (tekan Ctrl+C untuk berhenti)\n", flush=True)
    # Catat port & PID untuk launcher web (index.php): tahu kapan siap dan bisa menghentikan aplikasi
    instance = os.path.join(ROOT, 'instance')
    os.makedirs(instance, exist_ok=True)
    port_file, pid_file = os.path.join(instance, 'app.port'), os.path.join(instance, 'app.pid')
    with open(port_file, 'w') as f:
        f.write(str(port))
    with open(pid_file, 'w') as f:
        f.write(str(os.getpid()))
    try:
        return subprocess.call([VENV_PY, os.path.join('app', 'app.py')], cwd=ROOT, env=env)
    except KeyboardInterrupt:
        return 0
    finally:
        for path in (port_file, pid_file):
            try:
                os.remove(path)
            except OSError:
                pass


if __name__ == '__main__':
    argv = sys.argv[1:]
    if '--stage2' in argv:
        argv.remove('--stage2')
        sys.exit(stage2(argv))
    stage1(argv)
