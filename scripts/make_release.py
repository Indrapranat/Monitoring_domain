"""Buat paket zip untuk dibagikan (kode + database), siap di-unzip lalu run.bat.

    env\\Scripts\\python.exe scripts\\make_release.py

Langkah:
  1. Dump database MySQL saat ini -> database/monitoring_domain.sql (untuk XAMPP di laptop tujuan)
  2. Salin data yang sama ke database/monitoring_domain.sqlite (cadangan jika tidak ada XAMPP)
  3. Zip: file yang dilacak git (isi terbaru di disk) + database/ + proposal.docx + .git
     TIDAK ikut: env/ (venv khusus laptop ini), .env (token & rahasia), log, backups/, dist/.
     Dengan --with-telegram: ikut .env berisi token & chat ID Telegram (SECRET_KEY tetap baru).
Hasil: dist/monitoring_domain_<tanggal>.zip
"""
import argparse
import os
import secrets
import subprocess
import sys
import zipfile
from datetime import datetime

from dotenv import dotenv_values

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, os.path.join(ROOT, 'app'))

from sqlalchemy import create_engine, select  # noqa: E402
from sqlalchemy.engine import make_url  # noqa: E402

import app as monitoring  # noqa: E402

DB_DIR = os.path.join(ROOT, 'database')
SQL_DUMP = os.path.join(DB_DIR, 'monitoring_domain.sql')
SQLITE_DB = os.path.join(DB_DIR, 'monitoring_domain.sqlite')
# Urutan mengikuti foreign key
TABLES = ['users', 'domains', 'rules', 'domain_history', 'incidents', 'access_logs', 'security_events',
          'priority_labels']
EXTRA_FILES = ['proposal.docx']


def log(msg):
    print(f"[rilis] {msg}", flush=True)


def dump_mysql(url):
    mysqldump = os.path.join(os.environ.get('XAMPP_DIR', r'C:\xampp'), 'mysql', 'bin', 'mysqldump.exe')
    if not os.path.isfile(mysqldump):
        mysqldump = 'mysqldump'
    cmd = [mysqldump, f'-h{url.host or "localhost"}', f'-P{url.port or 3306}', f'-u{url.username or "root"}',
           '--default-character-set=utf8mb4', '--single-transaction', '--skip-comments', url.database] + TABLES
    if url.password:
        cmd.insert(4, f'-p{url.password}')
    with open(SQL_DUMP, 'w', encoding='utf-8') as out:
        subprocess.run(cmd, stdout=out, check=True)
    log(f"Dump MySQL -> {os.path.relpath(SQL_DUMP, ROOT)} ({os.path.getsize(SQL_DUMP) // 1024} KB)")


def build_sqlite():
    if os.path.exists(SQLITE_DB):
        os.remove(SQLITE_DB)
    target = create_engine('sqlite:///' + SQLITE_DB.replace('\\', '/'))
    metadata = monitoring.db.metadata
    metadata.create_all(target)
    with monitoring.app.app_context():
        source = monitoring.db.engine
        with source.connect() as src, target.begin() as dst:
            for name in TABLES:
                table = metadata.tables[name]
                rows = [dict(r._mapping) for r in src.execute(select(*table.columns))]
                if name == 'users':  # SQLite memaksa username unik; akun ganda di MySQL lama dilewati
                    seen, unique = set(), []
                    for r in rows:
                        if r['username'] not in seen:
                            seen.add(r['username'])
                            unique.append(r)
                    if len(unique) < len(rows):
                        log(f"  users: {len(rows) - len(unique)} akun dengan username ganda tidak disalin ke SQLite")
                    rows = unique
                if rows:
                    dst.execute(table.insert(), rows)
                log(f"  {name}: {len(rows)} baris")
    target.dispose()
    log(f"Salinan SQLite -> {os.path.relpath(SQLITE_DB, ROOT)} ({os.path.getsize(SQLITE_DB) // 1024} KB)")


def release_files():
    tracked = subprocess.run(['git', 'ls-files', '-z'], cwd=ROOT, capture_output=True, check=True).stdout
    files = [f for f in tracked.decode('utf-8').split('\0') if f and os.path.isfile(os.path.join(ROOT, f))]
    files += [os.path.relpath(p, ROOT) for p in (SQL_DUMP, SQLITE_DB)]
    files += [f for f in EXTRA_FILES if os.path.isfile(os.path.join(ROOT, f))]
    for folder, _, names in os.walk(os.path.join(ROOT, '.git')):
        files += [os.path.relpath(os.path.join(folder, n), ROOT) for n in names]
    files = {f.replace('\\', '/') for f in files}
    blocked_dirs = ('env/', 'backups/', 'dist/')  # venv khusus laptop ini, backup lokal, rilis lama
    return sorted(f for f in files
                  if f != '.env' and not f.startswith(blocked_dirs) and not f.endswith('.log'))


def release_env():
    """Isi .env untuk paket: Telegram dari .env lokal, SECRET_KEY baru, sisanya dari .env.example."""
    local = dotenv_values(os.path.join(ROOT, '.env'))
    values = {
        'TELEGRAM_TOKEN': local.get('TELEGRAM_TOKEN') or '',
        'TELEGRAM_CHAT_ID': local.get('TELEGRAM_CHAT_ID') or '',
        'SECRET_KEY': secrets.token_hex(32),
    }
    if not values['TELEGRAM_TOKEN'] or not values['TELEGRAM_CHAT_ID']:
        sys.exit("TELEGRAM_TOKEN / TELEGRAM_CHAT_ID di .env kosong; tidak ada yang bisa disertakan.")
    lines = []
    with open(os.path.join(ROOT, '.env.example'), encoding='utf-8') as f:
        for line in f.read().splitlines():
            key = line.split('=', 1)[0].strip()
            lines.append(f"{key}={values[key]}" if key in values and not line.lstrip().startswith('#') else line)
    return '\n'.join(lines) + '\n'


def main():
    parser = argparse.ArgumentParser(description='Buat zip rilis Monitoring Domain.')
    parser.add_argument('--with-telegram', action='store_true',
                        help='Sertakan .env berisi TELEGRAM_TOKEN & TELEGRAM_CHAT_ID dari .env lokal. '
                             'Zip menjadi rahasia: bagikan hanya ke orang yang berhak atas bot tersebut.')
    args = parser.parse_args()
    env_content = release_env() if args.with_telegram else None

    os.makedirs(DB_DIR, exist_ok=True)
    url = make_url(monitoring.app.config['SQLALCHEMY_DATABASE_URI'])
    if url.get_backend_name() != 'mysql':
        sys.exit("DATABASE_URL di .env harus MySQL untuk membuat rilis.")
    dump_mysql(url)
    build_sqlite()

    os.makedirs(os.path.join(ROOT, 'dist'), exist_ok=True)
    zip_path = os.path.join(ROOT, 'dist', f"monitoring_domain_{datetime.now():%Y%m%d_%H%M}.zip")
    files = release_files()
    with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for f in files:
            z.write(os.path.join(ROOT, f), os.path.join('monitoring_domain', f))
        if env_content:
            z.writestr('monitoring_domain/.env', env_content)
    log(f"Zip -> {os.path.relpath(zip_path, ROOT)} ({len(files)} file, {os.path.getsize(zip_path) // 1024} KB)")
    if env_content:
        log("Termasuk .env dengan token Telegram: JANGAN bagikan zip ini ke publik.")


if __name__ == '__main__':
    main()
