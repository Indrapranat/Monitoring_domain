"""Analisis access log untuk deteksi indikasi serangan (Iterasi 4).

Alur: log agent di server target mengirim baris access log mentah -> parse_line()
mengubahnya menjadi entri terstruktur sekaligus menandai request login dan pola
SQL injection -> app.py menghitung agregat per IP dalam jendela waktu (fakta)
-> rule engine (rules.py) mengevaluasi aturan keamanan S01-S04.

Modul ini tidak bergantung pada Flask/database agar mudah diuji.
"""
import re
from datetime import datetime
from urllib.parse import unquote_plus

# Format "combined" Apache/Nginx:
# 127.0.0.1 - - [24/Oct/2026:22:00:28 +0800] "GET /path?q=1 HTTP/1.1" 200 512 "-" "Mozilla/5.0"
COMBINED_LOG = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+)(?: [^"]*)?" '
    r'(?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<referer>[^"]*)" "(?P<user_agent>[^"]*)")?'
)

# Endpoint login yang umum dipakai aplikasi web (dicocokkan pada path tanpa query string)
LOGIN_PATH = re.compile(r'(login|signin|sign-in|wp-login\.php|auth|session)', re.IGNORECASE)

# Signature SQL injection sederhana (dicocokkan pada URL yang sudah di-decode, huruf kecil)
SQLI_SIGNATURES = [
    ('union select', re.compile(r'union(\s|/\*.*?\*/)+(all(\s|/\*.*?\*/)+)?select')),
    ("tautologi ' or 1=1", re.compile(r"'\s*(or|and)\s+'?\w+'?\s*(=|like)\s*'?\w+")),
    ('tautologi or 1=1', re.compile(r'\b(or|and)\s+(\d+)\s*=\s*\2\b')),
    ('komentar SQL setelah kutip', re.compile(r"'\s*(--|#|/\*)")),
    ('stacked query', re.compile(r';\s*(drop|delete|insert|update|alter|create|truncate)\s')),
    ('time-based', re.compile(r'\b(sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\(?')),
    ('information_schema', re.compile(r'information_schema|sysobjects|@@version')),
    ('select ... from', re.compile(r'\bselect\b.+\bfrom\b')),
]


def sqli_signature(path):
    """Nama signature SQL injection yang cocok pada URL, atau None."""
    decoded = path
    for _ in range(2):  # decode ganda untuk payload yang di-encode dua kali (%2527)
        decoded = unquote_plus(decoded)
    decoded = decoded.lower()
    for name, pattern in SQLI_SIGNATURES:
        if pattern.search(decoded):
            return name
    return None


def is_login_request(method, path):
    return method == 'POST' and bool(LOGIN_PATH.search(path.split('?', 1)[0]))


def parse_time(value):
    """'24/Oct/2026:22:00:28 +0800' -> datetime lokal tanpa zona waktu."""
    dt = datetime.strptime(value, '%d/%b/%Y:%H:%M:%S %z')
    return dt.astimezone().replace(tzinfo=None)


def parse_line(line):
    """Ubah satu baris log menjadi dict, atau None jika formatnya tidak dikenali."""
    match = COMBINED_LOG.match(line.strip())
    if not match:
        return None
    try:
        ts = parse_time(match['time'])
    except ValueError:
        return None
    path = match['path'][:512]
    signature = sqli_signature(path)
    return {
        'ip': match['ip'][:45],
        'ts': ts,
        'method': match['method'][:10],
        'path': path,
        'status': int(match['status']),
        'user_agent': (match['user_agent'] or '')[:255],
        'is_login': is_login_request(match['method'], path),
        'sqli': signature,
    }
