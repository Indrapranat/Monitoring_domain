"""Analisis access log untuk deteksi indikasi serangan.

Alur: log agent di server target mengirim baris access log mentah -> parse_line()
mengubahnya menjadi entri terstruktur sekaligus menandai request login dan
SQL injection -> app.py menghitung agregat per IP dalam jendela waktu (fakta)
-> rule engine (rules.py) mengevaluasi aturan keamanan S01-S04.

SQL injection dideteksi dengan rule resmi OWASP Core Rule Set (CRS) 942
(app/data/crs/, Apache License 2.0). Engine di bawah meniru cara ModSecurity
menjalankan rule tersebut pada data yang tersedia di access log.

Modul ini tidak bergantung pada Flask/database agar mudah diuji.
"""
import json
import os
import re
from datetime import datetime
from urllib.parse import parse_qsl, unquote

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

# ------------------------------------------------------------------
# OWASP CRS 942 (SQL injection)
# ------------------------------------------------------------------
CRS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data', 'crs', 'crs_942_sqli.json')
MAX_VALUE_LENGTH = 4096  # batasi panjang input agar regex tetap cepat


def _url_decode_uni(value):
    """t:urlDecodeUni ModSecurity: %XX, %uXXXX (termasuk huruf full-width), dan '+' -> spasi."""
    def unicode_escape(m):
        code = int(m.group(1), 16)
        if 0xFF01 <= code <= 0xFF5E:  # huruf full-width -> ASCII
            return chr(code - 0xFEE0)
        return chr(code & 0xFF)
    value = re.sub(r'%[uU]([0-9a-fA-F]{4})', unicode_escape, value)
    value = re.sub(r'%([0-9a-fA-F]{2})', lambda m: chr(int(m.group(1), 16)), value)
    return value.replace('+', ' ')


def _utf8_to_unicode(value):
    """t:utf8toUnicode: urutan byte UTF-8 -> notasi %uHHHH."""
    def convert(m):
        try:
            return ''.join(f'%u{ord(c):04x}' for c in m.group(0).encode('latin-1').decode('utf-8'))
        except UnicodeDecodeError:
            return m.group(0)
    return re.sub(r'[\xc0-\xf7][\x80-\xbf]+', convert, value)


def _replace_comments(value):
    """t:replaceComments: /* ... */ (juga yang tidak ditutup) -> satu spasi."""
    return re.sub(r'/\*.*?(?:\*/|$)', ' ', value, flags=re.S)


def _remove_comments_char(value):
    """t:removeCommentsChar: hapus /*, */, --, dan #."""
    for token in ('/*', '*/', '--', '#'):
        value = value.replace(token, '')
    return value


TRANSFORMS = {
    'urlDecodeUni': _url_decode_uni,
    'utf8toUnicode': _utf8_to_unicode,
    'replaceComments': _replace_comments,
    'removeCommentsChar': _remove_comments_char,
    'removeNulls': lambda v: v.replace('\x00', ''),
    'removeWhitespace': lambda v: re.sub(r'\s', '', v),
}


def _load_crs():
    with open(CRS_FILE, encoding='utf-8') as f:
        data = json.load(f)
    for rule in data['rules']:
        for op in [rule] + rule['chain']:
            if op['operator'] == '@rx':
                op['compiled'] = re.compile(op.get('python_pattern', op['argument']))
        rule['exclude_names'] = [re.compile(t.split(':/', 1)[1].rstrip('/'))
                                 for t in rule['targets'] if t.startswith('!ARGS_NAMES:/')]
    return data


CRS = _load_crs()
CRS_RULES = {r['id']: r for r in CRS['rules']}
def paranoia_level():
    """Tingkat paranoia CRS dari .env (1-4). Bawaan 2: di CRS, PL1 bergantung pada rule 942100
    (libinjection) untuk serangan tautologi seperti ' OR '1'='1, dan rule itu tidak tersedia di sini."""
    raw = (os.getenv('CRS_PARANOIA_LEVEL') or '').split('#')[0].strip()
    return max(1, min(4, int(raw))) if raw.isdigit() else 2


# Variabel ModSecurity yang bisa direkonstruksi dari access log (lihat request_variables)
ACCESS_LOG_TARGETS = {'ARGS', 'ARGS_NAMES', 'REQUEST_FILENAME', 'REQUEST_BASENAME', 'REQUEST_HEADERS',
                      'REQUEST_HEADERS:User-Agent', 'REQUEST_HEADERS:Referer'}


def rule_status(rule, level=None):
    """(kode, keterangan) status satu rule CRS di aplikasi ini."""
    level = level or paranoia_level()
    if rule.get('unsupported'):
        return 'unsupported', 'Tidak dipakai: butuh libinjection'
    if not any(t in ACCESS_LOG_TARGETS for t in rule['targets']):
        return 'blind', 'Tidak dipakai: hanya membaca cookie (tidak ada di access log)'
    if rule['paranoia_level'] > level:
        return 'inactive', f'Nonaktif: di atas PL{level}'
    return 'active', 'Aktif'


def active_crs_rules(level=None):
    level = level or paranoia_level()
    return [r for r in CRS['rules'] if r['paranoia_level'] <= level and not r.get('unsupported')]


def _as_bytes(text):
    """ModSecurity mencocokkan byte, bukan karakter: tiap byte UTF-8 menjadi satu karakter."""
    return text.encode('utf-8', 'replace').decode('latin-1')


def request_variables(path, user_agent='', referer=''):
    """Variabel ModSecurity yang bisa direkonstruksi dari satu baris access log."""
    raw_path, _, query = path.partition('?')
    args = parse_qsl(query, keep_blank_values=True, encoding='latin-1')  # decode sekali, seperti parser request
    filename = unquote(raw_path, encoding='latin-1')
    variables = {
        'ARGS': [(f'ARGS:{k}', v) for k, v in args],
        'ARGS_NAMES': [(f'ARGS_NAMES:{k}', k) for k, _ in args],
        'REQUEST_FILENAME': [('REQUEST_FILENAME', filename)],
        'REQUEST_BASENAME': [('REQUEST_BASENAME', filename.rsplit('/', 1)[-1])],
        'REQUEST_HEADERS:User-Agent': [('REQUEST_HEADERS:User-Agent', _as_bytes(user_agent))] if user_agent else [],
        'REQUEST_HEADERS:Referer': [('REQUEST_HEADERS:Referer', _as_bytes(referer))] if referer and referer != '-' else [],
    }
    variables['REQUEST_HEADERS'] = variables['REQUEST_HEADERS:User-Agent'] + variables['REQUEST_HEADERS:Referer']
    return variables


def _chain_matches(rule, match, matched_value):
    for link in rule['chain']:
        if link['subject'].startswith('TX:'):
            subject = match.group(int(link['subject'][3:])) or ''
        else:  # MATCHED_VARS
            subject = matched_value
        if link['operator'] == '@streq':
            expected = re.sub(r'%\{TX\.(\d+)\}', lambda m: match.group(int(m.group(1))) or '', link['argument'])
            ok = subject == expected
        else:
            ok = bool(link['compiled'].search(subject))
        if ok == link['negate']:
            return False
    return True


def crs_sqli_matches(path, user_agent='', referer='', level=None):
    """ID rule CRS 942 yang cocok untuk satu request (urut), kosong jika tidak ada."""
    variables = request_variables(path, user_agent, referer)
    matched = []
    for rule in active_crs_rules(level):
        candidates = []
        for target in rule['targets']:
            for name, value in variables.get(target, []):
                if target == 'ARGS_NAMES' and any(p.search(value) for p in rule['exclude_names']):
                    continue
                candidates.append(value[:MAX_VALUE_LENGTH])
        for value in candidates:
            for t in rule['transforms']:
                value = TRANSFORMS[t](value)
            m = rule['compiled'].search(value)
            if m and _chain_matches(rule, m, value):
                matched.append(rule['id'])
                break
    return matched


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
    crs_ids = crs_sqli_matches(path, match['user_agent'] or '', match['referer'] or '')
    return {
        'ip': match['ip'][:45],
        'ts': ts,
        'method': match['method'][:10],
        'path': path,
        'status': int(match['status']),
        'user_agent': (match['user_agent'] or '')[:255],
        'is_login': is_login_request(match['method'], path),
        'sqli': ','.join(str(i) for i in crs_ids) or None,  # ID rule CRS 942 yang cocok
    }
