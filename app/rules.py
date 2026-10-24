"""Rule-Based System untuk klasifikasi kondisi website.

Komponen:
- Fakta (facts): hasil satu kali pengecekan, mis.
  {'status_code': 503, 'response_time_ms': 120, 'error_type': 'none'}
- Basis aturan (rule base): daftar aturan IF-THEN. Setiap aturan berisi satu atau
  lebih kondisi yang semuanya harus terpenuhi (AND). Logika OR ditulis sebagai
  beberapa aturan terpisah.
- Mesin inferensi (evaluate): mencocokkan fakta dengan semua aturan aktif, lalu
  memilih satu kesimpulan dengan resolusi konflik:
    1) tingkat keparahan tertinggi menang (Critical > Warning > Normal),
    2) jika sama, prioritas terkecil menang.

Modul ini sengaja tidak bergantung pada Flask/database agar mudah diuji.
"""

SEVERITIES = ('Normal', 'Warning', 'Critical')
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}

# Severity jika tidak ada satu pun aturan yang cocok
FALLBACK_SEVERITY = 'Warning'

METRICS = {
    'status_code': 'Kode HTTP',
    'response_time_ms': 'Waktu respons (ms)',
    'error_type': 'Jenis error',
}

OPERATORS = {
    'eq': '=',
    'ne': '≠',
    'gt': '>',
    'gte': '≥',
    'lt': '<',
    'lte': '≤',
    'between': 'antara',
    'in': 'salah satu dari',
}

ERROR_TYPES = {
    'none': 'Tidak ada error',
    'timeout': 'Timeout',
    'dns': 'DNS gagal',
    'connection': 'Koneksi gagal',
    'ssl': 'Sertifikat SSL bermasalah',
    'redirect': 'Redirect berlebihan',
    'other': 'Error lain',
}

DEFAULT_RULES = [
    {
        'code': 'R01', 'name': 'Website tidak dapat diakses', 'severity': 'Critical', 'priority': 10,
        'description': 'Request gagal total: timeout, DNS, koneksi ditolak, SSL, atau redirect berulang.',
        'conditions': [{'metric': 'error_type', 'op': 'ne', 'value': 'none'}],
    },
    {
        'code': 'R02', 'name': 'Server error (5xx)', 'severity': 'Critical', 'priority': 20,
        'description': 'Server merespons dengan kode 5xx.',
        'conditions': [{'metric': 'status_code', 'op': 'between', 'value': '500,599'}],
    },
    {
        'code': 'R03', 'name': 'Client error (4xx)', 'severity': 'Warning', 'priority': 30,
        'description': 'Halaman tidak ditemukan, akses ditolak, atau error sisi klien lainnya.',
        'conditions': [{'metric': 'status_code', 'op': 'between', 'value': '400,499'}],
    },
    {
        'code': 'R04', 'name': 'Respons lambat', 'severity': 'Warning', 'priority': 40,
        'description': 'Website merespons sukses tetapi melebihi ambang waktu respons.',
        'conditions': [
            {'metric': 'status_code', 'op': 'between', 'value': '200,399'},
            {'metric': 'response_time_ms', 'op': 'gt', 'value': '3000'},
        ],
    },
    {
        'code': 'R05', 'name': 'Website sehat', 'severity': 'Normal', 'priority': 50,
        'description': 'Website merespons sukses dalam batas waktu respons.',
        'conditions': [
            {'metric': 'status_code', 'op': 'between', 'value': '200,399'},
            {'metric': 'response_time_ms', 'op': 'lte', 'value': '3000'},
        ],
    },
]


def _to_number(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def check_condition(facts, condition):
    """True jika satu kondisi terpenuhi oleh fakta."""
    actual = facts.get(condition['metric'])
    op = condition['op']
    raw = str(condition.get('value', '')).strip()

    if actual is None:
        # Fakta tidak tersedia (mis. status_code saat koneksi gagal): hanya 'ne' yang bisa benar
        return op == 'ne'

    if isinstance(actual, str):
        options = [v.strip() for v in raw.split(',')]
        if op == 'eq':
            return actual == raw
        if op == 'ne':
            return actual != raw
        if op == 'in':
            return actual in options
        return False

    if op == 'between':
        parts = [_to_number(p) for p in raw.split(',')]
        if len(parts) != 2 or None in parts:
            return False
        return parts[0] <= actual <= parts[1]
    if op == 'in':
        return actual in [_to_number(v) for v in raw.split(',')]

    expected = _to_number(raw)
    if expected is None:
        return False
    return {
        'eq': actual == expected,
        'ne': actual != expected,
        'gt': actual > expected,
        'gte': actual >= expected,
        'lt': actual < expected,
        'lte': actual <= expected,
    }.get(op, False)


def evaluate(facts, rules):
    """Jalankan inferensi.

    rules: iterable dict dengan key code, name, severity, priority, conditions, enabled.
    Return dict: severity, rule (aturan terpilih atau None), matched (semua aturan yang cocok).
    """
    matched = [
        r for r in rules
        if r.get('enabled', True) and r['conditions']
        and all(check_condition(facts, c) for c in r['conditions'])
    ]
    if not matched:
        return {'severity': FALLBACK_SEVERITY, 'rule': None, 'matched': []}

    chosen = min(matched, key=lambda r: (-SEVERITY_RANK[r['severity']], r['priority']))
    return {'severity': chosen['severity'], 'rule': chosen, 'matched': matched}


def describe_condition(condition):
    """Teks kondisi yang mudah dibaca, mis. 'Kode HTTP antara 500–599'."""
    metric = METRICS.get(condition['metric'], condition['metric'])
    op = condition['op']
    value = str(condition.get('value', ''))
    if condition['metric'] == 'error_type':
        value = ', '.join(ERROR_TYPES.get(v.strip(), v.strip()) for v in value.split(','))
    elif op == 'between':
        value = value.replace(',', '–')
    return f"{metric} {OPERATORS.get(op, op)} {value}"
