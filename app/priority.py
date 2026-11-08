"""Klasifikasi prioritas penanganan dengan machine learning (Decision Tree).

Rule-based system (rules.py, security.py) tetap yang MENDETEKSI masalah. Modul ini
menilai setiap masalah yang sudah terdeteksi (insiden ketersediaan atau indikasi
serangan) dan mengklasifikasikannya menjadi:

    P1  Tangani sekarang
    P2  Segera periksa
    P3  Pantau

Model: satu Decision Tree kecil (kedalaman maks. 4) untuk setiap jenis masalah,
sehingga tiap pohon fokus pada faktor yang relevan bagi jenisnya dan tetap mudah dibaca.

Data latih:
  1. Data awal (seed) di app/data/priority/seed_cases.csv: kasus contoh yang diberi
     label memakai pedoman penilaian pakar di expert_label() (pengetahuan awal).
  2. Koreksi admin dari aplikasi (bobot lebih besar), sehingga model makin sesuai
     kebiasaan penanganan di lapangan setelah dilatih ulang.

Modul ini tidak bergantung pada Flask/database agar mudah diuji.
"""
import csv
import os
import random

PRIORITIES = {
    'P1': 'Tangani sekarang',
    'P2': 'Segera periksa',
    'P3': 'Pantau',
}

# Jenis masalah, diturunkan dari kode aturan yang mendeteksinya
KINDS = {
    'down': 'Website tidak dapat diakses',      # R01
    'server_error': 'Server error (5xx)',        # R02
    'client_error': 'Client error (4xx)',        # R03
    'slow': 'Respons lambat',                    # R04
    'brute_force': 'Brute force login',          # S01
    'access_denied': 'Akses ditolak berulang',   # S02
    'flood': 'Flood request',                    # S03
    'sqli': 'SQL injection',                     # S04
}
RULE_KIND = {'R01': 'down', 'R02': 'server_error', 'R03': 'client_error', 'R04': 'slow',
             'S01': 'brute_force', 'S02': 'access_denied', 'S03': 'flood', 'S04': 'sqli'}

NUMERIC_FEATURES = {
    'severity_rank': 'Tingkat keparahan (0 Normal, 1 Warning, 2 Critical)',
    'hits': 'Jumlah request / cek gagal',
    'duration_min': 'Durasi (menit)',
    'repeat_24h': 'Kasus serupa dalam 24 jam terakhir',
    'server_error_ratio': 'Porsi respons 5xx / gagal total',
    'ok_ratio': 'Porsi respons normal (2xx/3xx)',
    'crs_rules': 'Jumlah rule OWASP CRS yang cocok',
}
FEATURE_NAMES = list(NUMERIC_FEATURES)
FEATURE_LABELS = NUMERIC_FEATURES

SEED_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data', 'priority', 'seed_cases.csv')
ADMIN_WEIGHT = 3  # koreksi admin lebih berbobot daripada data awal
MAX_DEPTH = 4


def vectorize(case):
    """Dict fitur -> daftar angka sesuai FEATURE_NAMES (jenis masalah memilih pohonnya, bukan fitur)."""
    return [float(case.get(name) or 0) for name in FEATURE_NAMES]


# ------------------------------------------------------------------
# Pedoman penilaian pakar (hanya untuk melabeli data awal)
# ------------------------------------------------------------------
def expert_label(c):
    kind, dur, rep, hits = c['kind'], c['duration_min'], c['repeat_24h'], c['hits']
    if kind == 'sqli':
        # Respons 5xx atas payload SQLi = query kemungkinan sampai ke database (situs rentan)
        if c['server_error_ratio'] > 0 or c['crs_rules'] >= 5 or (c['crs_rules'] >= 3 and rep >= 1):
            return 'P1'
        return 'P2' if c['crs_rules'] >= 2 or hits >= 3 else 'P3'
    if kind == 'brute_force':
        if hits >= 50 or rep >= 2:
            return 'P1'
        return 'P2' if hits >= 15 else 'P3'
    if kind == 'flood':
        if c['server_error_ratio'] >= 0.2 or hits >= 600:  # server mulai kewalahan
            return 'P1'
        return 'P2' if hits >= 200 or rep >= 1 else 'P3'
    if kind == 'access_denied':
        return 'P2' if hits >= 60 or rep >= 2 else 'P3'
    if kind == 'down':
        return 'P1' if dur >= 5 or rep >= 2 else 'P2'
    if kind == 'server_error':
        return 'P1' if dur >= 10 or rep >= 2 else 'P2'
    if kind == 'client_error':
        return 'P2' if dur >= 30 or rep >= 3 else 'P3'
    if kind == 'slow':
        return 'P2' if dur >= 30 or rep >= 3 else 'P3'
    return 'P3'


# Rentang jumlah request yang realistis per jenis serangan (flood baru terdeteksi mulai 120/menit, dst.)
SEED_HITS = {
    'sqli': [1, 1, 1, 2, 2, 3, 4, 6, 10, 20, 40],
    'brute_force': [3, 5, 8, 10, 12, 15, 20, 30, 50, 80, 150, 400],
    'access_denied': [20, 25, 30, 45, 60, 90, 150, 300],
    'flood': [120, 150, 200, 300, 450, 600, 900, 1500, 3000],
}


def generate_seed_cases(per_kind=200, seed=42):
    """Kasus contoh acak (deterministik) per jenis, dilabeli dengan expert_label()."""
    rng = random.Random(seed)
    cases = []
    for kind in KINDS:
        for _ in range(per_kind):
            c = {
                'kind': kind,
                'severity_rank': 2 if kind in ('down', 'server_error', 'brute_force', 'flood', 'sqli') else 1,
                'hits': rng.choice(SEED_HITS[kind]) if kind in SEED_HITS else rng.randint(3, 40),
                'duration_min': round(rng.choice([0.5, 1, 2, 3, 5, 8, 12, 20, 35, 60, 120]) * rng.uniform(0.8, 1.2), 1),
                'repeat_24h': rng.choice([0, 0, 0, 1, 1, 2, 3, 5]),
                'server_error_ratio': rng.choice([0, 0, 0, 0.1, 0.3, 0.6, 1.0]),
                'ok_ratio': rng.choice([0, 0.2, 0.5, 0.8, 1.0]),
                'crs_rules': rng.choice([1, 1, 2, 3, 4, 6, 8]) if kind == 'sqli' else 0,
            }
            if kind in ('down', 'server_error'):
                c['server_error_ratio'], c['ok_ratio'] = 1.0, 0.0
            c['label'] = expert_label(c)
            cases.append(c)
    return cases


def write_seed_file(path=SEED_FILE):
    cases = generate_seed_cases()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=['kind', *NUMERIC_FEATURES, 'label'])
        writer.writeheader()
        writer.writerows(cases)
    return len(cases)


def load_seed_cases(path=SEED_FILE):
    with open(path, encoding='utf-8') as f:
        rows = list(csv.DictReader(f))
    for r in rows:
        for name in NUMERIC_FEATURES:
            r[name] = float(r[name])
    return rows


# ------------------------------------------------------------------
# Model
# ------------------------------------------------------------------
def _new_tree(max_depth):
    from sklearn.tree import DecisionTreeClassifier
    return DecisionTreeClassifier(max_depth=max_depth, min_samples_leaf=3, random_state=42)


def train(seed_cases, admin_cases=(), max_depth=MAX_DEPTH):
    """Latih satu Decision Tree per jenis masalah.

    Return (model, info). model = {jenis: DecisionTreeClassifier}. info berisi akurasi
    validasi silang 5-fold (gabungan semua jenis), per jenis, pentingnya fitur, dan pohonnya.
    """
    from sklearn.model_selection import KFold
    from sklearn.tree import export_text

    rows = [(c, 1) for c in seed_cases] + [(c, ADMIN_WEIGHT) for c in admin_cases]
    model, per_kind, trees = {}, {}, {}
    correct_total, tested_total = 0, 0
    importance_sum = [0.0] * len(FEATURE_NAMES)

    for kind in KINDS:
        kind_rows = [(c, w) for c, w in rows if c['kind'] == kind]
        if not kind_rows:
            continue
        X = [vectorize(c) for c, _ in kind_rows]
        y = [c['label'] for c, _ in kind_rows]
        w = [weight for _, weight in kind_rows]

        # Validasi silang k-fold: latih di k-1 bagian, uji di bagian sisanya
        folds = min(5, len(kind_rows))
        correct = 0
        if folds >= 2:
            for train_idx, test_idx in KFold(n_splits=folds, shuffle=True, random_state=42).split(X):
                fold = _new_tree(max_depth).fit([X[i] for i in train_idx], [y[i] for i in train_idx],
                                                sample_weight=[w[i] for i in train_idx])
                correct += sum(fold.predict([X[i] for i in test_idx]) == [y[i] for i in test_idx])
            correct_total += correct
            tested_total += len(kind_rows)

        tree = _new_tree(max_depth).fit(X, y, sample_weight=w)
        model[kind] = tree
        for i, v in enumerate(tree.feature_importances_):
            importance_sum[i] += float(v) * len(kind_rows)
        per_kind[kind] = {
            'cases': len(kind_rows),
            'cv_accuracy': correct / len(kind_rows) if folds >= 2 else None,
            'depth': int(tree.get_depth()), 'leaves': int(tree.get_n_leaves()),
            'classes': {p: y.count(p) for p in PRIORITIES if p in y},
        }
        trees[kind] = export_text(tree, feature_names=[FEATURE_LABELS[n] for n in FEATURE_NAMES], decimals=1)

    all_labels = [c['label'] for c, _ in rows]
    importances = sorted(((FEATURE_LABELS[n], round(v / max(1, len(rows)), 3))
                          for n, v in zip(FEATURE_NAMES, importance_sum) if v > 0), key=lambda x: -x[1])
    info = {
        'n_seed': len(seed_cases), 'n_admin': len(admin_cases),
        'class_counts': {p: all_labels.count(p) for p in PRIORITIES},
        'cv_accuracy': correct_total / tested_total if tested_total else None,
        'per_kind': per_kind,
        'leaves': sum(k['leaves'] for k in per_kind.values()),
        'max_depth': max_depth,
        'importances': importances,
        'trees': trees,
    }
    return model, info


def predict(model, case):
    """Return (prioritas, keyakinan 0-1, jalur keputusan berupa daftar teks)."""
    tree = model.get(case['kind'])
    if tree is None:  # jenis tanpa data latih
        return 'P2', 0.0, ['Belum ada data latih untuk jenis ini']
    x = [vectorize(case)]
    label = str(tree.predict(x)[0])
    confidence = float(max(tree.predict_proba(x)[0]))
    return label, confidence, decision_path(tree, x[0])


TREE_SHORT = {
    'severity_rank': 'Tingkat keparahan', 'hits': 'Jumlah request', 'duration_min': 'Durasi',
    'repeat_24h': 'Kasus serupa 24 jam', 'server_error_ratio': 'Respons 5xx / gagal',
    'ok_ratio': 'Respons normal', 'crs_rules': 'Rule CRS cocok',
}
_INTEGER_FEATURES = {'severity_rank', 'hits', 'repeat_24h', 'crs_rules'}
_RATIO_FEATURES = {'server_error_ratio', 'ok_ratio'}


def _condition_text(feature_index, threshold):
    """Teks kondisi untuk bagan, mis. 'Rule OWASP CRS cocok ≤ 3?'. Fitur bilangan bulat dibulatkan ke bawah."""
    name = FEATURE_NAMES[feature_index]
    label = TREE_SHORT[name]
    if name in _INTEGER_FEATURES:
        return f"{label} ≤ {int(threshold // 1)}?"
    if name in _RATIO_FEATURES:
        return f"{label} ≤ {round(threshold * 100)}%?"
    return f"{label} ≤ {threshold:.1f} menit?"


def tree_to_dict(tree_model):
    """Pohon scikit-learn -> struktur bersarang untuk digambar sebagai bagan.

    Simpul keputusan: {'id', 'text', 'n', 'yes', 'no'}; daun: {'id', 'label', 'n'}.
    'yes' = kondisi terpenuhi (kiri), 'no' = tidak terpenuhi (kanan).
    """
    t = tree_model.tree_
    classes = [str(c) for c in tree_model.classes_]

    def build(node):
        if t.children_left[node] == t.children_right[node]:
            return {'id': int(node), 'label': classes[int(t.value[node][0].argmax())], 'n': int(t.n_node_samples[node])}
        return {'id': int(node), 'text': _condition_text(int(t.feature[node]), float(t.threshold[node])),
                'n': int(t.n_node_samples[node]),
                'yes': build(int(t.children_left[node])), 'no': build(int(t.children_right[node]))}

    return build(0)


def visited_nodes(model, case):
    """ID simpul yang dilewati sebuah kasus di pohon jenisnya (untuk menyorot jalur di bagan)."""
    tree = model.get(case['kind'])
    if tree is None:
        return []
    return [int(i) for i in tree.decision_path([vectorize(case)]).indices]


def decision_path(tree_model, x):
    """Kondisi yang dilalui sampel di pohon, mis. ['Jumlah rule OWASP CRS yang cocok > 4.5']."""
    tree = tree_model.tree_
    node, steps = 0, []
    while tree.children_left[node] != tree.children_right[node]:
        name = FEATURE_LABELS[FEATURE_NAMES[tree.feature[node]]]
        threshold = tree.threshold[node]
        if x[tree.feature[node]] <= threshold:
            steps.append(f"{name} ≤ {threshold:g}")
            node = tree.children_left[node]
        else:
            steps.append(f"{name} > {threshold:g}")
            node = tree.children_right[node]
    return steps


# ------------------------------------------------------------------
# Rekomendasi tindakan
# ------------------------------------------------------------------
def format_minutes(minutes):
    minutes = max(0, minutes or 0)
    if minutes < 1:
        return f"{int(minutes * 60)} detik"
    if minutes < 60:
        return f"{int(minutes)} menit"
    return f"{minutes / 60:.1f} jam".replace('.', ',')


def recommend(case, priority, ctx):
    """Saran tindakan singkat. ctx: ip, domain, path, params (opsional)."""
    kind = case['kind']
    ip, domain = ctx.get('ip', '-'), ctx.get('domain', '-')
    target = ctx.get('path') or '/'
    params = ', '.join(ctx.get('params') or []) or 'input'
    dur = format_minutes(case.get('duration_min'))
    texts = {
        'sqli': {
            'P1': f"Blokir IP {ip} di firewall/WAF sekarang dan periksa parameter {params} di {target}"
                  + (" — server membalas error 5xx, query kemungkinan sampai ke database." if case.get('server_error_ratio') else "."),
            'P2': f"Periksa parameter {params} di {target} (pastikan memakai prepared statement) dan pantau IP {ip}.",
            'P3': f"Dinilai belum mendesak ({int(case.get('crs_rules') or 0)} rule CRS; kemungkinan false positive bila respons normal). Pantau IP {ip}.",
        },
        'brute_force': {
            'P1': f"Blokir sementara IP {ip}, aktifkan batas percobaan/CAPTCHA di {target}, dan cek akun yang ditargetkan.",
            'P2': f"Pantau percobaan login dari {ip}; pertimbangkan rate limit di {target}.",
            'P3': f"Dinilai belum mendesak ({int(case.get('hits') or 0)} percobaan login dari {ip}). Pantau saja.",
        },
        'flood': {
            'P1': f"Batasi atau blokir IP {ip} sekarang (rate limit di web server/CDN); layanan {domain} mulai terganggu.",
            'P2': f"Pertimbangkan rate limit untuk IP {ip}; lalu lintasnya jauh di atas wajar.",
            'P3': f"Dinilai belum mendesak ({int(case.get('hits') or 0)} request dari {ip}). Pantau saja.",
        },
        'access_denied': {
            'P1': f"Blokir IP {ip}; aksesnya terus ditolak (indikasi pemindaian).",
            'P2': f"Periksa URL yang dicoba IP {ip}; kemungkinan pemindaian direktori/akses ilegal.",
            'P3': f"Dinilai belum mendesak (akses ditolak berulang dari {ip}). Pantau saja.",
        },
        'down': {
            'P1': f"Periksa server/hosting {domain} sekarang: tidak dapat diakses selama {dur}.",
            'P2': f"Pastikan layanan web {domain} berjalan (gangguan baru {dur}).",
            'P3': f"Dinilai belum mendesak; {domain} tidak dapat diakses selama {dur}. Pantau.",
        },
        'server_error': {
            'P1': f"Periksa log aplikasi/web server {domain} sekarang: error 5xx selama {dur}.",
            'P2': f"Periksa log error {domain}; server membalas 5xx selama {dur}.",
            'P3': f"Dinilai belum mendesak; error 5xx {domain} selama {dur}. Pantau.",
        },
        'client_error': {
            'P1': f"Halaman utama {domain} membalas 4xx selama {dur}; periksa konfigurasi/URL sekarang.",
            'P2': f"Periksa apakah URL {domain} berubah atau akses diblokir (4xx selama {dur}).",
            'P3': f"Dinilai belum mendesak; respons 4xx {domain} selama {dur}. Pantau.",
        },
        'slow': {
            'P1': f"Periksa beban server {domain} sekarang; respons lambat selama {dur}.",
            'P2': f"Periksa beban server/database {domain}; respons lambat selama {dur}.",
            'P3': f"Dinilai belum mendesak; {domain} lambat selama {dur}. Pantau.",
        },
    }
    return texts.get(kind, {}).get(priority, PRIORITIES[priority])[:255]


if __name__ == '__main__':
    print(f"{write_seed_file()} kasus contoh ditulis ke {SEED_FILE}")
