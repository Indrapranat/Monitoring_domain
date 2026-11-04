"""Evaluasi kinerja sistem (Iterasi 5) — menjawab Tujuan Penelitian 3 dan 4.

Bagian A  Akurasi klasifikasi (fault injection)
          Situs uji diubah ke berbagai kondisi (normal, lambat, 404, 500, 503, timeout, mati).
          Setiap kondisi dicek berulang dengan fungsi probe + rule engine yang sama dengan
          scheduler, lalu dibandingkan dengan label sebenarnya -> confusion matrix,
          akurasi, presisi, recall, F1.
Bagian B  Latensi notifikasi end-to-end
          Memakai aplikasi monitoring yang SEDANG BERJALAN. Situs uji dibuat error 500,
          lalu diukur waktu sampai insiden terkonfirmasi & notifikasi Telegram terkirim,
          kemudian waktu sampai notifikasi pemulihan setelah situs normal kembali.
Bagian C  Akurasi deteksi serangan
          Log agent dijalankan pada access log situs uji, lalu disimulasikan pengunjung
          normal dan penyerang (brute force, flood, SQL injection) dengan IP berbeda.
          Hasil deteksi dibandingkan dengan skenario sebenarnya.

Prasyarat: MySQL berjalan. Bagian B dan C juga butuh aplikasi monitoring berjalan (run.bat).
Catatan: Bagian B dan C mengirim notifikasi Telegram sungguhan (itu yang diukur).

    env\\Scripts\\python.exe evaluation\\run_evaluation.py                 # semua bagian
    env\\Scripts\\python.exe evaluation\\run_evaluation.py --parts A C     # tanpa B (lebih cepat)

Hasil: evaluation/hasil/<tanggal_jam>/hasil.md beserta CSV mentah.
"""
import argparse
import csv
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import requests

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, os.path.join(ROOT, 'app'))

import app as monitoring  # noqa: E402
import rules as rule_engine  # noqa: E402
from app import AccessLog, Domain, Incident, SecurityEvent, db  # noqa: E402

SEVERITIES = list(rule_engine.SEVERITIES)

# Bagian A: (mode situs uji, label sebenarnya menurut definisi klasifikasi)
SCENARIOS_A = [
    ('normal', 'Normal'),
    ('lambat_ringan', 'Normal'),   # 2 dtk: masih di bawah ambang 3 dtk
    ('lambat', 'Warning'),         # 4 dtk: melewati ambang
    ('error404', 'Warning'),
    ('error500', 'Critical'),
    ('error503', 'Critical'),
    ('timeout', 'Critical'),
    ('mati', 'Critical'),
]

SQLI_PAYLOADS = [
    "/produk?id=1' OR '1'='1",
    "/produk?id=1 UNION SELECT username,password FROM users--",
    "/cari?q=x'; DROP TABLE users;--",
    "/produk?id=1 AND SLEEP(5)",
    "/produk?id=-1 union all select null,version()",
]

BENIGN_PATHS = ['/', '/produk?id=3', '/produk?id=12', '/cari?q=laptop+asus', '/berita/7', '/berita/8',
                '/cari?q=select+laptop+terbaik', '/berita/union-pekerja-menggelar-aksi', '/login']


# ------------------------------------------------------------
# Utilitas
# ------------------------------------------------------------
def log(msg):
    print(f"[{datetime.now():%H:%M:%S}] {msg}", flush=True)


def start_site(port, log_path):
    proc = subprocess.Popen([sys.executable, os.path.join(ROOT, 'evaluation', 'situs_uji.py'),
                             '--port', str(port), '--log', log_path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            requests.get(f'http://127.0.0.1:{port}/__mode', timeout=1)
            return proc
        except requests.RequestException:
            time.sleep(0.1)
    proc.kill()
    raise RuntimeError(f'Situs uji di port {port} gagal berjalan')


def set_mode(port, mode):
    requests.get(f'http://127.0.0.1:{port}/__mode', params={'set': mode}, timeout=2).raise_for_status()


def metrics_table(pairs, labels):
    """Confusion matrix + presisi/recall/F1 per kelas dari pasangan (aktual, prediksi)."""
    matrix = {a: {p: 0 for p in labels} for a in labels}
    for actual, predicted in pairs:
        matrix[actual][predicted] += 1
    per_class = {}
    for label in labels:
        tp = matrix[label][label]
        fp = sum(matrix[o][label] for o in labels if o != label)
        fn = sum(matrix[label][o] for o in labels if o != label)
        precision = tp / (tp + fp) if tp + fp else None
        recall = tp / (tp + fn) if tp + fn else None
        f1 = 2 * precision * recall / (precision + recall) if precision and recall else None
        per_class[label] = {'tp': tp, 'fp': fp, 'fn': fn, 'precision': precision, 'recall': recall, 'f1': f1}
    accuracy = sum(matrix[l][l] for l in labels) / len(pairs) if pairs else None
    return matrix, per_class, accuracy


def pct(x):
    return '—' if x is None else f'{100 * x:.2f}%'


def write_csv(path, header, rows):
    with open(path, 'w', newline='', encoding='utf-8-sig') as f:
        writer = csv.writer(f)
        writer.writerow(header)
        writer.writerows(rows)


def md_confusion(matrix, labels, title_actual='Aktual', title_pred='Prediksi'):
    lines = [f'| {title_actual} \\ {title_pred} | ' + ' | '.join(labels) + ' |',
             '|---|' + '---:|' * len(labels)]
    for a in labels:
        lines.append(f'| **{a}** | ' + ' | '.join(str(matrix[a][p]) for p in labels) + ' |')
    return '\n'.join(lines)


def md_per_class(per_class):
    lines = ['| Kelas | TP | FP | FN | Presisi | Recall | F1 |', '|---|---:|---:|---:|---:|---:|---:|']
    for label, m in per_class.items():
        lines.append(f"| {label} | {m['tp']} | {m['fp']} | {m['fn']} | {pct(m['precision'])} | "
                     f"{pct(m['recall'])} | {pct(m['f1'])} |")
    return '\n'.join(lines)


# ------------------------------------------------------------
# Bagian A
# ------------------------------------------------------------
def part_a(port, samples, out_dir):
    log(f'Bagian A: {len(SCENARIOS_A)} skenario x {samples} sampel (situs uji port {port})')
    url = f'http://127.0.0.1:{port}/'
    with monitoring.app.app_context():
        rules = monitoring.load_rules('availability')
    rows, pairs = [], []
    for mode, expected in SCENARIOS_A:
        set_mode(port, mode)
        # Sampel dalam satu skenario dijalankan paralel agar skenario lambat/timeout tidak terlalu lama
        with ThreadPoolExecutor(max_workers=samples) as pool:
            results = list(pool.map(lambda _: monitoring.probe(url), range(samples)))
        for i, facts in enumerate(results, 1):
            result = rule_engine.evaluate(facts, rules)
            predicted = result['severity']
            pairs.append((expected, predicted))
            rows.append([mode, i, expected, predicted, result['rule']['code'] if result['rule'] else '',
                         facts['status_code'], facts['response_time_ms'], facts['error_type'],
                         'benar' if predicted == expected else 'SALAH'])
        correct = sum(1 for r in rows if r[0] == mode and r[2] == r[3])
        log(f'  {mode:<14} -> {expected:<8} benar {correct}/{samples}')
    set_mode(port, 'normal')

    write_csv(os.path.join(out_dir, 'bagian_a_klasifikasi.csv'),
              ['skenario', 'sampel', 'label_aktual', 'prediksi', 'aturan', 'kode_http', 'respons_ms', 'error', 'hasil'],
              rows)
    matrix, per_class, accuracy = metrics_table(pairs, SEVERITIES)

    scenario_lines = ['| Skenario (fault injection) | Label aktual | Benar | Aturan terpicu |', '|---|---|---:|---|']
    for mode, expected in SCENARIOS_A:
        rs = [r for r in rows if r[0] == mode]
        fired = ', '.join(sorted({r[4] or '(tidak ada)' for r in rs}))
        scenario_lines.append(f'| {mode} | {expected} | {sum(1 for r in rs if r[2] == r[3])}/{len(rs)} | {fired} |')

    md = (f"## Bagian A — Akurasi klasifikasi gangguan\n\n"
          f"{len(pairs)} pengecekan HTTP sungguhan ke situs uji ({samples} per skenario).\n\n"
          f"**Akurasi: {pct(accuracy)}**\n\n"
          + '\n'.join(scenario_lines) + "\n\n### Confusion matrix\n\n" + md_confusion(matrix, SEVERITIES)
          + "\n\n### Presisi, recall, F1 per kelas\n\n" + md_per_class(per_class) + "\n")
    return md, {'accuracy': accuracy}


# ------------------------------------------------------------
# Bagian B
# ------------------------------------------------------------
def wait_for(predicate, timeout, interval=2):
    end = time.time() + timeout
    while time.time() < end:
        with monitoring.app.app_context():
            value = predicate()
            if value:
                return value
        time.sleep(interval)
    return None


def part_b(port, domain_id, trials, out_dir):
    interval, confirm = monitoring.CHECK_INTERVAL_SECONDS, monitoring.CONFIRM_CHECKS
    budget = interval * (confirm + 3) + 60
    log(f'Bagian B: {trials} percobaan (interval cek {interval} dtk, konfirmasi {confirm}x, '
        f'perkiraan {trials * (confirm + 2) * interval // 60 + trials} menit)')

    def no_open_incident():
        return Incident.query.filter_by(domain_id=domain_id, resolved_at=None).count() == 0

    set_mode(port, 'normal')
    if not wait_for(no_open_incident, budget):
        raise RuntimeError('Masih ada insiden terbuka untuk situs uji; pastikan aplikasi monitoring berjalan.')

    rows = []
    for trial in range(1, trials + 1):
        with monitoring.app.app_context():
            last_id = db.session.query(db.func.max(Incident.id)).scalar() or 0
        t_fault = datetime.now()
        set_mode(port, 'error500')
        log(f'  percobaan {trial}: error 500 disuntikkan {t_fault:%H:%M:%S}, menunggu notifikasi...')

        def notified():
            inc = Incident.query.filter(Incident.domain_id == domain_id, Incident.id > last_id).first()
            return (inc.id, inc.started_at, inc.notified_at, inc.severity) if inc and inc.notified_at else None
        found = wait_for(notified, budget)
        if not found:
            log('    gagal: tidak ada notifikasi (cek konfigurasi Telegram & aplikasi berjalan)')
            rows.append([trial, t_fault, None, None, None, None, None, None])
            set_mode(port, 'normal')
            wait_for(no_open_incident, budget)
            continue
        inc_id, started_at, notified_at, severity = found
        detect_s = (notified_at - t_fault).total_seconds()
        log(f'    notifikasi {severity} terkirim {notified_at:%H:%M:%S} ({detect_s:.1f} dtk setelah gangguan)')

        t_recover = datetime.now()
        set_mode(port, 'normal')

        def recovered():
            inc = db.session.get(Incident, inc_id)
            db.session.refresh(inc)
            return (inc.resolved_at, inc.recovery_notified_at) if inc.resolved_at else None
        rec = wait_for(recovered, budget) or (None, None)
        recover_s = (rec[1] - t_recover).total_seconds() if rec[1] else None
        log(f'    pulih: notifikasi pemulihan {recover_s:.1f} dtk setelah situs normal' if recover_s is not None
            else '    pulih: notifikasi pemulihan tidak terkirim')
        rows.append([trial, t_fault, started_at, notified_at, round(detect_s, 1),
                     round((notified_at - started_at).total_seconds(), 1), rec[1],
                     round(recover_s, 1) if recover_s is not None else None])

    write_csv(os.path.join(out_dir, 'bagian_b_latensi.csv'),
              ['percobaan', 'gangguan_disuntikkan', 'cek_gagal_pertama', 'notifikasi_terkirim',
               'latensi_dari_gangguan_dtk', 'latensi_dari_cek_gagal_dtk', 'notifikasi_pulih', 'latensi_pulih_dtk'],
              rows)
    ok = [r for r in rows if r[4] is not None]
    avg = lambda xs: sum(xs) / len(xs) if xs else None  # noqa: E731
    stats = {k: avg([r[i] for r in ok if r[i] is not None]) for k, i in
             (('detect', 4), ('from_check', 5), ('recover', 7))}

    table = ['| Percobaan | Gangguan mulai | Notifikasi terkirim | Latensi deteksi (dtk) | Latensi pemulihan (dtk) |',
             '|---:|---|---|---:|---:|']
    for r in rows:
        table.append(f"| {r[0]} | {r[1]:%H:%M:%S} | {r[3]:%H:%M:%S} | {r[4]} | {r[7] if r[7] is not None else '—'} |"
                     if r[4] is not None else f"| {r[0]} | {r[1]:%H:%M:%S} | gagal | — | — |")
    fmt = lambda x: '—' if x is None else f'{x:.1f} detik'  # noqa: E731
    md = (f"## Bagian B — Kecepatan notifikasi\n\n"
          f"Gangguan (HTTP 500) disuntikkan ke situs uji yang dipantau aplikasi yang sedang berjalan "
          f"(interval cek {interval} dtk, konfirmasi {confirm}x berturut-turut).\n\n"
          f"- Notifikasi berhasil: **{len(ok)}/{len(rows)}**\n"
          f"- Rata-rata latensi gangguan → notifikasi Telegram: **{fmt(stats['detect'])}**\n"
          f"- Rata-rata latensi cek gagal pertama → notifikasi: {fmt(stats['from_check'])}\n"
          f"- Rata-rata latensi situs pulih → notifikasi pemulihan: {fmt(stats['recover'])}\n"
          f"- Batas teoretis: antara {(confirm - 1) * interval} dan {confirm * interval} dtk "
          f"(menunggu {confirm} cek) + waktu kirim Telegram.\n\n" + '\n'.join(table) + "\n")
    return md, stats


# ------------------------------------------------------------
# Bagian C
# ------------------------------------------------------------
def part_c(app_url, port, log_path, token, domain_id, out_dir):
    log('Bagian C: simulasi pengunjung normal dan serangan')
    site = f'http://127.0.0.1:{port}'
    agent = subprocess.Popen([sys.executable, os.path.join(ROOT, 'agent', 'log_agent.py'), '--server', app_url,
                              '--token', token, '--log', log_path, '--interval', '2',
                              '--state', os.path.join(out_dir, 'agent_state.json')],
                             stdout=open(os.path.join(out_dir, 'agent.log'), 'w'), stderr=subprocess.STDOUT)
    time.sleep(2)
    run_start = datetime.now()

    def hit(ip, path, method='GET'):
        try:
            requests.request(method, site + path, headers={'X-Forwarded-For': ip, 'User-Agent': 'Simulasi/1.0'},
                            data={'u': 'admin', 'p': 'tebakan'} if method == 'POST' else None, timeout=5)
        except requests.RequestException:
            pass

    # Skenario: (IP, deskripsi, aturan yang seharusnya terdeteksi, fungsi pembangkit trafik)
    def benign(ip, n=15, logins=1):
        for i in range(n):
            hit(ip, BENIGN_PATHS[i % len(BENIGN_PATHS)])
            time.sleep(0.05)
        for _ in range(logins):
            hit(ip, '/login', 'POST')

    def brute(ip, n):
        for _ in range(n):
            hit(ip, '/login', 'POST')

    def flood(ip, n):
        with ThreadPoolExecutor(max_workers=10) as pool:
            list(pool.map(lambda _: hit(ip, '/'), range(n)))

    def sqli(ip, payloads):
        for p in payloads:
            hit(ip, p)

    scenarios = [(f'10.10.0.{i}', 'Pengunjung normal', set(), lambda ip=f'10.10.0.{i}': benign(ip)) for i in range(1, 9)]
    scenarios += [
        ('10.10.0.50', 'Pengunjung aktif (60 request/menit)', set(), lambda: benign('10.10.0.50', n=60, logins=2)),
        ('10.10.0.51', 'Salah password 3x (wajar)', set(), lambda: brute('10.10.0.51', 3)),
        ('203.0.113.11', 'Brute force login (20x)', {'S01'}, lambda: brute('203.0.113.11', 20)),
        ('203.0.113.22', 'Flood request (200 request)', {'S03'}, lambda: flood('203.0.113.22', 200)),
        ('203.0.113.33', 'SQL injection (5 payload)', {'S04'}, lambda: sqli('203.0.113.33', SQLI_PAYLOADS)),
        ('203.0.113.44', 'Gabungan brute force + SQLi', {'S01', 'S04'},
         lambda: (sqli('203.0.113.44', SQLI_PAYLOADS[:2]), brute('203.0.113.44', 12))),
        ('203.0.113.55', 'Brute force pelan (8x, di bawah ambang)', {'S01'}, lambda: brute('203.0.113.55', 8)),
    ]

    started = {}
    for ip, desc, expected, generate in scenarios:
        started[ip] = datetime.now()
        generate()
    log(f'  trafik selesai ({sum(1 for s in scenarios if s[2])} skenario serangan, '
        f'{sum(1 for s in scenarios if not s[2])} normal); menunggu agent & deteksi...')

    attack_ips = [s[0] for s in scenarios]
    def shipped():
        n = AccessLog.query.filter(AccessLog.domain_id == domain_id, AccessLog.ip.in_(attack_ips),
                                   AccessLog.ts >= run_start.replace(microsecond=0)).count()
        return n if n >= 0.95 * total_requests else None
    total_requests = 8 * 16 + 62 + 3 + 20 + 200 + 5 + 14 + 8
    wait_for(shipped, 60, interval=2)
    time.sleep(6)  # beri waktu satu siklus agent lagi
    agent.terminate()

    with monitoring.app.app_context():
        events = SecurityEvent.query.filter(SecurityEvent.domain_id == domain_id,
                                            SecurityEvent.detected_at >= run_start).all()
        detected = {}
        for e in events:
            detected.setdefault(e.ip, []).append(e)

    rows, ip_pairs, rule_tp, rule_fp, rule_fn, latencies = [], [], 0, 0, 0, []
    for ip, desc, expected, _ in scenarios:
        found = {e.rule_code for e in detected.get(ip, [])}
        rule_tp += len(expected & found)
        rule_fp += len(found - expected)
        rule_fn += len(expected - found)
        actual = 'Serangan' if expected else 'Normal'
        predicted = 'Serangan' if found else 'Normal'
        ip_pairs.append((actual, predicted))
        lat = [(e.notified_at - started[ip]).total_seconds() for e in detected.get(ip, []) if e.notified_at]
        latencies += lat
        # Prioritas dari model ML untuk tiap kejadian, mis. "S04:P1"; jumlah rule CRS untuk SQLi
        priorities = ', '.join(f"{e.rule_code}:{e.priority}" for e in sorted(detected.get(ip, []), key=lambda e: e.rule_code))
        crs = next((len(e.evidence.removeprefix('CRS ').split(', ')) for e in detected.get(ip, []) if e.evidence), None)
        rows.append([ip, desc, actual, ','.join(sorted(expected)) or '-', ','.join(sorted(found)) or '-',
                     predicted, 'benar' if found == expected else 'SALAH',
                     round(min(lat), 1) if lat else None, priorities or '-', crs])

    write_csv(os.path.join(out_dir, 'bagian_c_serangan.csv'),
              ['ip', 'skenario', 'label_aktual', 'aturan_diharapkan', 'aturan_terdeteksi', 'prediksi', 'hasil',
               'latensi_notifikasi_dtk', 'prioritas_ml', 'jumlah_rule_crs'], rows)
    matrix, per_class, accuracy = metrics_table(ip_pairs, ['Serangan', 'Normal'])
    precision = rule_tp / (rule_tp + rule_fp) if rule_tp + rule_fp else None
    recall = rule_tp / (rule_tp + rule_fn) if rule_tp + rule_fn else None

    table = ['| IP | Skenario | Diharapkan | Terdeteksi | Hasil | Rule CRS | Prioritas ML | Latensi notifikasi |',
             '|---|---|---|---|---|---:|---|---:|']
    for r in rows:
        table.append(f"| `{r[0]}` | {r[1]} | {r[3]} | {r[4]} | {r[6]} | {r[9] or '—'} | {r[8]} | "
                     f"{'—' if r[7] is None else f'{r[7]} dtk'} |")
    avg_lat = sum(latencies) / len(latencies) if latencies else None
    md = (f"## Bagian C — Deteksi indikasi serangan\n\n"
          f"Trafik disimulasikan ke situs uji; access log dikirim log agent (interval 2 dtk) dan dianalisis "
          f"aturan keamanan S01–S04 (SQL injection: OWASP CRS {monitoring.security.CRS['version']}, "
          f"PL{monitoring.security.paranoia_level()}). Prioritas dari model ML (Decision Tree). Penilaian per IP.\n\n"
          f"- Akurasi per IP (serangan vs normal): **{pct(accuracy)}**\n"
          f"- Presisi per jenis serangan (IP + aturan): **{pct(precision)}** · Recall: **{pct(recall)}**\n"
          f"- Rata-rata latensi serangan dimulai → notifikasi Telegram: "
          f"**{'—' if avg_lat is None else f'{avg_lat:.1f} detik'}**\n\n"
          + '\n'.join(table) + "\n\n### Confusion matrix per IP\n\n" + md_confusion(matrix, ['Serangan', 'Normal'])
          + "\n\n" + md_per_class(per_class) + "\n")
    return md, {'accuracy': accuracy, 'precision': precision, 'recall': recall, 'latency': avg_lat}


# ------------------------------------------------------------
def ensure_test_domain(port):
    """Daftarkan situs uji (port B/C) sebagai domain dengan token agent."""
    url = f'http://127.0.0.1:{port}'
    with monitoring.app.app_context():
        domain = Domain.query.filter_by(nama=url).first()
        if not domain:
            nomor = (db.session.query(db.func.max(Domain.nomor)).scalar() or 0) + 1
            domain = Domain(nomor=nomor, nama=url, status='Normal', fail_streak=0)
            db.session.add(domain)
        if not domain.agent_token:
            domain.agent_token = monitoring.secrets.token_urlsafe(32)
        db.session.commit()
        return domain.id, domain.agent_token


def main():
    parser = argparse.ArgumentParser(description='Evaluasi kinerja sistem monitoring (Iterasi 5).')
    parser.add_argument('--parts', nargs='+', default=['A', 'B', 'C'], choices=['A', 'B', 'C'])
    parser.add_argument('--app', default='http://127.0.0.1:5000', help='URL aplikasi monitoring yang berjalan')
    parser.add_argument('--samples', type=int, default=10, help='Sampel per skenario bagian A')
    parser.add_argument('--trials', type=int, default=3, help='Jumlah percobaan bagian B')
    parser.add_argument('--port', type=int, default=8081, help='Port situs uji yang dipantau (B, C)')
    parser.add_argument('--port-a', type=int, default=8082, help='Port situs uji bagian A (tidak dipantau)')
    args = parser.parse_args()

    out_dir = os.path.join(ROOT, 'evaluation', 'hasil', datetime.now().strftime('%Y%m%d_%H%M%S'))
    os.makedirs(out_dir, exist_ok=True)
    log_path = os.path.join(ROOT, 'evaluation', 'situs_uji_access.log')

    if {'B', 'C'} & set(args.parts):
        try:
            requests.get(args.app + '/login', timeout=3).raise_for_status()
        except requests.RequestException:
            sys.exit(f'Aplikasi monitoring tidak bisa diakses di {args.app}. Jalankan run.bat terlebih dahulu.')

    procs, sections, summary = [], [], {}
    try:
        if 'A' in args.parts:
            procs.append(start_site(args.port_a, os.path.join(out_dir, 'situs_uji_a.log')))
            md, summary['A'] = part_a(args.port_a, args.samples, out_dir)
            sections.append(md)
        if {'B', 'C'} & set(args.parts):
            procs.append(start_site(args.port, log_path))
            domain_id, token = ensure_test_domain(args.port)
            log(f'Situs uji terdaftar sebagai domain id {domain_id} (http://127.0.0.1:{args.port})')
            if 'C' in args.parts:
                md, summary['C'] = part_c(args.app, args.port, log_path, token, domain_id, out_dir)
                sections.append(md)
            if 'B' in args.parts:
                md, summary['B'] = part_b(args.port, domain_id, args.trials, out_dir)
                sections.insert(1 if 'A' in args.parts else 0, md)
    finally:
        for p in procs:
            p.terminate()

    with monitoring.app.app_context():
        rules_used = monitoring.Rule.query.order_by(monitoring.Rule.category, monitoring.Rule.priority).all()
    rule_lines = '\n'.join(f'- `{r.code}` {r.name} → {r.severity}: '
                           + ' DAN '.join(rule_engine.describe_condition(c) for c in r.condition_list)
                           + ('' if r.enabled else ' *(nonaktif)*') for r in rules_used)
    header = (f"# Hasil Evaluasi Sistem Monitoring Multi-Domain\n\n"
              f"Dijalankan: {datetime.now():%d/%m/%Y %H:%M} · Bagian: {', '.join(args.parts)}\n\n"
              f"Parameter: interval cek {monitoring.CHECK_INTERVAL_SECONDS} dtk, timeout request "
              f"{monitoring.REQUEST_TIMEOUT_SECONDS} dtk, konfirmasi insiden {monitoring.CONFIRM_CHECKS}x.\n\n"
              f"### Basis aturan saat evaluasi\n\n{rule_lines}\n")
    report_path = os.path.join(out_dir, 'hasil.md')
    with open(report_path, 'w', encoding='utf-8') as f:
        f.write(header + '\n' + '\n'.join(sections))
    log(f'Selesai. Laporan: {report_path}')


if __name__ == '__main__':
    main()
