from flask import (Flask, Response, abort, flash, jsonify, redirect, render_template, request, send_from_directory,
                   session, url_for)
from flask_sqlalchemy import SQLAlchemy
from flask_wtf.csrf import CSRFProtect
from sqlalchemy import create_engine, text, func, case, or_
from urllib.parse import parse_qsl
from sqlalchemy.engine import make_url
import requests
import logging
from werkzeug.security import generate_password_hash, check_password_hash
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.interval import IntervalTrigger
from apscheduler.triggers.cron import CronTrigger
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from collections import defaultdict, deque
from html import escape
import csv
import io
import json
import os
import secrets
import threading
import time
from functools import wraps
from dotenv import load_dotenv

import logos
import pengujian
import priority as priority_engine
import rules as rule_engine
import security

# Muat konfigurasi dari file .env di root project
load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '.env'))

# Konfigurasi logging
logging.basicConfig(level=logging.INFO)


def env_int(name, default):
    try:
        return int(os.getenv(name, default))
    except ValueError:
        return default


# Mode pengembangan: menampilkan tombol "Akses Cepat" di halaman login.
# WAJIB dimatikan (DEV_MODE=false) saat aplikasi dipakai sungguhan.
DEV_MODE = os.getenv('DEV_MODE', 'false').lower() in ('1', 'true', 'yes')
DEV_USERNAME = os.getenv('DEV_USERNAME', 'admin')
DEV_PASSWORD = os.getenv('DEV_PASSWORD', 'admin123')

TELEGRAM_TOKEN = os.getenv('TELEGRAM_TOKEN', '')
TELEGRAM_CHAT_ID = os.getenv('TELEGRAM_CHAT_ID', '')

# Parameter monitoring (bisa diubah lewat .env)
CHECK_INTERVAL_SECONDS = env_int('CHECK_INTERVAL_SECONDS', 60)  # jeda antar pengecekan
REQUEST_TIMEOUT_SECONDS = env_int('REQUEST_TIMEOUT_SECONDS', 10)  # batas tunggu satu request
CONFIRM_CHECKS = env_int('CONFIRM_CHECKS', 3)    # gagal berturut-turut sebelum insiden dibuka & notifikasi dikirim
REPORT_HOUR = env_int('REPORT_HOUR', 7)          # jam kirim laporan harian ke Telegram (-1 = nonaktif)
RETENTION_DAYS = env_int('RETENTION_DAYS', 90)   # riwayat lebih lama dari ini dihapus (0 = simpan selamanya)
MAX_WORKERS = env_int('MAX_WORKERS', 10)         # jumlah domain yang dicek paralel
ACCESS_LOG_RETENTION_DAYS = env_int('ACCESS_LOG_RETENTION_DAYS', 14)  # access log dari agent disimpan N hari
SECURITY_COOLDOWN_MINUTES = env_int('SECURITY_COOLDOWN_MINUTES', 10)  # jeda sebelum IP+aturan yang sama dilaporkan lagi
AGENT_MAX_LINES = 5000                           # batas baris log per kiriman agent

app = Flask(__name__, template_folder='templates')

secret_key = os.getenv('SECRET_KEY')
if not secret_key:
    if not DEV_MODE:
        raise RuntimeError("SECRET_KEY wajib diisi di .env")
    secret_key = os.urandom(32).hex()
    logging.warning("SECRET_KEY kosong: memakai kunci acak sementara (sesi hilang saat restart).")
app.secret_key = secret_key

# Konfigurasi database: MySQL (bawaan) atau SQLite. Path SQLite relatif dihitung dari
# folder project, agar tetap jalan meskipun folder project dipindah.
database_url = os.getenv('DATABASE_URL', 'mysql+pymysql://root:@localhost/monitoring_domain')
if database_url.startswith('sqlite:///') and not os.path.isabs(database_url[len('sqlite:///'):]):
    project_root = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
    database_url = 'sqlite:///' + os.path.join(project_root, database_url[len('sqlite:///'):]).replace('\\', '/')
app.config['SQLALCHEMY_DATABASE_URI'] = database_url
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {'pool_pre_ping': True}
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(days=7)
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

db = SQLAlchemy(app)
csrf = CSRFProtect(app)  # semua form POST & request DELETE wajib membawa token CSRF


# ============================================================
# Model
# ============================================================
class User(db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(20), unique=True, nullable=False)
    password = db.Column(db.String(128), nullable=False)


class Domain(db.Model):
    __tablename__ = 'domains'
    id = db.Column(db.Integer, primary_key=True)
    nomor = db.Column(db.Integer)
    nama = db.Column(db.String(255), nullable=False)  # URL lengkap, mis. https://www.undipa.ac.id
    status = db.Column(db.String(20), nullable=False, default='Normal')  # Normal / Warning / Critical
    fail_streak = db.Column(db.Integer, nullable=False, default=0)  # pengecekan non-Normal berturut-turut
    bad_since = db.Column(db.DateTime)  # waktu pengecekan non-Normal pertama dalam streak
    agent_token = db.Column(db.String(64), unique=True)  # token log agent untuk deteksi serangan
    agent_last_seen = db.Column(db.DateTime)              # terakhir agent mengirim log


class DomainHistory(db.Model):
    __tablename__ = 'domain_history'
    id = db.Column(db.Integer, primary_key=True)
    domain_id = db.Column(db.Integer, db.ForeignKey('domains.id'), nullable=False)
    status = db.Column(db.String(20), nullable=False)  # hasil klasifikasi: Normal / Warning / Critical
    http_status = db.Column(db.String(50), nullable=False)  # kode HTTP atau label error
    response_time_ms = db.Column(db.Integer)
    error_type = db.Column(db.String(20))
    rule_code = db.Column(db.String(10))  # aturan yang menghasilkan klasifikasi
    timestamp = db.Column(db.DateTime, default=db.func.current_timestamp(), nullable=False)

    domain = db.relationship('Domain', backref=db.backref('history', lazy=True))


class Rule(db.Model):
    """Basis pengetahuan Rule-Based System; dapat diubah admin lewat halaman Aturan."""
    __tablename__ = 'rules'
    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(10), unique=True, nullable=False)
    name = db.Column(db.String(100), nullable=False)
    description = db.Column(db.String(255))
    severity = db.Column(db.String(10), nullable=False)
    priority = db.Column(db.Integer, nullable=False, default=100)
    conditions = db.Column(db.Text, nullable=False)  # JSON: [{"metric", "op", "value"}, ...]
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    category = db.Column(db.String(20), nullable=False, default='availability')  # availability / security

    @property
    def condition_list(self):
        return json.loads(self.conditions or '[]')

    def as_dict(self):
        return {'code': self.code, 'name': self.name, 'severity': self.severity, 'priority': self.priority,
                'conditions': self.condition_list, 'enabled': self.enabled, 'category': self.category}


class AccessLog(db.Model):
    """Baris access log server target yang dikirim log agent."""
    __tablename__ = 'access_logs'
    __table_args__ = (db.Index('ix_access_logs_domain_ip_ts', 'domain_id', 'ip', 'ts'),)
    id = db.Column(db.Integer, primary_key=True)
    domain_id = db.Column(db.Integer, db.ForeignKey('domains.id'), nullable=False)
    ip = db.Column(db.String(45), nullable=False)
    ts = db.Column(db.DateTime, nullable=False, index=True)
    method = db.Column(db.String(10), nullable=False)
    path = db.Column(db.String(512), nullable=False)
    status = db.Column(db.Integer, nullable=False)
    user_agent = db.Column(db.String(255))
    is_login = db.Column(db.Boolean, nullable=False, default=False)
    sqli = db.Column(db.String(255))  # ID rule OWASP CRS 942 yang cocok, mis. "942190,942360"


class SecurityEvent(db.Model):
    """Indikasi serangan hasil aturan keamanan (S01-S04) untuk satu IP."""
    __tablename__ = 'security_events'
    id = db.Column(db.Integer, primary_key=True)
    domain_id = db.Column(db.Integer, db.ForeignKey('domains.id'), nullable=False, index=True)
    ip = db.Column(db.String(45), nullable=False)
    rule_code = db.Column(db.String(10), nullable=False)
    cause = db.Column(db.String(255), nullable=False)
    severity = db.Column(db.String(10), nullable=False)
    hits = db.Column(db.Integer, nullable=False)        # nilai metrik tertinggi saat terdeteksi
    evidence = db.Column(db.String(255))                 # bukti, mis. "CRS 942190, 942360"
    sample = db.Column(db.String(520))                   # contoh request, mis. "GET /produk?id=1' OR 1=1--"
    first_seen = db.Column(db.DateTime, nullable=False)  # request mencurigakan pertama (waktu log)
    last_seen = db.Column(db.DateTime, nullable=False)
    detected_at = db.Column(db.DateTime, nullable=False)
    notified_at = db.Column(db.DateTime)
    priority = db.Column(db.String(2))              # P1/P2/P3 dari model ML atau koreksi admin
    priority_confidence = db.Column(db.Float)       # keyakinan model 0-1
    priority_source = db.Column(db.String(10))      # 'model' / 'admin'
    recommendation = db.Column(db.String(255))      # saran tindakan

    domain = db.relationship('Domain', backref=db.backref('security_events', lazy=True))

    @property
    def notify_latency(self):
        return (self.notified_at - self.first_seen) if self.notified_at else None


class Incident(db.Model):
    """Gangguan yang terkonfirmasi (CONFIRM_CHECKS kali non-Normal berturut-turut)."""
    __tablename__ = 'incidents'
    id = db.Column(db.Integer, primary_key=True)
    domain_id = db.Column(db.Integer, db.ForeignKey('domains.id'), nullable=False, index=True)
    severity = db.Column(db.String(10), nullable=False)
    rule_code = db.Column(db.String(10))
    cause = db.Column(db.String(255))
    started_at = db.Column(db.DateTime, nullable=False)  # pengecekan gagal pertama
    notified_at = db.Column(db.DateTime)                 # notifikasi Telegram terkirim
    resolved_at = db.Column(db.DateTime)                 # kembali Normal
    recovery_notified_at = db.Column(db.DateTime)
    priority = db.Column(db.String(2))
    priority_confidence = db.Column(db.Float)
    priority_source = db.Column(db.String(10))
    recommendation = db.Column(db.String(255))

    domain = db.relationship('Domain', backref=db.backref('incidents', lazy=True))

    @property
    def duration(self):
        return (self.resolved_at or datetime.now()) - self.started_at

    @property
    def notify_latency(self):
        return (self.notified_at - self.started_at) if self.notified_at else None


class PriorityLabel(db.Model):
    """Koreksi prioritas dari admin; menjadi data latih tambahan model ML."""
    __tablename__ = 'priority_labels'
    __table_args__ = (db.UniqueConstraint('source_type', 'source_id'),)
    id = db.Column(db.Integer, primary_key=True)
    source_type = db.Column(db.String(10), nullable=False)  # 'incident' / 'security'
    source_id = db.Column(db.Integer, nullable=False)
    label = db.Column(db.String(2), nullable=False)
    features = db.Column(db.Text, nullable=False)           # JSON fitur saat dikoreksi
    labeled_by = db.Column(db.String(20))
    created_at = db.Column(db.DateTime, nullable=False)


# ============================================================
# Pengecekan domain
# ============================================================
def normalize_url(url):
    url = url.strip()
    if not url.startswith(('http://', 'https://')):
        url = 'http://' + url
    return url


def probe(url):
    """Kirim satu request HTTP dan kumpulkan fakta untuk rule engine."""
    facts = {'status_code': None, 'response_time_ms': None, 'error_type': 'none'}
    start = time.perf_counter()
    try:
        response = requests.get(url, timeout=REQUEST_TIMEOUT_SECONDS, allow_redirects=True,
                                headers={'User-Agent': 'MonitoringDomain/1.0'})
        facts['status_code'] = response.status_code
        facts['response_time_ms'] = int((time.perf_counter() - start) * 1000)
    except requests.exceptions.SSLError:
        facts['error_type'] = 'ssl'
    except requests.exceptions.Timeout:
        facts['error_type'] = 'timeout'
    except requests.exceptions.TooManyRedirects:
        facts['error_type'] = 'redirect'
    except requests.exceptions.ConnectionError as e:
        message = str(e)
        facts['error_type'] = 'dns' if ('NameResolution' in message or 'getaddrinfo' in message) else 'connection'
    except requests.exceptions.RequestException:
        facts['error_type'] = 'other'
    return facts


def load_rules(category='availability'):
    return [r.as_dict() for r in Rule.query.filter_by(category=category).order_by(Rule.priority).all()]


def http_label(facts):
    if facts['status_code'] is not None:
        return str(facts['status_code'])
    return rule_engine.ERROR_TYPES.get(facts['error_type'], 'Error')


def record_check(domain, facts, rules, now=None):
    """Klasifikasikan fakta, simpan riwayat, dan kelola insiden + notifikasi."""
    now = now or datetime.now()
    result = rule_engine.evaluate(facts, rules)
    severity = result['severity']
    rule = result['rule']

    db.session.add(DomainHistory(
        domain_id=domain.id, status=severity, http_status=http_label(facts),
        response_time_ms=facts['response_time_ms'], error_type=facts['error_type'],
        rule_code=rule['code'] if rule else None, timestamp=now,
    ))
    domain.status = severity

    incident = Incident.query.filter_by(domain_id=domain.id, resolved_at=None).first()
    cause = f"{rule['code']} {rule['name']}" if rule else "Tidak ada aturan yang cocok"

    if severity == 'Normal':
        domain.fail_streak = 0
        domain.bad_since = None
        if incident:
            incident.resolved_at = now
            if incident.notified_at and send_telegram_notification(format_recovery(domain, incident, facts)):
                incident.recovery_notified_at = datetime.now()
        return severity

    if domain.fail_streak == 0:
        domain.bad_since = now
    domain.fail_streak += 1

    if incident:
        # Eskalasi: Warning -> Critical
        escalated = rule_engine.SEVERITY_RANK[severity] > rule_engine.SEVERITY_RANK[incident.severity]
        if escalated:
            incident.severity, incident.rule_code, incident.cause = severity, rule and rule['code'], cause
        previous_priority = incident.priority
        assign_incident_priority(incident, domain, now)  # prioritas bisa naik seiring durasi
        if escalated:
            send_telegram_notification(format_incident(domain, incident, facts, escalated=True))
        elif incident.notified_at and incident.priority == 'P1' and previous_priority in ('P2', 'P3'):
            send_telegram_notification(format_priority_raised(
                domain, incident, f"gangguan berlangsung {format_duration(now - incident.started_at)}"))
    elif domain.fail_streak >= CONFIRM_CHECKS:
        incident = Incident(domain_id=domain.id, severity=severity, rule_code=rule and rule['code'],
                            cause=cause, started_at=domain.bad_since or now)
        db.session.add(incident)
        assign_incident_priority(incident, domain, now)
        if send_telegram_notification(format_incident(domain, incident, facts)):
            incident.notified_at = datetime.now()
    return severity


check_lock = threading.Lock()


def check_all_domains():
    if not check_lock.acquire(blocking=False):
        logging.info("Pengecekan sebelumnya masih berjalan, dilewati.")
        return
    start_time = time.time()
    urls = []
    try:
        with app.app_context():
            domains = Domain.query.all()
            if not domains:
                return
            urls = [d.nama for d in domains]
            # Request HTTP paralel; penulisan database tetap di thread ini
            with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(urls))) as pool:
                results = list(pool.map(probe, urls))
            rules = load_rules()
            for domain, facts in zip(domains, results):
                record_check(domain, facts, rules)
            db.session.commit()
    except Exception:
        logging.exception("Gagal menjalankan pengecekan domain")
    finally:
        check_lock.release()
    logging.info(f"Pengecekan {len(urls)} domain selesai dalam {time.time() - start_time:.2f} detik")


# ============================================================
# Prioritas penanganan (machine learning, Decision Tree)
# ============================================================
INSTANCE_DIR = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'instance'))
PRIORITY_MODEL_FILE = os.path.join(INSTANCE_DIR, 'priority_model.joblib')
priority_lock = threading.Lock()
priority_state = {'model': None, 'info': None}
KIND_METRIC = {'brute_force': 'login_attempts_5m', 'access_denied': 'auth_failures_5m',
               'flood': 'requests_1m', 'sqli': 'sqli_hits_5m'}


def admin_priority_cases():
    return [dict(json.loads(label.features), label=label.label) for label in PriorityLabel.query.all()]


def train_priority_model():
    """Latih Decision Tree dari data awal + koreksi admin, simpan ke instance/."""
    import joblib
    import sklearn
    model, info = priority_engine.train(priority_engine.load_seed_cases(), admin_priority_cases())
    info.update(trained_at=datetime.now().strftime('%d/%m/%Y %H:%M:%S'), sklearn=sklearn.__version__)
    os.makedirs(INSTANCE_DIR, exist_ok=True)
    joblib.dump({'model': model, 'info': info}, PRIORITY_MODEL_FILE)
    with priority_lock:
        priority_state.update(model=model, info=info)
    logging.info(f"Model prioritas dilatih: {info['n_seed']} data awal + {info['n_admin']} koreksi admin.")
    return info


def priority_model():
    if priority_state['model'] is None:
        import joblib
        import sklearn
        try:
            saved = joblib.load(PRIORITY_MODEL_FILE)
            if saved['info'].get('sklearn') != sklearn.__version__:
                raise ValueError('model dibuat dengan versi scikit-learn lain')
            with priority_lock:
                priority_state.update(saved)
        except Exception as e:  # belum ada / versi berbeda -> latih ulang (kurang dari 1 detik)
            logging.info(f"Model prioritas dilatih ulang ({e.__class__.__name__}).")
            train_priority_model()
    return priority_state['model']


def priority_model_dict():
    priority_model()
    return priority_state['model']


def incident_case(incident, now=None):
    """Fitur ML untuk satu insiden ketersediaan."""
    end = incident.resolved_at or now or datetime.now()
    checks = (DomainHistory.query
              .filter(DomainHistory.domain_id == incident.domain_id,
                      DomainHistory.timestamp >= incident.started_at, DomainHistory.timestamp <= end).all())
    bad = [h for h in checks if h.status != 'Normal']
    total = len(checks) or 1
    return {
        'kind': priority_engine.RULE_KIND.get(incident.rule_code, 'client_error'),
        'severity_rank': rule_engine.SEVERITY_RANK.get(incident.severity, 1),
        'hits': len(bad),
        'duration_min': round((end - incident.started_at).total_seconds() / 60, 2),
        'repeat_24h': Incident.query.filter(Incident.domain_id == incident.domain_id,
                                            Incident.started_at >= incident.started_at - timedelta(hours=24),
                                            Incident.started_at < incident.started_at).count(),
        'server_error_ratio': round(sum(1 for h in bad if h.rule_code in ('R01', 'R02')) / total, 3),
        'ok_ratio': round((len(checks) - len(bad)) / total, 3),
        'crs_rules': 0,
    }


def security_case(event):
    """Fitur ML untuk satu indikasi serangan: respons server atas request berbahaya ikut dinilai."""
    kind = priority_engine.RULE_KIND.get(event.rule_code, 'flood')
    condition = SECURITY_WINDOWS[KIND_METRIC[kind]][1]
    query = (db.session.query(AccessLog.status)
             .filter(AccessLog.domain_id == event.domain_id, AccessLog.ip == event.ip,
                     AccessLog.ts >= event.first_seen, AccessLog.ts <= event.last_seen))
    if condition is not None:
        query = query.filter(condition)
    statuses = [s for (s,) in query]
    total = len(statuses) or 1
    crs_ids = event.evidence.removeprefix('CRS ').split(', ') if event.evidence else []
    return {
        'kind': kind,
        'severity_rank': rule_engine.SEVERITY_RANK.get(event.severity, 1),
        'hits': event.hits,
        'duration_min': round((event.last_seen - event.first_seen).total_seconds() / 60, 2),
        'repeat_24h': SecurityEvent.query.filter(SecurityEvent.domain_id == event.domain_id,
                                                 SecurityEvent.ip == event.ip,
                                                 SecurityEvent.detected_at >= event.detected_at - timedelta(hours=24),
                                                 SecurityEvent.detected_at < event.detected_at).count(),
        'server_error_ratio': round(sum(1 for s in statuses if s >= 500) / total, 3),
        'ok_ratio': round(sum(1 for s in statuses if s < 400) / total, 3),
        'crs_rules': len(crs_ids),
    }


def priority_context(obj, domain):
    ctx = {'domain': display_host(domain.nama)}
    if isinstance(obj, SecurityEvent):
        ctx['ip'] = obj.ip
        if obj.sample and ' ' in obj.sample:
            path = obj.sample.split(' ', 1)[1]
            ctx['path'] = path.split('?', 1)[0]
            ctx['params'] = sorted({k for k, _ in parse_qsl(path.partition('?')[2], keep_blank_values=True)})[:3]
    return ctx


def assign_priority(obj, case, domain):
    """Isi prioritas + rekomendasi. Koreksi admin tidak ditimpa model."""
    if obj.priority_source != 'admin':
        label, confidence, _ = priority_engine.predict(priority_model(), case)
        obj.priority, obj.priority_confidence, obj.priority_source = label, round(confidence, 3), 'model'
    obj.recommendation = priority_engine.recommend(case, obj.priority, priority_context(obj, domain))


def assign_incident_priority(incident, domain, now=None):
    assign_priority(incident, incident_case(incident, now), domain)


def assign_security_priority(event, domain):
    assign_priority(event, security_case(event), domain)


def refresh_priorities(days=7):
    """Hitung ulang prioritas insiden terbuka/terbaru dan serangan beberapa hari terakhir."""
    since = datetime.now() - timedelta(days=days)
    count = 0
    for inc in Incident.query.filter(or_(Incident.resolved_at.is_(None), Incident.started_at >= since)):
        assign_incident_priority(inc, inc.domain)
        count += 1
    for event in SecurityEvent.query.filter(SecurityEvent.detected_at >= since):
        assign_security_priority(event, event.domain)
        count += 1
    db.session.commit()
    return count


# ============================================================
# Deteksi serangan dari access log (Iterasi 4)
# ============================================================
# Fakta keamanan = jumlah request per IP dalam jendela waktu, dengan filter tertentu
SECURITY_WINDOWS = {
    'login_attempts_5m': (timedelta(minutes=5), AccessLog.is_login.is_(True)),
    'auth_failures_5m': (timedelta(minutes=5), AccessLog.status.in_((401, 403))),
    'requests_1m': (timedelta(minutes=1), None),
    'sqli_hits_5m': (timedelta(minutes=5), AccessLog.sqli.isnot(None)),
}


def security_facts(domain_id, ip, at):
    """Hitung fakta keamanan satu IP pada waktu `at` (waktu log terbaru IP tersebut).

    Return (facts, first): nilai tiap metrik dan waktu request pertama yang dihitung.
    """
    facts, first = {}, {}
    for metric, (window, condition) in SECURITY_WINDOWS.items():
        query = (db.session.query(func.count(AccessLog.id), func.min(AccessLog.ts))
                 .filter(AccessLog.domain_id == domain_id, AccessLog.ip == ip,
                         AccessLog.ts > at - window, AccessLog.ts <= at))
        if condition is not None:
            query = query.filter(condition)
        facts[metric], first[metric] = query.one()
    return facts, first


def crs_evidence(domain_id, ip, at):
    """ID rule OWASP CRS yang terpicu oleh IP ini dalam jendela SQLi, mis. 'CRS 942190, 942360'."""
    window, condition = SECURITY_WINDOWS['sqli_hits_5m']
    ids = set()
    for (matched,) in (db.session.query(AccessLog.sqli)
                       .filter(AccessLog.domain_id == domain_id, AccessLog.ip == ip,
                               AccessLog.ts > at - window, AccessLog.ts <= at, condition)):
        ids.update(matched.split(','))
    return ('CRS ' + ', '.join(sorted(ids)))[:255] if ids else None


def record_security_event(domain, ip, rule, facts, first, at):
    """Simpan kejadian baru (dan kirim Telegram), atau perbarui kejadian yang masih dalam cooldown."""
    metrics = [c['metric'] for c in rule['conditions']]
    hits = max(facts[m] for m in metrics)
    evidence = crs_evidence(domain.id, ip, at) if 'sqli_hits_5m' in metrics else None
    recent = (SecurityEvent.query
              .filter(SecurityEvent.domain_id == domain.id, SecurityEvent.ip == ip,
                      SecurityEvent.rule_code == rule['code'],
                      SecurityEvent.last_seen >= at - timedelta(minutes=SECURITY_COOLDOWN_MINUTES))
              .order_by(SecurityEvent.id.desc()).first())
    if recent:
        recent.last_seen = max(recent.last_seen, at)
        recent.hits = max(recent.hits, hits)
        if evidence:
            known = set((recent.evidence or 'CRS ').removeprefix('CRS ').split(', ')) - {''}
            recent.evidence = ('CRS ' + ', '.join(sorted(known | set(evidence[4:].split(', ')))))[:255]
        previous_priority = recent.priority
        assign_security_priority(recent, domain)
        if recent.notified_at and recent.priority == 'P1' and previous_priority in ('P2', 'P3'):
            send_telegram_notification(format_priority_raised(
                domain, recent, f"IP {recent.ip}, {recent.hits} request"))
        return None

    sample_query = AccessLog.query.filter_by(domain_id=domain.id, ip=ip)
    condition = SECURITY_WINDOWS[metrics[0]][1]
    if condition is not None:
        sample_query = sample_query.filter(condition)
    sample = sample_query.order_by(AccessLog.ts.desc()).first()

    event = SecurityEvent(
        domain_id=domain.id, ip=ip, rule_code=rule['code'], cause=f"{rule['code']} {rule['name']}",
        severity=rule['severity'], hits=hits, evidence=evidence,
        sample=f"{sample.method} {sample.path}" if sample else None,
        first_seen=min((first[m] for m in metrics if first.get(m)), default=at),
        last_seen=at, detected_at=datetime.now(),
    )
    db.session.add(event)
    assign_security_priority(event, domain)
    if send_telegram_notification(format_security_event(domain, event)):
        event.notified_at = datetime.now()
    return event


def detect_attacks(domain, entries):
    """Evaluasi aturan keamanan untuk setiap IP yang muncul di kiriman log. Return kejadian baru."""
    rules = load_rules('security')
    latest = {}
    for e in entries:
        latest[e['ip']] = max(latest.get(e['ip'], e['ts']), e['ts'])

    events = []
    for ip, at in latest.items():
        facts, first = security_facts(domain.id, ip, at)
        # Semua aturan yang cocok dilaporkan (bukan hanya satu kesimpulan seperti aturan ketersediaan)
        for rule in rule_engine.evaluate(facts, rules)['matched']:
            event = record_security_event(domain, ip, rule, facts, first, at)
            if event:
                events.append(event)
    return events


@app.route('/api/agent/ingest', methods=['POST'])
@csrf.exempt  # diautentikasi dengan token agent, bukan sesi browser
def agent_ingest():
    token = request.headers.get('X-Agent-Token', '')
    domain = Domain.query.filter_by(agent_token=token).first() if token else None
    if not domain:
        return jsonify(error='Token agent tidak valid'), 401

    lines = (request.get_json(silent=True) or {}).get('lines')
    if not isinstance(lines, list):
        return jsonify(error='Format body: {"lines": ["baris log", ...]}'), 400
    if len(lines) > AGENT_MAX_LINES:
        return jsonify(error=f'Maksimal {AGENT_MAX_LINES} baris per kiriman'), 413

    entries = [e for e in (security.parse_line(str(line)) for line in lines) if e]
    db.session.add_all(AccessLog(domain_id=domain.id, **e) for e in entries)
    domain.agent_last_seen = datetime.now()
    db.session.flush()
    events = detect_attacks(domain, entries) if entries else []
    db.session.commit()
    return jsonify(received=len(lines), parsed=len(entries),
                   events=[{'rule': e.rule_code, 'ip': e.ip, 'severity': e.severity} for e in events])


# ============================================================
# Notifikasi Telegram
# ============================================================
SEVERITY_ICON = {'Normal': '🟢', 'Warning': '🟠', 'Critical': '🔴'}


def send_telegram_notification(message):
    """Kirim pesan (format HTML). Return True jika berhasil."""
    if not TELEGRAM_TOKEN or not TELEGRAM_CHAT_ID:
        logging.warning("Telegram belum dikonfigurasi; notifikasi dilewati.")
        return False
    try:
        response = requests.post(f'https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage',
                                 json={'chat_id': TELEGRAM_CHAT_ID, 'text': message, 'parse_mode': 'HTML',
                                       'disable_web_page_preview': True},
                                 timeout=10)
        if response.status_code != 200:
            logging.error(f"Gagal mengirim notifikasi Telegram: {response.text}")
            return False
        return True
    except requests.exceptions.RequestException as e:
        logging.error(f"Telegram error: {e}")
        return False


def format_duration(delta):
    seconds = int(delta.total_seconds())
    hours, rem = divmod(seconds, 3600)
    minutes, secs = divmod(rem, 60)
    if hours:
        return f"{hours} jam {minutes} menit"
    if minutes:
        return f"{minutes} menit {secs} detik"
    return f"{secs} detik"


def format_measure(facts):
    rt = f"{facts['response_time_ms']} ms" if facts['response_time_ms'] is not None else "tanpa respons"
    return f"{escape(http_label(facts))} · {rt}"


PRIORITY_ICON = {'P1': '🚨', 'P2': '⚠️', 'P3': '👀'}


def format_priority(obj):
    """Baris prioritas ML + saran tindakan untuk pesan Telegram."""
    if not obj.priority:
        return ""
    return (f"\n{PRIORITY_ICON[obj.priority]} Prioritas: <b>{obj.priority} · "
            f"{priority_engine.PRIORITIES[obj.priority]}</b>"
            + (f"\nSaran: {escape(obj.recommendation)}" if obj.recommendation else ""))


def format_incident(domain, incident, facts, escalated=False):
    head = "⬆️ <b>ESKALASI</b> → " if escalated else ""
    return (f"{head}{SEVERITY_ICON[incident.severity]} <b>{incident.severity.upper()}</b> · {escape(domain.nama)}\n"
            f"Penyebab: {escape(incident.cause)}\n"
            f"Hasil cek: {format_measure(facts)}\n"
            f"Sejak {incident.started_at:%d/%m %H:%M:%S} ({domain.fail_streak}× cek berturut-turut)"
            f"{format_priority(incident)}")


def format_priority_raised(domain, obj, what):
    """Kasus yang masih berjalan naik ke P1 (mis. gangguan makin lama, serangan makin intens)."""
    return (f"⏫ <b>PRIORITAS NAIK → {obj.priority} · {priority_engine.PRIORITIES[obj.priority]}</b>\n"
            f"{escape(obj.cause)} · {escape(what)}\n"
            f"Domain: {escape(domain.nama)}"
            + (f"\nSaran: {escape(obj.recommendation)}" if obj.recommendation else ""))


def describe_crs_evidence(evidence):
    """'CRS 942190, 942360' -> 'CRS 942190 (SQL Injection Attack: ...) +1 rule lain'."""
    if not evidence:
        return ''
    ids = evidence.removeprefix('CRS ').split(', ')
    rule = security.CRS_RULES.get(int(ids[0])) if ids[0].isdigit() else None
    text = f"CRS {ids[0]}" + (f" ({rule['msg']})" if rule else '')
    return text + (f" +{len(ids) - 1} rule lain" if len(ids) > 1 else '')


def format_security_event(domain, event):
    sample = f"\nContoh: <code>{escape(event.sample[:200])}</code>" if event.sample else ""
    evidence = f"\nRule: {escape(describe_crs_evidence(event.evidence))}" if event.evidence else ""
    return (f"🛡️ <b>INDIKASI SERANGAN · {event.severity.upper()}</b>\n"
            f"{escape(event.cause)}{evidence}\n"
            f"Domain: {escape(domain.nama)}\n"
            f"IP: <code>{escape(event.ip)}</code> · {event.hits} request{sample}\n"
            f"Sejak {event.first_seen:%d/%m %H:%M:%S}"
            f"{format_priority(event)}")


def format_recovery(domain, incident, facts):
    return (f"✅ <b>PULIH</b> · {escape(domain.nama)}\n"
            f"Durasi gangguan: {format_duration(incident.resolved_at - incident.started_at)}\n"
            f"Hasil cek: {format_measure(facts)}")


def send_domain_status_report():
    """Ringkasan harian semua domain ke Telegram."""
    with app.app_context():
        domains = Domain.query.order_by(Domain.nomor).all()
        if not domains:
            return send_telegram_notification("ℹ️ Belum ada domain yang dipantau.")
        latest, uptime, avg_rt = domain_overview()
        lines = [f"📊 <b>Laporan Status Domain</b> · {datetime.now():%d/%m/%Y %H:%M}", ""]
        for d in domains:
            up = f"{uptime[d.id]}%" if d.id in uptime else "—"
            lines.append(f"{SEVERITY_ICON.get(d.status, '⚪')} {escape(display_host(d.nama))} · uptime 24j {up}")
        open_count = Incident.query.filter_by(resolved_at=None).count()
        lines += ["", f"Insiden terbuka: <b>{open_count}</b>"]
        return send_telegram_notification("\n".join(lines))


def purge_old_history():
    with app.app_context():
        if RETENTION_DAYS > 0:
            cutoff = datetime.now() - timedelta(days=RETENTION_DAYS)
            deleted = DomainHistory.query.filter(DomainHistory.timestamp < cutoff).delete()
            logging.info(f"Retensi: {deleted} riwayat lebih lama dari {RETENTION_DAYS} hari dihapus.")
        if ACCESS_LOG_RETENTION_DAYS > 0:
            cutoff = datetime.now() - timedelta(days=ACCESS_LOG_RETENTION_DAYS)
            deleted = AccessLog.query.filter(AccessLog.ts < cutoff).delete()
            logging.info(f"Retensi: {deleted} access log lebih lama dari {ACCESS_LOG_RETENTION_DAYS} hari dihapus.")
        db.session.commit()


# ============================================================
# Scheduler
# ============================================================
scheduler = BackgroundScheduler()
scheduler.add_job(check_all_domains, IntervalTrigger(seconds=CHECK_INTERVAL_SECONDS), id='check_domains',
                  replace_existing=True, max_instances=1, coalesce=True)
if REPORT_HOUR >= 0:
    scheduler.add_job(send_domain_status_report, CronTrigger(hour=REPORT_HOUR), id='daily_report', replace_existing=True)
scheduler.add_job(purge_old_history, CronTrigger(hour=2, minute=30), id='purge_history', replace_existing=True)


def start_scheduler():
    if not scheduler.running:
        scheduler.start()
        logging.info("Scheduler started.")


# ============================================================
# Helper tampilan & autentikasi
# ============================================================
def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if 'username' not in session:
            flash("Silakan login terlebih dahulu.", "error")
            return redirect(url_for('login'))
        return view(*args, **kwargs)
    return wrapped


def local_only(view):
    """Hanya dari komputer yang menjalankan aplikasi, meskipun HOST dibuka untuk jaringan."""
    @wraps(view)
    def wrapped(*args, **kwargs):
        if request.remote_addr not in ('127.0.0.1', '::1'):
            abort(403)
        return view(*args, **kwargs)
    return wrapped


def display_host(url):
    return url.replace('https://', '').replace('http://', '').rstrip('/')


app.jinja_env.filters['host'] = display_host
app.jinja_env.filters['duration'] = lambda d: format_duration(d) if d is not None else '—'
app.jinja_env.globals['now'] = datetime.now
app.jinja_env.filters['fromjson'] = json.loads


@app.context_processor
def inject_globals():
    data = {'dev_mode': DEV_MODE, 'dev_username': DEV_USERNAME, 'check_interval': CHECK_INTERVAL_SECONDS,
            'confirm_checks': CONFIRM_CHECKS, 'error_types': rule_engine.ERROR_TYPES}
    if 'username' in session:
        data['open_incident_count'] = Incident.query.filter_by(resolved_at=None).count()
        data['security_event_count'] = SecurityEvent.query.filter(
            SecurityEvent.detected_at >= datetime.now() - timedelta(hours=24)).count()
    return data


def domain_overview(hours=24):
    """Pengecekan terakhir, uptime, dan rata-rata waktu respons per domain."""
    latest_ids = db.session.query(func.max(DomainHistory.id)).group_by(DomainHistory.domain_id)
    latest = {h.domain_id: h for h in DomainHistory.query.filter(DomainHistory.id.in_(latest_ids))}

    since = datetime.now() - timedelta(hours=hours)
    rows = (db.session.query(DomainHistory.domain_id,
                             func.count(DomainHistory.id),
                             func.sum(case((DomainHistory.status != 'Critical', 1), else_=0)),
                             func.avg(DomainHistory.response_time_ms))
            .filter(DomainHistory.timestamp >= since)
            .group_by(DomainHistory.domain_id).all())
    uptime = {d: round(100 * float(up or 0) / total, 1) for d, total, up, _ in rows}
    avg_rt = {d: int(rt) for d, _, _, rt in rows if rt is not None}
    return latest, uptime, avg_rt


def slow_threshold_ms():
    """Ambang 'lambat' dari aturan Warning yang memakai response_time_ms > X (untuk garis di grafik)."""
    for rule in Rule.query.filter_by(enabled=True, severity='Warning').order_by(Rule.priority):
        for c in rule.condition_list:
            if c['metric'] == 'response_time_ms' and c['op'] in ('gt', 'gte'):
                try:
                    return int(float(c['value']))
                except ValueError:
                    pass
    return None


# ============================================================
# Landing & autentikasi
# ============================================================
# Pembatas percobaan login (sederhana, di memori): maks LOGIN_MAX_FAILS gagal per IP dalam LOGIN_WINDOW
LOGIN_MAX_FAILS = 5
LOGIN_WINDOW = timedelta(minutes=5)
login_failures = defaultdict(deque)


def login_blocked_for(ip):
    attempts = login_failures[ip]
    while attempts and datetime.now() - attempts[0] > LOGIN_WINDOW:
        attempts.popleft()
    if len(attempts) >= LOGIN_MAX_FAILS:
        return LOGIN_WINDOW - (datetime.now() - attempts[0])
    return None


@app.route('/')
def landing():
    return render_template('landing.html', logged_in='username' in session)


@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'username' in session:
        return redirect(url_for('live'))

    if request.method == 'POST':
        ip = request.remote_addr
        wait = login_blocked_for(ip)
        if wait:
            flash(f"Terlalu banyak percobaan gagal. Coba lagi dalam {format_duration(wait)}.", "error")
            return render_template('login.html'), 429

        username = request.form.get('username', '')
        password = request.form.get('password', '')
        user = User.query.filter_by(username=username).first()
        if user and check_password_hash(user.password, password):
            login_failures.pop(ip, None)
            session.clear()
            session['user_id'] = user.id
            session['username'] = user.username
            session.permanent = bool(request.form.get('remember'))  # "Ingat saya" = sesi 7 hari
            flash("Login berhasil!", "success")
            return redirect(url_for('live'))

        login_failures[ip].append(datetime.now())
        logging.warning(f"Login gagal untuk '{username}' dari {ip} ({len(login_failures[ip])}x)")
        flash("Login gagal, periksa username atau password!", "error")

    return render_template('login.html')


def get_or_create_dev_user():
    user = User.query.filter_by(username=DEV_USERNAME).first()
    if not user:
        user = User(username=DEV_USERNAME,
                    password=generate_password_hash(DEV_PASSWORD, method='pbkdf2:sha256'))
        db.session.add(user)
        db.session.commit()
        logging.info(f"Dev user '{DEV_USERNAME}' dibuat.")
    return user


# Login instan tanpa password, hanya aktif saat DEV_MODE dan hanya dari komputer lokal
@app.route('/dev-login', methods=['POST'])
def dev_login():
    if not DEV_MODE or request.remote_addr not in ('127.0.0.1', '::1'):
        return "Not Found", 404

    user = get_or_create_dev_user()
    session.clear()
    session['user_id'] = user.id
    session['username'] = user.username
    flash("Masuk lewat Akses Cepat (mode pengembangan).", "success")
    return redirect(url_for('live'))


@app.route('/logout')
def logout():
    session.clear()
    flash('Logout berhasil', 'success')
    return redirect(url_for('landing', login=1))


@app.route('/users/new', methods=['GET', 'POST'])
@login_required
def add_user():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        if not username or len(username) > 20:
            flash("Username wajib diisi (maks. 20 karakter).", "error")
        elif len(password) < 8:
            flash("Password minimal 8 karakter.", "error")
        elif password != request.form.get('confirm_password'):
            flash("Konfirmasi password tidak sama.", "error")
        elif User.query.filter_by(username=username).first():
            flash("Username sudah dipakai.", "error")
        else:
            db.session.add(User(username=username, password=generate_password_hash(password, method='pbkdf2:sha256')))
            db.session.commit()
            flash(f"Admin '{username}' berhasil ditambahkan.", "success")
            return redirect(url_for('add_user'))
    users = User.query.order_by(User.username).all()
    return render_template('add_user.html', users=users)


@app.route('/test-telegram', methods=['POST'])
@login_required
def test_telegram():
    if send_telegram_notification("🔔 Uji coba notifikasi dari aplikasi Monitoring Domain."):
        flash("Notifikasi uji coba terkirim. Cek chat Telegram.", "success")
    else:
        flash("Gagal mengirim notifikasi. Periksa TELEGRAM_TOKEN dan TELEGRAM_CHAT_ID di .env.", "error")
    return redirect(request.referrer or url_for('dashboard'))


@app.route('/test-status-report', methods=['POST'])
@login_required
def test_status_report():
    if send_domain_status_report():
        flash("Laporan status dikirim ke Telegram.", "success")
    else:
        flash("Gagal mengirim laporan ke Telegram.", "error")
    return redirect(request.referrer or url_for('dashboard'))


# ============================================================
# Dashboard & domain
# ============================================================
@app.route('/dashboard')
@login_required
def dashboard():
    domains = Domain.query.order_by(Domain.nomor).all()
    latest, uptime, avg_rt = domain_overview()
    counts = {s: sum(1 for d in domains if d.status == s) for s in rule_engine.SEVERITIES}

    # "Perlu ditangani": insiden terbuka + serangan 24 jam, urut prioritas ML lalu terbaru
    rank = {'P1': 0, 'P2': 1, 'P3': 2}
    todo = ([('incident', i) for i in Incident.query.filter_by(resolved_at=None).all()]
            + [('security', e) for e in SecurityEvent.query
               .filter(SecurityEvent.detected_at >= datetime.now() - timedelta(hours=24)).all()])
    todo.sort(key=lambda t: (rank.get(t[1].priority, 3),
                             -(t[1].started_at if t[0] == 'incident' else t[1].detected_at).timestamp()))

    return render_template('dashboard.html',
                           domains=domains, latest=latest, uptime=uptime, avg_rt=avg_rt, counts=counts, todo=todo,
                           recent_checks=DomainHistory.query.order_by(DomainHistory.id.desc()).limit(8).all())


@app.route('/check-now', methods=['POST'])
@login_required
def check_now():
    threading.Thread(target=check_all_domains, daemon=True).start()
    if request.headers.get('X-Requested-With') == 'fetch':  # dipanggil dari halaman Monitor Langsung
        return jsonify(started=True)
    flash("Pengecekan semua domain dimulai. Hasil muncul dalam beberapa detik.", "success")
    return redirect(url_for('dashboard'))


# ============================================================
# Monitor langsung (kartu per domain, diperbarui otomatis)
# ============================================================
LIVE_HISTORY = 30  # jumlah pengecekan terakhir di grafik mini


@app.route('/live')
@login_required
def live():
    return render_template('live.html', history_size=LIVE_HISTORY)


def seconds_until_next_check():
    job = scheduler.get_job('check_domains')
    next_run = getattr(job, 'next_run_time', None) if job else None
    if not next_run:
        return None
    return max(0, int((next_run - datetime.now(next_run.tzinfo)).total_seconds()))


@app.route('/api/live')
@login_required
def api_live():
    """Data kartu Monitor Langsung: kondisi terkini, 30 cek terakhir, dan insiden terbuka per domain."""
    now = datetime.now()
    latest, uptime, avg_rt = domain_overview()
    open_incidents = {i.domain_id: i for i in Incident.query.filter_by(resolved_at=None)}
    domains = []
    for d in Domain.query.order_by(Domain.nomor):
        history = (DomainHistory.query.filter_by(domain_id=d.id)
                   .order_by(DomainHistory.id.desc()).limit(LIVE_HISTORY).all())[::-1]
        last = latest.get(d.id)
        incident = open_incidents.get(d.id)
        domains.append({
            'id': d.id, 'name': display_host(d.nama), 'url': d.nama, 'status': d.status,
            'http': last.http_status if last else None,
            'response_ms': last.response_time_ms if last else None,
            'rule': last.rule_code if last else None,
            'checked_ago': int((now - last.timestamp).total_seconds()) if last else None,
            'checked_at': last.timestamp.strftime('%H:%M:%S') if last else None,
            'uptime': uptime.get(d.id), 'avg_ms': avg_rt.get(d.id),
            'history': [{'t': h.timestamp.strftime('%d/%m %H:%M:%S'), 'status': h.status,
                         'ms': h.response_time_ms, 'http': h.http_status} for h in history],
            'incident': {
                'priority': incident.priority, 'priority_label': priority_engine.PRIORITIES.get(incident.priority),
                'priority_source': incident.priority_source,
                'cause': incident.cause, 'recommendation': incident.recommendation,
                'since': incident.started_at.strftime('%d/%m %H:%M'), 'duration': format_duration(incident.duration),
            } if incident else None,
            'history_url': url_for('domain_history', id=d.id),
            'logo_url': url_for('domain_logo', id=d.id),
        })
    return jsonify(domains=domains, interval=CHECK_INTERVAL_SECONDS, next_check_in=seconds_until_next_check(),
                   server_time=now.strftime('%H:%M:%S'))


@app.route('/domains/<int:id>/logo')
@login_required
def domain_logo(id):
    """Logo resmi domain dari cache lokal (diambil dari situsnya bila belum ada). 404 = pakai inisial."""
    domain = db.get_or_404(Domain, id)
    state, data, content_type = logos.cached_logo(id)
    if state is None:
        logos.refresh_logo(id, domain.nama)
        state, data, content_type = logos.cached_logo(id)
    if state != 'ok':
        return '', 404
    response = Response(data, mimetype=content_type)
    response.headers['Cache-Control'] = 'private, max-age=86400'
    # File dari situs luar: cegah dieksekusi sebagai halaman (mis. SVG berisi script)
    response.headers['Content-Security-Policy'] = "default-src 'none'; style-src 'unsafe-inline'; sandbox"
    response.headers['X-Content-Type-Options'] = 'nosniff'
    return response


@app.route('/domains/<int:id>/check', methods=['POST'])
@login_required
def check_domain(id):
    """Cek satu domain sekarang juga (tombol di kartu Monitor Langsung)."""
    domain = db.get_or_404(Domain, id)
    if not check_lock.acquire(timeout=REQUEST_TIMEOUT_SECONDS + 5):
        return jsonify(error='Pengecekan terjadwal sedang berjalan, coba lagi sebentar.'), 409
    try:
        facts = probe(domain.nama)
        severity = record_check(domain, facts, load_rules())
        db.session.commit()
    finally:
        check_lock.release()
    return jsonify(status=severity, http=http_label(facts), response_ms=facts['response_time_ms'])


@app.route('/api/domain-status')
@login_required
def get_domain_statuses():
    domains = Domain.query.all()
    latest, uptime, avg_rt = domain_overview()
    return jsonify([
        {
            'id': d.id, 'nomor': d.nomor, 'nama': d.nama, 'status': d.status,
            'http_status': latest[d.id].http_status if d.id in latest else None,
            'response_time_ms': latest[d.id].response_time_ms if d.id in latest else None,
            'rule_code': latest[d.id].rule_code if d.id in latest else None,
            'last_checked': latest[d.id].timestamp.strftime('%H:%M:%S') if d.id in latest else None,
            'uptime': uptime.get(d.id),
        }
        for d in domains
    ])


@app.route('/domain-history/<int:id>')
@login_required
def domain_history(id):
    domain = db.session.get(Domain, id)
    if not domain:
        flash("Domain tidak ditemukan.", "error")
        return redirect(url_for('dashboard'))

    history = (DomainHistory.query.filter_by(domain_id=id)
               .order_by(DomainHistory.timestamp.desc()).limit(120).all())
    chart_points = [
        {'t': h.timestamp.strftime('%d/%m %H:%M'), 'rt': h.response_time_ms, 'status': h.status,
         'http': h.http_status, 'rule': h.rule_code}
        for h in reversed(history)
    ]
    incidents = (Incident.query.filter_by(domain_id=id).order_by(Incident.started_at.desc()).limit(10).all())
    security_events = (SecurityEvent.query.filter_by(domain_id=id)
                       .order_by(SecurityEvent.detected_at.desc()).limit(10).all())
    return render_template('domain_history.html', domain=domain, history=history[:50], all_history=history,
                           chart_points=chart_points, slow_threshold=slow_threshold_ms(), incidents=incidents,
                           security_events=security_events)


@app.route('/add_domain', methods=['GET', 'POST'])
@login_required
def add_domain():
    if request.method == 'POST':
        nomor = (request.form.get('nomor') or '').strip() or None
        domain_name = (request.form.get('nama') or '').strip()
        if nomor is not None and not (nomor.isdigit() and 0 < int(nomor) < 100000):
            flash("Nomor urut harus berupa angka positif.", "error")
            return redirect(url_for('add_domain'))

        if not domain_name:
            flash("Nama domain tidak boleh kosong.", "error")
            return redirect(url_for('add_domain'))

        domain_name = normalize_url(domain_name)
        if len(domain_name) > 255:
            flash("URL terlalu panjang (maks. 255 karakter).", "error")
            return redirect(url_for('add_domain'))
        if Domain.query.filter_by(nama=domain_name).first():
            flash("Domain sudah terdaftar.", "error")
            return redirect(url_for('add_domain'))

        nomor = int(nomor) if nomor is not None else (db.session.query(func.max(Domain.nomor)).scalar() or 0) + 1

        new_domain = Domain(nomor=nomor, nama=domain_name, status='Normal', fail_streak=0)
        db.session.add(new_domain)
        db.session.flush()  # dapatkan id sebelum mencatat riwayat
        severity = record_check(new_domain, probe(domain_name), load_rules())
        db.session.commit()
        threading.Thread(target=logos.refresh_logo, args=(new_domain.id, domain_name), daemon=True).start()

        flash(f"Domain {display_host(domain_name)} ditambahkan dengan status {severity}.", "success")
        return redirect(url_for('add_domain'))  # tetap di halaman Kelola Domain agar bisa menambah lagi

    next_nomor = (db.session.query(func.max(Domain.nomor)).scalar() or 0) + 1
    latest, uptime, _ = domain_overview()
    return render_template('add_domain.html', next_nomor=next_nomor, latest=latest, uptime=uptime,
                           domains=Domain.query.order_by(Domain.nomor, Domain.id).all())


@app.route('/edit-domain/<int:id>', methods=['GET', 'POST'])
@login_required
def edit_domain(id):
    domain = db.session.get(Domain, id)
    if not domain:
        flash("Domain tidak ditemukan.", "error")
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        new_url = normalize_url(request.form.get('domain', ''))
        duplicate = Domain.query.filter(Domain.nama == new_url, Domain.id != id).first()
        if len(new_url) <= len('http://') or len(new_url) > 255 or duplicate:
            flash("URL tidak valid atau sudah dipakai domain lain.", "error")
            return redirect(url_for('edit_domain', id=id, next=request.form.get('next')))
        nomor = (request.form.get('nomor') or '').strip()
        if nomor and not (nomor.isdigit() and 0 < int(nomor) < 100000):
            flash("Nomor urut harus berupa angka positif.", "error")
            return redirect(url_for('edit_domain', id=id, next=request.form.get('next')))
        if nomor:
            domain.nomor = int(nomor)

        if new_url != domain.nama:
            logos.forget_logo(domain.id)  # logo diambil ulang dari URL baru
            # Target baru: insiden milik URL lama ditutup tanpa notifikasi, hitungan gagal mulai dari nol
            for old in Incident.query.filter_by(domain_id=domain.id, resolved_at=None):
                old.resolved_at = datetime.now()
            domain.fail_streak, domain.bad_since = 0, None
        domain.nama = new_url
        record_check(domain, probe(new_url), load_rules())
        db.session.commit()
        flash("Domain berhasil diperbarui dan dicek ulang.", "success")
        return redirect(url_for('add_domain') if request.form.get('next') == 'kelola' else url_for('dashboard'))

    return render_template('edit_domain.html', domain=domain, next_page=request.args.get('next', ''))


@app.route('/delete-domain/<int:id>', methods=['DELETE'])
@login_required
def delete_domain(id):
    domain = db.session.get(Domain, id)
    if not domain:
        flash("Domain tidak ditemukan.", "error")
        return '', 404

    try:
        logos.forget_logo(id)
        for model in (DomainHistory, Incident, AccessLog, SecurityEvent):
            model.query.filter_by(domain_id=id).delete()
        db.session.delete(domain)
        db.session.commit()
        flash("Domain berhasil dihapus.", "success")
        return '', 200
    except Exception as e:
        db.session.rollback()
        logging.error(f"Error deleting domain {id}: {e}")
        flash("Gagal menghapus domain.", "error")
        return '', 500


@app.route('/edit-domain/<int:id>/agent-token', methods=['POST'])
@login_required
def agent_token(id):
    domain = db.get_or_404(Domain, id)
    if request.form.get('action') == 'revoke':
        domain.agent_token = None
        flash("Token agent dicabut. Agent lama tidak bisa mengirim log lagi.", "success")
    else:
        domain.agent_token = secrets.token_urlsafe(32)
        flash("Token agent baru dibuat. Salin perintah di bawah ke server target.", "success")
    db.session.commit()
    return redirect(url_for('edit_domain', id=id) + '#agent')


# ============================================================
# Prioritas: koreksi admin & latih ulang
# ============================================================
@app.route('/priority')
@login_required
def priority_page():
    priority_model()
    info = priority_state['info']

    # Simulator: prediksi prioritas dari fitur yang diisi admin (tanpa menyimpan apa pun)
    simulation = None
    if request.args.get('simulate'):
        sim_case = {'kind': request.args.get('kind') if request.args.get('kind') in priority_engine.KINDS else 'sqli'}
        for name in priority_engine.FEATURE_NAMES:
            try:
                sim_case[name] = float(request.args.get(name) or 0)
            except ValueError:
                sim_case[name] = 0.0
        label, confidence, path = priority_engine.predict(priority_model(), sim_case)
        simulation = {'case': sim_case, 'label': label, 'confidence': confidence, 'path': path,
                      'expert': priority_engine.expert_label(sim_case),
                      'recommendation': priority_engine.recommend(sim_case, label, {'ip': '203.0.113.10',
                                                                                    'domain': 'contoh.ac.id',
                                                                                    'path': '/produk', 'params': ['id']})}
        simulation['nodes'] = priority_engine.visited_nodes(priority_model(), sim_case)

    graphs = {kind: priority_engine.tree_to_dict(tree) for kind, tree in priority_model_dict().items()}
    active_kind = simulation['case']['kind'] if simulation else next(iter(graphs), None)

    since = datetime.now() - timedelta(days=30)
    distribution = defaultdict(int)
    for (p,) in db.session.query(Incident.priority).filter(Incident.started_at >= since):
        distribution[p] += 1
    for (p,) in db.session.query(SecurityEvent.priority).filter(SecurityEvent.detected_at >= since):
        distribution[p] += 1
    labels = PriorityLabel.query.order_by(PriorityLabel.created_at.desc()).limit(30).all()
    return render_template('priority_model.html', info=info, labels=labels, simulation=simulation,
                           graphs=graphs, active_kind=active_kind, distribution=distribution, kinds=priority_engine.KINDS,
                           priorities=priority_engine.PRIORITIES, features=priority_engine.NUMERIC_FEATURES)


@app.route('/crs')
@login_required
def crs_rules():
    since = datetime.now() - timedelta(days=30)
    hits = defaultdict(int)
    for (ids,) in db.session.query(AccessLog.sqli).filter(AccessLog.sqli.isnot(None), AccessLog.ts >= since):
        for rule_id in ids.split(','):
            hits[rule_id] += 1
    level = security.paranoia_level()
    rows = [{'rule': r, 'status': security.rule_status(r, level), 'hits': hits.get(str(r['id']), 0)}
            for r in sorted(security.CRS['rules'], key=lambda r: r['id'])]
    return render_template('crs.html', rows=rows, crs=security.CRS, level=level,
                           active=sum(1 for r in rows if r['status'][0] == 'active'))


@app.route('/priority/label', methods=['POST'])
@login_required
def priority_label():
    """Admin mengoreksi prioritas; fitur kasus disimpan sebagai data latih."""
    source, label = request.form.get('source'), request.form.get('label')
    model_cls = {'incident': Incident, 'security': SecurityEvent}.get(source)
    if model_cls is None or label not in priority_engine.PRIORITIES or not request.form.get('id', '').isdigit():
        flash("Data koreksi prioritas tidak valid.", "error")
        return redirect(request.referrer or url_for('dashboard'))

    obj = db.get_or_404(model_cls, int(request.form['id']))
    case_features = incident_case(obj) if source == 'incident' else security_case(obj)
    record = (PriorityLabel.query.filter_by(source_type=source, source_id=obj.id).first()
              or PriorityLabel(source_type=source, source_id=obj.id))
    record.label, record.features = label, json.dumps(case_features)
    record.labeled_by, record.created_at = session.get('username'), datetime.now()
    db.session.add(record)

    obj.priority, obj.priority_confidence, obj.priority_source = label, 1.0, 'admin'
    obj.recommendation = priority_engine.recommend(case_features, label, priority_context(obj, obj.domain))
    db.session.commit()
    flash(f"Prioritas diubah menjadi {label}. Klik \"Latih ulang\" agar model belajar dari koreksi ini.", "success")
    return redirect(request.referrer or url_for('dashboard'))


@app.route('/priority/retrain', methods=['POST'])
@login_required
def priority_retrain():
    info = train_priority_model()
    updated = refresh_priorities()
    accuracy = f"{info['cv_accuracy']:.1%}" if info['cv_accuracy'] is not None else '—'
    flash(f"Model dilatih ulang ({info['n_seed']} data awal + {info['n_admin']} koreksi admin, "
          f"akurasi validasi silang {accuracy}); {updated} kasus diperbarui.", "success")
    return redirect(request.referrer or url_for('dashboard'))


# ============================================================
# Keamanan (indikasi serangan)
# ============================================================
@app.route('/security')
@login_required
def security_events():
    hours = {'24h': 24, '7d': 24 * 7, '30d': 24 * 30}.get(request.args.get('range', '7d'), 24 * 7)
    since = datetime.now() - timedelta(hours=hours)
    events = (SecurityEvent.query.filter(SecurityEvent.detected_at >= since)
              .order_by(SecurityEvent.detected_at.desc()).limit(300).all())
    by_rule = defaultdict(int)
    for e in events:
        by_rule[e.rule_code] += 1
    rules = {r.code: r for r in Rule.query.filter_by(category='security').order_by(Rule.priority)}
    agents = Domain.query.filter(Domain.agent_token.isnot(None)).order_by(Domain.nomor).all()
    return render_template('security.html', events=events, by_rule=by_rule, rules=rules, agents=agents,
                           range_key=request.args.get('range', '7d'),
                           unique_ips=len({e.ip for e in events}))


# ============================================================
# Insiden
# ============================================================
@app.route('/incidents')
@login_required
def incidents():
    state = request.args.get('state', 'all')
    query = Incident.query
    if state == 'open':
        query = query.filter(Incident.resolved_at.is_(None))
    elif state == 'resolved':
        query = query.filter(Incident.resolved_at.isnot(None))
    items = query.order_by(Incident.started_at.desc()).limit(200).all()
    return render_template('incidents.html', incidents=items, state=state)


# ============================================================
# Aturan (basis pengetahuan Rule-Based System)
# ============================================================
def rule_from_form(rule):
    """Isi objek Rule dari form. Return pesan error atau None."""
    code = request.form.get('code', '').strip().upper()
    name = request.form.get('name', '').strip()
    severity = request.form.get('severity')
    category = request.form.get('category', 'availability')
    if not code or not name:
        return "Kode dan nama aturan wajib diisi."
    if severity not in rule_engine.SEVERITIES:
        return "Tingkat keparahan tidak valid."
    if category not in rule_engine.CATEGORIES:
        return "Kategori aturan tidak valid."
    if Rule.query.filter(Rule.code == code, Rule.id != rule.id).first():
        return f"Kode {code} sudah dipakai."

    conditions = []
    for metric, op, value in zip(request.form.getlist('metric'), request.form.getlist('op'),
                                 request.form.getlist('value')):
        if not metric:
            continue
        if metric not in rule_engine.METRICS or op not in rule_engine.OPERATORS or not value.strip():
            return "Setiap kondisi wajib punya metrik, operator, dan nilai yang valid."
        if rule_engine.METRIC_CATEGORY[metric] != category:
            return (f"Metrik '{rule_engine.METRICS[metric]}' bukan milik kategori "
                    f"{rule_engine.CATEGORIES[category]}.")
        conditions.append({'metric': metric, 'op': op, 'value': value.strip()})
    if not conditions:
        return "Minimal satu kondisi."

    rule.code, rule.name, rule.severity, rule.category = code, name, severity, category
    rule.description = request.form.get('description', '').strip()[:255]
    rule.priority = int(request.form.get('priority') or 100)
    rule.enabled = bool(request.form.get('enabled'))
    rule.conditions = json.dumps(conditions)
    return None


@app.route('/rules')
@login_required
def rules_page():
    rules = Rule.query.filter_by(category='availability').order_by(Rule.priority).all()
    security_rules = Rule.query.filter_by(category='security').order_by(Rule.priority).all()

    # Simulator: uji fakta terhadap aturan ketersediaan tanpa menyimpan apa pun
    simulation = None
    if request.args.get('simulate'):
        code = request.args.get('sim_code', '').strip()
        rt = request.args.get('sim_rt', '').strip()
        error = request.args.get('sim_error', 'none')
        facts = {
            'status_code': int(code) if code.isdigit() and error == 'none' else None,
            'response_time_ms': int(rt) if rt.isdigit() and error == 'none' else None,
            'error_type': error if error in rule_engine.ERROR_TYPES else 'none',
        }
        simulation = {'facts': facts, 'result': rule_engine.evaluate(facts, [r.as_dict() for r in rules])}

    return render_template('rules.html', rules=rules, security_rules=security_rules, simulation=simulation,
                           describe=rule_engine.describe_condition)


@app.route('/rules/new', methods=['GET', 'POST'])
@app.route('/rules/<int:id>/edit', methods=['GET', 'POST'])
@login_required
def rule_form(id=None):
    category = request.args.get('category', 'availability')
    rule = db.session.get(Rule, id) if id else Rule(enabled=True, priority=100, conditions='[]',
                                                    category=category if category in rule_engine.CATEGORIES
                                                    else 'availability')
    if rule is None:
        flash("Aturan tidak ditemukan.", "error")
        return redirect(url_for('rules_page'))

    if request.method == 'POST':
        error = rule_from_form(rule)
        if error:
            flash(error, "error")
        else:
            if not id:
                db.session.add(rule)
            db.session.commit()
            flash(f"Aturan {rule.code} disimpan.", "success")
            return redirect(url_for('rules_page'))

    return render_template('rule_form.html', rule=rule, metrics=rule_engine.METRICS,
                           metric_category=rule_engine.METRIC_CATEGORY, categories=rule_engine.CATEGORIES,
                           operators=rule_engine.OPERATORS, severities=rule_engine.SEVERITIES)


@app.route('/rules/<int:id>/toggle', methods=['POST'])
@login_required
def rule_toggle(id):
    rule = db.get_or_404(Rule, id)
    rule.enabled = not rule.enabled
    db.session.commit()
    flash(f"Aturan {rule.code} {'diaktifkan' if rule.enabled else 'dinonaktifkan'}.", "success")
    return redirect(url_for('rules_page'))


@app.route('/rules/<int:id>/delete', methods=['POST'])
@login_required
def rule_delete(id):
    rule = db.get_or_404(Rule, id)
    db.session.delete(rule)
    db.session.commit()
    flash(f"Aturan {rule.code} dihapus.", "success")
    return redirect(url_for('rules_page'))


@app.route('/rules/reset', methods=['POST'])
@login_required
def rules_reset():
    Rule.query.delete()
    seed_rules()
    flash("Basis aturan dikembalikan ke bawaan (R01–R05 dan S01–S04).", "success")
    return redirect(url_for('rules_page'))


# ============================================================
# Laporan
# ============================================================
# ============================================================
# Pengujian (simulasi serangan, pencarian bug, beban) dari web
# ============================================================
@app.route('/testing')
@local_only
@login_required
def testing_page():
    history = pengujian.riwayat()
    detail = pengujian.muat(request.args.get('lihat')) or (history[0] if history else None)
    other = pengujian.muat(request.args.get('banding'))
    comparison = pengujian.bandingkan(other, detail) if other and detail else None
    return render_template('pengujian.html', jenis=pengujian.JENIS, kendala=pengujian.kendala(),
                           keadaan=pengujian.keadaan(), riwayat=history, detail=detail,
                           pembanding=other, banding=comparison)


@app.route('/testing/start', methods=['POST'])
@local_only
@login_required
def testing_start():
    problem = pengujian.mulai(request.form.get('jenis', ''), cepat=request.form.get('cepat') == '1')
    flash(problem or "Pengujian dimulai.", "error" if problem else "success")
    return redirect(url_for('testing_page'))


@app.route('/testing/stop', methods=['POST'])
@local_only
@login_required
def testing_stop():
    stopped = pengujian.hentikan()
    flash("Pengujian dihentikan." if stopped else "Tidak ada pengujian yang berjalan.", "success" if stopped else "error")
    return redirect(url_for('testing_page'))


@app.route('/api/testing/status')
@local_only
@login_required
def testing_status():
    return jsonify(pengujian.keadaan())


@app.route('/testing/<nama>/<berkas>')
@local_only
@login_required
def testing_download(nama, berkas):
    if not pengujian.NAMA_FOLDER.match(nama) or berkas not in pengujian.UNDUHAN:
        abort(404)
    filename = pengujian.UNDUHAN[berkas]
    stem, ext = os.path.splitext(filename)
    return send_from_directory(os.path.join(pengujian.HASIL, nama), filename, as_attachment=True,
                               download_name=f"{stem}_{nama.split('_', 1)[1]}{ext}")


def parse_date(value, default):
    try:
        return datetime.strptime(value, '%Y-%m-%d')
    except (TypeError, ValueError):
        return default


def build_report(start, end):
    """Ringkasan per domain untuk rentang [start, end)."""
    rows = (db.session.query(
                DomainHistory.domain_id,
                func.count(DomainHistory.id),
                func.sum(case((DomainHistory.status == 'Normal', 1), else_=0)),
                func.sum(case((DomainHistory.status == 'Warning', 1), else_=0)),
                func.sum(case((DomainHistory.status == 'Critical', 1), else_=0)),
                func.avg(DomainHistory.response_time_ms),
                func.max(DomainHistory.response_time_ms))
            .filter(DomainHistory.timestamp >= start, DomainHistory.timestamp < end)
            .group_by(DomainHistory.domain_id).all())
    stats = {r[0]: r[1:] for r in rows}

    incidents = Incident.query.filter(Incident.started_at >= start, Incident.started_at < end).all()
    by_domain = defaultdict(list)
    for inc in incidents:
        by_domain[inc.domain_id].append(inc)

    attacks = dict(db.session.query(SecurityEvent.domain_id, func.count(SecurityEvent.id))
                   .filter(SecurityEvent.first_seen >= start, SecurityEvent.first_seen < end)
                   .group_by(SecurityEvent.domain_id).all())

    report = []
    for d in Domain.query.order_by(Domain.nomor).all():
        total, normal, warning, critical, avg_rt, max_rt = stats.get(d.id, (0, 0, 0, 0, None, None))
        incs = by_domain.get(d.id, [])
        latencies = [i.notify_latency.total_seconds() for i in incs if i.notify_latency]
        downtime = sum((i.duration for i in incs if i.severity == 'Critical'), timedelta())
        report.append({
            'domain': d, 'total': total, 'normal': int(normal or 0), 'warning': int(warning or 0),
            'critical': int(critical or 0),
            'uptime': round(100 * (total - int(critical or 0)) / total, 2) if total else None,
            'avg_rt': int(avg_rt) if avg_rt is not None else None, 'max_rt': max_rt,
            'incidents': len(incs), 'downtime': downtime,
            'avg_latency': round(sum(latencies) / len(latencies)) if latencies else None,
            'attacks': attacks.get(d.id, 0),
        })
    return report


@app.route('/reports')
@login_required
def reports():
    today = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
    start = parse_date(request.args.get('start'), today - timedelta(days=6))
    end_day = parse_date(request.args.get('end'), today)
    if end_day < start:
        start, end_day = end_day, start
    report = build_report(start, end_day + timedelta(days=1))

    if request.args.get('format') == 'csv':
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(['No', 'Domain', 'Jumlah cek', 'Normal', 'Warning', 'Critical', 'Uptime (%)',
                         'Rata-rata respons (ms)', 'Respons maks (ms)', 'Insiden', 'Downtime (detik)',
                         'Rata-rata latensi notifikasi (detik)', 'Indikasi serangan'])
        for r in report:
            writer.writerow([r['domain'].nomor, r['domain'].nama, r['total'], r['normal'], r['warning'],
                             r['critical'], r['uptime'], r['avg_rt'], r['max_rt'], r['incidents'],
                             int(r['downtime'].total_seconds()), r['avg_latency'], r['attacks']])
        filename = f"laporan-monitoring_{start:%Y%m%d}-{end_day:%Y%m%d}.csv"
        return Response('﻿' + out.getvalue(), mimetype='text/csv',
                        headers={'Content-Disposition': f'attachment; filename={filename}'})

    checked = [r for r in report if r['total']]
    summary = {
        'checks': sum(r['total'] for r in report),
        'uptime': round(sum(r['uptime'] for r in checked) / len(checked), 2) if checked else None,
        'incidents': sum(r['incidents'] for r in report),
        'attacks': sum(r['attacks'] for r in report),
        'avg_rt': round(sum(r['avg_rt'] for r in checked if r['avg_rt']) /
                        max(1, len([r for r in checked if r['avg_rt']]))) if checked else None,
    }
    return render_template('reports.html', report=report, summary=summary,
                           start=start, end=end_day)


# ============================================================
# Inisialisasi database
# ============================================================
def ensure_database():
    """Buat database MySQL jika belum ada (misal: monitoring_domain)."""
    url = make_url(app.config['SQLALCHEMY_DATABASE_URI'])
    if url.get_backend_name() != 'mysql' or not url.database:
        return
    engine = create_engine(url.set(database=None))
    with engine.connect() as conn:
        conn.execute(text(
            f"CREATE DATABASE IF NOT EXISTS `{url.database}` "
            "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
        ))
    engine.dispose()


def upgrade_schema():
    """Tambahkan kolom/indeks baru ke tabel lama (db.create_all tidak mengubah tabel yang sudah ada)."""
    inspector = db.inspect(db.engine)
    statements = []

    def columns(table):
        return {c['name']: c for c in inspector.get_columns(table)}

    # Kolom baru sejak iterasi 6 (berlaku untuk MySQL dan SQLite)
    if 'evidence' not in columns('security_events'):
        statements.append("ALTER TABLE security_events ADD COLUMN evidence VARCHAR(255) NULL")
    for table in ('incidents', 'security_events'):
        existing = columns(table)
        for name, ddl in [('priority', 'VARCHAR(2) NULL'), ('priority_confidence', 'FLOAT NULL'),
                          ('priority_source', 'VARCHAR(10) NULL'), ('recommendation', 'VARCHAR(255) NULL')]:
            if name not in existing:
                statements.append(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")

    if db.engine.dialect.name != 'mysql':
        for sql in statements:
            db.session.execute(text(sql))
        db.session.commit()
        return

    if getattr(columns('access_logs')['sqli']['type'], 'length', 255) < 255:
        statements.append("ALTER TABLE access_logs MODIFY sqli VARCHAR(255) NULL")

    history_cols = columns('domain_history')
    for name, ddl in [('response_time_ms', 'INT NULL'), ('error_type', 'VARCHAR(20) NULL'),
                      ('rule_code', 'VARCHAR(10) NULL')]:
        if name not in history_cols:
            statements.append(f"ALTER TABLE domain_history ADD COLUMN {name} {ddl}")
    if 'ix_domain_history_domain_time' not in {i['name'] for i in inspector.get_indexes('domain_history')}:
        statements.append("CREATE INDEX ix_domain_history_domain_time ON domain_history (domain_id, timestamp)")

    domain_cols = columns('domains')
    if 'fail_streak' not in domain_cols:
        statements.append("ALTER TABLE domains ADD COLUMN fail_streak INT NOT NULL DEFAULT 0")
    if 'bad_since' not in domain_cols:
        statements.append("ALTER TABLE domains ADD COLUMN bad_since DATETIME NULL")
    if 'agent_token' not in domain_cols:
        statements.append("ALTER TABLE domains ADD COLUMN agent_token VARCHAR(64) NULL UNIQUE")
    if 'agent_last_seen' not in domain_cols:
        statements.append("ALTER TABLE domains ADD COLUMN agent_last_seen DATETIME NULL")
    if 'category' not in columns('rules'):
        statements.append("ALTER TABLE rules ADD COLUMN category VARCHAR(20) NOT NULL DEFAULT 'availability'")
    if getattr(domain_cols['nama']['type'], 'length', 255) < 255:
        statements.append("ALTER TABLE domains MODIFY nama VARCHAR(255) NOT NULL")
    statements.append("ALTER TABLE domains MODIFY status VARCHAR(20) NOT NULL DEFAULT 'Normal'")

    # Status lama (Active/Inactive) -> klasifikasi baru (Normal/Critical)
    for table in ('domains', 'domain_history'):
        statements.append(f"UPDATE {table} SET status = CASE status WHEN 'Active' THEN 'Normal' "
                          f"ELSE 'Critical' END WHERE status NOT IN ('Normal', 'Warning', 'Critical')")

    for sql in statements:
        db.session.execute(text(sql))
    db.session.commit()


def seed_rules():
    """Isi aturan bawaan untuk kategori yang masih kosong."""
    for category, defaults in (('availability', rule_engine.DEFAULT_RULES),
                               ('security', rule_engine.DEFAULT_SECURITY_RULES)):
        if Rule.query.filter_by(category=category).count():
            continue
        for r in defaults:
            if not Rule.query.filter_by(code=r['code']).first():
                db.session.add(Rule(code=r['code'], name=r['name'], description=r['description'],
                                    severity=r['severity'], priority=r['priority'], category=category,
                                    conditions=json.dumps(r['conditions']), enabled=True))
        db.session.commit()
        logging.info(f"Aturan bawaan kategori {category} dibuat.")


SEED_DOMAINS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data', 'seed_domains.json')


def seed_domains():
    """Isi daftar domain awal pada instalasi baru. Hanya sekali per instalasi dan hanya bila daftar
    domain kosong, jadi domain yang sudah ada tidak disentuh dan domain yang sengaja dihapus
    tidak muncul lagi. Nonaktifkan dengan SEED_DOMAINS=false. Return jumlah domain yang ditambahkan."""
    if os.getenv('SEED_DOMAINS', 'true').lower() in ('0', 'false', 'no'):
        return 0
    flag = os.path.join(INSTANCE_DIR, 'domains_seeded')
    if os.path.exists(flag):
        return 0
    added = 0
    if Domain.query.count() == 0 and os.path.isfile(SEED_DOMAINS_FILE):
        with open(SEED_DOMAINS_FILE, encoding='utf-8') as f:
            for item in json.load(f)['domains']:
                db.session.add(Domain(nomor=item['nomor'], nama=item['url'], status='Normal', fail_streak=0))
                added += 1
        db.session.commit()
        logging.info(f"Daftar domain awal: {added} domain ditambahkan (dicek otomatis oleh scheduler).")
    os.makedirs(INSTANCE_DIR, exist_ok=True)
    with open(flag, 'w') as f:
        f.write(datetime.now().isoformat())
    return added


def init_db():
    ensure_database()
    with app.app_context():
        db.create_all()  # Buat tabel baru (rules, incidents) jika belum ada
        upgrade_schema()
        seed_rules()
        seed_domains()
        if DEV_MODE:
            get_or_create_dev_user()
        priority_model()  # muat model prioritas (atau latih jika belum ada)
        rescanned = rescan_legacy_sqli()
        # Isi prioritas kasus lama yang belum punya prioritas
        if (rescanned or Incident.query.filter(Incident.priority.is_(None)).count()
                or SecurityEvent.query.filter(SecurityEvent.priority.is_(None)).count()):
            refresh_priorities(days=30)


def rescan_legacy_sqli():
    """Access log dari sebelum OWASP CRS menyimpan nama signature lama; pindai ulang dengan CRS
    dan lengkapi bukti kejadian SQLi lama. Return jumlah baris yang diubah."""
    legacy = [log for log in AccessLog.query.filter(AccessLog.sqli.isnot(None))
              if not log.sqli.replace(',', '').isdigit()]
    for log in legacy:
        log.sqli = ','.join(str(i) for i in security.crs_sqli_matches(log.path, log.user_agent or '')) or None
    db.session.flush()
    events = SecurityEvent.query.filter(SecurityEvent.rule_code == 'S04', SecurityEvent.evidence.is_(None)).all()
    for event in events:
        event.evidence = crs_evidence(event.domain_id, event.ip, event.last_seen)
    db.session.commit()
    if legacy or events:
        logging.info(f"Pindai ulang CRS: {len(legacy)} access log lama, {len(events)} kejadian SQLi dilengkapi.")
    return len(legacy) + len(events)


if __name__ == '__main__':
    debug = DEV_MODE
    # Saat debug, reloader menjalankan 2 proses; inisialisasi & scheduler hanya di proses child
    # agar pengecekan domain dan notifikasi Telegram tidak terkirim dobel.
    if not debug or os.environ.get('WERKZEUG_RUN_MAIN') == 'true':
        init_db()
        start_scheduler()
        if DEV_MODE:
            print(f"DEV_MODE aktif: tombol Akses Cepat tersedia (user '{DEV_USERNAME}').")
    # HOST=0.0.0.0 diperlukan jika log agent berjalan di komputer/server lain
    app.run(host=os.getenv('HOST', '127.0.0.1'), port=env_int('PORT', 5000), debug=debug)
