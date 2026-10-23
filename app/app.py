from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_migrate import Migrate
import requests
import logging
from werkzeug.security import generate_password_hash, check_password_hash
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.interval import IntervalTrigger
from datetime import datetime, timedelta
import os
from functools import wraps
from dotenv import load_dotenv

import time

# Muat konfigurasi dari file .env di root project
load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '.env'))
def check_domain_status(domain_url):
    try:
        response = requests.get(domain_url, timeout=5)
        if response.status_code == 200:
            return "Active", str(response.status_code)
        else:
            return "Inactive", str(response.status_code)
    except Exception as e:
        return "Inactive", "No Response"

TELEGRAM_TOKEN = os.getenv('TELEGRAM_TOKEN', '')
TELEGRAM_CHAT_ID = os.getenv('TELEGRAM_CHAT_ID', '')
def send_telegram_notification(message):
    url = f'https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage'
    payload = {
        'chat_id': TELEGRAM_CHAT_ID,
        'text': message
    }
    try:
        response = requests.post(url, json=payload)
        if response.status_code != 200:
            print("Failed to send Telegram notification:", response.text)
    except Exception as e:
        print("Telegram Error:", e)

# Konfigurasi logging
logging.basicConfig(level=logging.INFO)

app = Flask(__name__,template_folder='templates')
app.secret_key = os.getenv('SECRET_KEY', 'your_secret_key')  # Kunci rahasia untuk session


# Konfigurasi database MySQL
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv(
    'DATABASE_URL', 'mysql+pymysql://root:@localhost/monitoring_domain'
)
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)
migrate = Migrate(app, db)

# Model untuk pengguna
class User(db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(20), unique=True, nullable=False)  # Hanya username
    password = db.Column(db.String(128), nullable=False)

# Model untuk domain
class Domain(db.Model):
    __tablename__ = 'domains'  # Menentukan nama tabel di database
    id = db.Column(db.Integer, primary_key=True)
    nomor = db.Column(db.Integer)  # Menambahkan kolom nomor
    nama = db.Column(db.String(50), nullable=False)  # Sesuaikan panjang dengan tabel
    status = db.Column(db.String(20), nullable=False)

# Model untuk notifikasi
class Notification(db.Model):
    __tablename__ = 'notifications'
    id = db.Column(db.Integer, primary_key=True)
    message = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=db.func.current_timestamp(), nullable=False)

# Model untuk riwayat status domain
class DomainHistory(db.Model):
    __tablename__ = 'domain_history'  # Menentukan nama tabel di database
    id = db.Column(db.Integer, primary_key=True)
    domain_id = db.Column(db.Integer, db.ForeignKey('domains.id'), nullable=False)  # Foreign key untuk domain
    status = db.Column(db.String(20), nullable=False)
    http_status = db.Column(db.String(50), nullable=False)  # Kolom baru untuk status HTTP
    timestamp = db.Column(db.DateTime, default=db.func.current_timestamp(), nullable=False)

    domain = db.relationship('Domain', backref=db.backref('history', lazy=True))  # Relasi dengan Domain


# Fungsi untuk mengecek status domain
def check_all_domains():
    logging.info("Scheduler triggered: Checking all domains...")
    start_time = time.time()
    
    with app.app_context():
        domains = Domain.query.all()
        logging.info(f"Found {len(domains)} domains to check.")

        for domain in domains:
            logging.info(f"Checking status for domain: {domain.nama}")

            new_status, http_status = check_domain_status(domain.nama)
            if not new_status or not http_status:
                logging.error(f"Invalid status for domain {domain.nama}: {new_status}, {http_status}")
                continue

            # Kirim notifikasi jika domain berubah jadi "Inactive"
            if domain.status != new_status and new_status == "Inactive":
                message = f"⚠️ DOMAIN MATI: {domain.nama} (HTTP Status: {http_status})"
                send_telegram_notification(message)

            # Simpan riwayat status
            domain_history = DomainHistory(
                domain_id=domain.id,
                status=new_status,
                http_status=http_status
            )
            db.session.add(domain_history)

            # Perbarui status domain saat ini
            domain.status = new_status

        db.session.commit()

        # Hapus notifikasi lama dan tambahkan notifikasi baru (untuk log dashboard)
        Notification.query.delete()
        db.session.commit()

        new_notification = Notification(message="Domain statuses updated.")
        db.session.add(new_notification)
        db.session.commit()
        logging.info("Finished checking domains.")

    end_time = time.time()
    logging.info(f"check_all_domains executed in {end_time - start_time:.2f} seconds")

def send_domain_status_report():
    with app.app_context():
        domains = Domain.query.all()
        if not domains:
            send_telegram_notification("⚠️ Tidak ada domain yang terdaftar.")
            return

        report_lines = ["📊 *Laporan Status Domain Terbaru:*"]
        for domain in domains:
            report_lines.append(f"- `{domain.nama}` → *{domain.status}*")
        
        report = "\n".join(report_lines)
        send_telegram_notification(report)

# Inisialisasi scheduler (hanya satu instance)
scheduler = BackgroundScheduler()

# Cek status domain setiap 1 menit
scheduler.add_job(func=check_all_domains, trigger=IntervalTrigger(minutes=1), id='check_domains', replace_existing=True)

# Kirim laporan status domain setiap 5 menit
scheduler.add_job(func=send_domain_status_report, trigger=IntervalTrigger(minutes=5), id='report_status', replace_existing=True)

def start_scheduler():
    if not scheduler.running:
        scheduler.start()
        logging.info("Scheduler started.")

# Decorator untuk membatasi route hanya untuk pengguna yang sudah login
def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if 'username' not in session:
            flash("Silakan login terlebih dahulu.", "error")
            return redirect(url_for('login'))
        return view(*args, **kwargs)
    return wrapped

@app.route('/', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')  # Ambil username
        password = request.form.get('password')

        # Mencari user berdasarkan username
        user = User.query.filter_by(username=username).first()
        if user and check_password_hash(user.password, password):  # Memeriksa password
            session['user_id'] = user.id  # Simpan user id di session
            session['username'] = user.username  # Simpan username di session

            flash("Login berhasil!", "success")
            return redirect(url_for('dashboard'))  # Halaman dashboard setelah login
        else:
            flash("Login gagal, periksa username atau password!", "error")

    return render_template('login.html')
@app.route('/test-telegram')
@login_required
def test_telegram():
    send_telegram_notification("🔔 Uji coba notifikasi dari Flask.")
    return "Notifikasi Telegram berhasil dikirim (cek chat)."
@app.route('/test-status-report')
@login_required
def test_status_report():
    send_domain_status_report()
    return "Laporan status domain dikirim ke Telegram."

# Halaman dashboard (setelah login)
@app.route('/dashboard')
def dashboard():
    if 'username' not in session:
        return redirect(url_for('login'))
    
    domains = Domain.query.all()
    notifications = Notification.query.order_by(Notification.created_at.desc()).all()

    # Query statistik
    active_domains = Domain.query.filter_by(status="Active").count()
    inactive_domains = Domain.query.filter(Domain.status != "Active").count()

    # Kirim data statistik ke template
    return render_template('dashboard.html', 
                           domains=domains, 
                           notifications=notifications, 
                           active_domains=active_domains, 
                           inactive_domains=inactive_domains)


@app.route('/domain-history/<int:id>')
def domain_history(id):
    if 'username' not in session:
        return redirect(url_for('login'))

    domain = Domain.query.get(id)
    if not domain:
        flash("Domain not found!", "error")
        return redirect(url_for('dashboard'))

    # Ambil riwayat status domain dan batasi jumlahnya (misalnya 10 terakhir)
    history = DomainHistory.query.filter_by(domain_id=id).order_by(DomainHistory.timestamp.desc()).limit(10).all()

    # Debugging: Cek apakah history berisi data
    if not history:
        logging.info(f"No history found for domain ID {id}")

    return render_template('domain_history.html', domain=domain, history=history)

# Halaman untuk menambah domain
@app.route('/add_domain', methods=['GET', 'POST'])
def add_domain():
    if 'username' not in session:
        return redirect(url_for('login'))
    
    if request.method == 'POST':
        nomor = request.form.get('nomor')
        domain_name = request.form.get('nama') or request.form.get('domain')  # Mendukung 'nama' atau 'domain'

        # Validasi: cek apakah nomor disediakan jika dibutuhkan
        if nomor is None or domain_name is None:
            return "Nomor dan nama domain tidak boleh kosong", 400
        
        # Tambahkan protokol jika tidak ada
        if not domain_name.startswith('http://') and not domain_name.startswith('https://'):
            domain_name = 'http://' + domain_name

        # Cek apakah domain sudah ada di database
        if Domain.query.filter_by(nama=domain_name).first():
            flash("Domain already exists.", "error")
            return redirect(url_for('add_domain'))
        
       
       # Periksa status domain dan pastikan status tidak kosong
        status, http_status = check_domain_status(domain_name)  # Unpack the tuple
        if not status:
            status = "Inactive"  # Jika status kosong, tetapkan sebagai 'Inactive'
        
        # Buat objek Domain baru dengan nomor (jika disediakan), nama domain, dan status
        new_domain = Domain(nomor=nomor, nama=domain_name, status=status)
        db.session.add(new_domain)
        db.session.commit()

        return redirect(url_for('dashboard'))  # Sesuaikan url_for dengan rute halaman sukses

    return render_template('add_domain.html')

# Halaman untuk mengedit domain
@app.route('/edit-domain/<int:id>', methods=['GET', 'POST'])
def edit_domain(id):
    if 'username' not in session:
        return redirect(url_for('login'))

    domain = Domain.query.get(id)
    if request.method == 'POST':
        domain.nama = request.form['domain']
        
        # Get the status and HTTP status
        status, http_status = check_domain_status(domain.nama)
        
        # Update the domain status
        domain.status = status
        
        db.session.commit()
        flash("Domain updated successfully!", "success")
        return redirect(url_for('dashboard'))

    return render_template('edit_domain.html', domain=domain)

# Fitur untuk menghapus domain
@app.route('/delete-domain/<int:id>', methods=['DELETE'])
def delete_domain(id):
    if 'username' not in session:
        return redirect(url_for('login'))

    domain = db.session.get(Domain, id)
    if not domain:
        flash("Domain not found!", "error")
        return redirect(url_for('dashboard'))

    try:
        # Optionally delete related history entries
        DomainHistory.query.filter_by(domain_id=id).delete()

        # Delete the domain
        db.session.delete(domain)
        db.session.commit()
        flash("Domain successfully deleted.", "success")
        return '', 200  # Return a success response
    except Exception as e:
        logging.error(f"Error deleting domain {id}: {e}")
        flash("Failed to delete domain.", "error")
        return '', 500  # Return an error response
    

@app.route('/api/notifications')
def get_notifications():
    try:
        notifications = Notification.query.order_by(Notification.created_at.desc()).all()
        notifications_list = [
            {
                'message': notification.message,
                'created_at': notification.created_at.strftime('%Y-%m-%d %H:%M:%S')
            } for notification in notifications
        ]
        return jsonify(notifications_list)
    except Exception as e:
        logging.error(f"Error fetching notifications: {e}")
        return jsonify({'error': 'Failed to fetch notifications'}), 500

# Logout
@app.route('/logout')
def logout():
    session.pop('username', None)
    flash('Logout berhasil', 'success') 
    return redirect(url_for('login'))

# Route untuk menguji koneksi database
@app.route('/test-db')
def test_db():
    try:
        domains = Domain.query.all()
        return f"Database connected successfully! Found {len(domains)} domains."
    except Exception as e:
        return f"Error connecting to the database: {str(e)}"
    
    # Rute sementara untuk menambahkan pengguna baru dengan password yang di-hash
@app.route('/add-user', methods=['GET', 'POST'])
@login_required
def add_user():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        # Hash password menggunakan generate_password_hash dengan metode yang ditentukan
        hashed_password = generate_password_hash(password, method='pbkdf2:sha256')
        print(f"Generated Hash: {hashed_password}")  # Debug print

        # Buat pengguna baru
        new_user = User(username=username, password=hashed_password)
        db.session.add(new_user)
        db.session.commit()
        
        flash("Pengguna berhasil ditambahkan!", "success")
        return redirect(url_for('login'))

    return render_template('add_user.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username')  # Ambil username dari form
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')

        if password != confirm_password:
            flash("Passwords do not match!", "error")
            return render_template('register.html')

        if User.query.filter_by(username=username).first():  # Cek apakah username sudah ada
            flash("Username already taken!", "error")
            return render_template('register.html')

        hashed_password = generate_password_hash(password, method='pbkdf2:sha256')

        new_user = User(username=username, password=hashed_password)  # Simpan username
        db.session.add(new_user)
        db.session.commit()

        flash("Registration successful! Please login.", "success")
        return redirect(url_for('login'))

    return render_template('register.html')

@app.route('/generate-hash')
@login_required
def generate_hash():
    password = 'password123'
    hashed_password = generate_password_hash(password)
    return f"Hashed password for 'password123': {hashed_password}"

if __name__ == '__main__':
    with app.app_context():
        print("Attempting to create tables...")
        db.create_all()  # Buat semua tabel jika belum ada
        print("Tables should be created or already exist.")
    print("Starting the Flask application...")  # Pesan ini akan muncul di terminal
    debug = True
    # Saat debug, reloader menjalankan 2 proses; scheduler hanya dijalankan di proses child
    # agar pengecekan domain dan notifikasi Telegram tidak terkirim dobel.
    if not debug or os.environ.get('WERKZEUG_RUN_MAIN') == 'true':
        start_scheduler()
    app.run(debug=debug)  # Jalankan server Flask
