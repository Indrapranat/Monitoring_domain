"""Log agent Monitoring Domain.

Dipasang di server website yang dipantau. Agent membaca baris baru dari access log
(format "combined" Apache/Nginx) lalu mengirimkannya ke aplikasi monitoring untuk
dianalisis aturan keamanan (brute force, flood request, SQL injection).

Hanya memakai pustaka standar Python 3.8+, tidak perlu pip install.

Contoh (XAMPP di Windows):
    python log_agent.py --server http://127.0.0.1:5000 --token TOKEN_DARI_HALAMAN_EDIT_DOMAIN ^
                        --log C:\\xampp\\apache\\logs\\access.log

Contoh (Nginx di Linux):
    python3 log_agent.py --server http://monitor.kampus.ac.id:5000 --token TOKEN \\
                         --log /var/log/nginx/access.log
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

BATCH_SIZE = 1000  # baris per kiriman (server menerima maks. 5000)


def load_state(path):
    try:
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def save_state(path, state):
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(state, f)
    os.replace(tmp, path)


def send(server, token, lines, timeout=15):
    """Kirim satu batch. Return dict respons server; raise jika gagal."""
    request = urllib.request.Request(
        server.rstrip('/') + '/api/agent/ingest',
        data=json.dumps({'lines': lines}).encode('utf-8'),
        headers={'Content-Type': 'application/json', 'X-Agent-Token': token,
                 'User-Agent': 'MonitoringDomain-LogAgent/1.0'},
        method='POST',
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode('utf-8'))


def read_new_lines(log_path, state):
    """Baca baris lengkap sejak offset terakhir. Menangani rotasi/truncate log."""
    size = os.path.getsize(log_path)
    offset = state.get('offset', 0)
    if size < offset:  # file dirotasi atau dikosongkan -> mulai dari awal
        offset = 0
    with open(log_path, 'rb') as f:
        f.seek(offset)
        data = f.read()
    end = data.rfind(b'\n')
    if end < 0:
        return [], offset  # belum ada baris lengkap
    chunk = data[:end + 1]
    lines = [l for l in chunk.decode('utf-8', errors='replace').splitlines() if l.strip()]
    return lines, offset + len(chunk)


def run(args):
    state_path = args.state or (os.path.abspath(args.log) + '.agent-state.json')
    state = load_state(state_path)
    if state is None or state.get('log') != os.path.abspath(args.log):
        # Agent baru: mulai dari akhir file (hanya log baru), kecuali --from-start
        start = 0 if args.from_start else os.path.getsize(args.log)
        state = {'log': os.path.abspath(args.log), 'offset': start}
        save_state(state_path, state)

    print(f"[agent] memantau {args.log} -> {args.server} (interval {args.interval} dtk)", flush=True)
    while True:
        try:
            lines, new_offset = read_new_lines(args.log, state)
            for i in range(0, len(lines), BATCH_SIZE):
                batch = lines[i:i + BATCH_SIZE]
                result = send(args.server, args.token, batch)
                events = result.get('events', [])
                print(f"[agent] terkirim {len(batch)} baris, {result.get('parsed')} dikenali, "
                      f"{len(events)} indikasi serangan baru"
                      + ''.join(f"\n        ! {e['rule']} dari {e['ip']} ({e['severity']})" for e in events),
                      flush=True)
            if lines:
                state['offset'] = new_offset
                save_state(state_path, state)  # offset hanya maju jika semua batch terkirim
        except urllib.error.HTTPError as e:
            print(f"[agent] server menolak ({e.code}): {e.read().decode('utf-8', 'replace')}", file=sys.stderr, flush=True)
            if e.code == 401:
                return 1  # token salah/dicabut: berhenti
        except (urllib.error.URLError, OSError, ValueError) as e:
            print(f"[agent] gagal, dicoba lagi: {e}", file=sys.stderr, flush=True)

        if args.once:
            return 0
        time.sleep(args.interval)


def main():
    parser = argparse.ArgumentParser(description='Kirim access log ke aplikasi Monitoring Domain.')
    parser.add_argument('--server', required=True, help='URL aplikasi monitoring, mis. http://127.0.0.1:5000')
    parser.add_argument('--token', required=True, help='Token agent dari halaman Edit Domain')
    parser.add_argument('--log', required=True, help='Path access log (format combined)')
    parser.add_argument('--interval', type=float, default=5, help='Jeda antar pembacaan log (detik)')
    parser.add_argument('--state', help='File penyimpan posisi baca (bawaan: <log>.agent-state.json)')
    parser.add_argument('--from-start', action='store_true', help='Kirim seluruh isi log yang sudah ada')
    parser.add_argument('--once', action='store_true', help='Kirim sekali lalu berhenti')
    args = parser.parse_args()
    if not os.path.isfile(args.log):
        parser.error(f"file log tidak ditemukan: {args.log}")
    try:
        sys.exit(run(args))
    except KeyboardInterrupt:
        print("\n[agent] dihentikan.")


if __name__ == '__main__':
    main()
