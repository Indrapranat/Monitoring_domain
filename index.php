<?php
/*
 * Peluncur Monitoring Domain: http://localhost/monitoring_domain/
 *
 * Cukup nyalakan Apache di XAMPP lalu buka alamat di atas. Halaman ini menyalakan aplikasi
 * Python/Flask di latar belakang (pertama kali: memasang dependensi, ±1-2 menit), lalu
 * membuka dashboard otomatis. Hanya bisa diakses dari komputer ini (lihat .htaccess).
 *
 *   ?panel=1   panel kontrol (status, mulai ulang, hentikan)
 *   ?status=1  status JSON (dipakai halaman ini)
 */
$root     = __DIR__;
$instance = $root . DIRECTORY_SEPARATOR . 'instance';
$portFile = $instance . DIRECTORY_SEPARATOR . 'app.port';
$pidFile  = $instance . DIRECTORY_SEPARATOR . 'app.pid';
$logFile  = $instance . DIRECTORY_SEPARATOR . 'launch.log';
$stamp    = $instance . DIRECTORY_SEPARATOR . 'launching';
$stopFlag = $instance . DIRECTORY_SEPARATOR . 'stopped';
$isWindows = PHP_OS_FAMILY === 'Windows';

if (!in_array($_SERVER['REMOTE_ADDR'] ?? '', ['127.0.0.1', '::1'], true)) {
    http_response_code(403);
    exit('Peluncur ini hanya bisa dibuka dari komputer yang menjalankan aplikasi.');
}
if (!is_dir($instance)) {
    @mkdir($instance, 0775, true);
}

function app_port(string $portFile): ?int {
    $port = is_file($portFile) ? (int) trim((string) @file_get_contents($portFile)) : 0;
    if ($port > 0) {
        $conn = @fsockopen('127.0.0.1', $port, $errno, $errstr, 0.5);
        if ($conn) {
            fclose($conn);
            return $port;
        }
    }
    return null;
}

function log_tail(string $logFile, int $lines = 14): array {
    if (!is_file($logFile)) {
        return [];
    }
    $text = (string) @file_get_contents($logFile);
    if (function_exists('mb_convert_encoding')) {
        $text = @mb_convert_encoding($text, 'UTF-8', 'UTF-8, Windows-1252');
    }
    $text = preg_replace('/\x1b\[[0-9;]*m/', '', $text);  // buang kode warna terminal
    $rows = array_values(array_filter(array_map('rtrim', preg_split('/\R/', $text)), 'strlen'));
    return array_slice($rows, -$lines);
}

function launching_since(string $stamp): ?int {
    return is_file($stamp) ? (int) @file_get_contents($stamp) : null;
}

function start_app(string $root, string $logFile, string $stamp, bool $isWindows, string $stopFlag): void {
    @unlink($stopFlag);
    @unlink($logFile);
    file_put_contents($stamp, (string) time());
    if ($isWindows) {
        $bat = $root . '\\scripts\\launch_hidden.bat';
        pclose(popen('start "" /B cmd /c "' . $bat . '" < NUL > NUL 2>&1', 'r'));
    } else {
        exec('cd ' . escapeshellarg($root) . ' && MD_NOPAUSE=1 nohup sh run.sh --no-browser > '
            . escapeshellarg($logFile) . ' 2>&1 &');
    }
}

function stop_app(string $pidFile, string $portFile, bool $isWindows): void {
    $pid = is_file($pidFile) ? (int) trim((string) @file_get_contents($pidFile)) : 0;
    if ($pid > 0) {
        $isWindows ? exec('taskkill /PID ' . $pid . ' /T /F') : exec('kill ' . $pid);
    }
    @unlink($pidFile);
    @unlink($portFile);
}

function current_state(string $portFile, string $logFile, string $stamp, string $stopFlag): array {
    $port = app_port($portFile);
    $log = log_tail($logFile);
    $since = launching_since($stamp);
    $finished = $log && end($log) === '[SELESAI]';
    if ($port) {
        return ['state' => 'running', 'port' => $port, 'log' => $log];
    }
    if (is_file($stopFlag)) {  // dihentikan lewat panel: jangan dianggap gagal
        return ['state' => 'stopped', 'port' => null, 'log' => []];
    }
    if ($finished) {
        return ['state' => 'failed', 'port' => null, 'log' => $log];
    }
    if ($since && time() - $since < 900) {
        return ['state' => 'starting', 'port' => null, 'log' => $log];
    }
    return ['state' => 'stopped', 'port' => null, 'log' => $log];
}

// --- Aksi ---
$updateLog = $instance . DIRECTORY_SEPARATOR . 'update.log';

/** Jalankan perintah git di folder project. Return [kode_keluar, keluaran]. */
function git(string $root, string $args): array {
    putenv('GIT_TERMINAL_PROMPT=0');  // jangan menunggu input kredensial
    $out = [];
    $code = 1;
    @exec('git -C ' . escapeshellarg($root) . ' ' . $args . ' 2>&1', $out, $code);
    return [$code, trim(implode("\n", $out))];
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $_POST['action'] ?? '';
    if ($action === 'update') {
        // Tarik versi terbaru dari GitHub; jika kode berubah, aplikasi dimulai ulang agar yang baru terpakai
        [$c0, $before] = git($root, 'rev-parse HEAD');
        [$code, $out] = git($root, 'pull --ff-only');
        [, $after] = git($root, 'rev-parse HEAD');
        $changed = $c0 === 0 && $before !== $after;
        if ($code !== 0 && (stripos($out, 'not recognized') !== false || stripos($out, 'tidak dikenali') !== false)) {
            $out = "Git belum terpasang di komputer ini. Pasang Git for Windows dari https://git-scm.com/download/win lalu coba lagi.\n" . $out;
        }
        file_put_contents($updateLog, date('d/m/Y H:i:s') . "\n" . ($code === 0
            ? ($changed ? "Diperbarui ke versi terbaru. Aplikasi dimulai ulang.\n" : "Sudah versi terbaru.\n")
            : "GAGAL memperbarui:\n") . $out);
        if ($code === 0 && $changed && is_file($pidFile)) {
            stop_app($pidFile, $portFile, $isWindows);
            @unlink($stamp);
            sleep(1);
            start_app($root, $logFile, $stamp, $isWindows, $stopFlag);
        }
        header('Location: ' . strtok($_SERVER['REQUEST_URI'], '?') . '?panel=1');
        exit;
    }
    if ($action === 'stop' || $action === 'restart') {
        stop_app($pidFile, $portFile, $isWindows);
        @unlink($stamp);
        if ($action === 'stop') {
            file_put_contents($stopFlag, (string) time());
        }
        sleep(1);
    }
    if ($action === 'restart' || $action === 'start') {
        start_app($root, $logFile, $stamp, $isWindows, $stopFlag);
    }
    header('Location: ' . strtok($_SERVER['REQUEST_URI'], '?') . ($action === 'stop' ? '?panel=1' : ''));
    exit;
}

if (isset($_GET['status'])) {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode(current_state($portFile, $logFile, $stamp, $stopFlag), JSON_UNESCAPED_UNICODE);
    exit;
}

// --- Diagnosa: ?cek=1 memeriksa semua syarat agar aplikasi bisa dinyalakan dari Apache ---
if (isset($_GET['cek'])) {
    $run = function (string $cmd): string {
        $out = [];
        @exec($cmd . ' 2>&1', $out);
        return trim(implode(' ', $out));
    };
    $disabled = array_map('trim', explode(',', (string) ini_get('disable_functions')));
    $execOk = function_exists('popen') && function_exists('exec') && !in_array('popen', $disabled, true) && !in_array('exec', $disabled, true);
    $pyOut = $execOk ? ($run('py -3 --version') . ' | ' . $run('python --version') . ' | ' . $run('python3 --version')) : '';
    preg_match('/Python 3\.(\d+)\.\d+/', $pyOut, $m);
    $pyMinor = isset($m[1]) ? (int) $m[1] : 0;
    $net = @fsockopen('ssl://pypi.org', 443, $e1, $e2, 4);
    if ($net) { fclose($net); }
    $mysql = @fsockopen('127.0.0.1', 3306, $e1, $e2, 1);
    if ($mysql) { fclose($mysql); }
    $envText = is_file($root . '/.env') ? (string) file_get_contents($root . '/.env') : '';
    $usesSqlite = (bool) preg_match('/^DATABASE_URL=sqlite/m', $envText);
    $user = $execOk ? $run('whoami') : '-';
    $checks = [
        ['Folder project di dalam htdocs XAMPP', stripos(str_replace('\\', '/', $root), '/htdocs/') !== false,
         $root, 'Pindahkan folder ke C:\\xampp\\htdocs\\monitoring_domain.'],
        ['Folder bisa ditulis (untuk log & data)', is_writable($instance),
         $instance, 'Beri izin tulis pada folder project, atau ekstrak ulang ke lokasi biasa.'],
        ['PHP boleh menjalankan program (popen/exec)', $execOk,
         $execOk ? 'ya' : 'dimatikan lewat disable_functions di php.ini', 'Hapus popen dan exec dari disable_functions di C:\\xampp\\php\\php.ini, lalu restart Apache.'],
        ['Python 3.9+ terbaca oleh Apache', $pyMinor >= 9,
         $pyOut !== '' ? $pyOut : '-', 'Pasang Python 3.12 dari python.org (centang "Add python.exe to PATH"), lalu STOP dan START Apache dari XAMPP Control Panel. Jika Apache dijalankan sebagai service Windows, jalankan lewat Control Panel biasa.'],
        ['Apache berjalan sebagai pengguna biasa (bukan service)', $execOk && stripos($user, 'system') === false,
         $user, 'Matikan service Apache (Control Panel: hapus centang Svc), lalu Start Apache sebagai pengguna biasa.'],
        ['Komponen Python (env) sudah terpasang', is_file($root . '/env/Scripts/python.exe') || is_file($root . '/env/bin/python'),
         is_dir($root . '/env') ? 'folder env ada' : 'belum ada: dibuat otomatis saat pertama dijalankan', null],
        ['Internet untuk pemasangan pertama (pypi.org)', (bool) $net || is_file($root . '/env/Scripts/python.exe'),
         $net ? 'terhubung' : 'tidak terhubung', 'Hubungkan ke internet; pemasangan pertama mengunduh ±100 MB.'],
        ['Database: MySQL XAMPP menyala atau SQLite', (bool) $mysql || $usesSqlite || is_file('C:/xampp/mysql_start.bat'),
         $mysql ? 'MySQL menyala' : ($usesSqlite ? 'memakai SQLite' : 'MySQL mati (dinyalakan otomatis jika XAMPP ada)'), 'Start MySQL di XAMPP Control Panel, atau jalankan run.bat --sqlite.'],
        ['Berkas pengaturan .env ada', $envText !== '' , $envText !== '' ? 'ada' : 'belum ada: dibuat otomatis', null],
        ['.htaccess aktif (file rahasia terblokir)', true, 'halaman ini hanya terbuka karena aturan .htaccess berjalan', 'Pastikan AllowOverride All untuk htdocs di httpd.conf.'],
    ];
    $failed = array_filter($checks, fn($c) => !$c[1]);
    ?><!doctype html><html lang="id"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Diagnosa - Monitoring Domain</title>
<style>
  body { margin: 0; padding: 24px; font: 16px/1.5 system-ui, "Segoe UI", sans-serif; background: #0b1220; color: #cbd5e1; }
  main { max-width: 820px; margin: 0 auto; background: #121a2b; border: 1px solid #26324a; border-radius: 20px; padding: 28px; }
  h1 { margin: 0 0 4px; font-size: 22px; color: #f1f5f9; } p { margin: 0 0 16px; color: #94a3b8; }
  li { list-style: none; padding: 12px 0; border-top: 1px solid #1c263a; } ul { padding: 0; margin: 0; }
  .ok { color: #34d399; } .no { color: #fb7185; } b { color: #f1f5f9; }
  .detail { display: block; font: 13px Consolas, monospace; color: #8b98ad; word-break: break-all; }
  .fix { display: block; margin-top: 4px; color: #fcd34d; font-size: 14px; }
  a { color: #a5b4fc; }
</style></head><body><main>
  <h1>Diagnosa Monitoring Domain</h1>
  <p><?= count($failed) ? count($failed) . ' hal perlu diperbaiki sebelum aplikasi bisa dinyalakan dari localhost.' : 'Semua syarat terpenuhi.' ?>
     <a href="?cek=1">Periksa ulang</a> · <a href="?panel=1">Panel</a></p>
  <ul>
  <?php foreach ($checks as [$label, $ok, $detail, $fix]): ?>
    <li><b class="<?= $ok ? 'ok' : 'no' ?>"><?= $ok ? '✔' : '✘' ?></b> <b><?= htmlspecialchars($label) ?></b>
      <span class="detail"><?= htmlspecialchars((string) $detail) ?></span>
      <?php if (!$ok && $fix): ?><span class="fix">→ <?= htmlspecialchars($fix) ?></span><?php endif; ?></li>
  <?php endforeach; ?>
  </ul>
</main></body></html><?php
    exit;
}

$state = current_state($portFile, $logFile, $stamp, $stopFlag);
$panel = isset($_GET['panel']);
if ($state['state'] === 'running' && !$panel) {
    header('Location: http://127.0.0.1:' . $state['port'] . '/');
    exit;
}
if (in_array($state['state'], ['stopped'], true) && !$panel) {
    start_app($root, $logFile, $stamp, $isWindows, $stopFlag);
    $state = ['state' => 'starting', 'port' => null, 'log' => []];
}
?><!doctype html>
<html lang="id">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Monitoring Domain - Peluncur</title>
  <style>
    :root { color-scheme: dark light; }
    * { box-sizing: border-box; }
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px;
           font: 16px/1.5 system-ui, "Segoe UI", sans-serif; background: #0b1220; color: #cbd5e1; }
    main { width: 100%; max-width: 640px; background: #121a2b; border: 1px solid #26324a; border-radius: 20px; padding: 32px; }
    h1 { margin: 0 0 4px; font-size: 24px; color: #f1f5f9; }
    p { margin: 0 0 16px; color: #94a3b8; }
    .badge { display: inline-flex; align-items: center; gap: 8px; padding: 6px 14px; border-radius: 999px;
             font-size: 14px; font-weight: 600; background: #1f2a40; color: #cbd5e1; }
    .dot { width: 9px; height: 9px; border-radius: 50%; background: #94a3b8; }
    .starting .dot { background: #fbbf24; animation: pulse 1s infinite; }
    .running .dot { background: #34d399; }
    .failed .dot, .stopped .dot { background: #fb7185; }
    @keyframes pulse { 50% { opacity: .25; } }
    pre { margin: 16px 0; padding: 14px; max-height: 260px; overflow: auto; border-radius: 12px; background: #070c17;
          color: #cbd5e1; font: 13px/1.5 Consolas, monospace; white-space: pre-wrap; word-break: break-word; }
    .row { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 8px; }
    button, a.btn { font: inherit; font-weight: 600; padding: 10px 18px; border-radius: 10px; border: 1px solid #33415c;
                    background: #1f2a40; color: #f1f5f9; cursor: pointer; text-decoration: none; }
    .primary { background: #4f46e5; border-color: #4f46e5; }
    .hint { font-size: 14px; }
    @media (prefers-reduced-motion: reduce) { .dot { animation: none !important; } }
  </style>
</head>
<body>
<main>
  <h1>Monitoring Domain</h1>
  <p id="lead"></p>
  <span id="badge" class="badge"><span class="dot"></span><span id="badge-text"></span></span>
  <pre id="log" hidden></pre>
  <?php if ($panel): ?>
  <?php [, $version] = git($root, 'log -1 --format="%h · %s (%cd)" --date=format:%d/%m/%Y'); ?>
  <p class="hint" style="margin:16px 0 4px"><b>Versi terpasang:</b> <?= htmlspecialchars($version ?: 'tidak diketahui (bukan hasil git clone)') ?></p>
  <?php if (is_file($updateLog)): ?><pre><?= htmlspecialchars((string) file_get_contents($updateLog)) ?></pre><?php endif; ?>
  <?php endif; ?>
  <div class="row" id="actions"></div>
  <p class="hint" id="hint" style="margin-top:20px"></p>
</main>
<script>
  const PANEL = <?= $panel ? 'true' : 'false' ?>;
  let state = <?= json_encode($state, JSON_UNESCAPED_UNICODE) ?>;
  const $ = id => document.getElementById(id);

  function post(action) {
    const f = document.createElement('form');
    f.method = 'POST';
    f.innerHTML = '<input type="hidden" name="action" value="' + action + '">';
    document.body.appendChild(f);
    f.submit();
  }

  function render() {
    const texts = {
      starting: ['Menyiapkan aplikasi…', 'Pertama kali bisa 1–2 menit (memasang komponen). Halaman ini terbuka sendiri saat siap.'],
      running: ['Aplikasi berjalan', 'Aplikasi aktif di komputer ini.'],
      failed: ['Aplikasi gagal dijalankan', 'Lihat pesan di bawah. Penyebab paling umum: Python belum terpasang atau tidak ada internet saat pemasangan pertama.'],
      stopped: ['Aplikasi berhenti', 'Aplikasi belum dijalankan.'],
    };
    const [label, lead] = texts[state.state];
    $('badge').className = 'badge ' + state.state;
    $('badge-text').textContent = label;
    $('lead').textContent = lead;
    const log = $('log');
    log.hidden = !state.log.length;
    log.textContent = state.log.join('\n');
    log.scrollTop = log.scrollHeight;

    const actions = $('actions');
    actions.innerHTML = '';
    const add = (text, onclick, cls) => {
      const b = document.createElement('button');
      b.textContent = text; b.className = cls || ''; b.onclick = onclick; actions.appendChild(b);
    };
    if (state.state === 'running') {
      const a = document.createElement('a');
      a.className = 'btn primary'; a.textContent = 'Buka dashboard'; a.href = 'http://127.0.0.1:' + state.port + '/';
      actions.appendChild(a);
      add('Mulai ulang', () => post('restart'));
      add('Hentikan', () => post('stop'));
    } else if (state.state === 'failed' || state.state === 'stopped') {
      add('Coba jalankan lagi', () => post('start'), 'primary');
    }
    if (PANEL) add('Perbarui aplikasi (dari GitHub)', () => { if (confirm('Tarik versi terbaru dari GitHub? Aplikasi akan dimulai ulang jika ada pembaruan.')) post('update'); });
    $('hint').textContent = state.state === 'failed'
      ? 'Cari penyebabnya otomatis: buka localhost/monitoring_domain/?cek=1 (diagnosa). Alternatif: klik dua kali run.bat.'
      : 'Alamat ini (localhost/monitoring_domain) selalu bisa dipakai untuk membuka atau menyalakan aplikasi.';
  }

  async function poll() {
    try {
      state = await (await fetch('?status=1', { cache: 'no-store' })).json();
      if (state.state === 'running' && !PANEL) { location.replace('http://127.0.0.1:' + state.port + '/'); return; }
      render();
    } catch (e) { /* server sibuk, coba lagi */ }
  }
  render();
  setInterval(poll, 2000);
</script>
</body>
</html>
