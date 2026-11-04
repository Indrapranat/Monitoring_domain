@echo off
REM Dipanggil oleh index.php (http://localhost/monitoring_domain/): menyalakan aplikasi tanpa jendela.
REM Seluruh keluaran ditulis ke instance\launch.log yang ditampilkan di halaman peluncur.
set MD_NOPAUSE=1
cd /d "%~dp0.."
if not exist instance mkdir instance
call run.bat --no-browser > instance\launch.log 2>&1
echo [SELESAI] >> instance\launch.log
