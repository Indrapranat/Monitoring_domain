@echo off
setlocal
REM ============================================================
REM  Jalankan Aplikasi Monitoring Domain (mode pengembangan)
REM  Klik dua kali file ini, atau ketik: run.bat
REM ============================================================
cd /d "%~dp0"
if "%XAMPP_DIR%"=="" set XAMPP_DIR=C:\xampp
set MYSQLADMIN="%XAMPP_DIR%\mysql\bin\mysqladmin.exe"

REM --- 1. File .env -------------------------------------------
if not exist ".env" (
    echo [*] .env belum ada, menyalin dari .env.example ...
    copy ".env.example" ".env" >nul
)

REM --- 2. MySQL XAMPP ----------------------------------------
%MYSQLADMIN% -uroot ping >nul 2>&1
if not errorlevel 1 goto mysql_ok
echo [*] Menyalakan MySQL XAMPP ...
start "MySQL XAMPP" /min "%XAMPP_DIR%\mysql_start.bat"
for /l %%i in (1,1,30) do (
    timeout /t 1 /nobreak >nul
    %MYSQLADMIN% -uroot ping >nul 2>&1 && goto mysql_ok
)
echo [!] MySQL gagal menyala dalam 30 detik. Coba nyalakan lewat XAMPP Control Panel.
pause
exit /b 1
:mysql_ok
echo [OK] MySQL berjalan.

REM --- 3. Virtual environment Python -------------------------
if not exist "env\Scripts\python.exe" (
    echo [*] Membuat virtual environment ...
    python -m venv env || (echo [!] Python tidak ditemukan di PATH. & pause & exit /b 1)
    env\Scripts\python.exe -m pip install -r requirements.txt || (pause & exit /b 1)
)

REM --- 4. Buka browser setelah server siap -------------------
start "" cmd /c "timeout /t 4 /nobreak >nul & start http://127.0.0.1:5000/"

REM --- 5. Jalankan aplikasi (database + tabel dibuat otomatis)
echo [*] Menjalankan aplikasi di http://127.0.0.1:5000/  (Ctrl+C untuk berhenti)
env\Scripts\python.exe app\app.py
pause
