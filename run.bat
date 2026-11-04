@echo off
setlocal
REM ============================================================
REM  Monitoring Domain - klik dua kali untuk menyiapkan & menjalankan.
REM  Pertama kali: membuat venv, memasang dependensi, menyiapkan database.
REM  Opsi: run.bat --reinstall | --sqlite | --setup-only | --no-browser
REM ============================================================
cd /d "%~dp0"
title Monitoring Domain

REM --- Cari Python 3.9+ yang benar-benar bisa dijalankan (lewati alias Microsoft Store) ---
set "PYEXE="
for %%P in ("py -3" "python" "python3") do (
    if not defined PYEXE (
        %%~P -c "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)" >nul 2>&1 && set "PYEXE=%%~P"
    )
)
if defined PYEXE goto run

echo.
echo  Python 3.9 atau lebih baru tidak ditemukan di komputer ini.
REM Dijalankan tanpa jendela (dari http://localhost/monitoring_domain/): tidak boleh menunggu input
if defined MD_NOPAUSE (
    echo  Pasang Python dari https://www.python.org/downloads/ ^(centang "Add python.exe to PATH"^), lalu buka halaman ini lagi.
    exit /b 1
)
where winget >nul 2>&1
if errorlevel 1 goto manual
choice /m " Pasang Python 3.12 otomatis sekarang (lewat winget)"
if errorlevel 2 goto manual
winget install -e --id Python.Python.3.12 --accept-package-agreements --accept-source-agreements
echo.
echo  Python terpasang. TUTUP jendela ini, lalu klik dua kali run.bat lagi.
pause
exit /b 0

:manual
echo.
echo  Unduh Python dari https://www.python.org/downloads/
echo  Saat memasang, centang "Add python.exe to PATH". Lalu jalankan run.bat lagi.
pause
exit /b 1

:run
%PYEXE% scripts\bootstrap.py %*
if errorlevel 1 if not defined MD_NOPAUSE pause
