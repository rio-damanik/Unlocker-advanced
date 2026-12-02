@echo off
cd /d "%~dp0"
setlocal

:: crack_hashcat.bat ??? pembungkus tipis untuk cracker hashcat yang SUDAH ADA DI DALAM EXE.
:: Logika asli (deteksi mode, validasi hash, potfile) ada di
:: app\unlocker\hashcat_crack.py dan ikut ter-bundle di Unlocker-advanced.exe.
::
:: Mode hashcat:
::   $rar5$...  -> 13000 (RAR5, termasuk header terenkripsi / -hp)
::   $RAR3$*1*  -> 23700 (RAR3-p)   <-- BUKAN RAR5
::   $RAR$...   -> 12500 (RAR3-hp)

set EXE=Unlocker-advanced.exe
if not exist "%EXE%" if exist "dist13\%EXE%" set EXE=dist13\%EXE%

if not exist "%EXE%" (
    echo ERROR: %EXE% tidak ditemukan di folder ini.
    echo Letakkan crack_hashcat.bat di folder yang sama dengan Unlocker-advanced.exe.
    pause
    exit /b 1
)

echo ============================================================
echo   Unlocker-advanced - crack_hashcat
echo ============================================================
echo   Mode RAR5 = 13000 (mode 23700 adalah RAR3-p, bukan RAR5)
echo.

"%EXE%" --crack-hashcat %*

set RC=%ERRORLEVEL%
echo.
if %RC%==0 (
    echo Selesai: password ditemukan.
) else (
    echo Selesai tanpa hasil (kode %RC%^).
)
pause
exit /b %RC%
