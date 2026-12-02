@echo off
cd /d "%~dp0"
setlocal

:: Path ke hashcat dan wordlist
set HASHCAT=dl\hashcat\hashcat-8.1.0\hashcat.exe
set WORDLIST=dl\wordlists\rockyou.txt
set HASHFILE=hash.txt

:: Cek hashcat ada
if not exist "%HASHCAT%" (
    echo ERROR: hashcat tidak ditemukan di %HASHCAT%
    pause
    exit /b 1
)

:: Cek wordlist ada
if not exist "%WORDLIST%" (
    echo ERROR: wordlist tidak ditemukan di %WORDLIST%
    pause
    exit /b 1
)

echo ========================================
echo   Unlocker-advanced - Hashcat Cracker RAR5
echo ========================================
echo.
echo Mode hashcat untuk RAR5 adalah 13000 ^(BUKAN 23700^).
echo Mode 23700 = RAR3-p (Uncompressed), hanya menerima format $RAR3$*1*...
echo.

:: Minta hash dari user.
set "HASH="
set /p "HASH=Masukkan hash RAR5 ($rar5$...): "
set "HASH=%HASH:"=%"
:: Buang spasi di awal (kalau user tidak sengaja menekan spasi)
for /f "tokens=* delims= " %%A in ("%HASH%") do set "HASH=%%A"

if not defined HASH (
    echo ERROR: Hash kosong.
    pause
    exit /b 1
)

:: Validasi format supaya tidak muncul "Separator unmatched" yang membingungkan.
:: $rar5$ : RAR5 -> mode 13000
:: $RAR3$ : RAR3-p -> mode 23700 / 23800
:: (echo HASH ^| findstr tidak dipakai: pipe memecah blok ^(...^) di cmd 5.1)
set "MODE="
set "H4=%HASH:~0,6%"
set "H5=%HASH:~0,7%"
if defined H4 if "%H4%"=="$rar5$" set "MODE=13000"
if defined H5 if /i "%H5%"=="$rar3$*" set "MODE=23700"
if defined H5 if /i "%H5%"=="$RAR3$*" set "MODE=23700"

if not defined MODE (
    echo ERROR: Format hash tidak dikenali.
    echo   RAR5 harus diawali: $rar5$16$^<salt^>$^<lg2^>$^<iv^>$8$^<pswcheck^>
    echo   RAR3 harus diawali: $RAR3$*1*^<salt^>*^<...^>
    echo   Contoh RAR5:        $rar5$16$a2d386c97411eb4d5b2dacab3bf64b2b$15$5f50f4f3acceb789637c06724e7cb77f$8$f3b722ed38f301d6
    echo.
    echo Petunjuk: dapatkan hash dari aplikasi Unlocker-advanced ^(tombol "Salin Hash untuk hashcat"^).
    pause
    exit /b 1
)

echo.
echo Menjalankan hashcat mode %MODE%...
echo Wordlist: %WORDLIST%
echo Hash: %HASH%
echo.

:: Tulis hash ke file untuk menghindari masalah quoting cmd/argumen hashcat
> "%HASHFILE%" echo %HASH%

"%HASHCAT%" -m %MODE% -a 0 "%HASHFILE%" "%WORDLIST%" --potfile-path=hashcat.pot
echo.
echo ---- Hasil yang sudah terpecahkan (--show) ----
"%HASHCAT%" -m %MODE% "%HASHFILE%" --potfile-path=hashcat.pot --show

echo.
echo Selesai. Hasil tersimpan di hashcat.pot.
pause
