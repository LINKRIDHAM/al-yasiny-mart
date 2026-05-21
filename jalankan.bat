@echo off
title Al-Yasiny POS Runner
cls

echo ========================================
echo   MENJALANKAN AL-YASINY MART POS
echo ========================================

:: 1. Cek IP Laptop secara otomatis
for /f "tokens=2 delims=:" %%a in ('ipconfig ^| findstr "IPv4"') do set IP=%%a
set IP=%IP: =%

echo [+] IP Terdeteksi: %IP%
echo [+] Memulai Server...

:: 2. Jalankan server di jendela baru (biar tidak tertutup)
start "Server POS" cmd /c "node server.js"

:: 3. Tunggu 2 detik agar server siap
timeout /t 2 /nobreak >nul

echo [+] Membuka Browser...
:: 4. Membuka browser default ke alamat IP
start http://%IP%:3000

echo ========================================
echo   SISTEM SUDAH JALAN! 
echo   Jangan tutup jendela "Server POS"
echo ========================================
pause