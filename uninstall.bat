@echo off
setlocal EnableExtensions
title Uninstall ClipRoom Desktop App
echo ==== Uninstalling ClipRoom Desktop App ====
echo.

taskkill /F /IM cliproom.exe >nul 2>nul

if exist "%LOCALAPPDATA%\ClipRoom\uninstall.exe" (
    echo Running ClipRoom NSIS uninstaller...
    start "" /wait "%LOCALAPPDATA%\ClipRoom\uninstall.exe" /S
)
if exist "%LOCALAPPDATA%\Programs\ClipRoom\uninstall.exe" (
    echo Running ClipRoom NSIS uninstaller...
    start "" /wait "%LOCALAPPDATA%\Programs\ClipRoom\uninstall.exe" /S
)

if exist "%LOCALAPPDATA%\ClipRoom" rmdir /s /q "%LOCALAPPDATA%\ClipRoom" 2>nul
if exist "%LOCALAPPDATA%\Programs\ClipRoom" rmdir /s /q "%LOCALAPPDATA%\Programs\ClipRoom" 2>nul
if exist "%APPDATA%\Microsoft\Windows\Start Menu\Programs\ClipRoom" rmdir /s /q "%APPDATA%\Microsoft\Windows\Start Menu\Programs\ClipRoom" 2>nul

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$desk = [Environment]::GetFolderPath('Desktop'); " ^
  "$lnk = Join-Path $desk 'ClipRoom.lnk'; " ^
  "if (Test-Path $lnk) { Remove-Item $lnk -Force }"

echo.
echo [OK] ClipRoom desktop app and shortcuts have been removed.
pause
exit /b 0
