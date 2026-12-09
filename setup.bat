@echo off
setlocal EnableExtensions EnableDelayedExpansion
cd /d "%~dp0"
title ClipRoom - One-Click Desktop App Installer

echo ==================================================================
echo   ClipRoom Desktop App Setup
echo ==================================================================
echo.

:: ------------------------------------------------------------------
:: STAGE 1: Pre-Flight Audit of all required modules and toolchains
:: ------------------------------------------------------------------
call :AUDIT_ALL
if "!MISSING_COUNT!"=="0" (
    echo.
    echo [OK] All required system toolchains and npm modules are present.
    goto VERIFY_HEALTH
)

:: ------------------------------------------------------------------
:: STAGE 2: Auto-install any missing modules via winget and npm
:: ------------------------------------------------------------------
echo.
echo [WARN] Found !MISSING_COUNT! missing component or module group. Installing automatically...
echo.

where winget >nul 2>nul
if errorlevel 1 (
    echo [ERR] winget was not found on this PC.
    echo       Install App Installer from Microsoft Store, or install Node.js LTS, Rustup, and VS Build Tools manually.
    pause
    exit /b 1
)

if "!NEED_NODE!"=="1" (
    echo [INSTALL] Installing Node.js LTS via winget...
    winget install -e --id OpenJS.NodeJS.LTS --accept-source-agreements --accept-package-agreements
)

if "!NEED_RUST!"=="1" (
    echo [INSTALL] Installing Rust toolchain via winget...
    winget install -e --id Rustlang.Rustup --accept-source-agreements --accept-package-agreements
)

if "!NEED_MSVC!"=="1" (
    echo [INSTALL] Installing Visual Studio 2022 C++ Build Tools via winget...
    winget install -e --id Microsoft.VisualStudio.2022.BuildTools --override "--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended" --accept-source-agreements --accept-package-agreements
)

if "!NEED_WEBVIEW2!"=="1" (
    echo [INSTALL] Installing Microsoft Edge WebView2 Runtime via winget...
    winget install -e --id Microsoft.EdgeWebView2Runtime --accept-source-agreements --accept-package-agreements
)

call :REFRESH_PATH

if "!NEED_NPM_MODULES!"=="1" (
    where npm >nul 2>nul
    if not errorlevel 1 (
        echo [INSTALL] Installing npm packages...
        call npm install
        if errorlevel 1 (
            echo [ERR] npm install failed. Check your connection and re-run setup.bat.
            pause
            exit /b 1
        )
    )
)

if "!NEED_ICONS!"=="1" (
    where npm >nul 2>nul
    if not errorlevel 1 (
        if exist "app-icon.png" (
            echo [INSTALL] Generating Windows desktop icons...
            call npm run tauri icon app-icon.png
        )
    )
)

:: ------------------------------------------------------------------
:: STAGE 3: Mandatory Post-Installation Recheck
:: ------------------------------------------------------------------
echo.
echo ==================================================================
echo   Post-Installation Recheck
echo ==================================================================
echo.

call :AUDIT_ALL
if not "!MISSING_COUNT!"=="0" (
    echo.
    echo [WARN] !MISSING_COUNT! required item still not detected in this shell session.
    echo        Close this window, open a NEW Command Prompt, and run setup.bat again.
    pause
    exit /b 1
)

:VERIFY_HEALTH
echo.
echo [RECHECK] Verifying TypeScript frontend...
call npx tsc --noEmit
if errorlevel 1 (
    echo [ERR] TypeScript verification failed. Review the error above.
    pause
    exit /b 1
)

echo [RECHECK] Verifying Rust backend...
call cargo check --manifest-path src-tauri\Cargo.toml
if errorlevel 1 (
    echo [ERR] Cargo check failed. Review the compiler output above.
    pause
    exit /b 1
)

echo [OK] All modules verified with zero problems.

:: ------------------------------------------------------------------
:: STAGE 4: Build and Install Standard Windows Desktop App
:: ------------------------------------------------------------------
echo.
echo ==================================================================
echo   Building and Installing ClipRoom as a Windows Desktop App
echo ==================================================================
echo This first release build compiles Rust and takes a few minutes...
echo.

taskkill /F /IM cliproom.exe >nul 2>nul
set "INSTALLED_EXE="
set "NSIS_INSTALLER="
if exist "src-tauri\target\release\cliproom.exe" del /f /q "src-tauri\target\release\cliproom.exe" >nul 2>nul

call npm run tauri build -- --bundles nsis
if not errorlevel 1 (
    for /f "delims=" %%F in ('dir /b /o-d "src-tauri\target\release\bundle\nsis\*setup.exe" 2^>nul') do (
        if not defined NSIS_INSTALLER set "NSIS_INSTALLER=src-tauri\target\release\bundle\nsis\%%F"
    )
)

if defined NSIS_INSTALLER (
    echo.
    echo [INSTALLER] Installing ClipRoom silently via Windows NSIS installer...
    start "" /wait "!NSIS_INSTALLER!" /S
    if exist "%LOCALAPPDATA%\ClipRoom\cliproom.exe" set "INSTALLED_EXE=%LOCALAPPDATA%\ClipRoom\cliproom.exe"
    if not defined INSTALLED_EXE if exist "%LOCALAPPDATA%\Programs\ClipRoom\cliproom.exe" set "INSTALLED_EXE=%LOCALAPPDATA%\Programs\ClipRoom\cliproom.exe"
)

if not defined INSTALLED_EXE (
    echo.
    echo [INFO] Installing standalone release binary directly into %LOCALAPPDATA%\ClipRoom...
    if not exist "src-tauri\target\release\cliproom.exe" (
        call npm run tauri build -- --no-bundle
        if errorlevel 1 (
            echo [ERR] Production build failed. Check the compiler output above.
            pause
            exit /b 1
        )
    )
    if not exist "%LOCALAPPDATA%\ClipRoom" mkdir "%LOCALAPPDATA%\ClipRoom"
    copy /y "src-tauri\target\release\cliproom.exe" "%LOCALAPPDATA%\ClipRoom\cliproom.exe" >nul
    if exist "src-tauri\icons\icon.ico" copy /y "src-tauri\icons\icon.ico" "%LOCALAPPDATA%\ClipRoom\cliproom.ico" >nul
    set "INSTALLED_EXE=%LOCALAPPDATA%\ClipRoom\cliproom.exe"
)

if not exist "!INSTALLED_EXE!" (
    echo [ERR] Could not locate installed cliproom.exe after build.
    pause
    exit /b 1
)

:: ------------------------------------------------------------------
:: STAGE 5: Create Desktop Shortcut and Start Menu App Entry
:: ------------------------------------------------------------------
echo [SHORTCUTS] Creating Desktop and Start Menu shortcuts for ClipRoom...

set "ICON_PATH=!INSTALLED_EXE!,0"
if exist "%LOCALAPPDATA%\ClipRoom\cliproom.ico" set "ICON_PATH=%LOCALAPPDATA%\ClipRoom\cliproom.ico"

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$ws = New-Object -ComObject WScript.Shell; " ^
  "$exe = '!INSTALLED_EXE!'; " ^
  "$ico = '!ICON_PATH!'; " ^
  "$dir = Split-Path $exe; " ^
  "$desk = [Environment]::GetFolderPath('Desktop'); " ^
  "$sc1 = $ws.CreateShortcut((Join-Path $desk 'ClipRoom.lnk')); " ^
  "$sc1.TargetPath = $exe; $sc1.WorkingDirectory = $dir; $sc1.IconLocation = $ico; " ^
  "$sc1.Description = 'ClipRoom Offline Clipboard and File Share'; $sc1.Save(); " ^
  "$sm = Join-Path ([Environment]::GetFolderPath('Programs')) 'ClipRoom'; " ^
  "if (-not (Test-Path $sm)) { New-Item -ItemType Directory -Path $sm | Out-Null }; " ^
  "$sc2 = $ws.CreateShortcut((Join-Path $sm 'ClipRoom.lnk')); " ^
  "$sc2.TargetPath = $exe; $sc2.WorkingDirectory = $dir; $sc2.IconLocation = $ico; " ^
  "$sc2.Description = 'ClipRoom Offline Clipboard and File Share'; $sc2.Save();"

:: ------------------------------------------------------------------
:: STAGE 5.5: Configure Windows Firewall for ClipRoom Port 8765
:: ------------------------------------------------------------------
echo [FIREWALL] Checking Windows Firewall rule for ClipRoom TCP port 8765...
netsh advfirewall firewall show rule name="ClipRoom Port 8765" >nul 2>nul
if errorlevel 1 (
    netsh advfirewall firewall add rule name="ClipRoom Port 8765" dir=in action=allow protocol=TCP localport=8765 profile=any >nul 2>nul
    if errorlevel 1 (
        echo [INFO] Run setup.bat as Administrator once (or allow ClipRoom on first launch) to open TCP 8765 automatically.
    ) else (
        echo [OK] Added Windows Firewall allow rule for TCP port 8765.
    )
) else (
    echo [OK] Windows Firewall rule for TCP port 8765 already exists.
)

echo.
echo ==================================================================
echo   ClipRoom is now installed as a standard Windows Desktop App
echo ==================================================================
echo   Installed App : !INSTALLED_EXE!
echo   Desktop Icon  : Desktop\ClipRoom
echo   Start Menu    : Press Windows Key and search ClipRoom
echo ==================================================================
echo.
echo Launching ClipRoom...
start "" "!INSTALLED_EXE!"
pause
exit /b 0

:: ==================================================================
:: SUBROUTINE: Audit all required system toolchains and npm packages
:: ==================================================================
:AUDIT_ALL
set /a MISSING_COUNT=0
set NEED_NODE=0
set NEED_RUST=0
set NEED_MSVC=0
set NEED_WEBVIEW2=0
set NEED_NPM_MODULES=0
set NEED_ICONS=0

echo [1/2] Checking system toolchains...

where node >nul 2>nul
if errorlevel 1 (
    echo   [MISSING] Node.js
    set NEED_NODE=1
    set /a MISSING_COUNT+=1
) else (
    for /f "delims=" %%v in ('node -v') do echo   [OK] Node.js %%v
)

where npm >nul 2>nul
if errorlevel 1 (
    echo   [MISSING] npm
    if "!NEED_NODE!"=="0" (
        set NEED_NODE=1
        set /a MISSING_COUNT+=1
    )
) else (
    for /f "delims=" %%v in ('npm -v') do echo   [OK] npm v%%v
)

where cargo >nul 2>nul
if errorlevel 1 (
    if exist "%USERPROFILE%\.cargo\bin\cargo.exe" set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"
)
where cargo >nul 2>nul
if errorlevel 1 (
    echo   [MISSING] Rust / Cargo
    set NEED_RUST=1
    set /a MISSING_COUNT+=1
) else (
    for /f "delims=" %%v in ('cargo -V') do echo   [OK] %%v
)

set "HAS_MSVC=0"
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "!VSWHERE!" (
    for /f "usebackq delims=" %%i in (`"!VSWHERE!" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
        if exist "%%i" set "HAS_MSVC=1"
    )
)
where cl >nul 2>nul && set "HAS_MSVC=1"
if "!HAS_MSVC!"=="0" (
    echo   [MISSING] Visual Studio C++ Build Tools
    set NEED_MSVC=1
    set /a MISSING_COUNT+=1
) else (
    echo   [OK] Visual Studio C++ Build Tools
)

set "HAS_WV2=0"
reg query "HKLM\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" /v pv >nul 2>nul && set "HAS_WV2=1"
reg query "HKCU\Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" /v pv >nul 2>nul && set "HAS_WV2=1"
if "!HAS_WV2!"=="0" (
    echo   [MISSING] Microsoft Edge WebView2 Runtime
    set NEED_WEBVIEW2=1
    set /a MISSING_COUNT+=1
) else (
    echo   [OK] Edge WebView2 Runtime
)

echo.
echo [2/2] Checking project npm modules and assets...

for %%M in ("@tauri-apps\api" "@tauri-apps\cli" "@tauri-apps\plugin-clipboard-manager" "react" "react-dom" "vite" "typescript") do (
    if not exist "node_modules\%%~M\package.json" (
        echo   [MISSING] npm module: %%~M
        set NEED_NPM_MODULES=1
    ) else (
        echo   [OK] npm module: %%~M
    )
)
if "!NEED_NPM_MODULES!"=="1" set /a MISSING_COUNT+=1

if not exist "src-tauri\icons\icon.ico" (
    echo   [MISSING] App icon set
    set NEED_ICONS=1
    set /a MISSING_COUNT+=1
) else (
    echo   [OK] App icon set
)
exit /b 0

:: ==================================================================
:: SUBROUTINE: Reload Machine and User PATH from Windows Registry
:: ==================================================================
:REFRESH_PATH
for /f "tokens=2*" %%A in ('reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment" /v Path 2^>nul') do set "SYS_PATH=%%B"
for /f "tokens=2*" %%A in ('reg query "HKCU\Environment" /v Path 2^>nul') do set "USR_PATH=%%B"
set "PATH=%SYS_PATH%;%USR_PATH%;%USERPROFILE%\.cargo\bin;%ProgramFiles%\nodejs;%PATH%"
exit /b 0