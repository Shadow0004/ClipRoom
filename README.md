# ClipRoom (v0.2.1 — Standalone Desktop App Edition)

Offline room-based clipboard and file sharing with Bluetooth LE standby and rotating-SSID Wi-Fi Direct bursts.

## One-Click Desktop App Installation (Windows)
Double-click `setup.bat` **once**. It automatically handles everything:
1. **Pre-Flight Check:** Audits Node.js, npm, Rust/Cargo, Visual Studio 2022 C++ Build Tools, Edge WebView2, `node_modules`, and app icons.
2. **Auto-Install & Recheck:** If anything is missing, installs it via `winget` and `npm`, refreshes `PATH`, and verifies both TypeScript (`tsc`) and Rust (`cargo check`).
3. **Standard Desktop App Install:** Builds the native Windows release installer (NSIS), installs ClipRoom into `%LOCALAPPDATA%\ClipRoom\`, registers it in Windows **Installed Apps**, creates **Desktop** and **Start Menu** shortcuts with the ClipRoom icon, and launches the app immediately.

After `setup.bat` completes, you never need to enter this project folder again—open **ClipRoom** directly from your Desktop, Start Menu search, or pin it to your Taskbar.

## Uninstall
Remove ClipRoom anytime via Windows **Settings → Apps → Installed apps** or by running `uninstall.bat`.
