# 📋 ClipRoom

> **Clipboard Share: Sharing is caring... unless it's your browser history.**

Stop messaging yourself on WhatsApp, emailing yourself 2-line code snippets, or hunting for a USB cable that somehow takes three tries to plug in right-side up.

**ClipRoom** is a 100% offline, zero-infrastructure desktop app that turns nearby devices into a private, WhatsApp-style clipboard and file-sharing room. No college Wi-Fi login pages, no routers, no mobile data hotspots, and zero cloud servers silently judging your variable names.

---

## ✨ Why ClipRoom Exists (Features)

* **🔢 6-Digit Room Codes:** Spin up a private room in one click and share the 6-digit PIN with the squad. No accounts, no sign-ups, no "forgot password" loops.
* **🔋 Battery-Smart Hybrid Radio (BLE + Wi-Fi Direct):**
  * **Idle Mode:** Your Wi-Fi Direct hotspot sleeps completely (`0 mW` hotspot draw) while **Bluetooth LE (BLE)** handles low-power room presence and discovery.
  * **Transfer Burst Mode:** The moment you send text, code, or a file, ClipRoom wakes a temporary Wi-Fi Direct Soft-AP with a **brand-new rotating SSID (`ClipRoom-<ROOM_ID>-<4HEX>`) and fresh WPA2 key** every single time.
  * **Auto-Cooldown Watchdog:** Once the transfer finishes and the idle timer (`10s`–`60s`) runs out, the hotspot goes right back to sleep. Peak lazy engineering.
* **💬 WhatsApp-Style Workspace:**
  * Every shared snippet lands as a clean message bubble with the sender's name stamped on top.
  * **Broadcast vs. Direct:** Send to **Everyone** in the room, or click a specific person in the sidebar to slip them a private snippet or file.
  * **Auto-Sync Clipboard:** Toggle it on and whatever gets shared copies straight to your clipboard automatically.
* **🔒 Secret Mode (30s Self-Destruct):** Sharing a password or API key? Hit the lock icon—recipients' clipboards automatically wipe themselves 30 seconds after copying.
* **📦 Offline Chunked File Sharing:** Drag and drop files straight into the room. Transfers stream in 64 KB binary chunks with live progress bars and **SHA-256 verification** so nothing arrives corrupted.
* **📶 Live Signal Badges:** Real-time `High`, `Mid`, and `Low` connection indicators powered by 2-second latency/jitter heartbeats and BLE RSSI.
* **🎭 Randomized Taglines:** A fresh, mildly chaotic one-liner greets you every time you open the app (click it to shuffle).

---

## 🚀 One-Click Installation (Windows)

No need to live inside a terminal or run batch scripts every time you want to use the app. Just run `setup.bat` **once** and ClipRoom installs itself as a standard Windows desktop app.

1. Download or clone this repository.
2. Double-click **`setup.bat`**.
3. Sit back while the script automatically handles everything:
   * **Pre-Flight Audit:** Checks for Node.js, npm, Rust/Cargo, Visual Studio 2022 C++ Build Tools, Edge WebView2 Runtime, `node_modules`, and app icons.
   * **Auto-Install & Recheck:** If anything is missing, installs it via `winget` and `npm`, refreshes `PATH`, and verifies both TypeScript (`tsc`) and Rust (`cargo check`).
   * **Desktop App Build:** Compiles the native Windows release installer (NSIS), installs ClipRoom to `%LOCALAPPDATA%\ClipRoom\`, creates **Desktop** and **Start Menu** shortcuts, and launches the app immediately.

> **Firewall Heads-Up:** On first launch, allow `cliproom.exe` through Windows Firewall (Private Network) so the local WebSocket hub on port `8765` can talk to nearby peers.

### Linux / macOS
Run the included setup script to verify toolchains, compile the release binary, and install it to your applications menu:
```bash
bash setup.sh
```

---

## 🛠️ Tech Stack

| Layer | Technology | Why? |
| :--- | :--- | :--- |
| **App Framework** | **Tauri v2** | Uses the OS native WebView (~30 MB RAM) instead of shipping a whole Chrome browser like Electron. |
| **Backend & Radios** | **Rust** (`tokio`, `tokio-tungstenite`, `windows` crate) | Blazing-fast async WebSockets, native WinRT Wi-Fi Direct Soft-AP, and Bluetooth LE beacons. |
| **Frontend UI** | **React 18 + TypeScript + Vite** | Pitch-black AMOLED dark theme (`#000000`) with zero bloat. |
| **Integrity & Crypto** | **SHA-256** (`sha2` + Web Crypto API) | Rotating WPA2 burst keys and end-to-end file checksum verification. |

---

## 🧹 Uninstalling

Breaking up is hard, but uninstalling is easy:
* Remove **ClipRoom** anytime from **Windows Settings → Apps → Installed apps**, or
* Double-click **`uninstall.bat`** to cleanly remove the app, Desktop icon, and Start Menu entry.

---

## 🗺️ Roadmap

- [x] Offline 6-digit PIN rooms over local WebSockets
- [x] Programmatic Windows Wi-Fi Direct Soft-AP with rotating SSIDs
- [x] Bluetooth LE standby beacons & auto-sleep battery watchdog
- [x] Chunked file transfers with SHA-256 verification
- [x] One-click Windows desktop app installer (`setup.bat`)
- [ ] Android companion app (Tauri v2 Mobile + `WifiNetworkSpecifier` / `LocalOnlyHotspot`)
- [ ] QR code instant room join

---

*Built with Rust, React, and a deep hatred for college Wi-Fi captive portals.*
