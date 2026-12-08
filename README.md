# 📋 ClipRoom

> **Clipboard Share: Sharing is caring... unless it's your browser history.**

Stop messaging yourself on WhatsApp, emailing yourself 2-line code snippets, or hunting for a USB cable that somehow takes three tries to plug in right-side up.

**ClipRoom** is a 100% offline, zero-infrastructure desktop app that turns nearby devices into a private, WhatsApp-style clipboard and file-sharing room. No college Wi-Fi login pages, no routers, no mobile data hotspots, and zero cloud servers silently judging your variable names.

---

## ✨ Why ClipRoom Exists (Features)

* **🔢 Private 6-Digit Room PINs + Public Room IDs:** Spin up a private room in one click. Nearby BLE/Wi-Fi discovery broadcasts only a random 4-character public Room ID (`ClipRoom-<ROOM_ID>-<4HEX>`)—your secret 6-digit PIN is never broadcast over the air.
* **🔐 End-to-End Encrypted Messages (AES-256-GCM):** Text and code snippets are encrypted with AES-256-GCM derived from your room PIN, keeping clipboard traffic private even on shared LAN/college Wi-Fi.
* **🔋 Battery-Smart Hybrid Radio (BLE + Wi-Fi Direct):**
  * **Guest-Aware Keep-Alive & Always-On Mode:** Wi-Fi stays awake for a 2-minute initial join window, remains active automatically while any guest is connected, or can be locked **Always On** with one click.
  * **Idle Eco Standby:** When everyone leaves and the idle timer (`10s`–`2m`) runs out, the Soft-AP sleeps while **Bluetooth LE (BLE)** handles low-power room presence.
  * **Auto-Reconnect:** If a guest's Wi-Fi drops or the host rotates SSIDs, ClipRoom automatically reconnects without losing your draft.
* **💬 WhatsApp-Style Workspace:**
  * Every shared snippet lands as a clean message bubble with the sender's name stamped on top.
  * **Broadcast vs. Direct:** Send to **Everyone** in the room, or click a specific person in the sidebar for a private snippet or file.
  * **Screenshot Paste (`Ctrl+V`):** Paste screenshots straight from your clipboard with inline image previews.
  * **Auto-Sync Clipboard:** Toggle it on (with an active privacy banner) to sync clipboard text automatically across devices.
* **🔒 Secret Mode (30s Self-Destruct):** Sharing a password or API key? Hit the lock icon—recipients' clipboards automatically wipe themselves 30 seconds after copying (only if the secret is still on the clipboard).
* **📦 Offline Chunked File Sharing (Up to 500 MB):** Drag and drop files straight into the room. Transfers stream in 64 KB binary chunks with live progress bars, route-hijack protection, mid-transfer abort detection, and **SHA-256 verification**.
* **📶 Live Signal Badges:** Real-time `High`, `Mid`, and `Low` connection indicators powered by 2-second latency/jitter heartbeats and BLE RSSI.
* **🎭 Randomized Taglines:** A fresh, mildly chaotic one-liner greets you every time you open the app (click it to shuffle).

---

## 🔗 How to Host & Connect to a Room (Step-by-Step)

### Step 1: Host creates a room (Device A)
1. Open **ClipRoom**, enter your display name, and stay on the **Host a room** tab.
2. *(Optional)* Choose your idle auto-sleep timer (`10s`–`60s`) or tick **Keep Wi-Fi always on** if you don't want the hotspot to sleep when nobody is connected.
3. Click **Host offline room**.
4. In the left sidebar, ClipRoom displays three things:
   * **Secret Room PIN** (6 digits, e.g. `482910`) — tell this verbally or show it to your friends. It is never broadcast over Bluetooth or Wi-Fi.
   * **Room ID** (4 hex chars, e.g. `A7F2`) and **SSID** (`ClipRoom-A7F2-XXXX`).
   * **Host IP** (default `192.168.137.1` on Windows Wi-Fi Direct, or your local LAN IP).

> **Tip:** New rooms keep Wi-Fi awake for **2 minutes** so your first guest can join easily, and stay awake automatically for as long as at least one guest is connected.

### Step 2: Guest joins the room (Device B)

#### Option A — 100% Offline via Wi-Fi Direct + BLE (No router or internet needed)
1. Open **ClipRoom**, enter your display name, and switch to the **Join a room** tab.
2. Make sure **Already on host network (LAN / skip Wi-Fi join)** is **unchecked**.
3. Click **Scan BLE & Wi-Fi Direct rooms** (takes ~2.5 seconds on the first scan while listening for Bluetooth LE beacons).
4. Click the host's room (`ClipRoom-<ROOM_ID>-<NONCE>`) from the discovered list — this auto-fills the **Room ID**.
5. Enter the **Secret 6-digit PIN** the host gave you (leave **Host IP** as `192.168.137.1` unless the host's sidebar shows a different IP).
6. Click **Join room**. ClipRoom automatically derives the WPA2 key from `(Room ID + PIN + Nonce)`, connects your Windows Wi-Fi to the host's hotspot, and opens the encrypted room.

#### Option B — Same Wi-Fi / LAN / Mobile Hotspot (Fastest when already on the same network)
1. On the guest device, switch to the **Join a room** tab and tick **Already on host network (LAN / skip Wi-Fi join)**.
2. Enter the **Secret 6-digit PIN** from the host.
3. Enter the **Host IP** shown in the host's sidebar (for example `192.168.1.14`, or `127.0.0.1` when testing two windows on the same PC).
4. Click **Join room**.

### Step 3: Share text, screenshots, secrets, and files
* **Send text/code:** Type or paste into the bottom box and press `Enter`. Click any received bubble to copy it.
* **Send a screenshot:** Take a screenshot (`Win+Shift+S`), click the message box, and press `Ctrl+V` — it uploads with an inline image preview.
* **Send files (up to 500 MB):** Drag and drop any file into the window or click **`＋`**. Recipients see a live progress bar, SHA-256 verification, and a **Save file** link.
* **Direct Messages:** Click any peer in the left sidebar to send privately to only them; click **Everyone** to broadcast again.
* **Secret Mode (`🔒`):** Toggle the lock icon before sending passwords or keys so recipients' clipboards auto-wipe 30 seconds after copying.

### Quick Connection Troubleshooting
* **Windows Firewall blocks connection:** On first launch, allow `cliproom.exe` on **Private networks** (or open inbound TCP port `8765`). If Windows marks the hotspot as a "Public" network, switch the network profile to **Private** in Windows Settings.
* **Guest connects to Wi-Fi but handshake times out:** Run `ipconfig` on the host PC and check the Wi-Fi Direct adapter's IPv4 address. If it isn't `192.168.137.1`, type that IP into the guest's **Host IP** field.
* **Host shows a Soft-AP error:** Run `netsh wlan show drivers` in Command Prompt and verify your Wi-Fi adapter supports Wi-Fi Direct / Hosted Network. If not, use **Option B (Same Wi-Fi / LAN)** above.
* **BLE Scan finds nothing:** Ensure Bluetooth is turned on (Bluetooth 4.0+ adapter required) and that the host's Wi-Fi isn't sleeping—or click **Wake New SSID** on the host and scan again.

---

## 🚀 One-Click Installation (Windows)

No need to live inside a terminal or run batch scripts every time you want to use the app. Just run `setup.bat` **once** and ClipRoom installs itself as a standard Windows desktop app.

1. Download or clone this repository.
2. Double-click **`setup.bat`**.
3. Sit back while the script automatically handles everything:
   * **Pre-Flight Audit:** Checks for Node.js, npm, Rust/Cargo, Visual Studio 2022 C++ Build Tools, Edge WebView2 Runtime, `node_modules`, and app icons.
   * **Auto-Install & Recheck:** If anything is missing, installs it via `winget` and `npm`, refreshes `PATH`, and verifies both TypeScript (`tsc`) and Rust (`cargo check`).
   * **Desktop App Build:** Compiles the native Windows release installer (NSIS), installs ClipRoom to `%LOCALAPPDATA%\ClipRoom\`, creates **Desktop** and **Start Menu** shortcuts, and launches the app immediately.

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
| **Integrity & Crypto** | **AES-256-GCM + SHA-256** (`sha2` + Web Crypto API) | End-to-end encrypted clipboard messages, rotating WPA2 burst keys, and file checksum verification. |

---

## 🧹 Uninstalling

Breaking up is hard, but uninstalling is easy:
* Remove **ClipRoom** anytime from **Windows Settings → Apps → Installed apps**, or
* Double-click **`uninstall.bat`** to cleanly remove the app, Desktop icon, and Start Menu entry.

---

## 🗺️ Roadmap

- [x] Offline 6-digit PIN rooms with private PIN / public Room ID separation
- [x] AES-256-GCM end-to-end encrypted clipboard messages
- [x] Programmatic Windows Wi-Fi Direct Soft-AP with rotating SSIDs & Always-On toggle
- [x] Bluetooth LE standby beacons, guest-aware keep-alive & auto-reconnect
- [x] Chunked file transfers up to 500 MB with SHA-256 verification & screenshot paste
- [x] One-click Windows desktop app installer (`setup.bat`)
- [ ] Disk-streamed multi-GB file transfers
- [ ] Android companion app (Tauri v2 Mobile + `WifiNetworkSpecifier` / `LocalOnlyHotspot`)
- [ ] QR code instant room join

---

*Built with Rust, React, and a deep hatred for college Wi-Fi captive portals.*