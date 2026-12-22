# 📋 ClipRoom

> **Clipboard Share: Sharing is caring... unless it's your browser history.**

Stop messaging yourself on WhatsApp, emailing yourself 2-line code snippets, or hunting for a USB cable that somehow takes three tries to plug in right-side up.

**ClipRoom** is a 100% offline, zero-infrastructure desktop app that turns nearby devices into a private, WhatsApp-style clipboard and file-sharing room. No college Wi-Fi login pages, no routers, no mobile data hotspots, and zero cloud servers silently judging your variable names.

---

## ✨ Why ClipRoom Exists (Features)

* **🔢 Private 6-Digit Room PINs + Public Room IDs:** Spin up a private room in one click. Nearby BLE/Wi-Fi discovery broadcasts only a random 4-character public Room ID (`ClipRoom-<ROOM_ID>-<4HEX>`)—your secret 6-digit PIN is never broadcast over the air.
* **🔐 End-to-End Encrypted Text & File Chunks (Protocol v3):** Both clipboard messages and binary file chunks are encrypted with AES-256-GCM using a per-room salted PBKDF2 key, paired with zero-plaintext-PIN challenge-response authentication (`AUTH_CHALLENGE` → `AUTH_JOIN`).
* **🌐 Selectable Transport Modes & Host Internet Sharing (ICS):** Choose between **Auto (Wi-Fi Direct / LAN)**, **Host Internet Sharing (Windows Mobile Hotspot / ICS)** so guests stay online through your PC's internet, **Wi-Fi Direct Only (Offline)**, or **LAN Only** in Lobby Settings — plus an **Ask Before Switching Wi-Fi** guard for single-adapter guests.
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
* **📦 Offline Streaming File Sharing (Disk-Backed):** Drag and drop files straight into the room. Transfers stream in 64 KB binary chunks with live progress bars, route-hijack protection, mid-transfer abort detection, and **SHA-256 verification**.
* **📶 Live Signal Badges:** Real-time `High`, `Mid`, and `Low` connection indicators powered by 2-second latency/jitter heartbeats and BLE RSSI.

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
* **Send files of any size:** Drag and drop any file into the window or click **`＋`**. Recipients see a live progress bar, SHA-256 verification, and a **Save file** link.
* **Direct Messages:** Click any peer in the left sidebar to send privately to only them; click **Everyone** to broadcast again.
* **Secret Mode (`🔒`):** Toggle the lock icon before sending passwords or keys so recipients' clipboards auto-wipe 30 seconds after copying.

### Quick Connection Troubleshooting
* **Windows Firewall blocks connection:** On first launch, allow `cliproom.exe` on **Private networks** (or open inbound TCP port `8765`). If Windows marks the hotspot as a "Public" network, switch the network profile to **Private** in Windows Settings.
* **Guest connects to Wi-Fi but handshake times out:** Run `ipconfig` on the host PC and check the Wi-Fi Direct adapter's IPv4 address. If it isn't `192.168.137.1`, type that IP into the guest's **Host IP** field.
* **Host shows a Soft-AP error:** Run `netsh wlan show drivers` in Command Prompt and verify your Wi-Fi adapter supports Wi-Fi Direct / Hosted Network. If not, use **Option B (Same Wi-Fi / LAN)** above.
* **BLE Scan finds nothing:** Ensure Bluetooth is turned on (Bluetooth 4.0+ adapter required) and that the host's Wi-Fi isn't sleeping—or click **Wake New SSID** on the host and scan again.

---

## ⚡ Quick Install (1-Line Command — Windows)

Open **PowerShell** and run:

```powershell
irm https://raw.githubusercontent.com/Shadow0004/ClipRoom/main/install.ps1 | iex
```

Or from **Command Prompt (CMD)**:

```cmd
powershell -ExecutionPolicy Bypass -Command "irm https://raw.githubusercontent.com/Shadow0004/ClipRoom/main/install.ps1 | iex"
```

This automatically downloads the latest ClipRoom Windows installer from GitHub Releases and launches setup. When connected to the internet later, ClipRoom also checks for new releases automatically and notifies you in the lobby.

---

## 🚀 Build from Source (Windows)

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

*Built with Rust, React, and a deep hatred for college Wi-Fi captive portals.*


## Phone / Android guests (no app to install)
The host also serves a browser client on the same port. On the phone:
1. Join the host's Wi-Fi network (name and password are shown in the host window). If Android says "no internet", choose to stay connected.
2. Open `http://192.168.137.1:8765` in Chrome and enter the 6-digit PIN.

Notes: tap a message to copy it (browsers cannot auto-sync the clipboard). The phone receives files into browser storage, so very large files depend on the phone's free space. Text is sent unencrypted while a phone guest is in the room, because plain-http pages have no AES. Edit `src-tauri/web/guest.template.html`, then run `npm run build:guest`.

## Large files
Files of any size stream from disk on the sender and to disk (OPFS) on desktop receivers; the SHA-256 is computed while streaming and sent in `FILE_DONE`. The cap is `MAX_FILE_BYTES` (64 GB) in `hub.rs` and `App.tsx`; the real limit is free disk space on the receiver.

---

## 📄 License

Copyright © 2026 **Arijeet Mohanty** (`Shadow0004`). Released under the [MIT License](LICENSE).
