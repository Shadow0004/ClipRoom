mod ble;
mod hub;
mod softap;

use serde::Serialize;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc, Mutex,
};
use std::time::Duration;
use tokio::{net::TcpListener, sync::watch};

struct AppState {
    room: Mutex<Option<ActiveRoom>>,
    ble: Arc<Mutex<ble::BleControlRadio>>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            room: Mutex::new(None),
            ble: Arc::new(Mutex::new(ble::BleControlRadio::inactive())),
        }
    }
}

struct ActiveRoom {
    pin: String,
    stop: watch::Sender<bool>,
    burst: Arc<Mutex<BurstState>>,
    last_transfer_ms: Arc<AtomicU64>,
}

struct BurstState {
    active: bool,
    epoch: u8,
    nonce: String,
    ssid: String,
    passphrase: String,
    ap: softap::SoftAp,
    ap_error: Option<String>,
    cooldown_secs: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RadioTelemetry {
    pin: String,
    ip: String,
    ble_available: bool,
    ble_status: String,
    wifi_burst_active: bool,
    burst_epoch: u8,
    ssid: String,
    passphrase: String,
    ap_error: Option<String>,
    seconds_remaining: u64,
    cooldown_secs: u64,
}

fn snapshot_telemetry(
    pin: &str,
    burst: &BurstState,
    last_ms: u64,
    ble: &ble::BleControlRadio,
) -> RadioTelemetry {
    let elapsed_secs = hub::now_ms().saturating_sub(last_ms) / 1000;
    let remaining = if burst.active {
        burst.cooldown_secs.saturating_sub(elapsed_secs)
    } else {
        0
    };
    RadioTelemetry {
        pin: pin.to_string(),
        ip: "192.168.137.1".into(),
        ble_available: ble.is_available(),
        ble_status: ble.status(),
        wifi_burst_active: burst.active,
        burst_epoch: burst.epoch,
        ssid: burst.ssid.clone(),
        passphrase: burst.passphrase.clone(),
        ap_error: burst.ap_error.clone(),
        seconds_remaining: remaining,
        cooldown_secs: burst.cooldown_secs,
    }
}

fn activate_burst_inner(
    pin: &str,
    burst: &mut BurstState,
    last_transfer_ms: &AtomicU64,
    ble: &mut ble::BleControlRadio,
) {
    last_transfer_ms.store(hub::now_ms(), Ordering::Relaxed);
    if burst.active {
        return; // Reuse currently awake burst window and reset its cooldown timer
    }
    // Every time the hotspot turns on, generate a brand-new rotating SSID & passphrase
    burst.epoch = burst.epoch.wrapping_add(1).max(1);
    let nonce = softap::generate_burst_nonce();
    let ssid = softap::dynamic_ssid(pin, &nonce);
    let passphrase = softap::dynamic_passphrase(pin, &nonce);

    let (ap, ap_error) = match softap::start_burst_ap(pin, &nonce) {
        Ok(a) => (a, None),
        Err(e) => (softap::SoftAp::none(), Some(e)),
    };

    burst.active = true;
    burst.nonce = nonce.clone();
    burst.ssid = ssid;
    burst.passphrase = passphrase;
    burst.ap = ap;
    burst.ap_error = ap_error;

    ble.start_host_beacon(pin, true, burst.epoch, &nonce);
}

fn sleep_burst_inner(pin: &str, burst: &mut BurstState, ble: &mut ble::BleControlRadio) {
    if !burst.active {
        return;
    }
    burst.ap.stop();
    burst.ap = softap::SoftAp::none();
    burst.active = false;
    burst.nonce.clear();
    burst.ssid = "Sleeping (BLE Eco Standby)".into();
    burst.passphrase.clear();
    ble.start_host_beacon(pin, false, burst.epoch, "0000");
}

fn close_active(state: &AppState) {
    if let Some(active) = state.room.lock().unwrap().take() {
        let _ = active.stop.send(true);
        let mut b = active.burst.lock().unwrap();
        b.ap.stop();
    }
    state.ble.lock().unwrap().stop_all();
}

#[tauri::command]
async fn create_room(
    cooldown_secs: Option<u64>,
    state: tauri::State<'_, AppState>,
) -> Result<RadioTelemetry, String> {
    close_active(&state);
    let pin = format!("{:06}", rand::random::<u32>() % 1_000_000);
    let listener = TcpListener::bind("0.0.0.0:8765")
        .await
        .map_err(|e| format!("Cannot bind port 8765: {e}"))?;

    let (tx, rx) = watch::channel(false);
    let last_transfer_ms = Arc::new(AtomicU64::new(hub::now_ms()));
    tokio::spawn(hub::run(
        listener,
        pin.clone(),
        last_transfer_ms.clone(),
        rx.clone(),
    ));

    let burst = Arc::new(Mutex::new(BurstState {
        active: false,
        epoch: 0,
        nonce: String::new(),
        ssid: String::new(),
        passphrase: String::new(),
        ap: softap::SoftAp::none(),
        ap_error: None,
        cooldown_secs: cooldown_secs.unwrap_or(15).clamp(5, 300),
    }));

    // Start in initial handshake burst so joining peers can authenticate, then auto-sleep to BLE standby
    {
        let mut b = burst.lock().unwrap();
        let mut ble_guard = state.ble.lock().unwrap();
        activate_burst_inner(&pin, &mut b, &last_transfer_ms, &mut ble_guard);
    }

    // Battery-saving watchdog: shuts down Wi-Fi Direct Soft-AP after idle cooldown
    let wd_pin = pin.clone();
    let wd_burst = burst.clone();
    let wd_last = last_transfer_ms.clone();
    let wd_ble = state.ble.clone();
    let mut wd_stop = rx;
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    let mut b = wd_burst.lock().unwrap();
                    if b.active {
                        let idle_secs = hub::now_ms().saturating_sub(wd_last.load(Ordering::Relaxed)) / 1000;
                        if idle_secs >= b.cooldown_secs {
                            let mut ble_guard = wd_ble.lock().unwrap();
                            sleep_burst_inner(&wd_pin, &mut b, &mut ble_guard);
                        }
                    }
                }
                _ = wd_stop.changed() => break,
            }
        }
    });

    let telemetry = {
        let b = burst.lock().unwrap();
        let ble_guard = state.ble.lock().unwrap();
        snapshot_telemetry(&pin, &b, last_transfer_ms.load(Ordering::Relaxed), &ble_guard)
    };

    *state.room.lock().unwrap() = Some(ActiveRoom {
        pin,
        stop: tx,
        burst,
        last_transfer_ms,
    });

    Ok(telemetry)
}

#[tauri::command]
fn wake_wifi_burst(state: tauri::State<'_, AppState>) -> Result<RadioTelemetry, String> {
    let room_guard = state.room.lock().unwrap();
    let active = room_guard.as_ref().ok_or("No active room")?;
    let mut b = active.burst.lock().unwrap();
    let mut ble_guard = state.ble.lock().unwrap();
    activate_burst_inner(&active.pin, &mut b, &active.last_transfer_ms, &mut ble_guard);
    Ok(snapshot_telemetry(
        &active.pin,
        &b,
        active.last_transfer_ms.load(Ordering::Relaxed),
        &ble_guard,
    ))
}

#[tauri::command]
fn sleep_wifi_now(state: tauri::State<'_, AppState>) -> Result<RadioTelemetry, String> {
    let room_guard = state.room.lock().unwrap();
    let active = room_guard.as_ref().ok_or("No active room")?;
    let mut b = active.burst.lock().unwrap();
    let mut ble_guard = state.ble.lock().unwrap();
    sleep_burst_inner(&active.pin, &mut b, &mut ble_guard);
    Ok(snapshot_telemetry(
        &active.pin,
        &b,
        active.last_transfer_ms.load(Ordering::Relaxed),
        &ble_guard,
    ))
}

#[tauri::command]
fn set_burst_cooldown(seconds: u64, state: tauri::State<'_, AppState>) -> Result<RadioTelemetry, String> {
    let room_guard = state.room.lock().unwrap();
    let active = room_guard.as_ref().ok_or("No active room")?;
    let mut b = active.burst.lock().unwrap();
    b.cooldown_secs = seconds.clamp(5, 300);
    let ble_guard = state.ble.lock().unwrap();
    Ok(snapshot_telemetry(
        &active.pin,
        &b,
        active.last_transfer_ms.load(Ordering::Relaxed),
        &ble_guard,
    ))
}

#[tauri::command]
fn get_radio_telemetry(state: tauri::State<'_, AppState>) -> Option<RadioTelemetry> {
    let room_guard = state.room.lock().unwrap();
    let active = room_guard.as_ref()?;
    let b = active.burst.lock().unwrap();
    let ble_guard = state.ble.lock().unwrap();
    Some(snapshot_telemetry(
        &active.pin,
        &b,
        active.last_transfer_ms.load(Ordering::Relaxed),
        &ble_guard,
    ))
}

#[tauri::command]
fn close_room(state: tauri::State<'_, AppState>) {
    close_active(&state);
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DiscoveredRoom {
    pin: String,
    ssid: String,
    source: String,
    signal: String,
    burst_active: bool,
    burst_nonce: String,
}

#[tauri::command]
fn scan_rooms(state: tauri::State<'_, AppState>) -> Vec<DiscoveredRoom> {
    let mut ble_guard = state.ble.lock().unwrap();
    ble_guard.start_scanner();
    let mut results: Vec<DiscoveredRoom> = ble_guard
        .nearby_rooms()
        .into_iter()
        .map(|b| DiscoveredRoom {
            ssid: if b.burst_active {
                softap::dynamic_ssid(&b.room_pin, &b.burst_nonce)
            } else {
                format!("ClipRoom-{} (BLE Standby)", b.room_pin)
            },
            pin: b.room_pin,
            source: "Bluetooth LE".into(),
            signal: b.signal,
            burst_active: b.burst_active,
            burst_nonce: b.burst_nonce,
        })
        .collect();

    for net in softap::scan_burst_networks() {
        let parts: Vec<&str> = net.split('-').collect();
        if parts.len() >= 2 && parts[1].len() == 6 {
            let pin = parts[1].to_string();
            let nonce = parts.get(2).copied().unwrap_or("").to_string();
            if !results.iter().any(|r| r.pin == pin) {
                results.push(DiscoveredRoom {
                    pin,
                    ssid: net,
                    source: "Wi-Fi Direct".into(),
                    signal: "High".into(),
                    burst_active: true,
                    burst_nonce: nonce,
                });
            }
        }
    }
    results
}

#[tauri::command]
fn join_wifi(pin: String, nonce: Option<String>) -> Result<String, String> {
    softap::join_burst_wifi(&pin, nonce.as_deref().unwrap_or(""))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_clipboard_manager::init())
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            create_room,
            wake_wifi_burst,
            sleep_wifi_now,
            set_burst_cooldown,
            get_radio_telemetry,
            close_room,
            scan_rooms,
            join_wifi
        ])
        .run(tauri::generate_context!())
        .expect("error while running ClipRoom");
}
