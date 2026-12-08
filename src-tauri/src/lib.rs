mod ble;
mod hub;
mod softap;

use serde::Serialize;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::Duration;
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};

const FIRST_JOIN_GRACE_SECS: u64 = 120; // Keep initial Wi-Fi awake for 2 min so first guest can join easily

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
    room_id: String,
    pin: String,
    stop: watch::Sender<bool>,
    hub_task: JoinHandle<()>,
    wd_task: JoinHandle<()>,
    burst: Arc<Mutex<BurstState>>,
    last_transfer_ms: Arc<AtomicU64>,
    peer_count: Arc<AtomicUsize>,
    has_had_guest: Arc<AtomicBool>,
}

struct BurstState {
    active: bool,
    always_on: bool,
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
    room_id: String,
    pin: String,
    ip: String,
    ble_available: bool,
    ble_status: String,
    wifi_burst_active: bool,
    always_on: bool,
    burst_epoch: u8,
    ssid: String,
    passphrase: String,
    ap_error: Option<String>,
    seconds_remaining: u64,
    cooldown_secs: u64,
    connected_guests: usize,
}

fn effective_cooldown(burst: &BurstState, has_had_guest: bool) -> u64 {
    if !has_had_guest {
        burst.cooldown_secs.max(FIRST_JOIN_GRACE_SECS)
    } else {
        burst.cooldown_secs
    }
}

fn snapshot_telemetry(
    room_id: &str,
    pin: &str,
    burst: &BurstState,
    last_ms: u64,
    peer_count: usize,
    has_had_guest: bool,
    ble: &ble::BleControlRadio,
) -> RadioTelemetry {
    let connected_guests = peer_count.saturating_sub(1);
    let elapsed_secs = hub::now_ms().saturating_sub(last_ms) / 1000;
    let eff_cd = effective_cooldown(burst, has_had_guest);
    let remaining = if burst.active {
        if burst.always_on || connected_guests > 0 {
            eff_cd
        } else {
            eff_cd.saturating_sub(elapsed_secs)
        }
    } else {
        0
    };
    RadioTelemetry {
        room_id: room_id.to_string(),
        pin: pin.to_string(),
        ip: softap::detect_host_ip(burst.active && burst.ap_error.is_none()),
        ble_available: ble.is_available(),
        ble_status: ble.status(),
        wifi_burst_active: burst.active,
        always_on: burst.always_on,
        burst_epoch: burst.epoch,
        ssid: burst.ssid.clone(),
        passphrase: burst.passphrase.clone(),
        ap_error: burst.ap_error.clone(),
        seconds_remaining: remaining,
        cooldown_secs: burst.cooldown_secs,
        connected_guests,
    }
}

fn activate_burst_inner(
    room_id: &str,
    pin: &str,
    burst: &mut BurstState,
    last_transfer_ms: &AtomicU64,
    ble: &mut ble::BleControlRadio,
) {
    last_transfer_ms.store(hub::now_ms(), Ordering::Relaxed);
    if burst.active {
        return; // Reuse currently awake burst window and reset its cooldown timer
    }
    // Every time the hotspot turns on, generate a fresh rotating SSID & passphrase
    burst.epoch = burst.epoch.wrapping_add(1).max(1);
    let nonce = softap::generate_burst_nonce();
    let ssid = softap::dynamic_ssid(room_id, &nonce);
    let passphrase = softap::dynamic_passphrase(room_id, pin, &nonce);

    let (ap, ap_error) = match softap::start_burst_ap(room_id, pin, &nonce) {
        Ok(a) => (a, None),
        Err(e) => (softap::SoftAp::none(), Some(e)),
    };

    burst.active = true;
    burst.nonce = nonce.clone();
    burst.ssid = ssid;
    burst.passphrase = passphrase;
    burst.ap = ap;
    burst.ap_error = ap_error;

    // Broadcast ONLY public room_id + nonce over BLE (never PIN)
    ble.start_host_beacon(room_id, true, burst.epoch, &nonce);
}

fn sleep_burst_inner(room_id: &str, burst: &mut BurstState, ble: &mut ble::BleControlRadio) {
    if !burst.active {
        return;
    }
    burst.ap.stop();
    burst.ap = softap::SoftAp::none();
    burst.active = false;
    burst.nonce.clear();
    burst.ssid = "Sleeping (BLE Eco Standby)".into();
    burst.passphrase.clear();
    ble.start_host_beacon(room_id, false, burst.epoch, "0000");
}

async fn close_active_async(state: &AppState) {
    let active = state.room.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(active) = active {
        let _ = active.stop.send(true);
        {
            let b = active.burst.lock().unwrap_or_else(|e| e.into_inner());
            b.ap.stop();
        }
        // Wait briefly for the previous TcpListener task to drop port 8765 cleanly
        let _ = tokio::time::timeout(Duration::from_millis(800), active.hub_task).await;
        let _ = tokio::time::timeout(Duration::from_millis(400), active.wd_task).await;
    }
    state.ble.lock().unwrap_or_else(|e| e.into_inner()).stop_all();
}

#[tauri::command]
async fn create_room(
    cooldown_secs: Option<u64>,
    always_on: Option<bool>,
    state: tauri::State<'_, AppState>,
) -> Result<RadioTelemetry, String> {
    close_active_async(&state).await;

    let room_id = softap::generate_room_id();
    let pin = format!("{:06}", rand::random::<u32>() % 1_000_000);
    let listener = TcpListener::bind("0.0.0.0:8765")
        .await
        .map_err(|e| format!("Cannot bind port 8765: {e}"))?;

    let (tx, rx) = watch::channel(false);
    let last_transfer_ms = Arc::new(AtomicU64::new(hub::now_ms()));
    let peer_count = Arc::new(AtomicUsize::new(0));
    let has_had_guest = Arc::new(AtomicBool::new(false));
    let hub_task = tokio::spawn(hub::run(
        listener,
        pin.clone(),
        last_transfer_ms.clone(),
        peer_count.clone(),
        rx.clone(),
    ));

    let burst = Arc::new(Mutex::new(BurstState {
        active: false,
        always_on: always_on.unwrap_or(false),
        epoch: 0,
        nonce: String::new(),
        ssid: String::new(),
        passphrase: String::new(),
        ap: softap::SoftAp::none(),
        ap_error: None,
        cooldown_secs: cooldown_secs.unwrap_or(15).clamp(5, 300),
    }));

    // Start in initial handshake burst so joining peers can authenticate
    {
        let mut b = burst.lock().unwrap_or_else(|e| e.into_inner());
        let mut ble_guard = state.ble.lock().unwrap_or_else(|e| e.into_inner());
        activate_burst_inner(&room_id, &pin, &mut b, &last_transfer_ms, &mut ble_guard);
    }

    // Battery-saving watchdog: stays awake when always_on is enabled, while guests are connected,
    // or during the 2-minute initial join grace window before the first guest arrives.
    let wd_rid = room_id.clone();
    let wd_burst = burst.clone();
    let wd_last = last_transfer_ms.clone();
    let wd_peers = peer_count.clone();
    let wd_had_guest = has_had_guest.clone();
    let wd_ble = state.ble.clone();
    let mut wd_stop = rx;
    let wd_task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    if wd_peers.load(Ordering::Relaxed) > 1 {
                        wd_had_guest.store(true, Ordering::Relaxed);
                        wd_last.store(hub::now_ms(), Ordering::Relaxed);
                        continue;
                    }
                    let mut b = wd_burst.lock().unwrap_or_else(|e| e.into_inner());
                    if b.active && !b.always_on {
                        let limit = effective_cooldown(&b, wd_had_guest.load(Ordering::Relaxed));
                        let idle_secs = hub::now_ms().saturating_sub(wd_last.load(Ordering::Relaxed)) / 1000;
                        if idle_secs >= limit {
                            let mut ble_guard = wd_ble.lock().unwrap_or_else(|e| e.into_inner());
                            sleep_burst_inner(&wd_rid, &mut b, &mut ble_guard);
                        }
                    }
                }
                _ = wd_stop.changed() => break,
            }
        }
    });

    let telemetry = {
        let b = burst.lock().unwrap_or_else(|e| e.into_inner());
        let ble_guard = state.ble.lock().unwrap_or_else(|e| e.into_inner());
        snapshot_telemetry(
            &room_id,
            &pin,
            &b,
            last_transfer_ms.load(Ordering::Relaxed),
            peer_count.load(Ordering::Relaxed),
            has_had_guest.load(Ordering::Relaxed),
            &ble_guard,
        )
    };

    *state.room.lock().unwrap_or_else(|e| e.into_inner()) = Some(ActiveRoom {
        room_id,
        pin,
        stop: tx,
        hub_task,
        wd_task,
        burst,
        last_transfer_ms,
        peer_count,
        has_had_guest,
    });

    Ok(telemetry)
}

#[tauri::command(async)]
fn wake_wifi_burst(state: tauri::State<'_, AppState>) -> Result<RadioTelemetry, String> {
    let room_guard = state.room.lock().unwrap_or_else(|e| e.into_inner());
    let active = room_guard.as_ref().ok_or("No active room")?;
    let mut b = active.burst.lock().unwrap_or_else(|e| e.into_inner());
    let mut ble_guard = state.ble.lock().unwrap_or_else(|e| e.into_inner());
    activate_burst_inner(
        &active.room_id,
        &active.pin,
        &mut b,
        &active.last_transfer_ms,
        &mut ble_guard,
    );
    Ok(snapshot_telemetry(
        &active.room_id,
        &active.pin,
        &b,
        active.last_transfer_ms.load(Ordering::Relaxed),
        active.peer_count.load(Ordering::Relaxed),
        active.has_had_guest.load(Ordering::Relaxed),
        &ble_guard,
    ))
}

#[tauri::command(async)]
fn sleep_wifi_now(state: tauri::State<'_, AppState>) -> Result<RadioTelemetry, String> {
    let room_guard = state.room.lock().unwrap_or_else(|e| e.into_inner());
    let active = room_guard.as_ref().ok_or("No active room")?;
    let mut b = active.burst.lock().unwrap_or_else(|e| e.into_inner());
    b.always_on = false;
    let mut ble_guard = state.ble.lock().unwrap_or_else(|e| e.into_inner());
    sleep_burst_inner(&active.room_id, &mut b, &mut ble_guard);
    Ok(snapshot_telemetry(
        &active.room_id,
        &active.pin,
        &b,
        active.last_transfer_ms.load(Ordering::Relaxed),
        active.peer_count.load(Ordering::Relaxed),
        active.has_had_guest.load(Ordering::Relaxed),
        &ble_guard,
    ))
}

#[tauri::command(async)]
fn set_wifi_always_on(
    enabled: bool,
    state: tauri::State<'_, AppState>,
) -> Result<RadioTelemetry, String> {
    let room_guard = state.room.lock().unwrap_or_else(|e| e.into_inner());
    let active = room_guard.as_ref().ok_or("No active room")?;
    let mut b = active.burst.lock().unwrap_or_else(|e| e.into_inner());
    b.always_on = enabled;
    let mut ble_guard = state.ble.lock().unwrap_or_else(|e| e.into_inner());
    if enabled && !b.active {
        activate_burst_inner(
            &active.room_id,
            &active.pin,
            &mut b,
            &active.last_transfer_ms,
            &mut ble_guard,
        );
    } else {
        active.last_transfer_ms.store(hub::now_ms(), Ordering::Relaxed);
    }
    Ok(snapshot_telemetry(
        &active.room_id,
        &active.pin,
        &b,
        active.last_transfer_ms.load(Ordering::Relaxed),
        active.peer_count.load(Ordering::Relaxed),
        active.has_had_guest.load(Ordering::Relaxed),
        &ble_guard,
    ))
}

#[tauri::command]
fn set_burst_cooldown(seconds: u64, state: tauri::State<'_, AppState>) -> Result<RadioTelemetry, String> {
    let room_guard = state.room.lock().unwrap_or_else(|e| e.into_inner());
    let active = room_guard.as_ref().ok_or("No active room")?;
    let mut b = active.burst.lock().unwrap_or_else(|e| e.into_inner());
    b.cooldown_secs = seconds.clamp(5, 300);
    active.last_transfer_ms.store(hub::now_ms(), Ordering::Relaxed);
    let ble_guard = state.ble.lock().unwrap_or_else(|e| e.into_inner());
    Ok(snapshot_telemetry(
        &active.room_id,
        &active.pin,
        &b,
        active.last_transfer_ms.load(Ordering::Relaxed),
        active.peer_count.load(Ordering::Relaxed),
        active.has_had_guest.load(Ordering::Relaxed),
        &ble_guard,
    ))
}

#[tauri::command]
fn get_radio_telemetry(state: tauri::State<'_, AppState>) -> Option<RadioTelemetry> {
    let room_guard = state.room.lock().unwrap_or_else(|e| e.into_inner());
    let active = room_guard.as_ref()?;
    let b = active.burst.lock().unwrap_or_else(|e| e.into_inner());
    let ble_guard = state.ble.lock().unwrap_or_else(|e| e.into_inner());
    Some(snapshot_telemetry(
        &active.room_id,
        &active.pin,
        &b,
        active.last_transfer_ms.load(Ordering::Relaxed),
        active.peer_count.load(Ordering::Relaxed),
        active.has_had_guest.load(Ordering::Relaxed),
        &ble_guard,
    ))
}

#[tauri::command]
async fn close_room(state: tauri::State<'_, AppState>) -> Result<(), String> {
    close_active_async(&state).await;
    let _ = tokio::task::spawn_blocking(softap::cleanup_saved_profiles).await;
    Ok(())
}

#[tauri::command]
fn stop_scan(state: tauri::State<'_, AppState>) {
    state.ble.lock().unwrap_or_else(|e| e.into_inner()).stop_scanner();
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DiscoveredRoom {
    room_id: String,
    ssid: String,
    source: String,
    signal: String,
    burst_active: bool,
    burst_nonce: String,
}

#[tauri::command]
async fn scan_rooms(state: tauri::State<'_, AppState>) -> Result<Vec<DiscoveredRoom>, String> {
    let just_started = {
        let mut g = state.ble.lock().unwrap_or_else(|e| e.into_inner());
        g.start_scanner()
    };

    // Give a newly-started passive BLE watcher time to hear nearby beacons without freezing UI
    if just_started {
        tokio::time::sleep(Duration::from_millis(2500)).await;
    }

    let ble_rooms = {
        let ble_guard = state.ble.lock().unwrap_or_else(|e| e.into_inner());
        ble_guard.nearby_rooms()
    };

    let mut results: Vec<DiscoveredRoom> = ble_rooms
        .into_iter()
        .map(|b| DiscoveredRoom {
            ssid: if b.burst_active && !b.burst_nonce.is_empty() {
                softap::dynamic_ssid(&b.room_id, &b.burst_nonce)
            } else {
                format!("ClipRoom-{} (BLE Standby)", b.room_id)
            },
            room_id: b.room_id,
            source: "Bluetooth LE".into(),
            signal: b.signal,
            burst_active: b.burst_active,
            burst_nonce: b.burst_nonce,
        })
        .collect();

    // Run netsh Wi-Fi scan on a blocking thread pool so UI never freezes
    let wifi_nets = tokio::task::spawn_blocking(softap::scan_burst_networks)
        .await
        .unwrap_or_default();

    for net in wifi_nets {
        let parts: Vec<&str> = net.split('-').collect();
        if parts.len() >= 2 && softap::is_valid_hex4(parts[1]) {
            let room_id = parts[1].to_ascii_uppercase();
            let nonce = parts
                .get(2)
                .copied()
                .filter(|n| softap::is_valid_hex4(n))
                .unwrap_or("")
                .to_ascii_uppercase();
            if let Some(existing) = results.iter_mut().find(|r| r.room_id == room_id) {
                if !existing.burst_active && !nonce.is_empty() {
                    existing.burst_active = true;
                    existing.burst_nonce = nonce;
                    existing.ssid = net;
                }
            } else {
                results.push(DiscoveredRoom {
                    room_id,
                    ssid: net,
                    source: "Wi-Fi Direct".into(),
                    signal: "High".into(),
                    burst_active: true,
                    burst_nonce: nonce,
                });
            }
        }
    }
    Ok(results)
}

#[tauri::command]
async fn join_wifi(
    room_id: Option<String>,
    pin: String,
    nonce: Option<String>,
) -> Result<String, String> {
    let rid = room_id.unwrap_or_default();
    let n = nonce.unwrap_or_default();
    tokio::task::spawn_blocking(move || softap::join_burst_wifi(&rid, &pin, &n))
        .await
        .map_err(|e| format!("Wi-Fi join task failed: {e}"))?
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
            set_wifi_always_on,
            set_burst_cooldown,
            get_radio_telemetry,
            close_room,
            stop_scan,
            scan_rooms,
            join_wifi
        ])
        .run(tauri::generate_context!())
        .expect("error while running ClipRoom");
}
