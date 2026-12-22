mod ble;
mod hub;
mod softap;

use serde::Serialize;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::Duration;
use tokio::{net::{TcpListener, UdpSocket}, sync::watch, task::JoinHandle};

const LAN_DISC_PORT: u16 = 8766;

const FIRST_JOIN_GRACE_SECS: u64 = 120; // Keep initial Wi-Fi awake for 2 min so first guest can join easily

struct AppState {
    room: Mutex<Option<ActiveRoom>>,
    ble: Arc<Mutex<ble::BleControlRadio>>,
    guest_wifi: Arc<Mutex<Option<softap::GuestWifiSession>>>,
    active_save_paths: Arc<Mutex<std::collections::HashSet<std::path::PathBuf>>>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            room: Mutex::new(None),
            ble: Arc::new(Mutex::new(ble::BleControlRadio::inactive())),
            guest_wifi: Arc::new(Mutex::new(None)),
            active_save_paths: Arc::new(Mutex::new(std::collections::HashSet::new())),
        }
    }
}

struct ActiveRoom {
    room_id: String,
    pin: String,
    stop: watch::Sender<bool>,
    hub_task: JoinHandle<()>,
    wd_task: JoinHandle<()>,
    disc_task: JoinHandle<()>,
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
    static_ssid: Option<String>,
    static_key: Option<String>,
    transport_mode: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RadioTelemetry {
    room_id: String,
    pin: String,
    ip: String,
    lan_ip: Option<String>,
    static_wifi: bool,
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
    transport_mode: String,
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
        lan_ip: softap::detect_lan_ip(),
        static_wifi: burst.static_ssid.is_some(),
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
        transport_mode: burst.transport_mode.clone(),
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
    // Only skip if the Soft-AP actually started cleanly and is still active
    if burst.active && burst.ap_error.is_none() {
        return;
    }

    if burst.transport_mode == "lan_only" {
        burst.ap.stop();
        burst.ap = softap::SoftAp::none();
        burst.active = false;
        burst.nonce.clear();
        burst.ssid = "LAN Only (no hotspot)".into();
        burst.passphrase.clear();
        burst.ap_error = None;
        let lan_ip = softap::detect_lan_ip();
        ble.start_host_beacon(room_id, false, false, burst.epoch.max(1), "0000", lan_ip.as_deref());
        return;
    }

    // Mutual exclusion: always stop any previous AP/Hotspot before starting a new one
    burst.ap.stop();
    burst.ap = softap::SoftAp::none();

    let next_epoch = burst.epoch.wrapping_add(1).max(1);
    let nonce = softap::generate_burst_nonce();
    let (ssid, passphrase) = match (&burst.static_ssid, &burst.static_key) {
        (Some(ss), Some(sk)) if !ss.is_empty() && sk.len() >= 8 => (ss.clone(), sk.clone()),
        _ => (
            softap::dynamic_ssid(room_id, &nonce),
            softap::dynamic_passphrase(room_id, pin, &nonce),
        ),
    };
    let res = if burst.transport_mode == "internet_sharing" {
        softap::start_internet_sharing_ap(&ssid, &passphrase)
    } else {
        softap::start_burst_ap_with_creds(&ssid, &passphrase)
    };

    match res {
        Ok(ap) => {
            burst.epoch = next_epoch;
            burst.active = true;
            burst.nonce = nonce.clone();
            burst.ssid = ssid;
            burst.passphrase = passphrase;
            burst.ap = ap;
            burst.ap_error = None;
            let lan_ip = softap::detect_lan_ip();
            ble.start_host_beacon(room_id, true, burst.static_ssid.is_some(), burst.epoch, &nonce, lan_ip.as_deref());
        }
        Err(e) => {
            // Keep burst.active = false on failure so Wake New SSID can retry cleanly
            burst.active = false;
            burst.nonce.clear();
            burst.ssid = "Hotspot unavailable (LAN mode active)".into();
            burst.passphrase.clear();
            burst.ap = softap::SoftAp::none();
            burst.ap_error = Some(e);
            let lan_ip = softap::detect_lan_ip();
            ble.start_host_beacon(room_id, false, burst.static_ssid.is_some(), burst.epoch, "0000", lan_ip.as_deref());
        }
    }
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
    let lan_ip = softap::detect_lan_ip();
            ble.start_host_beacon(room_id, false, burst.static_ssid.is_some(), burst.epoch, "0000", lan_ip.as_deref());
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
        let _ = tokio::time::timeout(Duration::from_millis(400), active.disc_task).await;
    }
    state.ble.lock().unwrap_or_else(|e| e.into_inner()).stop_all();
}



async fn run_lan_discovery_beacon(
    room_id: String,
    burst: Arc<Mutex<BurstState>>,
    mut stop: watch::Receiver<bool>,
) {
    let sock = match UdpSocket::bind(format!("0.0.0.0:{LAN_DISC_PORT}")).await {
        Ok(s) => s,
        Err(_) => return,
    };
    let _ = sock.set_broadcast(true);
    let mut tick = tokio::time::interval(Duration::from_millis(1500));
    let mut buf = [0u8; 256];

    let build_packet = |rid: &str, b_arc: &Arc<Mutex<BurstState>>| -> (Vec<u8>, Option<String>) {
        let lan_ip = softap::detect_lan_ip();
        let (ssid, burst_active, static_wifi, nonce) = {
            let b = b_arc.lock().unwrap_or_else(|e| e.into_inner());
            (
                b.ssid.clone(),
                b.active && b.ap_error.is_none(),
                b.static_ssid.is_some(),
                b.nonce.clone(),
            )
        };
        let payload = serde_json::json!({
            "cliproom": 1,
            "roomId": rid,
            "ssid": ssid,
            "lanIp": lan_ip,
            "burstActive": burst_active,
            "staticWifi": static_wifi,
            "burstNonce": nonce,
        });
        (payload.to_string().into_bytes(), lan_ip)
    };

    loop {
        tokio::select! {
            _ = tick.tick() => {
                let (pkt, _) = build_packet(&room_id, &burst);
                for bcast in softap::detect_lan_broadcast_addrs(LAN_DISC_PORT) {
                    let _ = sock.send_to(&pkt, bcast).await;
                }
            }
            Ok((n, peer)) = sock.recv_from(&mut buf) => {
                if let Ok(msg) = std::str::from_utf8(&buf[..n]) {
                    if msg.trim() == "CLIPROOM_SCAN" {
                        let (pkt, _) = build_packet(&room_id, &burst);
                        let _ = sock.send_to(&pkt, peer).await;
                    }
                }
            }
            _ = stop.changed() => break,
        }
    }
}

async fn scan_lan_rooms() -> Vec<DiscoveredRoom> {
    let sock = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    let _ = sock.set_broadcast(true);
    let probe = b"CLIPROOM_SCAN";
    let bcast_addrs = softap::detect_lan_broadcast_addrs(LAN_DISC_PORT);

    let send_probes = || async {
        for bcast in &bcast_addrs {
            let _ = sock.send_to(probe, bcast).await;
        }
    };

    send_probes().await;
    let mut found: std::collections::HashMap<String, DiscoveredRoom> = std::collections::HashMap::new();
    let mut buf = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(950);
    let mut resent = false;

    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        if !resent && deadline.saturating_duration_since(now) <= Duration::from_millis(650) {
            resent = true;
            send_probes().await;
        }
        let wait = (deadline - now).min(Duration::from_millis(200));
        match tokio::time::timeout(wait, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, peer))) => {
                let Ok(v) = serde_json::from_slice::<serde_json::Value>(&buf[..n]) else { continue };
                if v["cliproom"].as_u64() != Some(1) {
                    continue;
                }
                let Some(rid_raw) = v["roomId"].as_str() else { continue };
                if !softap::is_valid_hex4(rid_raw) {
                    continue;
                }
                let room_id = rid_raw.to_ascii_uppercase();
                let peer_ip = match peer.ip() {
                    std::net::IpAddr::V4(ip4) if !ip4.is_loopback() && !ip4.is_unspecified() => {
                        Some(ip4.to_string())
                    }
                    _ => v["lanIp"].as_str().map(|s| s.to_string()),
                };
                let ssid = v["ssid"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| format!("ClipRoom-{room_id}"));
                let burst_active = v["burstActive"].as_bool().unwrap_or(false);
                let static_wifi = v["staticWifi"].as_bool().unwrap_or(false);
                let burst_nonce = v["burstNonce"]
                    .as_str()
                    .filter(|s| softap::is_valid_hex4(s))
                    .unwrap_or("")
                    .to_ascii_uppercase();
                found.insert(
                    room_id.clone(),
                    DiscoveredRoom {
                        room_id,
                        ssid,
                        source: "Same Wi-Fi / LAN".into(),
                        signal: "High".into(),
                        burst_active,
                        static_wifi,
                        burst_nonce,
                        lan_ip: peer_ip,
                    },
                );
            }
            _ => {}
        }
    }
    found.into_values().collect()
}

#[tauri::command]
async fn create_room(
    cooldown_secs: Option<u64>,
    always_on: Option<bool>,
    static_ssid: Option<String>,
    static_key: Option<String>,
    transport_mode: Option<String>,
    state: tauri::State<'_, AppState>,
) -> Result<RadioTelemetry, String> {
    close_active_async(&state).await;

    let room_id = softap::generate_room_id();
    let pin = softap::generate_pin();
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
        static_ssid,
        static_key,
        transport_mode: match transport_mode.as_deref() {
            Some("internet_sharing") => "internet_sharing".into(),
            Some("lan_only") => "lan_only".into(),
            Some("wifi_direct") => "wifi_direct".into(),
            _ => "auto".into(),
        },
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
    let disc_task = tokio::spawn(run_lan_discovery_beacon(
        room_id.clone(),
        burst.clone(),
        rx.clone(),
    ));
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
        disc_task,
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
    if enabled && (!b.active || b.ap_error.is_some()) {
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
    static_wifi: bool,
    burst_nonce: String,
    lan_ip: Option<String>,
}

#[tauri::command]
async fn scan_rooms(state: tauri::State<'_, AppState>) -> Result<Vec<DiscoveredRoom>, String> {
    let just_started = {
        let mut g = state.ble.lock().unwrap_or_else(|e| e.into_inner());
        g.start_scanner()
    };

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
            ssid: if b.static_wifi {
                format!("ClipRoom-{} (Static Wi-Fi — join manually or LAN)", b.room_id)
            } else if b.burst_active && !b.burst_nonce.is_empty() {
                softap::dynamic_ssid(&b.room_id, &b.burst_nonce)
            } else {
                format!("ClipRoom-{} (BLE Standby)", b.room_id)
            },
            room_id: b.room_id,
            source: "Bluetooth LE".into(),
            signal: b.signal,
            burst_active: b.burst_active,
            static_wifi: b.static_wifi,
            burst_nonce: if b.static_wifi { String::new() } else { b.burst_nonce },
            lan_ip: b.lan_ip,
        })
        .collect();

    let (lan_rooms, wifi_nets) = tokio::join!(
        scan_lan_rooms(),
        async {
            tokio::task::spawn_blocking(softap::scan_burst_networks)
                .await
                .unwrap_or_default()
        }
    );

    for lr in lan_rooms {
        if let Some(existing) = results.iter_mut().find(|r| r.room_id == lr.room_id) {
            existing.source = "Same Wi-Fi + BLE".into();
            if lr.lan_ip.is_some() {
                existing.lan_ip = lr.lan_ip;
            }
            if !existing.burst_active && lr.burst_active {
                existing.burst_active = true;
                existing.burst_nonce = lr.burst_nonce;
                existing.ssid = lr.ssid;
            }
        } else {
            results.insert(0, lr);
        }
    }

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
                    static_wifi: false,
                    burst_nonce: nonce,
                    lan_ip: None,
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
    state: tauri::State<'_, AppState>,
) -> Result<String, String> {
    let rid = room_id.unwrap_or_default();
    let n = nonce.unwrap_or_default();
    let prev = state
        .guest_wifi
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let (ssid, session) =
        tokio::task::spawn_blocking(move || softap::join_burst_wifi(&rid, &pin, &n, prev.as_ref()))
            .await
            .map_err(|e| format!("Wi-Fi join task failed: {e}"))??;
    *state.guest_wifi.lock().unwrap_or_else(|e| e.into_inner()) = Some(session);
    Ok(ssid)
}

#[tauri::command]
async fn leave_wifi(state: tauri::State<'_, AppState>) -> Result<(), String> {
    let session = state
        .guest_wifi
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    if let Some(s) = session {
        let _ = tokio::task::spawn_blocking(move || softap::leave_burst_wifi(&s)).await;
    }
    Ok(())
}

fn resolve_save_dir(target_dir: Option<&str>) -> std::path::PathBuf {
    if let Some(d) = target_dir.map(|s| s.trim()).filter(|s| !s.is_empty()) {
        return std::path::PathBuf::from(d);
    }
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    home.join("Downloads").join("ClipRoom")
}

fn sanitize_filename(name: &str) -> String {
    let base = std::path::Path::new(name)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("cliproom_file");
    let cleaned: String = base
        .chars()
        .map(|c| match c {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            c if c.is_control() => '_',
            _ => c,
        })
        .collect();
    if cleaned.trim().is_empty() {
        "cliproom_file".into()
    } else {
        cleaned
    }
}

#[tauri::command]
fn get_default_save_dir() -> String {
    resolve_save_dir(None).to_string_lossy().to_string()
}

#[tauri::command]
async fn save_file_chunk(
    state: tauri::State<'_, AppState>,
    file_name: String,
    target_dir: Option<String>,
    chunk: Vec<u8>,
    append: bool,
    resolved_path: Option<String>,
) -> Result<String, String> {
    let allowed_paths = state.active_save_paths.clone();
    tokio::task::spawn_blocking(move || {
        use std::io::Write;
        let path = if append {
            let p = resolved_path.ok_or("Missing resolved path for append")?;
            let pb = std::path::PathBuf::from(p);
            let authorized = allowed_paths
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&pb);
            if !authorized {
                return Err("Blocked unauthorized append path".into());
            }
            pb
        } else {
            let dir = resolve_save_dir(target_dir.as_deref());
            std::fs::create_dir_all(&dir).map_err(|e| format!("Cannot create folder: {e}"))?;
            let safe = sanitize_filename(&file_name);
            let mut candidate = dir.join(&safe);
            if candidate.exists() {
                let stem = std::path::Path::new(&safe)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("file");
                let ext = std::path::Path::new(&safe)
                    .extension()
                    .and_then(|s| s.to_str())
                    .map(|e| format!(".{e}"))
                    .unwrap_or_default();
                for n in 1..1000 {
                    let alt = dir.join(format!("{stem} ({n}){ext}"));
                    if !alt.exists() {
                        candidate = alt;
                        break;
                    }
                }
            }
            {
                let mut set = allowed_paths.lock().unwrap_or_else(|e| e.into_inner());
                if set.len() > 256 {
                    set.clear();
                }
                set.insert(candidate.clone());
            }
            candidate
        };

        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .append(append)
            .truncate(!append)
            .open(&path)
            .map_err(|e| format!("Cannot open file for writing: {e}"))?;
        f.write_all(&chunk).map_err(|e| format!("Write failed: {e}"))?;
        Ok(path.to_string_lossy().to_string())
    })
    .await
    .map_err(|e| format!("Save task failed: {e}"))?
}

#[tauri::command]
async fn open_save_dir(target_dir: Option<String>) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        let dir = resolve_save_dir(target_dir.as_deref());
        std::fs::create_dir_all(&dir).map_err(|e| format!("Cannot create folder: {e}"))?;
        #[cfg(windows)]
        {
            std::process::Command::new("explorer")
                .arg(&dir)
                .spawn()
                .map_err(|e| format!("Cannot open Explorer: {e}"))?;
        }
        #[cfg(target_os = "macos")]
        {
            std::process::Command::new("open")
                .arg(&dir)
                .spawn()
                .map_err(|e| format!("Cannot open Finder: {e}"))?;
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            std::process::Command::new("xdg-open")
                .arg(&dir)
                .spawn()
                .map_err(|e| format!("Cannot open folder: {e}"))?;
        }
        Ok(())
    })
    .await
    .map_err(|e| format!("Open folder task failed: {e}"))?
}

#[tauri::command]
async fn open_external_url(url: String) -> Result<(), String> {
    let trimmed = url.trim().to_string();
    let allowed = trimmed.starts_with("https://github.com/Shadow0004/ClipRoom/");
    if !allowed
        || trimmed.len() > 512
        || trimmed.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(c, '&' | '|' | ';' | '<' | '>' | '^' | '"' | '\'')
        })
    {
        return Err("Blocked invalid or untrusted update URL".into());
    }
    tokio::task::spawn_blocking(move || {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            std::process::Command::new("rundll32")
                .args(["url.dll,FileProtocolHandler", &trimmed])
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .map_err(|e| format!("Cannot open browser: {e}"))?;
        }
        #[cfg(target_os = "macos")]
        {
            std::process::Command::new("open")
                .arg(&trimmed)
                .spawn()
                .map_err(|e| format!("Cannot open browser: {e}"))?;
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            std::process::Command::new("xdg-open")
                .arg(&trimmed)
                .spawn()
                .map_err(|e| format!("Cannot open browser: {e}"))?;
        }
        Ok(())
    })
    .await
    .map_err(|e| format!("Open URL task failed: {e}"))?
}

#[cfg(windows)]
fn probe_content_length(url: &str) -> u64 {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = match std::process::Command::new("curl.exe")
        .args(["-sIL", "--connect-timeout", "10", "-A", "ClipRoom-Updater", url])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(o) if o.status.success() => o,
        _ => return 0,
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut len = 0u64;
    for line in text.lines() {
        let lower = line.trim().to_ascii_lowercase();
        if let Some(val) = lower.strip_prefix("content-length:") {
            if let Ok(n) = val.trim().parse::<u64>() {
                if n > 0 {
                    len = n;
                }
            }
        }
    }
    len
}

fn emit_update_progress(app: &tauri::AppHandle, downloaded: u64, total: u64, stage: &str) {
    use tauri::Emitter;
    let percent: u8 = if stage == "verifying" || stage == "installing" {
        100
    } else if total > 0 {
        ((downloaded.saturating_mul(100)) / total).min(99) as u8
    } else if downloaded > 0 {
        // Indeterminate fallback if Content-Length was unavailable
        ((downloaded / 65_536).min(95)) as u8
    } else {
        0
    };
    let _ = app.emit(
        "update-progress",
        serde_json::json!({
            "downloaded": downloaded,
            "total": total,
            "percent": percent,
            "stage": stage
        }),
    );
}

#[tauri::command]
async fn download_and_install_update(url: String, app: tauri::AppHandle) -> Result<(), String> {
    let trimmed = url.trim().to_string();
    let lower = trimmed.to_ascii_lowercase();
    let allowed = trimmed.starts_with("https://github.com/Shadow0004/ClipRoom/releases/download/")
        && lower.ends_with(".exe");
    if !allowed
        || trimmed.len() > 512
        || trimmed.chars().any(|c| {
            c.is_whitespace()
                || c.is_control()
                || matches!(c, '&' | '|' | ';' | '<' | '>' | '^' | '"' | '\'' | '$' | '`')
        })
    {
        return Err("Blocked invalid or untrusted installer URL".into());
    }

    let raw_name = trimmed.rsplit('/').next().unwrap_or("ClipRoom-setup.exe");
    let mut safe_name = sanitize_filename(raw_name);
    if !safe_name.to_ascii_lowercase().ends_with(".exe") {
        safe_name.push_str(".exe");
    }

    let app_for_dl = app.clone();
    let dest = tokio::task::spawn_blocking(move || -> Result<std::path::PathBuf, String> {
        use std::io::Read;
        let dir = std::env::temp_dir().join("ClipRoomUpdate");
        std::fs::create_dir_all(&dir).map_err(|e| format!("Cannot create temp folder: {e}"))?;
        let dest = dir.join(&safe_name);
        let _ = std::fs::remove_file(&dest);

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let dest_str = dest.to_string_lossy().to_string();
            let dir_str = dir.to_string_lossy().to_string();

            emit_update_progress(&app_for_dl, 0, 0, "downloading");
            let total_bytes = probe_content_length(&trimmed);
            emit_update_progress(&app_for_dl, 0, total_bytes, "downloading");

            let run_and_poll = |mut child: std::process::Child| -> bool {
                loop {
                    let cur = std::fs::metadata(&dest).map(|m| m.len()).unwrap_or(0);
                    emit_update_progress(&app_for_dl, cur, total_bytes, "downloading");
                    match child.try_wait() {
                        Ok(Some(st)) => return st.success(),
                        Ok(None) => std::thread::sleep(Duration::from_millis(120)),
                        Err(_) => return false,
                    }
                }
            };

            let curl_ok = std::process::Command::new("curl.exe")
                .args([
                    "-fL",
                    "--connect-timeout",
                    "15",
                    "--max-time",
                    "180",
                    "-A",
                    "ClipRoom-Updater",
                    "-o",
                    &dest_str,
                    &trimmed,
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .map(run_and_poll)
                .unwrap_or(false);

            if !curl_ok {
                let _ = std::fs::remove_file(&dest);
                let ps_ok = std::process::Command::new("powershell.exe")
                    .args([
                        "-NoProfile",
                        "-NonInteractive",
                        "-WindowStyle",
                        "Hidden",
                        "-Command",
                        "[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; Invoke-WebRequest -Uri $env:CR_URL -OutFile $env:CR_OUT -UseBasicParsing",
                    ])
                    .env("CR_URL", &trimmed)
                    .env("CR_OUT", &dest_str)
                    .creation_flags(CREATE_NO_WINDOW)
                    .spawn()
                    .map(run_and_poll)
                    .unwrap_or(false);

                if !ps_ok {
                    return Err("Download failed — check your internet connection.".into());
                }
            }

            let meta = std::fs::metadata(&dest).map_err(|e| format!("Downloaded file missing: {e}"))?;
            let final_len = meta.len();
            emit_update_progress(&app_for_dl, final_len, final_len, "verifying");
            if final_len < 100_000 {
                let _ = std::fs::remove_file(&dest);
                return Err("Downloaded installer looks incomplete.".into());
            }
            let mut f = std::fs::File::open(&dest).map_err(|e| format!("Cannot verify installer: {e}"))?;
            let mut magic = [0u8; 2];
            f.read_exact(&mut magic).map_err(|e| format!("Cannot read installer header: {e}"))?;
            if &magic != b"MZ" {
                let _ = std::fs::remove_file(&dest);
                return Err("Downloaded file is not a valid Windows executable.".into());
            }
            drop(f);

            // Verify downloaded installer SHA-256 against the release's SHA256SUMS.txt
            if let Some((base_url, _)) = trimmed.rsplit_once('/') {
                let sums_url = format!("{base_url}/SHA256SUMS.txt");
                let sums_out = std::process::Command::new("curl.exe")
                    .args([
                        "-fsL",
                        "--connect-timeout",
                        "10",
                        "--max-time",
                        "20",
                        "-A",
                        "ClipRoom-Updater",
                        &sums_url,
                    ])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .map(|o| String::from_utf8_lossy(&o.stdout).to_string());

                if let Some(sums_text) = sums_out {
                    let target_lower = safe_name.to_ascii_lowercase();
                    let expected_hash = sums_text.lines().find_map(|line| {
                        let mut parts = line.split_whitespace();
                        let hash = parts.next()?;
                        let fname = parts.next()?.trim_start_matches('*').to_ascii_lowercase();
                        if hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) && fname == target_lower {
                            Some(hash.to_ascii_lowercase())
                        } else {
                            None
                        }
                    });
                    if let Some(expected) = expected_hash {
                        use sha2::{Digest, Sha256};
                        let mut hf = std::fs::File::open(&dest)
                            .map_err(|e| format!("Cannot hash installer: {e}"))?;
                        let mut hasher = Sha256::new();
                        let mut buf = [0u8; 65_536];
                        loop {
                            let n = hf.read(&mut buf).map_err(|e| format!("Hash read failed: {e}"))?;
                            if n == 0 {
                                break;
                            }
                            hasher.update(&buf[..n]);
                        }
                        let actual: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
                        if actual != expected {
                            let _ = std::fs::remove_file(&dest);
                            return Err("Installer SHA-256 verification failed — update aborted.".into());
                        }
                    }
                }
            }

            emit_update_progress(&app_for_dl, final_len, final_len, "installing");

            // Launch NSIS passively (/P /R /UPDATE) from TEMP after ClipRoom exits,
            // moving aside any stale uninstall.exe so NSIS updates cleanly in-place
            // without triggering "NSIS Error: Error launching installer / Unable to uninstall".
            let cur_pid = std::process::id().to_string();
            let ps_script = concat!(
                "Wait-Process -Id ([int]$env:CR_PID) -Timeout 10 -ErrorAction SilentlyContinue; ",
                "Start-Sleep -Milliseconds 350; ",
                "$u = Join-Path $env:LOCALAPPDATA 'ClipRoom\\uninstall.exe'; ",
                "if (Test-Path $u) { Remove-Item ($u + '.old') -Force -ErrorAction SilentlyContinue; Rename-Item $u ($u + '.old') -Force -ErrorAction SilentlyContinue }; ",
                "Start-Process -FilePath $env:CR_INST -ArgumentList '/P','/R','/UPDATE' -WorkingDirectory $env:CR_DIR"
            );
            std::process::Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-WindowStyle",
                    "Hidden",
                    "-Command",
                    ps_script,
                ])
                .current_dir(&dir)
                .env("CR_PID", &cur_pid)
                .env("CR_INST", &dest_str)
                .env("CR_DIR", &dir_str)
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .map_err(|e| format!("Failed to start installer: {e}"))?;

            Ok(dest)
        }
        #[cfg(not(windows))]
        {
            let _ = (&dir, &dest, &app_for_dl);
            Err("In-app .exe installer is only supported on Windows.".into())
        }
    })
    .await
    .map_err(|e| format!("Update task failed: {e}"))??;

    let _ = dest;
    // Exit ClipRoom shortly after spawning the detached updater helper so cliproom.exe is unlocked
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(300)).await;
        app.exit(0);
    });
    Ok(())
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NetworkDiagnostics {
    lan_ip: Option<String>,
    p2p_ip: Option<String>,
    broadcast_addrs: Vec<String>,
    current_wifi: Option<String>,
    wifi_adapter_count: usize,
    dual_interface_ready: bool,
    wifi_direct_supported: bool,
    mobile_hotspot_active: bool,
    wifi_direct_active: bool,
    ble_available: bool,
    ble_status: String,
    hub_active: bool,
    ws_port: u16,
    udp_discovery_port: u16,
}

#[tauri::command]
async fn get_network_diagnostics(state: tauri::State<'_, AppState>) -> Result<NetworkDiagnostics, String> {
    let (hub_active, wifi_direct_active) = {
        let guard = state.room.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(active) = guard.as_ref() {
            let wd = active.burst.lock().unwrap_or_else(|e| e.into_inner()).active;
            (true, wd)
        } else {
            (false, false)
        }
    };
    let (ble_available, ble_status) = {
        let ble = state.ble.lock().unwrap_or_else(|e| e.into_inner());
        (ble.is_available(), ble.status())
    };
    let (lan_ip, p2p_ip, broadcast_addrs, current_wifi, wifi_adapter_count, dual_interface_ready, wifi_direct_supported, mobile_hotspot_active) =
        tokio::task::spawn_blocking(move || {
            let lan = softap::detect_lan_ip();
            let p2p = softap::detect_p2p_interface_ip();
            let bcasts = softap::detect_lan_broadcast_addrs(LAN_DISC_PORT);
            let ifaces = softap::list_wifi_interfaces();
            let adapter_count = ifaces.len();
            let (_, dual_ready) = softap::select_guest_wifi_interface(&ifaces);
            let wd_supported = softap::check_wifi_direct_support();
            let wifi = softap::active_wifi_ssid();
            let hotspot_conflict = if wifi_direct_active {
                false
            } else {
                p2p.as_deref() == Some("192.168.137.1")
            };
            (lan, p2p, bcasts, wifi, adapter_count, dual_ready, wd_supported, hotspot_conflict)
        })
        .await
        .map_err(|e| format!("Diagnostics task failed: {e}"))?;

    Ok(NetworkDiagnostics {
        lan_ip,
        p2p_ip,
        broadcast_addrs,
        current_wifi,
        wifi_adapter_count,
        dual_interface_ready,
        wifi_direct_supported,
        mobile_hotspot_active,
        wifi_direct_active,
        ble_available,
        ble_status,
        hub_active,
        ws_port: 8765,
        udp_discovery_port: LAN_DISC_PORT,
    })
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_clipboard_manager::init())
        .manage(AppState::default())
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { .. } = event {
                use tauri::Manager;
                let state = window.state::<AppState>();
                if let Some(active) = state.room.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    let _ = active.stop.send(true);
                    let b = active.burst.lock().unwrap_or_else(|e| e.into_inner());
                    b.ap.stop();
                }
                state.ble.lock().unwrap_or_else(|e| e.into_inner()).stop_all();
                if let Some(sess) = state.guest_wifi.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    softap::leave_burst_wifi(&sess);
                };
            }
        })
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
            join_wifi,
            leave_wifi,
            get_default_save_dir,
            save_file_chunk,
            open_save_dir,
            open_external_url,
            download_and_install_update,
            get_network_diagnostics
        ])
        .run(tauri::generate_context!())
        .expect("error while running ClipRoom");
}
