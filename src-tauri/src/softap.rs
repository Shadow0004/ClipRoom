//! Ephemeral Wi-Fi Direct Soft-AP layer.
//! Generates a fresh dynamic SSID (ClipRoom-<ROOM_ID>-<NONCE>) using a public
//! 4-hex room ID (never exposing the secret 6-digit PIN) and a rotating WPA2
//! passphrase derived from (room_id, pin, nonce).

use sha2::{Digest, Sha256};

#[derive(Clone, Debug)]
pub struct GuestWifiSession {
    pub created_profile: String,
    pub previous_profile: Option<String>,
}

pub fn generate_room_id() -> String {
    format!("{:04X}", rand::random::<u16>())
}

pub fn generate_burst_nonce() -> String {
    // Avoid "0000" which is reserved for BLE Eco Standby
    loop {
        let v = rand::random::<u16>();
        if v != 0 {
            return format!("{v:04X}");
        }
    }
}

pub fn is_valid_hex4(s: &str) -> bool {
    s.len() == 4 && s.chars().all(|c| c.is_ascii_hexdigit())
}

const PIN_ALPHABET: &[u8] = b"23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

pub fn generate_pin() -> String {
    (0..6)
        .map(|_| PIN_ALPHABET[(rand::random::<u8>() as usize) % PIN_ALPHABET.len()] as char)
        .collect()
}

pub fn is_valid_pin(s: &str) -> bool {
    s.len() == 6 && s.chars().all(|c| c.is_ascii_alphanumeric())
}

pub fn dynamic_ssid(room_id: &str, nonce: &str) -> String {
    let rid = room_id.to_ascii_uppercase();
    let n = nonce.to_ascii_uppercase();
    if n.is_empty() || n == "0000" {
        format!("ClipRoom-{rid}")
    } else {
        format!("ClipRoom-{rid}-{n}")
    }
}

/// Derives a 16-char hex WPA2 passphrase from the public room_id, secret 6-digit PIN,
/// and rotating burst nonce. Sniffing BLE/Wi-Fi only reveals room_id + nonce, never PIN.
pub fn dynamic_passphrase(room_id: &str, pin: &str, nonce: &str) -> String {
    let rid = room_id.to_ascii_uppercase();
    let p = pin.to_ascii_uppercase();
    let n = nonce.to_ascii_uppercase();
    Sha256::digest(format!("cliproom:v2:{rid}:{p}:{n}"))
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Best-effort LAN IP detection (independent of Wi-Fi Direct Soft-AP 192.168.137.1).
pub fn detect_lan_ip() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    if ip.is_loopback() || ip.to_string() == "192.168.137.1" {
        None
    } else {
        Some(ip.to_string())
    }
}

/// Computes real directed subnet broadcast addresses (handles /16, /20, /22, /24 college & home subnets)
/// plus 255.255.255.255 as fallback.
pub fn detect_lan_broadcast_addrs(port: u16) -> Vec<String> {
    let mut addrs = vec![format!("255.255.255.255:{port}")];
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if let Ok(out) = std::process::Command::new("ipconfig")
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut last_ip: Option<std::net::Ipv4Addr> = None;
            for line in text.lines() {
                let l = line.trim();
                if l.contains("IPv4 Address") || l.contains("IP Address") {
                    last_ip = l
                        .rsplit(':')
                        .next()
                        .map(|s| s.trim().trim_end_matches("(Preferred)").trim())
                        .and_then(|s| s.parse::<std::net::Ipv4Addr>().ok());
                } else if l.contains("Subnet Mask") {
                    if let (Some(ip), Some(mask)) = (
                        last_ip.take(),
                        l.rsplit(':')
                            .next()
                            .map(|s| s.trim())
                            .and_then(|s| s.parse::<std::net::Ipv4Addr>().ok()),
                    ) {
                        if !ip.is_loopback() && !ip.is_link_local() {
                            let bcast = std::net::Ipv4Addr::from(u32::from(ip) | !u32::from(mask));
                            let entry = format!("{bcast}:{port}");
                            if !addrs.contains(&entry) {
                                addrs.push(entry);
                            }
                        }
                    }
                }
            }
        }
    }
    if addrs.len() == 1 {
        if let Some(ip_str) = detect_lan_ip() {
            if let Ok(ip) = ip_str.parse::<std::net::Ipv4Addr>() {
                let [a, b, c, _] = ip.octets();
                let entry = format!("{a}.{b}.{c}.255:{port}");
                if !addrs.contains(&entry) {
                    addrs.push(entry);
                }
            }
        }
    }
    addrs
}

/// Best-effort local IP detection for LAN / Wi-Fi Direct display.
pub fn detect_host_ip(softap_active: bool) -> String {
    if softap_active {
        #[cfg(windows)]
        {
            return "192.168.137.1".into();
        }
    }
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                if !addr.ip().is_loopback() {
                    return addr.ip().to_string();
                }
            }
        }
    }
    "192.168.137.1".into()
}

#[cfg(windows)]
pub struct SoftAp {
    publisher: Option<windows::Devices::WiFiDirect::WiFiDirectAdvertisementPublisher>,
    _listener: Option<windows::Devices::WiFiDirect::WiFiDirectConnectionListener>,
}
#[cfg(windows)]
unsafe impl Send for SoftAp {}

#[cfg(not(windows))]
pub struct SoftAp;

impl SoftAp {
    pub fn none() -> Self {
        #[cfg(windows)]
        {
            SoftAp {
                publisher: None,
                _listener: None,
            }
        }
        #[cfg(not(windows))]
        {
            SoftAp
        }
    }

    pub fn stop(&self) {
        #[cfg(windows)]
        if let Some(p) = &self.publisher {
            let _ = p.Stop();
        }
    }
}

#[cfg(windows)]
pub fn start_burst_ap(room_id: &str, pin: &str, nonce: &str) -> Result<SoftAp, String> {
    if !is_valid_hex4(room_id) || !is_valid_pin(pin) || !is_valid_hex4(nonce) {
        return Err("Invalid room parameters for Wi-Fi Direct Soft-AP".into());
    }
    start_burst_ap_with_creds(
        &dynamic_ssid(room_id, nonce),
        &dynamic_passphrase(room_id, pin, nonce),
    )
}

#[cfg(windows)]
pub fn start_burst_ap_with_creds(ssid: &str, passphrase: &str) -> Result<SoftAp, String> {
    use windows::{
        core::HSTRING,
        Devices::WiFiDirect::{
            WiFiDirectAdvertisementListenStateDiscoverability, WiFiDirectAdvertisementPublisher,
            WiFiDirectAdvertisementPublisherStatus, WiFiDirectConnectionListener,
        },
        Security::Credentials::PasswordCredential,
    };

    if ssid.is_empty() || ssid.len() > 32 || passphrase.len() < 8 || passphrase.len() > 63 {
        return Err("Invalid SSID or WPA2 passphrase length".into());
    }

    let map_err = |e: windows::core::Error| e.message().to_string();
    // Holding a live WiFiDirectConnectionListener keeps the Autonomous Group Owner active on Windows 10/11
    let listener = WiFiDirectConnectionListener::new().map_err(map_err)?;
    let publisher = WiFiDirectAdvertisementPublisher::new().map_err(map_err)?;
    let ad = publisher.Advertisement().map_err(map_err)?;

    ad.SetIsAutonomousGroupOwnerEnabled(true).map_err(map_err)?;
    ad.SetListenStateDiscoverability(WiFiDirectAdvertisementListenStateDiscoverability::Normal)
        .map_err(map_err)?;

    let legacy = ad.LegacySettings().map_err(map_err)?;
    legacy.SetIsEnabled(true).map_err(map_err)?;
    legacy.SetSsid(&HSTRING::from(ssid)).map_err(map_err)?;

    let cred = PasswordCredential::new().map_err(map_err)?;
    cred.SetPassword(&HSTRING::from(passphrase))
        .map_err(map_err)?;
    legacy.SetPassphrase(&cred).map_err(map_err)?;

    publisher.Start().map_err(map_err)?;

    // Wait up to 3 seconds for Windows to confirm Wi-Fi Direct publisher reached Started
    let mut started = false;
    for _ in 0..30 {
        match publisher.Status() {
            Ok(WiFiDirectAdvertisementPublisherStatus::Started) => {
                started = true;
                break;
            }
            Ok(WiFiDirectAdvertisementPublisherStatus::Aborted) => {
                let _ = publisher.Stop();
                return Err(
                    "Wi-Fi Direct Soft-AP aborted by Windows (turn off Windows Mobile Hotspot, keep Wi-Fi ON, or use LAN mode)."
                        .into(),
                );
            }
            _ => std::thread::sleep(std::time::Duration::from_millis(100)),
        }
    }
    if !started {
        let _ = publisher.Stop();
        return Err(
            "Wi-Fi Direct Soft-AP did not reach Started state within 3s (turn off Windows Mobile Hotspot or use Same Wi-Fi / LAN mode)."
                .into(),
        );
    }

    Ok(SoftAp {
        publisher: Some(publisher),
        _listener: Some(listener),
    })
}

#[cfg(not(windows))]
pub fn start_burst_ap_with_creds(_ssid: &str, _passphrase: &str) -> Result<SoftAp, String> {
    Err("Wi-Fi Direct Soft-AP is active on Windows; using local LAN socket on this OS.".into())
}

#[cfg(not(windows))]
pub fn start_burst_ap(_room_id: &str, _pin: &str, _nonce: &str) -> Result<SoftAp, String> {
    Err("Wi-Fi Direct Soft-AP is active on Windows; using local LAN socket on this OS.".into())
}

#[cfg(windows)]
fn netsh() -> std::process::Command {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = std::process::Command::new("netsh");
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

#[cfg(windows)]
pub fn scan_burst_networks() -> Vec<String> {
    let Ok(o) = netsh().args(["wlan", "show", "networks"]).output() else {
        return vec![];
    };
    let mut v: Vec<String> = String::from_utf8_lossy(&o.stdout)
        .lines()
        .filter(|l| l.trim_start().starts_with("SSID"))
        .filter_map(|l| l.split_once(':').map(|x| x.1.trim().to_string()))
        .filter(|s| s.starts_with("ClipRoom-"))
        .collect();
    v.sort();
    v.dedup();
    v
}

#[cfg(not(windows))]
pub fn scan_burst_networks() -> Vec<String> {
    vec![]
}

/// Returns the currently connected Wi-Fi SSID/Profile (including ClipRoom-* networks).
#[cfg(windows)]
pub fn active_wifi_ssid() -> Option<String> {
    let o = netsh().args(["wlan", "show", "interfaces"]).output().ok()?;
    let mut connected = false;
    let mut ssid: Option<String> = None;
    let mut profile: Option<String> = None;
    for line in String::from_utf8_lossy(&o.stdout).lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("State") {
            if let Some((_, val)) = trimmed.split_once(':') {
                connected = val.trim().eq_ignore_ascii_case("connected");
            }
        } else if trimmed.starts_with("SSID") && !trimmed.starts_with("BSSID") {
            if let Some((_, val)) = trimmed.split_once(':') {
                let s = val.trim();
                if !s.is_empty() {
                    ssid = Some(s.to_string());
                }
            }
        } else if trimmed.starts_with("Profile") {
            if let Some((_, val)) = trimmed.split_once(':') {
                let p = val.trim();
                if !p.is_empty() {
                    profile = Some(p.to_string());
                }
            }
        }
    }
    if connected {
        ssid.or(profile)
    } else {
        None
    }
}

#[cfg(not(windows))]
pub fn active_wifi_ssid() -> Option<String> {
    None
}

/// Returns the user's normal (non-ClipRoom) Wi-Fi profile so we can restore it after leaving.
#[cfg(windows)]
pub fn current_wifi_profile() -> Option<String> {
    let o = netsh().args(["wlan", "show", "interfaces"]).output().ok()?;
    for line in String::from_utf8_lossy(&o.stdout).lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("Profile") {
            if let Some((_, val)) = trimmed.split_once(':') {
                let p = val.trim();
                if !p.is_empty() && !p.starts_with("ClipRoom-") {
                    return Some(p.to_string());
                }
            }
        }
    }
    None
}

#[cfg(not(windows))]
pub fn current_wifi_profile() -> Option<String> {
    None
}

#[cfg(windows)]
pub fn delete_profile(name: &str) {
    if !name.is_empty() {
        let _ = netsh()
            .args(["wlan", "delete", "profile", &format!("name={name}")])
            .output();
    }
}

#[cfg(not(windows))]
pub fn delete_profile(_name: &str) {}

#[cfg(windows)]
pub fn leave_burst_wifi(session: &GuestWifiSession) {
    let _ = netsh().args(["wlan", "disconnect"]).output();
    delete_profile(&session.created_profile);
    if let Some(prev) = &session.previous_profile {
        let _ = netsh()
            .args(["wlan", "connect", &format!("name={prev}")])
            .output();
    }
}

#[cfg(not(windows))]
pub fn leave_burst_wifi(_session: &GuestWifiSession) {}

#[cfg(windows)]
pub fn join_burst_wifi(
    room_id: &str,
    pin: &str,
    nonce: &str,
    prev_session: Option<&GuestWifiSession>,
) -> Result<(String, GuestWifiSession), String> {
    if !is_valid_pin(pin) {
        return Err("Room code must be 6 letters/numbers".into());
    }
    let clean_rid = room_id.trim().to_ascii_uppercase();
    if !clean_rid.is_empty() && !is_valid_hex4(&clean_rid) {
        return Err("Room ID must be 4 hex characters".into());
    }
    let clean_nonce = nonce.trim().to_ascii_uppercase();
    if !clean_nonce.is_empty() && clean_nonce != "0000" && !is_valid_hex4(&clean_nonce) {
        return Err("Invalid burst nonce".into());
    }

    let (resolved_rid, resolved_nonce) = if clean_rid.is_empty() || clean_nonce.is_empty() || clean_nonce == "0000" {
        let nets = scan_burst_networks();
        let found = nets.into_iter().find_map(|s| {
            let parts: Vec<&str> = s.split('-').collect();
            if parts.len() == 3 && parts[0] == "ClipRoom" && is_valid_hex4(parts[1]) && is_valid_hex4(parts[2]) {
                let r = parts[1].to_ascii_uppercase();
                let n = parts[2].to_ascii_uppercase();
                if clean_rid.is_empty() || r == clean_rid {
                    return Some((r, n));
                }
            }
            None
        });
        match found {
            Some(pair) => pair,
            None => {
                return Err(if clean_rid.is_empty() {
                    "No active ClipRoom Wi-Fi burst found nearby. Click Scan or ask host to wake Wi-Fi.".into()
                } else {
                    format!("Host room {clean_rid} Wi-Fi burst is sleeping or out of range. Ask host to wake Wi-Fi.")
                });
            }
        }
    } else {
        (clean_rid, clean_nonce)
    };

    // Remember the user's normal Wi-Fi network so we can restore it on leave_wifi()
    let previous_profile = prev_session
        .and_then(|s| s.previous_profile.clone())
        .or_else(current_wifi_profile);

    // Clean only the previous session's temporary ClipRoom profile, not unrelated profiles
    if let Some(prev) = prev_session {
        delete_profile(&prev.created_profile);
    }

    let ssid = dynamic_ssid(&resolved_rid, &resolved_nonce);
    let key = dynamic_passphrase(&resolved_rid, pin, &resolved_nonce);

    let xml = format!(
        r#"<?xml version="1.0"?><WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1"><name>{ssid}</name><SSIDConfig><SSID><name>{ssid}</name></SSID></SSIDConfig><connectionType>ESS</connectionType><connectionMode>manual</connectionMode><MSM><security><authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption><useOneX>false</useOneX></authEncryption><sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>{key}</keyMaterial></sharedKey></security></MSM></WLANProfile>"#
    );
    let profile_path = std::env::temp_dir().join(format!("{ssid}.xml"));
    std::fs::write(&profile_path, xml).map_err(|e| e.to_string())?;
    let add = netsh()
        .args(["wlan", "add", "profile"])
        .arg(format!("filename={}", profile_path.display()))
        .output()
        .map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(&profile_path);
    if !add.status.success() {
        let out = String::from_utf8_lossy(&add.stdout).trim().to_string();
        let err = String::from_utf8_lossy(&add.stderr).trim().to_string();
        return Err(if !out.is_empty() { out } else { err });
    }
    let conn = netsh()
        .args(["wlan", "connect", &format!("name={ssid}")])
        .output()
        .map_err(|e| e.to_string())?;
    if conn.status.success() {
        // Poll up to 10s until Windows confirms the Wi-Fi adapter is connected to the target SSID
        let mut associated = false;
        for _ in 0..20 {
            if let Some(cur) = active_wifi_ssid() {
                if cur.eq_ignore_ascii_case(&ssid) {
                    associated = true;
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        if associated {
            // Brief settle pause so DHCP assigns the 192.168.137.x / 192.168.49.x address
            std::thread::sleep(std::time::Duration::from_millis(400));
        }
        if !associated {
            delete_profile(&ssid);
            if let Some(prev) = previous_profile.as_deref() {
                let _ = netsh().args(["wlan", "connect", &format!("name={prev}")]).output();
            }
            return Err(format!(
                "Timed out associating with {ssid}. Make sure host Wi-Fi burst is active, or tick LAN mode if on the same Wi-Fi."
            ));
        }
        let session = GuestWifiSession {
            created_profile: ssid.clone(),
            previous_profile,
        };
        Ok((ssid, session))
    } else {
        delete_profile(&ssid);
        let out = String::from_utf8_lossy(&conn.stdout).trim().to_string();
        let err = String::from_utf8_lossy(&conn.stderr).trim().to_string();
        Err(if !out.is_empty() { out } else { err })
    }
}

#[cfg(not(windows))]
pub fn join_burst_wifi(
    _room_id: &str,
    _pin: &str,
    _nonce: &str,
    _prev_session: Option<&GuestWifiSession>,
) -> Result<(String, GuestWifiSession), String> {
    Err("Direct Wi-Fi profile join is Windows only. Tick 'Already on host network'.".into())
}