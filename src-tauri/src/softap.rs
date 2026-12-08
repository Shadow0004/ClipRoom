//! Ephemeral Wi-Fi Direct Soft-AP layer.
//! Generates a fresh dynamic SSID (ClipRoom-<ROOM_ID>-<NONCE>) using a public
//! 4-hex room ID (never exposing the secret 6-digit PIN) and a rotating WPA2
//! passphrase derived from (room_id, pin, nonce).

use sha2::{Digest, Sha256};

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

pub fn is_valid_pin(s: &str) -> bool {
    s.len() == 6 && s.chars().all(|c| c.is_ascii_digit())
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
    let n = nonce.to_ascii_uppercase();
    Sha256::digest(format!("cliproom:v2:{rid}:{pin}:{n}"))
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect()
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
pub struct SoftAp(Option<windows::Devices::WiFiDirect::WiFiDirectAdvertisementPublisher>);
#[cfg(windows)]
unsafe impl Send for SoftAp {}

#[cfg(not(windows))]
pub struct SoftAp;

impl SoftAp {
    pub fn none() -> Self {
        #[cfg(windows)]
        {
            SoftAp(None)
        }
        #[cfg(not(windows))]
        {
            SoftAp
        }
    }

    pub fn stop(&self) {
        #[cfg(windows)]
        if let Some(p) = &self.0 {
            let _ = p.Stop();
        }
    }
}

#[cfg(windows)]
pub fn start_burst_ap(room_id: &str, pin: &str, nonce: &str) -> Result<SoftAp, String> {
    use windows::{
        core::HSTRING,
        Devices::WiFiDirect::{
            WiFiDirectAdvertisementListenStateDiscoverability, WiFiDirectAdvertisementPublisher,
        },
        Security::Credentials::PasswordCredential,
    };

    if !is_valid_hex4(room_id) || !is_valid_pin(pin) || !is_valid_hex4(nonce) {
        return Err("Invalid room parameters for Wi-Fi Direct Soft-AP".into());
    }

    let map_err = |e: windows::core::Error| e.message().to_string();
    let publisher = WiFiDirectAdvertisementPublisher::new().map_err(map_err)?;
    let ad = publisher.Advertisement().map_err(map_err)?;

    ad.SetIsAutonomousGroupOwnerEnabled(true).map_err(map_err)?;
    ad.SetListenStateDiscoverability(WiFiDirectAdvertisementListenStateDiscoverability::Normal)
        .map_err(map_err)?;

    let legacy = ad.LegacySettings().map_err(map_err)?;
    legacy.SetIsEnabled(true).map_err(map_err)?;
    legacy
        .SetSsid(&HSTRING::from(dynamic_ssid(room_id, nonce)))
        .map_err(map_err)?;

    let cred = PasswordCredential::new().map_err(map_err)?;
    cred.SetPassword(&HSTRING::from(dynamic_passphrase(room_id, pin, nonce)))
        .map_err(map_err)?;
    legacy.SetPassphrase(&cred).map_err(map_err)?;

    publisher.Start().map_err(map_err)?;
    Ok(SoftAp(Some(publisher)))
}

#[cfg(not(windows))]
pub fn start_burst_ap(_room_id: &str, _pin: &str, _nonce: &str) -> Result<SoftAp, String> {
    Err("Wi-Fi Direct Soft-AP is active on Windows/Android; using local LAN socket on this OS.".into())
}

#[cfg(windows)]
pub fn scan_burst_networks() -> Vec<String> {
    let Ok(o) = std::process::Command::new("netsh")
        .args(["wlan", "show", "networks"])
        .output()
    else {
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

#[cfg(windows)]
pub fn cleanup_saved_profiles() {
    use std::process::Command;
    let Ok(o) = Command::new("netsh").args(["wlan", "show", "profiles"]).output() else {
        return;
    };
    for line in String::from_utf8_lossy(&o.stdout).lines() {
        if let Some((_, name)) = line.split_once(':') {
            let trimmed = name.trim();
            if trimmed.starts_with("ClipRoom-") {
                let _ = Command::new("netsh")
                    .args(["wlan", "delete", "profile", &format!("name={trimmed}")])
                    .output();
            }
        }
    }
}

#[cfg(not(windows))]
pub fn cleanup_saved_profiles() {}

#[cfg(windows)]
pub fn join_burst_wifi(room_id: &str, pin: &str, nonce: &str) -> Result<String, String> {
    use std::process::Command;
    if !is_valid_pin(pin) {
        return Err("PIN must be 6 digits".into());
    }
    let clean_rid = room_id.trim().to_ascii_uppercase();
    if !clean_rid.is_empty() && !is_valid_hex4(&clean_rid) {
        return Err("Room ID must be 4 hex characters".into());
    }
    let clean_nonce = nonce.trim().to_ascii_uppercase();
    if !clean_nonce.is_empty() && clean_nonce != "0000" && !is_valid_hex4(&clean_nonce) {
        return Err("Invalid burst nonce".into());
    }

    // Resolve exact (room_id, nonce): if either is missing/standby, scan nearby ClipRoom-* networks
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

    let ssid = dynamic_ssid(&resolved_rid, &resolved_nonce);
    let key = dynamic_passphrase(&resolved_rid, pin, &resolved_nonce);

    // Prevent Saved Networks clutter by removing stale ClipRoom-* profiles before adding the new one
    cleanup_saved_profiles();

    let xml = format!(
        r#"<?xml version="1.0"?><WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1"><name>{ssid}</name><SSIDConfig><SSID><name>{ssid}</name></SSID></SSIDConfig><connectionType>ESS</connectionType><connectionMode>manual</connectionMode><MSM><security><authEncryption><authentication>WPA2PSK</authentication><encryption>AES</encryption><useOneX>false</useOneX></authEncryption><sharedKey><keyType>passPhrase</keyType><protected>false</protected><keyMaterial>{key}</keyMaterial></sharedKey></security></MSM></WLANProfile>"#
    );
    let profile_path = std::env::temp_dir().join(format!("{ssid}.xml"));
    std::fs::write(&profile_path, xml).map_err(|e| e.to_string())?;
    let add = Command::new("netsh")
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
    let conn = Command::new("netsh")
        .args(["wlan", "connect", &format!("name={ssid}")])
        .output()
        .map_err(|e| e.to_string())?;
    if conn.status.success() {
        Ok(ssid)
    } else {
        let out = String::from_utf8_lossy(&conn.stdout).trim().to_string();
        let err = String::from_utf8_lossy(&conn.stderr).trim().to_string();
        Err(if !out.is_empty() { out } else { err })
    }
}

#[cfg(not(windows))]
pub fn join_burst_wifi(_room_id: &str, _pin: &str, _nonce: &str) -> Result<String, String> {
    Err("Direct Wi-Fi profile join is Windows/Android only. Tick 'Already on host network'.".into())
}
