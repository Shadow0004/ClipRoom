//! Ephemeral Wi-Fi Direct Soft-AP layer.
//! Generates a fresh dynamic SSID (ClipRoom-<PIN>-<NONCE>) and rotating WPA2 passphrase
//! every time a transfer burst wakes the Wi-Fi radio, then shuts down after idle cooldown
//! to maximize laptop and mobile battery life.

use sha2::{Digest, Sha256};

pub fn generate_burst_nonce() -> String {
    format!("{:04X}", rand::random::<u16>())
}

pub fn dynamic_ssid(pin: &str, nonce: &str) -> String {
    if nonce.is_empty() {
        format!("ClipRoom-{pin}")
    } else {
        format!("ClipRoom-{pin}-{nonce}")
    }
}

pub fn dynamic_passphrase(pin: &str, nonce: &str) -> String {
    Sha256::digest(format!("cliproom:{pin}:{nonce}"))
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect()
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
pub fn start_burst_ap(pin: &str, nonce: &str) -> Result<SoftAp, String> {
    use windows::{
        core::HSTRING,
        Devices::WiFiDirect::{
            WiFiDirectAdvertisementListenStateDiscoverability, WiFiDirectAdvertisementPublisher,
        },
        Security::Credentials::PasswordCredential,
    };

    let map_err = |e: windows::core::Error| e.message().to_string();
    let publisher = WiFiDirectAdvertisementPublisher::new().map_err(map_err)?;
    let ad = publisher.Advertisement().map_err(map_err)?;

    ad.SetIsAutonomousGroupOwnerEnabled(true).map_err(map_err)?;
    ad.SetListenStateDiscoverability(WiFiDirectAdvertisementListenStateDiscoverability::Normal)
        .map_err(map_err)?;

    let legacy = ad.LegacySettings().map_err(map_err)?;
    legacy.SetIsEnabled(true).map_err(map_err)?;
    legacy
        .SetSsid(&HSTRING::from(dynamic_ssid(pin, nonce)))
        .map_err(map_err)?;

    let cred = PasswordCredential::new().map_err(map_err)?;
    cred.SetPassword(&HSTRING::from(dynamic_passphrase(pin, nonce)))
        .map_err(map_err)?;
    legacy.SetPassphrase(&cred).map_err(map_err)?;

    publisher.Start().map_err(map_err)?;
    Ok(SoftAp(Some(publisher)))
}

#[cfg(not(windows))]
pub fn start_burst_ap(_pin: &str, _nonce: &str) -> Result<SoftAp, String> {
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
pub fn join_burst_wifi(pin: &str, nonce: &str) -> Result<String, String> {
    use std::process::Command;
    if pin.len() != 6 || !pin.chars().all(|c| c.is_ascii_digit()) {
        return Err("PIN must be 6 digits".into());
    }
    // Resolve exact SSID: if nonce is empty, scan nearby networks matching ClipRoom-<PIN>*
    let resolved_nonce = if nonce.is_empty() {
        let prefix = format!("ClipRoom-{pin}-");
        scan_burst_networks()
            .into_iter()
            .find_map(|s| s.strip_prefix(&prefix).map(|n| n.to_string()))
            .unwrap_or_default()
    } else {
        nonce.to_string()
    };

    let ssid = dynamic_ssid(pin, &resolved_nonce);
    let key = dynamic_passphrase(pin, &resolved_nonce);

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
        return Err(String::from_utf8_lossy(&add.stdout).into());
    }
    let conn = Command::new("netsh")
        .args(["wlan", "connect", &format!("name={ssid}")])
        .output()
        .map_err(|e| e.to_string())?;
    if conn.status.success() {
        Ok(ssid)
    } else {
        Err(String::from_utf8_lossy(&conn.stdout).into())
    }
}

#[cfg(not(windows))]
pub fn join_burst_wifi(_pin: &str, _nonce: &str) -> Result<String, String> {
    Err("Direct Wi-Fi profile join is Windows/Android only. Tick 'Already on host network'.".into())
}
