//! Ephemeral Wi-Fi Direct Soft-AP layer.
//! Generates a fresh dynamic SSID (ClipRoom-<ROOM_ID>-<NONCE>) using a public
//! 4-hex room ID (never exposing the secret 6-digit PIN) and a rotating WPA2
//! passphrase derived from (room_id, pin, nonce).

use sha2::{Digest, Sha256};

#[derive(Clone, Debug)]
pub struct GuestWifiSession {
    pub created_profile: String,
    pub previous_profile: Option<String>,
    pub interface_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WifiInterfaceInfo {
    pub name: String,
    pub state: String,
    pub ssid: Option<String>,
    pub profile: Option<String>,
}

pub fn parse_wifi_interfaces(raw: &str) -> Vec<WifiInterfaceInfo> {
    let mut out = Vec::new();
    let mut cur: Option<WifiInterfaceInfo> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("Name") && !val.is_empty() {
                if let Some(prev) = cur.take() {
                    out.push(prev);
                }
                cur = Some(WifiInterfaceInfo {
                    name: val.to_string(),
                    state: String::new(),
                    ssid: None,
                    profile: None,
                });
            } else if let Some(ref mut info) = cur {
                if key.eq_ignore_ascii_case("State") {
                    info.state = val.to_ascii_lowercase();
                } else if key.eq_ignore_ascii_case("SSID") && !val.is_empty() {
                    info.ssid = Some(val.to_string());
                } else if key.eq_ignore_ascii_case("Profile") && !val.is_empty() {
                    info.profile = Some(val.to_string());
                }
            }
        }
    }
    if let Some(last) = cur {
        out.push(last);
    }
    out
}

/// Choose the best Wi-Fi interface for ClipRoom guest join.
/// Returns (interface_name, preserves_primary_internet).
/// When 2+ Wi-Fi adapters exist, prefers an idle adapter or one already on ClipRoom-*
/// so the user's primary internet Wi-Fi stays connected untouched.
pub fn select_guest_wifi_interface(ifaces: &[WifiInterfaceInfo]) -> (Option<String>, bool) {
    if ifaces.is_empty() {
        return (None, false);
    }
    if ifaces.len() == 1 {
        return (Some(ifaces[0].name.clone()), false);
    }
    // Prefer an interface already connected to ClipRoom-*
    if let Some(cr) = ifaces
        .iter()
        .find(|i| i.ssid.as_deref().map(|s| s.starts_with("ClipRoom-")).unwrap_or(false))
    {
        return (Some(cr.name.clone()), true);
    }
    // Otherwise prefer an idle/disconnected interface so the connected internet Wi-Fi stays untouched
    if let Some(idle) = ifaces.iter().find(|i| i.state != "connected") {
        return (Some(idle.name.clone()), true);
    }
    // All adapters connected: pick the last one so the primary (first) internet adapter is least disturbed
    (Some(ifaces[ifaces.len() - 1].name.clone()), true)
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
pub struct TetheringSession {
    prev_ssid: Option<String>,
    prev_pass: Option<String>,
}

#[cfg(windows)]
pub struct SoftAp {
    publisher: Option<windows::Devices::WiFiDirect::WiFiDirectAdvertisementPublisher>,
    _listener: Option<windows::Devices::WiFiDirect::WiFiDirectConnectionListener>,
    tethering: Option<TetheringSession>,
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
                tethering: None,
            }
        }
        #[cfg(not(windows))]
        {
            SoftAp
        }
    }

    pub fn stop(&self) {
        #[cfg(windows)]
        {
            if let Some(p) = &self.publisher {
                let _ = p.Stop();
            }
            if let Some(t) = &self.tethering {
                stop_internet_sharing_ap(t);
            }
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
        tethering: None,
    })
}

/// Start Windows Mobile Hotspot (ICS) via WinRT NetworkOperatorTetheringManager so connected
/// ClipRoom guests keep internet access routed through the host's upstream connection.
/// Saves the user's previous Mobile Hotspot SSID/passphrase and restores them on stop().
#[cfg(windows)]
pub fn start_internet_sharing_ap(ssid: &str, passphrase: &str) -> Result<SoftAp, String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    if ssid.is_empty() || ssid.len() > 32 || passphrase.len() < 8 || passphrase.len() > 63 {
        return Err("Invalid SSID or WPA2 passphrase length".into());
    }

    let script = concat!(
        "$ErrorActionPreference='Stop'; ",
        "$p=[Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]::GetInternetConnectionProfile(); ",
        "if($null -eq $p){ Write-Error 'No active internet connection to share on this PC.'; exit 2 }; ",
        "$tm=[Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]::CreateFromConnectionProfile($p); ",
        "$cfg=$tm.GetCurrentAccessPointConfiguration(); ",
        "$prevSsid=$cfg.Ssid; $prevPass=$cfg.Passphrase; ",
        "if($tm.TetheringOperationalState -eq 'On'){ ",
        "  $st=$tm.StopTetheringAsync(); ",
        "  for($i=0;$i -lt 100 -and $st.Status -eq 'Started';$i++){ Start-Sleep -Milliseconds 100 } ",
        "}; ",
        "$cfg.Ssid=$env:CR_SSID; $cfg.Passphrase=$env:CR_PASS; ",
        "$co=$tm.ConfigureAccessPointAsync($cfg); ",
        "for($i=0;$i -lt 100 -and $co.Status -eq 'Started';$i++){ Start-Sleep -Milliseconds 100 }; ",
        "$op=$tm.StartTetheringAsync(); ",
        "for($i=0;$i -lt 150 -and $op.Status -eq 'Started';$i++){ Start-Sleep -Milliseconds 100 }; ",
        "if($tm.TetheringOperationalState -ne 'On'){ Write-Error ('Mobile Hotspot did not start: ' + $tm.TetheringOperationalState); exit 3 }; ",
        "Write-Output ('PREV_SSID=' + $prevSsid); ",
        "Write-Output ('PREV_PASS=' + $prevPass)"
    );

    let out = std::process::Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            script,
        ])
        .env("CR_SSID", ssid)
        .env("CR_PASS", passphrase)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Failed to start Host Internet Sharing: {e}"))?;

    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        let msg = if !err.is_empty() { err } else { stdout };
        return Err(format!("Host Internet Sharing failed: {msg}"));
    }

    let mut prev_ssid = None;
    let mut prev_pass = None;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(v) = line.strip_prefix("PREV_SSID=") {
            if !v.is_empty() && !v.starts_with("ClipRoom-") {
                prev_ssid = Some(v.to_string());
            }
        } else if let Some(v) = line.strip_prefix("PREV_PASS=") {
            if v.len() >= 8 {
                prev_pass = Some(v.to_string());
            }
        }
    }

    Ok(SoftAp {
        publisher: None,
        _listener: None,
        tethering: Some(TetheringSession { prev_ssid, prev_pass }),
    })
}

#[cfg(windows)]
fn stop_internet_sharing_ap(session: &TetheringSession) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let script = concat!(
        "$ErrorActionPreference='SilentlyContinue'; ",
        "$p=[Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime]::GetInternetConnectionProfile(); ",
        "if($null -eq $p){ exit 0 }; ",
        "$tm=[Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime]::CreateFromConnectionProfile($p); ",
        "if($tm.TetheringOperationalState -eq 'On'){ ",
        "  $st=$tm.StopTetheringAsync(); ",
        "  for($i=0;$i -lt 100 -and $st.Status -eq 'Started';$i++){ Start-Sleep -Milliseconds 100 } ",
        "}; ",
        "if($env:CR_PREV_SSID -and $env:CR_PREV_PASS){ ",
        "  $cfg=$tm.GetCurrentAccessPointConfiguration(); ",
        "  $cfg.Ssid=$env:CR_PREV_SSID; $cfg.Passphrase=$env:CR_PREV_PASS; ",
        "  $co=$tm.ConfigureAccessPointAsync($cfg); ",
        "  for($i=0;$i -lt 100 -and $co.Status -eq 'Started';$i++){ Start-Sleep -Milliseconds 100 } ",
        "}"
    );
    let mut cmd = std::process::Command::new("powershell.exe");
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-Command",
        script,
    ])
    .creation_flags(CREATE_NO_WINDOW);
    if let (Some(ps), Some(pp)) = (&session.prev_ssid, &session.prev_pass) {
        cmd.env("CR_PREV_SSID", ps).env("CR_PREV_PASS", pp);
    }
    let _ = cmd.output();
}

#[cfg(not(windows))]
pub fn start_burst_ap_with_creds(_ssid: &str, _passphrase: &str) -> Result<SoftAp, String> {
    Err("Wi-Fi Direct Soft-AP is active on Windows; using local LAN socket on this OS.".into())
}

#[cfg(not(windows))]
pub fn start_burst_ap(_room_id: &str, _pin: &str, _nonce: &str) -> Result<SoftAp, String> {
    Err("Wi-Fi Direct Soft-AP is active on Windows; using local LAN socket on this OS.".into())
}

#[cfg(not(windows))]
pub fn start_internet_sharing_ap(_ssid: &str, _passphrase: &str) -> Result<SoftAp, String> {
    Err("Host Internet Sharing (Mobile Hotspot) is only supported on Windows.".into())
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
pub fn list_wifi_interfaces() -> Vec<WifiInterfaceInfo> {
    let Ok(o) = netsh().args(["wlan", "show", "interfaces"]).output() else {
        return vec![];
    };
    parse_wifi_interfaces(&String::from_utf8_lossy(&o.stdout))
}

#[cfg(not(windows))]
pub fn list_wifi_interfaces() -> Vec<WifiInterfaceInfo> {
    vec![]
}

#[cfg(windows)]
pub fn detect_p2p_interface_ip() -> Option<String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = std::process::Command::new("ipconfig")
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let t = line.trim();
        if t.contains("IPv4") {
            if let Some((_, val)) = t.split_once(':') {
                let ip = val.trim().trim_end_matches("(Preferred)").trim();
                if ip.starts_with("192.168.137.") || ip.starts_with("192.168.49.") {
                    return Some(ip.to_string());
                }
            }
        }
    }
    None
}

#[cfg(not(windows))]
pub fn detect_p2p_interface_ip() -> Option<String> {
    None
}

#[cfg(windows)]
pub fn check_wifi_direct_support() -> bool {
    let Ok(o) = netsh().args(["wlan", "show", "drivers"]).output() else {
        return false;
    };
    let text = String::from_utf8_lossy(&o.stdout);
    text.lines().any(|l| {
        let low = l.to_ascii_lowercase();
        (low.contains("hosted network supported") && low.contains("yes"))
            || (low.contains("wi-fi direct") && low.contains("yes"))
    })
}

#[cfg(not(windows))]
pub fn check_wifi_direct_support() -> bool {
    false
}

/// Ask Windows WLAN AutoConfig to perform a fresh active Wi-Fi scan via Win32 WlanScan
/// so newly started ClipRoom-* hotspots appear immediately instead of waiting on Windows' stale cache.
#[cfg(windows)]
fn trigger_fresh_wifi_scan() {
    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }
    #[repr(C)]
    struct WlanInterfaceInfo {
        guid: Guid,
        desc: [u16; 256],
        state: u32,
    }
    #[repr(C)]
    struct WlanInterfaceInfoList {
        num_items: u32,
        index: u32,
        items: [WlanInterfaceInfo; 1],
    }
    #[link(name = "wlanapi")]
    extern "system" {
        fn WlanOpenHandle(
            client_version: u32,
            reserved: *mut core::ffi::c_void,
            negotiated_version: *mut u32,
            client_handle: *mut *mut core::ffi::c_void,
        ) -> u32;
        fn WlanEnumInterfaces(
            client_handle: *mut core::ffi::c_void,
            reserved: *mut core::ffi::c_void,
            interface_list: *mut *mut WlanInterfaceInfoList,
        ) -> u32;
        fn WlanScan(
            client_handle: *mut core::ffi::c_void,
            interface_guid: *const Guid,
            dot11_ssid: *const core::ffi::c_void,
            ie_data: *const core::ffi::c_void,
            reserved: *mut core::ffi::c_void,
        ) -> u32;
        fn WlanFreeMemory(memory: *mut core::ffi::c_void);
        fn WlanCloseHandle(
            client_handle: *mut core::ffi::c_void,
            reserved: *mut core::ffi::c_void,
        ) -> u32;
    }

    unsafe {
        let mut ver: u32 = 0;
        let mut handle: *mut core::ffi::c_void = core::ptr::null_mut();
        if WlanOpenHandle(2, core::ptr::null_mut(), &mut ver, &mut handle) != 0 || handle.is_null() {
            return;
        }
        let mut list_ptr: *mut WlanInterfaceInfoList = core::ptr::null_mut();
        if WlanEnumInterfaces(handle, core::ptr::null_mut(), &mut list_ptr) == 0 && !list_ptr.is_null() {
            let count = (*list_ptr).num_items as usize;
            let items_ptr = core::ptr::addr_of!((*list_ptr).items) as *const WlanInterfaceInfo;
            for i in 0..count {
                let guid = &(*items_ptr.add(i)).guid;
                let _ = WlanScan(
                    handle,
                    guid,
                    core::ptr::null(),
                    core::ptr::null(),
                    core::ptr::null_mut(),
                );
            }
            WlanFreeMemory(list_ptr as *mut core::ffi::c_void);
            std::thread::sleep(std::time::Duration::from_millis(900));
        }
        let _ = WlanCloseHandle(handle, core::ptr::null_mut());
    }
}

#[cfg(windows)]
pub fn scan_burst_networks() -> Vec<String> {
    trigger_fresh_wifi_scan();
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
    if let Some(iface) = &session.interface_name {
        let _ = netsh()
            .args(["wlan", "disconnect", &format!("interface={iface}")])
            .output();
    } else {
        let _ = netsh().args(["wlan", "disconnect"]).output();
    }
    delete_profile(&session.created_profile);
    if let Some(prev) = &session.previous_profile {
        let mut cmd = netsh();
        cmd.args(["wlan", "connect", &format!("name={prev}")]);
        if let Some(iface) = &session.interface_name {
            cmd.arg(format!("interface={iface}"));
        }
        let _ = cmd.output();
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

    // Pick a dedicated secondary Wi-Fi adapter when available so primary internet Wi-Fi stays untouched
    let ifaces = list_wifi_interfaces();
    let (chosen_iface, preserves_internet) = select_guest_wifi_interface(&ifaces);
    let interface_name = prev_session
        .and_then(|s| s.interface_name.clone())
        .or(chosen_iface);

    // Remember the user's normal Wi-Fi network ONLY if we had to reuse the primary internet adapter
    let previous_profile = if preserves_internet {
        None
    } else {
        prev_session
            .and_then(|s| s.previous_profile.clone())
            .or_else(current_wifi_profile)
    };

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
    let mut add_cmd = netsh();
    add_cmd
        .args(["wlan", "add", "profile"])
        .arg(format!("filename={}", profile_path.display()));
    if let Some(ref iface) = interface_name {
        add_cmd.arg(format!("interface={iface}"));
    }
    let add = add_cmd.output().map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(&profile_path);
    if !add.status.success() {
        let out = String::from_utf8_lossy(&add.stdout).trim().to_string();
        let err = String::from_utf8_lossy(&add.stderr).trim().to_string();
        return Err(if !out.is_empty() { out } else { err });
    }
    let mut conn_cmd = netsh();
    conn_cmd.args(["wlan", "connect", &format!("name={ssid}")]);
    if let Some(ref iface) = interface_name {
        conn_cmd.arg(format!("interface={iface}"));
    }
    let conn = conn_cmd.output().map_err(|e| e.to_string())?;
    if conn.status.success() {
        // Poll up to 10s until Windows confirms the target Wi-Fi adapter is connected to the target SSID
        let mut associated = false;
        for _ in 0..20 {
            let cur_ifaces = list_wifi_interfaces();
            let matched = cur_ifaces.iter().any(|i| {
                let iface_ok = interface_name
                    .as_deref()
                    .map(|n| i.name.eq_ignore_ascii_case(n))
                    .unwrap_or(true);
                iface_ok
                    && i.state == "connected"
                    && i.ssid
                        .as_deref()
                        .map(|s| s.eq_ignore_ascii_case(&ssid))
                        .unwrap_or(false)
            });
            if matched || active_wifi_ssid().map(|c| c.eq_ignore_ascii_case(&ssid)).unwrap_or(false) {
                associated = true;
                break;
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
                let mut rec = netsh();
                rec.args(["wlan", "connect", &format!("name={prev}")]);
                if let Some(ref iface) = interface_name {
                    rec.arg(format!("interface={iface}"));
                }
                let _ = rec.output();
            }
            return Err(format!(
                "Timed out associating with {ssid}. Make sure host Wi-Fi burst is active, or tick LAN mode if on the same Wi-Fi."
            ));
        }
        let session = GuestWifiSession {
            created_profile: ssid.clone(),
            previous_profile,
            interface_name,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_multi_adapter_netsh_and_preserves_primary_internet() {
        let sample = r#"
There are 2 interfaces on the system:

    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6 AX201 160MHz
    State                  : connected
    SSID                   : College-WiFi-B
    Profile                : College-WiFi-B

    Name                   : Wi-Fi 2
    Description            : TP-Link Wireless USB Adapter
    State                  : disconnected
"#;
        let ifaces = parse_wifi_interfaces(sample);
        assert_eq!(ifaces.len(), 2);
        assert_eq!(ifaces[0].name, "Wi-Fi");
        assert_eq!(ifaces[0].ssid.as_deref(), Some("College-WiFi-B"));
        assert_eq!(ifaces[1].name, "Wi-Fi 2");
        assert_eq!(ifaces[1].state, "disconnected");

        let (chosen, preserves) = select_guest_wifi_interface(&ifaces);
        assert_eq!(chosen.as_deref(), Some("Wi-Fi 2"));
        assert!(preserves);

        let (single, preserves_single) = select_guest_wifi_interface(&ifaces[..1]);
        assert_eq!(single.as_deref(), Some("Wi-Fi"));
        assert!(!preserves_single);
    }
}
