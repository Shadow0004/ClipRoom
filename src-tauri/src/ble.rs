//! Battery-efficient Bluetooth LE (BLE) control plane & burst wake-up beacon.
//! Advertises ONLY the public 4-hex room_id, burst state, epoch, and rotating
//! burst nonce over BLE — NEVER the secret 6-digit PIN.

use serde::Serialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BlePeerBeacon {
    pub bluetooth_addr: String,
    pub room_id: String,
    pub burst_active: bool,
    pub static_wifi: bool,
    pub burst_epoch: u8,
    pub burst_nonce: String,
    pub lan_ip: Option<String>,
    pub rssi: i16,
    pub signal: String,
    pub last_seen_ms: u64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn rssi_to_signal(rssi: i16) -> &'static str {
    if rssi >= -62 {
        "High"
    } else if rssi >= -78 {
        "Mid"
    } else {
        "Low"
    }
}

/// Encodes compact 16-byte ClipRoom v3 manufacturer payload (never includes PIN):
/// [0..2] = b"CR", [2..6] = 4 ASCII hex room_id chars, [6] = flags (bit0: burst_active, bit1: static_wifi),
/// [7] = burst_epoch, [8..12] = 4 ASCII hex nonce chars (or b"0000" in standby),
/// [12..16] = 4 raw IPv4 octets of the host's LAN/hotspot IP (or 0.0.0.0 if unavailable).
pub fn encode_beacon_payload(
    room_id: &str,
    burst_active: bool,
    static_wifi: bool,
    epoch: u8,
    nonce: &str,
    lan_ip: Option<&str>,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(16);
    buf.extend_from_slice(b"CR");
    let rid = room_id.to_ascii_uppercase();
    let rid_bytes = rid.as_bytes();
    for i in 0..4 {
        buf.push(*rid_bytes.get(i).unwrap_or(&b'0'));
    }
    let flags = (if burst_active { 1 } else { 0 }) | (if static_wifi { 2 } else { 0 });
    buf.push(flags);
    buf.push(epoch);
    let n = nonce.to_ascii_uppercase();
    let nonce_bytes = n.as_bytes();
    for i in 0..4 {
        buf.push(*nonce_bytes.get(i).unwrap_or(&b'0'));
    }
    let octets = lan_ip
        .and_then(|s| s.parse::<std::net::Ipv4Addr>().ok())
        .map(|ip| ip.octets())
        .unwrap_or([0, 0, 0, 0]);
    buf.extend_from_slice(&octets);
    buf
}

pub fn decode_beacon_payload(data: &[u8], addr: String, rssi: i16) -> Option<BlePeerBeacon> {
    if data.len() < 12 || &data[0..2] != b"CR" {
        return None;
    }
    let room_id = std::str::from_utf8(&data[2..6]).ok()?.to_ascii_uppercase();
    if !room_id.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let burst_active = (data[6] & 1) == 1;
    let static_wifi = (data[6] & 2) == 2;
    let burst_epoch = data[7];
    let raw_nonce = std::str::from_utf8(&data[8..12]).ok()?.to_ascii_uppercase();
    if !raw_nonce.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let burst_nonce = if burst_active && raw_nonce != "0000" {
        raw_nonce
    } else {
        String::new()
    };
    let lan_ip = if data.len() >= 16 {
        let o = [data[12], data[13], data[14], data[15]];
        if o != [0, 0, 0, 0] {
            Some(format!("{}.{}.{}.{}", o[0], o[1], o[2], o[3]))
        } else {
            None
        }
    } else {
        None
    };
    Some(BlePeerBeacon {
        bluetooth_addr: addr,
        room_id,
        burst_active,
        static_wifi,
        burst_epoch,
        burst_nonce,
        lan_ip,
        rssi,
        signal: rssi_to_signal(rssi).to_string(),
        last_seen_ms: now_ms(),
    })
}

#[cfg(windows)]
pub struct BleControlRadio {
    publisher: Option<windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementPublisher>,
    watcher: Option<windows::Devices::Bluetooth::Advertisement::BluetoothLEAdvertisementWatcher>,
    nearby: Arc<Mutex<HashMap<String, BlePeerBeacon>>>,
    available: bool,
    status_note: String,
}

#[cfg(windows)]
unsafe impl Send for BleControlRadio {}

#[cfg(not(windows))]
pub struct BleControlRadio {
    nearby: Arc<Mutex<HashMap<String, BlePeerBeacon>>>,
    available: bool,
    status_note: String,
}

impl BleControlRadio {
    pub fn inactive() -> Self {
        Self {
            #[cfg(windows)]
            publisher: None,
            #[cfg(windows)]
            watcher: None,
            nearby: Arc::new(Mutex::new(HashMap::new())),
            available: false,
            status_note: "Idle".into(),
        }
    }

    pub fn is_available(&self) -> bool {
        self.available
    }

    pub fn status(&self) -> String {
        self.status_note.clone()
    }

    pub fn nearby_rooms(&self) -> Vec<BlePeerBeacon> {
        let cutoff = now_ms().saturating_sub(12_000);
        let mut map = self.nearby.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, v| v.last_seen_ms >= cutoff);
        map.values().cloned().collect()
    }

    #[cfg(windows)]
    pub fn start_host_beacon(
        &mut self,
        room_id: &str,
        burst_active: bool,
        static_wifi: bool,
        epoch: u8,
        nonce: &str,
        lan_ip: Option<&str>,
    ) {
        use windows::Devices::Bluetooth::Advertisement::{
            BluetoothLEAdvertisement, BluetoothLEAdvertisementPublisher,
            BluetoothLEManufacturerData,
        };
        use windows::Storage::Streams::DataWriter;

        self.stop_publisher();
        let build = || -> windows::core::Result<BluetoothLEAdvertisementPublisher> {
            let payload = encode_beacon_payload(room_id, burst_active, static_wifi, epoch, nonce, lan_ip);
            let writer = DataWriter::new()?;
            writer.WriteBytes(&payload)?;
            let ibuf = writer.DetachBuffer()?;

            let mfg = BluetoothLEManufacturerData::new()?;
            mfg.SetCompanyId(0xFFFF)?;
            mfg.SetData(&ibuf)?;

            let adv = BluetoothLEAdvertisement::new()?;
            adv.ManufacturerData()?.Append(&mfg)?;

            let pub_inst = BluetoothLEAdvertisementPublisher::Create(&adv)?;
            pub_inst.Start()?;
            Ok(pub_inst)
        };

        match build() {
            Ok(p) => {
                self.publisher = Some(p);
                self.available = true;
                self.status_note = if burst_active {
                    format!("BLE advertising Room {room_id} Burst #{epoch} ({nonce})")
                } else {
                    format!("BLE Eco Standby active for Room {room_id} (Wi-Fi sleeping)")
                };
            }
            Err(e) => {
                self.available = false;
                self.status_note = format!("BLE unavailable ({}); using Wi-Fi fallback", e.message());
            }
        }
    }

    #[cfg(not(windows))]
    pub fn start_host_beacon(
        &mut self,
        room_id: &str,
        burst_active: bool,
        static_wifi: bool,
        epoch: u8,
        nonce: &str,
        _lan_ip: Option<&str>,
    ) {
        self.available = false;
        self.status_note = if burst_active {
            format!("Room {room_id} Burst #{epoch} ({nonce}) active (LAN/OS Wi-Fi mode)")
        } else {
            "Standby mode (BLE adapter bridge pending on this OS)".into()
        };
    }

    #[cfg(windows)]
    pub fn start_scanner(&mut self) -> bool {
        use windows::Devices::Bluetooth::Advertisement::{
            BluetoothLEAdvertisementReceivedEventArgs, BluetoothLEAdvertisementWatcher,
            BluetoothLEScanningMode,
        };
        use windows::Foundation::TypedEventHandler;
        use windows::Storage::Streams::DataReader;

        if self.watcher.is_some() {
            return false;
        }
        let nearby_ref = self.nearby.clone();
        let start_fn = || -> windows::core::Result<BluetoothLEAdvertisementWatcher> {
            let watcher = BluetoothLEAdvertisementWatcher::new()?;
            watcher.SetScanningMode(BluetoothLEScanningMode::Passive)?;
            let handler = TypedEventHandler::<
                BluetoothLEAdvertisementWatcher,
                BluetoothLEAdvertisementReceivedEventArgs,
            >::new(move |_, args| {
                if let Some(args) = args {
                    let rssi = args.RawSignalStrengthInDBm()?;
                    let addr = format!("{:012X}", args.BluetoothAddress()?);
                    let adv = args.Advertisement()?;
                    let list = adv.ManufacturerData()?;
                    let count = list.Size()?;
                    for i in 0..count {
                        let item = list.GetAt(i)?;
                        if item.CompanyId()? == 0xFFFF {
                            let buf = item.Data()?;
                            let len = buf.Length()? as usize;
                            if len >= 12 {
                                let reader = DataReader::FromBuffer(&buf)?;
                                let mut bytes = vec![0u8; len];
                                reader.ReadBytes(&mut bytes)?;
                                if let Some(beacon) = decode_beacon_payload(&bytes, addr.clone(), rssi) {
                                    nearby_ref
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .insert(beacon.room_id.clone(), beacon);
                                }
                            }
                        }
                    }
                }
                Ok(())
            });
            watcher.Received(&handler)?;
            watcher.Start()?;
            Ok(watcher)
        };

        match start_fn() {
            Ok(w) => {
                self.watcher = Some(w);
                self.available = true;
                self.status_note = "Passive BLE room scanner active".into();
                true
            }
            Err(e) => {
                self.available = false;
                self.status_note = format!("BLE scan unavailable: {}", e.message());
                false
            }
        }
    }

    #[cfg(not(windows))]
    pub fn start_scanner(&mut self) -> bool {
        self.available = false;
        self.status_note = "Passive BLE scan supported on Windows/Android".into();
        false
    }

    pub fn stop_scanner(&mut self) {
        #[cfg(windows)]
        if let Some(w) = self.watcher.take() {
            let _ = w.Stop();
        }
        self.nearby.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    #[cfg(windows)]
    fn stop_publisher(&mut self) {
        if let Some(p) = self.publisher.take() {
            let _ = p.Stop();
        }
    }

    pub fn stop_all(&mut self) {
        #[cfg(windows)]
        self.stop_publisher();
        self.stop_scanner();
        self.status_note = "Stopped".into();
    }
}
