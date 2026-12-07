//! Battery-efficient Bluetooth LE (BLE) control plane & burst wake-up beacon.
//! Keeps idle power draw near zero by advertising room presence over BLE while
//! Wi-Fi Direct Soft-AP sleeps, then broadcasting rotating Wi-Fi burst credentials
//! on demand when text/code or files are transferred.

use serde::Serialize;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BlePeerBeacon {
    pub bluetooth_addr: String,
    pub room_pin: String,
    pub burst_active: bool,
    pub burst_epoch: u8,
    pub burst_nonce: String,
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

/// Encodes compact 14-byte ClipRoom manufacturer payload:
/// [0..2] = b"CR", [2..8] = 6 ASCII PIN digits, [8] = flags (bit0: burst_active),
/// [9] = burst_epoch, [10..14] = 4 ASCII hex nonce chars (or b"0000" in standby).
pub fn encode_beacon_payload(pin: &str, burst_active: bool, epoch: u8, nonce: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(14);
    buf.extend_from_slice(b"CR");
    let pin_bytes = pin.as_bytes();
    for i in 0..6 {
        buf.push(*pin_bytes.get(i).unwrap_or(&b'0'));
    }
    buf.push(if burst_active { 1 } else { 0 });
    buf.push(epoch);
    let nonce_bytes = nonce.as_bytes();
    for i in 0..4 {
        buf.push(*nonce_bytes.get(i).unwrap_or(&b'0'));
    }
    buf
}

pub fn decode_beacon_payload(data: &[u8], addr: String, rssi: i16) -> Option<BlePeerBeacon> {
    if data.len() < 14 || &data[0..2] != b"CR" {
        return None;
    }
    let room_pin = String::from_utf8_lossy(&data[2..8]).to_string();
    if !room_pin.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let burst_active = (data[8] & 1) == 1;
    let burst_epoch = data[9];
    let burst_nonce = String::from_utf8_lossy(&data[10..14]).to_string();
    Some(BlePeerBeacon {
        bluetooth_addr: addr,
        room_pin,
        burst_active,
        burst_epoch,
        burst_nonce,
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
        let mut map = self.nearby.lock().unwrap();
        map.retain(|_, v| v.last_seen_ms >= cutoff);
        map.values().cloned().collect()
    }

    #[cfg(windows)]
    pub fn start_host_beacon(&mut self, pin: &str, burst_active: bool, epoch: u8, nonce: &str) {
        use windows::Devices::Bluetooth::Advertisement::{
            BluetoothLEAdvertisement, BluetoothLEAdvertisementPublisher,
            BluetoothLEManufacturerData,
        };
        use windows::Storage::Streams::DataWriter;

        self.stop_publisher();
        let build = || -> windows::core::Result<BluetoothLEAdvertisementPublisher> {
            let payload = encode_beacon_payload(pin, burst_active, epoch, nonce);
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
                    format!("BLE advertising Wi-Fi Burst #{} ({})", epoch, nonce)
                } else {
                    "BLE Eco Standby active (Wi-Fi sleeping)".into()
                };
            }
            Err(e) => {
                self.available = false;
                self.status_note = format!("BLE unavailable ({}); using Wi-Fi fallback", e.message());
            }
        }
    }

    #[cfg(not(windows))]
    pub fn start_host_beacon(&mut self, _pin: &str, burst_active: bool, epoch: u8, nonce: &str) {
        self.available = false;
        self.status_note = if burst_active {
            format!("Burst #{} ({}) active (LAN/OS Wi-Fi mode)", epoch, nonce)
        } else {
            "Standby mode (BLE adapter bridge pending on this OS)".into()
        };
    }

    #[cfg(windows)]
    pub fn start_scanner(&mut self) {
        use windows::Devices::Bluetooth::Advertisement::{
            BluetoothLEAdvertisementReceivedEventArgs, BluetoothLEAdvertisementWatcher,
            BluetoothLEScanningMode,
        };
        use windows::Foundation::TypedEventHandler;
        use windows::Storage::Streams::DataReader;

        if self.watcher.is_some() {
            return;
        }
        let nearby_ref = self.nearby.clone();
        let start_fn = || -> windows::core::Result<BluetoothLEAdvertisementWatcher> {
            let watcher = BluetoothLEAdvertisementWatcher::new()?;
            watcher.SetScanningMode(BluetoothLEScanningMode::Passive)?; // passive scan = minimal battery draw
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
                            if len >= 14 {
                                let reader = DataReader::FromBuffer(&buf)?;
                                let mut bytes = vec![0u8; len];
                                reader.ReadBytes(&mut bytes)?;
                                if let Some(beacon) = decode_beacon_payload(&bytes, addr.clone(), rssi) {
                                    nearby_ref.lock().unwrap().insert(beacon.room_pin.clone(), beacon);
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
            }
            Err(e) => {
                self.available = false;
                self.status_note = format!("BLE scan unavailable: {}", e.message());
            }
        }
    }

    #[cfg(not(windows))]
    pub fn start_scanner(&mut self) {
        self.available = false;
        self.status_note = "Passive BLE scan supported on Windows/Android".into();
    }

    #[cfg(windows)]
    fn stop_publisher(&mut self) {
        if let Some(p) = self.publisher.take() {
            let _ = p.Stop();
        }
    }

    pub fn stop_all(&mut self) {
        #[cfg(windows)]
        {
            self.stop_publisher();
            if let Some(w) = self.watcher.take() {
                let _ = w.Stop();
            }
        }
        self.nearby.lock().unwrap().clear();
        self.status_note = "Stopped".into();
    }
}
