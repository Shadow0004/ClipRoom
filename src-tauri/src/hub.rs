//! WebSocket hub: PIN auth, routing, PING/PONG telemetry, binary file relay,
//! and transfer activity timestamps for battery-saving Wi-Fi burst auto-sleep.

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch},
};
use tokio_tungstenite::{accept_async, tungstenite::Message};

struct Peer {
    name: String,
    tx: mpsc::UnboundedSender<Message>,
    ema: f64,
    last: f64,
    jitter: f64,
    missed: u32,
    waiting: bool,
}

struct Hub {
    pin: String,
    peers: HashMap<String, Peer>,
    routes: HashMap<String, (String, String)>,
    fails: HashMap<IpAddr, u32>,
    last_transfer_ms: Arc<AtomicU64>,
}

type Shared = Arc<Mutex<Hub>>;

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn txt(v: Value) -> Message {
    Message::Text(v.to_string())
}

fn signal(p: &Peer) -> &'static str {
    if p.missed >= 1 || p.ema > 120.0 {
        "Low"
    } else if p.ema >= 30.0 || p.jitter > 25.0 {
        "Mid"
    } else {
        "High"
    }
}

impl Hub {
    fn send(&self, id: &str, m: Message) {
        if let Some(p) = self.peers.get(id) {
            let _ = p.tx.send(m);
        }
    }

    fn broadcast(&self, m: Message, except: Option<&str>) {
        for (id, p) in &self.peers {
            if Some(id.as_str()) != except {
                let _ = p.tx.send(m.clone());
            }
        }
    }

    fn roster(&self) {
        let list: Vec<Value> = self
            .peers
            .iter()
            .map(|(id, p)| {
                json!({
                    "id": id,
                    "name": p.name,
                    "pingMs": p.ema.round(),
                    "signal": signal(p)
                })
            })
            .collect();
        self.broadcast(txt(json!({"type": "PEER_LIST", "peers": list})), None);
    }
}

pub async fn run(
    listener: TcpListener,
    pin: String,
    last_transfer_ms: Arc<AtomicU64>,
    mut stop: watch::Receiver<bool>,
) {
    let hub: Shared = Arc::new(Mutex::new(Hub {
        pin,
        peers: HashMap::new(),
        routes: HashMap::new(),
        fails: HashMap::new(),
        last_transfer_ms,
    }));
    let mut tick = tokio::time::interval(Duration::from_millis(2000));
    loop {
        tokio::select! {
            r = listener.accept() => {
                if let Ok((s, a)) = r {
                    tokio::spawn(conn(hub.clone(), s, a.ip(), stop.clone()));
                }
            }
            _ = tick.tick() => ping(&hub),
            _ = stop.changed() => break,
        }
    }
}

fn ping(hub: &Shared) {
    let mut h = hub.lock().unwrap();
    let n = now_ms();
    for p in h.peers.values_mut() {
        if p.waiting {
            p.missed += 1;
        }
        p.waiting = true;
        let _ = p.tx.send(txt(json!({"type": "PING", "sentAtEpochMs": n})));
    }
    h.roster();
}

async fn conn(hub: Shared, s: TcpStream, ip: IpAddr, mut stop: watch::Receiver<bool>) {
    let Ok(ws) = accept_async(s).await else { return };
    let (mut w, mut r) = ws.split();
    let first = tokio::time::timeout(Duration::from_secs(5), r.next()).await;
    let Ok(Some(Ok(Message::Text(t)))) = first else { return };
    let v: Value = serde_json::from_str(&t).unwrap_or_default();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let id = format!("{:08x}", rand::random::<u32>());
    let reject = {
        let mut h = hub.lock().unwrap();
        let blocked = h.fails.get(&ip).copied().unwrap_or(0) >= 3;
        if blocked {
            Some("Too many attempts. Try again later.")
        } else if v["type"] != "AUTH_JOIN" || v["roomCode"] != h.pin.as_str() {
            *h.fails.entry(ip).or_insert(0) += 1;
            Some("Wrong PIN")
        } else {
            h.fails.remove(&ip);
            let name: String = v["displayName"]
                .as_str()
                .unwrap_or("Guest")
                .chars()
                .take(16)
                .collect();
            h.peers.insert(
                id.clone(),
                Peer {
                    name,
                    tx,
                    ema: 0.0,
                    last: 0.0,
                    jitter: 0.0,
                    missed: 0,
                    waiting: false,
                },
            );
            None
        }
    };
    if let Some(reason) = reject {
        let _ = w
            .send(txt(json!({"type": "AUTH_FAIL", "reason": reason})))
            .await;
        return;
    }
    let _ = w.send(txt(json!({"type": "AUTH_OK", "peerId": id}))).await;
    hub.lock().unwrap().roster();

    loop {
        tokio::select! {
            m = rx.recv() => match m {
                Some(m) => { if w.send(m).await.is_err() { break } }
                None => break
            },
            m = r.next() => match m {
                Some(Ok(Message::Text(t))) => on_text(&hub, &id, &t),
                Some(Ok(Message::Binary(b))) => on_bin(&hub, &id, b),
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                _ => {}
            },
            _ = stop.changed() => break,
        }
    }
    let mut h = hub.lock().unwrap();
    h.peers.remove(&id);
    h.roster();
}

fn on_text(hub: &Shared, id: &str, t: &str) {
    let Ok(mut v) = serde_json::from_str::<Value>(t) else { return };
    let mut h = hub.lock().unwrap();
    let name = match h.peers.get(id) {
        Some(p) => p.name.clone(),
        None => return,
    };
    let ty = v["type"].as_str().unwrap_or("").to_string();
    match ty.as_str() {
        "PONG" => {
            let rtt = now_ms().saturating_sub(v["sentAtEpochMs"].as_u64().unwrap_or(0)) as f64;
            if let Some(p) = h.peers.get_mut(id) {
                p.jitter = (rtt - p.last).abs();
                p.last = rtt;
                p.ema = if p.ema == 0.0 {
                    rtt
                } else {
                    0.7 * p.ema + 0.3 * rtt
                };
                p.waiting = false;
                p.missed = 0;
            }
        }
        "CLIPBOARD_MSG" | "FILE_OFFER" => {
            // Record data transfer activity so the Wi-Fi burst cooldown resets
            h.last_transfer_ms.store(now_ms(), Ordering::Relaxed);
            v["senderId"] = json!(id);
            v["senderName"] = json!(name);
            let target = v["targetId"].as_str().unwrap_or("ALL").to_string();
            if ty == "FILE_OFFER" {
                if let Some(f) = v["fileId"].as_str() {
                    h.routes
                        .insert(f.to_string(), (id.to_string(), target.clone()));
                }
            }
            let m = txt(v);
            if target == "ALL" {
                h.broadcast(m, Some(id));
            } else {
                h.send(&target, m);
            }
        }
        _ => {}
    }
}

fn on_bin(hub: &Shared, id: &str, b: Vec<u8>) {
    if b.len() < 16 {
        return;
    }
    let fid: String = b[..16].iter().map(|x| format!("{x:02x}")).collect();
    let h = hub.lock().unwrap();
    h.last_transfer_ms.store(now_ms(), Ordering::Relaxed);
    if let Some((from, to)) = h.routes.get(&fid) {
        if from != id {
            return;
        }
        let m = Message::Binary(b);
        if to == "ALL" {
            h.broadcast(m, Some(id));
        } else {
            h.send(to, m);
        }
    }
}
