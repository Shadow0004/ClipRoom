//! WebSocket hub: PIN auth with 60s lockout expiry, routing, PING/PONG telemetry,
//! binary file relay with 500 MB limit + hijack protection + route cleanup + abort notices,
//! and guest-aware transfer activity tracking for battery-saving Wi-Fi burst auto-sleep.

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        atomic::{AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, watch},
};
use tokio_tungstenite::{accept_async, tungstenite::Message};

pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024 * 1024; // 64 GB sanity cap; the real limit is free disk space on receivers
const LOCKOUT_MS: u64 = 60_000;
const MAX_PEERS: usize = 32;

struct Peer {
    name: String,
    web: bool, // joined from the phone/browser page
    ctl: mpsc::UnboundedSender<Message>, // text, roster, ping: never stuck behind file data
    bulk: mpsc::Sender<Message>,         // bounded: file chunks, gives TCP backpressure
    ema: f64,
    last: f64,
    jitter: f64,
    missed: u32,
    waiting: bool,
}

struct FileRoute {
    sender_id: String,
    target_id: String,
    expected_bytes: u64,
    relayed_bytes: u64,
}

struct Hub {
    pin: String,
    peers: HashMap<String, Peer>,
    routes: HashMap<String, FileRoute>,
    fails: HashMap<IpAddr, (u32, u64)>, // (failed attempts, last failure timestamp ms)
    last_transfer_ms: Arc<AtomicU64>,
    peer_count: Arc<AtomicUsize>,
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
    if p.missed >= 2 || p.ema > 250.0 {
        "Low"
    } else if p.missed >= 1 || p.ema >= 60.0 || p.jitter > 60.0 {
        "Mid"
    } else {
        "High"
    }
}

impl Hub {
    fn send(&self, id: &str, m: Message) {
        if let Some(p) = self.peers.get(id) {
            let _ = p.ctl.send(m);
        }
    }

    fn broadcast(&self, m: Message, except: Option<&str>) {
        for (id, p) in &self.peers {
            if Some(id.as_str()) != except {
                let _ = p.ctl.send(m.clone());
            }
        }
    }

    fn roster(&self) {
        self.peer_count.store(self.peers.len(), Ordering::Relaxed);
        let list: Vec<Value> = self
            .peers
            .iter()
            .map(|(id, p)| {
                json!({
                    "id": id,
                    "name": p.name,
                    "pingMs": p.ema.round(),
                    "web": p.web,
                    "signal": signal(p)
                })
            })
            .collect();
        self.broadcast(txt(json!({"type": "PEER_LIST", "peers": list})), None);
    }

    fn abort_sender_files(&mut self, sender_id: &str) {
        let orphaned: Vec<(String, String)> = self
            .routes
            .iter()
            .filter(|(_, r)| r.sender_id == sender_id)
            .map(|(fid, r)| (fid.clone(), r.target_id.clone()))
            .collect();
        for (fid, target) in orphaned {
            self.routes.remove(&fid);
            let msg = txt(json!({
                "type": "FILE_ABORT",
                "fileId": fid,
                "reason": "Sender disconnected mid-transfer"
            }));
            if target == "ALL" {
                self.broadcast(msg, Some(sender_id));
            } else {
                self.send(&target, msg);
            }
        }
    }
}

pub async fn run(
    listener: TcpListener,
    pin: String,
    last_transfer_ms: Arc<AtomicU64>,
    peer_count: Arc<AtomicUsize>,
    mut stop: watch::Receiver<bool>,
) {
    let hub: Shared = Arc::new(Mutex::new(Hub {
        pin,
        peers: HashMap::new(),
        routes: HashMap::new(),
        fails: HashMap::new(),
        last_transfer_ms,
        peer_count,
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
    let mut h = hub.lock().unwrap_or_else(|e| e.into_inner());
    let n = now_ms();
    for p in h.peers.values_mut() {
        if p.waiting {
            p.missed += 1;
        }
        p.waiting = true;
        let _ = p.ctl.send(txt(json!({"type": "PING", "sentAtEpochMs": n})));
    }
    // Keep Soft-AP alive whenever at least one remote guest is connected (peers.len() > 1)
    if h.peers.len() > 1 {
        h.last_transfer_ms.store(n, Ordering::Relaxed);
    }
    h.roster();
}

const GUEST_HTML: &str = include_str!("../web/guest.html");

/// Plain HTTP GET on the same port serves the browser client, so a phone needs no app:
/// join the Wi-Fi, open http://<host-ip>:8765 .
async fn serve_http(mut s: TcpStream, head: &str) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut sink = [0u8; 4096];
    let _ = s.read(&mut sink).await; // consume the request so closing is clean
    let path = head.split_whitespace().nth(1).unwrap_or("/");
    let ok = path == "/" || path.starts_with("/?") || path == "/index.html";
    let (status, body) = if ok { ("200 OK", GUEST_HTML) } else { ("404 Not Found", "Not found") };
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = s.write_all(resp.as_bytes()).await;
    let _ = s.shutdown().await;
}

async fn conn(hub: Shared, s: TcpStream, ip: IpAddr, mut stop: watch::Receiver<bool>) {
    let mut peek = [0u8; 2048];
    let n = match tokio::time::timeout(Duration::from_secs(3), s.peek(&mut peek)).await {
        Ok(Ok(n)) => n,
        _ => return,
    };
    let head = String::from_utf8_lossy(&peek[..n]).to_ascii_lowercase();
    if head.starts_with("get ") && !head.contains("upgrade: websocket") {
        serve_http(s, &head).await;
        return;
    }
    let Ok(ws) = accept_async(s).await else { return };
    let (mut w, mut r) = ws.split();
    let first = tokio::time::timeout(Duration::from_secs(5), r.next()).await;
    let Ok(Some(Ok(Message::Text(t)))) = first else { return };
    let v: Value = serde_json::from_str(&t).unwrap_or_default();
    let (ctl_tx, mut ctl_rx) = mpsc::unbounded_channel();
    let (bulk_tx, mut bulk_rx) = mpsc::channel::<Message>(64); // 64 x 64 KB = about 4 MB per peer

    let auth_result = {
        let mut h = hub.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_ms();
        let blocked = matches!(
            h.fails.get(&ip),
            Some(&(n, ts)) if n >= 3 && now.saturating_sub(ts) < LOCKOUT_MS
        );
        if blocked {
            Err("Too many attempts. Try again in 60 seconds.")
        } else if h.peers.len() >= MAX_PEERS {
            Err("Room is full (max 32 peers).")
        } else if v["type"] != "AUTH_JOIN" || v["roomCode"] != h.pin.as_str() {
            let entry = h.fails.entry(ip).or_insert((0, 0));
            if entry.0 >= 3 && now.saturating_sub(entry.1) >= LOCKOUT_MS {
                entry.0 = 0; // Previous lockout expired
            }
            entry.0 += 1;
            entry.1 = now;
            Err("Wrong PIN")
        } else {
            h.fails.remove(&ip);
            let mut id = format!("{:08x}", rand::random::<u32>());
            while h.peers.contains_key(&id) {
                id = format!("{:08x}", rand::random::<u32>());
            }
            let raw_name = v["displayName"].as_str().unwrap_or("Guest").trim();
            let name: String = if raw_name.is_empty() {
                "Guest".to_string()
            } else {
                raw_name.chars().take(16).collect()
            };
            h.peers.insert(
                id.clone(),
                Peer {
                    name,
                    web: v["client"] == "web",
                    ctl: ctl_tx,
                    bulk: bulk_tx,
                    ema: 0.0,
                    last: 0.0,
                    jitter: 0.0,
                    missed: 0,
                    waiting: false,
                },
            );
            h.last_transfer_ms.store(now, Ordering::Relaxed);
            Ok(id)
        }
    };

    let id = match auth_result {
        Ok(id) => id,
        Err(reason) => {
            let _ = w
                .send(txt(json!({"type": "AUTH_FAIL", "reason": reason})))
                .await;
            return;
        }
    };

    let _ = w.send(txt(json!({"type": "AUTH_OK", "peerId": id}))).await;
    hub.lock().unwrap_or_else(|e| e.into_inner()).roster();

    // Dedicated writer task so a reader blocked on backpressure never stops outbound traffic.
    // `biased` drains the control lane first, so text is delivered immediately during big transfers.
    let mut writer = tokio::spawn(async move {
        loop {
            let m = tokio::select! {
                biased;
                m = ctl_rx.recv() => m,
                m = bulk_rx.recv() => m,
            };
            match m {
                Some(m) => {
                    if w.send(m).await.is_err() {
                        break;
                    }
                }
                None => break,
            }
        }
    });

    loop {
        tokio::select! {
            m = r.next() => match m {
                Some(Ok(Message::Text(t))) => on_text(&hub, &id, &t),
                Some(Ok(Message::Binary(b))) => on_bin(&hub, &id, b).await,
                Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                _ => {}
            },
            _ = stop.changed() => break,
            _ = &mut writer => break,
        }
    }
    writer.abort();

    let mut h = hub.lock().unwrap_or_else(|e| e.into_inner());
    h.abort_sender_files(&id);
    h.peers.remove(&id);
    h.roster();
}

fn on_text(hub: &Shared, id: &str, t: &str) {
    let Ok(mut v) = serde_json::from_str::<Value>(t) else { return };
    let mut h = hub.lock().unwrap_or_else(|e| e.into_inner());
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
        "CLIPBOARD_MSG" | "FILE_OFFER" | "FILE_DONE" | "FILE_ACK" => {
            h.last_transfer_ms.store(now_ms(), Ordering::Relaxed);
            v["senderId"] = json!(id);
            v["senderName"] = json!(name);
            let target = v["targetId"].as_str().unwrap_or("ALL").to_string();
            if ty == "FILE_OFFER" {
                let file_size = v["fileSize"].as_u64().unwrap_or(0);
                if file_size > MAX_FILE_BYTES {
                    h.send(
                        id,
                        txt(json!({
                            "type": "FILE_REJECT",
                            "fileId": v["fileId"],
                            "reason": format!("File exceeds the {} GB limit", MAX_FILE_BYTES / (1024 * 1024 * 1024))
                        })),
                    );
                    return;
                }
                if let Some(f) = v["fileId"].as_str() {
                    // Prevent another peer from hijacking an active broadcast fileId route
                    if matches!(h.routes.get(f), Some(r) if r.sender_id != id) {
                        h.send(
                            id,
                            txt(json!({
                                "type": "FILE_REJECT",
                                "fileId": f,
                                "reason": "File ID already in use by another peer"
                            })),
                        );
                        return;
                    }
                    h.routes.insert(
                        f.to_string(),
                        FileRoute {
                            sender_id: id.to_string(),
                            target_id: target.clone(),
                            expected_bytes: file_size,
                            relayed_bytes: 0,
                        },
                    );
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

async fn on_bin(hub: &Shared, id: &str, b: Vec<u8>) {
    if b.len() < 16 {
        return;
    }
    let fid: String = b[..16].iter().map(|x| format!("{x:02x}")).collect();
    let payload_len = (b.len() - 16) as u64;

    // Decide routing under the lock, then release it before awaiting on bounded channels.
    let targets: Vec<mpsc::Sender<Message>> = {
        let mut h = hub.lock().unwrap_or_else(|e| e.into_inner());
        h.last_transfer_ms.store(now_ms(), Ordering::Relaxed);
        let (target, completed) = match h.routes.get_mut(&fid) {
            Some(route) if route.sender_id == id => {
                route.relayed_bytes = route.relayed_bytes.saturating_add(payload_len);
                if route.relayed_bytes > MAX_FILE_BYTES {
                    (route.target_id.clone(), true)
                } else {
                    (route.target_id.clone(), route.relayed_bytes >= route.expected_bytes)
                }
            }
            _ => return,
        };
        let t: Vec<mpsc::Sender<Message>> = if target == "ALL" {
            h.peers.iter().filter(|(pid, _)| pid.as_str() != id).map(|(_, p)| p.bulk.clone()).collect()
        } else {
            h.peers.get(&target).map(|p| vec![p.bulk.clone()]).unwrap_or_default()
        };
        if completed {
            h.routes.remove(&fid);
        }
        t
    };

    // Awaiting here stops us reading the sender's socket, so TCP pushes back on the sender
    // instead of the host buffering the whole file in RAM.
    let m = Message::Binary(b);
    for t in targets {
        let _ = t.send(m.clone()).await;
    }
}
