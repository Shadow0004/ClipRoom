//! WebSocket hub + embedded HTTP phone client:
//! - PIN auth with 60s lockout expiry & MAX_PEERS cap
//! - Prioritized control lane (text/ping/roster/ack) vs bounded bulk lane (backpressure)
//! - Fixed recipient snapshots at FILE_OFFER time (no late-joiner chunk leaks)
//! - Authenticated FILE_ACK & FILE_REJECT routing + route hijack protection + 5-min stale route expiry
//! - Frame size ceilings (MAX_TEXT_BYTES, MAX_BIN_FRAME_BYTES)

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet, VecDeque},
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
use tokio_tungstenite::{
    accept_hdr_async,
    tungstenite::{
        handshake::server::{ErrorResponse, Request, Response},
        http::StatusCode,
        Message,
    },
};

pub const PROTOCOL_VERSION: u32 = 3;
pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024 * 1024; // 64 GB protocol ceiling; real limit is free disk space
const MAX_WIRE_BYTES: u64 = MAX_FILE_BYTES + (MAX_FILE_BYTES / (128 * 1024) + 2) * 64;
const MAX_TEXT_BYTES: usize = 2 * 1024 * 1024; // 2 MB max text/control message
const MAX_BIN_FRAME_BYTES: usize = 128 * 1024 + 16 + 64; // 128 KB chunk + 16B fileId + 12B IV + 16B GCM tag + margin
const LOCKOUT_MS: u64 = 60_000;
const ROUTE_TIMEOUT_MS: u64 = 5 * 60_000; // 5 minutes idle route expiry
const MAX_PEERS: usize = 32;
const MAX_HISTORY: usize = 50;

struct Peer {
    name: String,
    web: bool,
    mobile: bool,
    is_host: bool, // connected from this PC (loopback): only the host may close/clear the room
    ctl: mpsc::UnboundedSender<Message>,
    bulk: mpsc::Sender<Message>,
    ema: f64,
    last: f64,
    jitter: f64,
    missed: u32,
    waiting: bool,
}

struct FileRoute {
    sender_id: String,
    recipients: HashSet<String>,
    acked_by: HashSet<String>,
    expected_bytes: u64,
    relayed_bytes: u64,
    completed: bool,
    last_activity_ms: u64,
}

fn compute_auth_proof(nonce: &str, pin: &str) -> String {
    let digest = Sha256::digest(format!("cliproom:auth:v3:{nonce}:{}", pin.to_ascii_uppercase()).as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn random_hex(bytes: usize) -> String {
    (0..bytes).map(|_| format!("{:02x}", rand::random::<u8>())).collect()
}

struct Hub {
    pin: String,
    room_salt: String,
    peers: HashMap<String, Peer>,
    routes: HashMap<String, FileRoute>,
    fails: HashMap<IpAddr, (u32, u64)>,
    last_transfer_ms: Arc<AtomicU64>,
    peer_count: Arc<AtomicUsize>,
    seq: u64,
    history: VecDeque<Value>,
    owners: HashMap<String, (String, String)>, // msgId/fileId -> (sender id, target id): who may delete what
    owner_order: VecDeque<String>,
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
    fn remember_owner(&mut self, mid: &str, sender: &str, target: &str) {
        if self.owners.insert(mid.to_string(), (sender.to_string(), target.to_string())).is_none() {
            self.owner_order.push_back(mid.to_string());
            if self.owner_order.len() > 2000 {
                if let Some(old) = self.owner_order.pop_front() {
                    self.owners.remove(&old);
                }
            }
        }
    }

    fn push_history(&mut self, item: Value) {
        if self.history.len() >= MAX_HISTORY {
            self.history.pop_front();
        }
        self.history.push_back(item);
    }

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
                    "mobile": p.mobile,
                    "signal": signal(p)
                })
            })
            .collect();
        self.broadcast(txt(json!({"type": "PEER_LIST", "peers": list})), None);
    }

    fn abort_sender_files(&mut self, sender_id: &str) {
        let orphaned: Vec<(String, Vec<String>)> = self
            .routes
            .iter()
            .filter(|(_, r)| r.sender_id == sender_id && !r.completed)
            .map(|(fid, r)| (fid.clone(), r.recipients.iter().cloned().collect()))
            .collect();
        for (fid, recips) in orphaned {
            self.routes.remove(&fid);
            let msg = txt(json!({
                "type": "FILE_ABORT",
                "fileId": fid,
                "reason": "Sender disconnected mid-transfer"
            }));
            for rid in recips {
                self.send(&rid, msg.clone());
            }
        }
        // Clean up any completed routes where this peer was the sender
        self.routes.retain(|_, r| r.sender_id != sender_id);

        // Also remove this peer from any active routes where they were an unacknowledged recipient
        // and notify the sender so group transfers never hang waiting for a disconnected peer's ACK.
        let mut dropped_routes: Vec<(String, String, bool)> = Vec::new();
        for (fid, r) in self.routes.iter_mut() {
            if r.recipients.remove(sender_id) && !r.acked_by.contains(sender_id) {
                let all_gone = r.recipients.is_empty();
                dropped_routes.push((fid.clone(), r.sender_id.clone(), all_gone));
            }
        }
        for (fid, owner_id, all_gone) in dropped_routes {
            if all_gone {
                self.routes.remove(&fid);
            }
            self.send(
                &owner_id,
                txt(json!({
                    "type": "FILE_REJECT",
                    "fileId": fid,
                    "allRejected": all_gone,
                    "reason": "A recipient disconnected during transfer"
                })),
            );
        }
    }

    fn expire_stale_routes(&mut self, now: u64) {
        let expired: Vec<(String, String, Vec<String>, bool)> = self
            .routes
            .iter()
            .filter(|(_, r)| now.saturating_sub(r.last_activity_ms) >= ROUTE_TIMEOUT_MS)
            .map(|(fid, r)| {
                (
                    fid.clone(),
                    r.sender_id.clone(),
                    r.recipients.iter().cloned().collect(),
                    r.completed,
                )
            })
            .collect();
        for (fid, sender_id, recips, completed) in expired {
            self.routes.remove(&fid);
            if !completed {
                let msg = txt(json!({
                    "type": "FILE_ABORT",
                    "fileId": fid,
                    "reason": "Transfer timed out"
                }));
                self.send(&sender_id, msg.clone());
                for rid in recips {
                    self.send(&rid, msg.clone());
                }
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
        room_salt: random_hex(16),
        peers: HashMap::new(),
        routes: HashMap::new(),
        fails: HashMap::new(),
        last_transfer_ms,
        peer_count,
        seq: 0,
        history: VecDeque::with_capacity(MAX_HISTORY),
        owners: HashMap::new(),
        owner_order: VecDeque::new(),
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
            _ = stop.changed() => {
                hub.lock().unwrap_or_else(|e| e.into_inner()).broadcast(
                    txt(json!({"type": "ROOM_CLOSED", "reason": "Room was closed by the host."})),
                    None,
                );
                tokio::time::sleep(Duration::from_millis(150)).await;
                break;
            }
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
    if h.peers.len() > 1 {
        h.last_transfer_ms.store(n, Ordering::Relaxed);
    }
    h.expire_stale_routes(n);
    h.roster();
}

const GUEST_HTML: &str = include_str!("../web/guest.html");

/// Plain HTTP GET on the same port serves the browser client, so a phone needs no app:
/// join the Wi-Fi, open http://<host-ip>:8765 (or scan the host QR code).
async fn serve_http(mut s: TcpStream, head: &str, hub: &Shared) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut sink = [0u8; 4096];
    let _ = s.read(&mut sink).await;
    let path = head.split_whitespace().nth(1).unwrap_or("/");
    if path == "/api/room-info" || path.starts_with("/api/room-info?") || path == "/api/health" {
        let (peer_count, latest_seq) = {
            let h = hub.lock().unwrap_or_else(|e| e.into_inner());
            (h.peers.len(), h.seq)
        };
        let body = json!({
            "app": "ClipRoom",
            "version": env!("CARGO_PKG_VERSION"),
            "protocolVersion": PROTOCOL_VERSION,
            "peerCount": peer_count,
            "maxPeers": MAX_PEERS,
            "latestSeq": latest_seq,
            "wsPort": 8765,
            "udpDiscoveryPort": 8766,
            "requiresPin": true
        })
        .to_string();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nAccess-Control-Allow-Origin: *\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = s.write_all(resp.as_bytes()).await;
        let _ = s.shutdown().await;
        return;
    }
    let ok = path == "/" || path.starts_with("/?") || path == "/index.html";
    let (status, body) = if ok { ("200 OK", GUEST_HTML) } else { ("404 Not Found", "Not found") };
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = s.write_all(resp.as_bytes()).await;
    let _ = s.shutdown().await;
}

/// Browsers attach an Origin header to WebSocket upgrades. Refuse other websites so a page open on the
/// host PC cannot reach the hub; allow the app itself, localhost, and pages served by the hub.
fn origin_allowed(origin: &str, host: &str) -> bool {
    let o = origin.trim().to_ascii_lowercase();
    if o.starts_with("tauri://") {
        return true;
    }
    let hostport = match o.split_once("://") {
        Some((_, rest)) => rest.trim_end_matches('/'),
        None => return false, // e.g. "null" from sandboxed or file pages
    };
    if hostport == host.trim().to_ascii_lowercase() {
        return true;
    }
    let hostname = match hostport.rsplit_once(':') {
        Some((h, port)) if port.chars().all(|c| c.is_ascii_digit()) => h,
        _ => hostport,
    };
    matches!(hostname, "localhost" | "127.0.0.1" | "[::1]" | "tauri.localhost")
}

async fn conn(hub: Shared, s: TcpStream, ip: IpAddr, mut stop: watch::Receiver<bool>) {
    let mut peek = [0u8; 2048];
    let n = match tokio::time::timeout(Duration::from_secs(3), s.peek(&mut peek)).await {
        Ok(Ok(n)) => n,
        _ => return,
    };
    let head = String::from_utf8_lossy(&peek[..n]).to_ascii_lowercase();
    if head.starts_with("get ") && !head.contains("upgrade: websocket") {
        serve_http(s, &head, &hub).await;
        return;
    }
    let check_origin = |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
        if let Some(o) = req.headers().get("origin").and_then(|v| v.to_str().ok()) {
            let host = req.headers().get("host").and_then(|v| v.to_str().ok()).unwrap_or("");
            if !origin_allowed(o, host) {
                let mut r = ErrorResponse::new(Some("Origin not allowed".to_string()));
                *r.status_mut() = StatusCode::FORBIDDEN;
                return Err(r);
            }
        }
        Ok(resp)
    };
    // Timeout so half-open handshakes cannot pile up and exhaust sockets.
    let ws = match tokio::time::timeout(Duration::from_secs(5), accept_hdr_async(s, check_origin)).await {
        Ok(Ok(ws)) => ws,
        _ => return,
    };
    let (mut w, mut r) = ws.split();
    let auth_nonce = random_hex(32);
    if w.send(txt(json!({
        "type": "AUTH_CHALLENGE",
        "nonce": auth_nonce,
        "protocolVersion": PROTOCOL_VERSION
    })))
    .await
    .is_err()
    {
        return;
    }
    let first = tokio::time::timeout(Duration::from_secs(5), r.next()).await;
    let Ok(Some(Ok(Message::Text(t)))) = first else { return };
    let v: Value = serde_json::from_str(&t).unwrap_or_default();
    let (ctl_tx, mut ctl_rx) = mpsc::unbounded_channel();
    let (bulk_tx, mut bulk_rx) = mpsc::channel::<Message>(64);

    let auth_result = {
        let mut h = hub.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_ms();
        let counts = !ip.is_loopback(); // the host's own UI and local pages share 127.0.0.1: never lock them out
        let blocked = counts && matches!(
            h.fails.get(&ip),
            Some(&(n, ts)) if n >= 3 && now.saturating_sub(ts) < LOCKOUT_MS
        );
        let expected_proof = compute_auth_proof(&auth_nonce, &h.pin);
        let proof_ok = v["authProof"]
            .as_str()
            .map(|p| ct_eq(p.to_ascii_lowercase().as_bytes(), expected_proof.as_bytes()))
            .unwrap_or(false);
        if blocked {
            Err("Too many attempts. Try again in 60 seconds.")
        } else if h.peers.len() >= MAX_PEERS {
            Err("Room is full (max 32 peers).")
        } else if v["type"] != "AUTH_JOIN" || !proof_ok {
            if counts {
                let entry = h.fails.entry(ip).or_insert((0, 0));
                if entry.0 >= 3 && now.saturating_sub(entry.1) >= LOCKOUT_MS {
                    entry.0 = 0;
                }
                entry.0 += 1;
                entry.1 = now;
            }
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
                    mobile: v["client"] == "mobile",
                    is_host: ip.is_loopback(),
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

    let since_seq = v["sinceSeq"].as_u64().unwrap_or(0);
    let (latest_seq, room_salt) = {
        let h = hub.lock().unwrap_or_else(|e| e.into_inner());
        (h.seq, h.room_salt.clone())
    };
    let _ = w
        .send(txt(json!({
            "type": "AUTH_OK",
            "peerId": id,
            "protocolVersion": PROTOCOL_VERSION,
            "roomSalt": room_salt,
            "latestSeq": latest_seq,
            "capabilities": {
                "resume": true,
                "multiFile": true,
                "challengeAuth": true,
                "encryptedFiles": true,
                "maxChunkBytes": 128 * 1024,
                "maxFileBytes": MAX_FILE_BYTES
            }
        })))
        .await;
    {
        let h = hub.lock().unwrap_or_else(|e| e.into_inner());
        if !h.history.is_empty() {
            let items: Vec<Value> = h
                .history
                .iter()
                .filter(|it| since_seq == 0 || it["seq"].as_u64().unwrap_or(0) > since_seq)
                .cloned()
                .collect();
            if !items.is_empty() {
                h.send(&id, txt(json!({"type": "HISTORY", "items": items, "latestSeq": h.seq})));
            }
        }
        h.roster();
    }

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
            _ = stop.changed() => {
                tokio::time::sleep(Duration::from_millis(120)).await;
                break;
            }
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
    if t.len() > MAX_TEXT_BYTES {
        return;
    }
    let Ok(mut v) = serde_json::from_str::<Value>(t) else { return };
    let mut h = hub.lock().unwrap_or_else(|e| e.into_inner());
    let name = match h.peers.get(id) {
        Some(p) => p.name.clone(),
        None => return,
    };
    let ty = v["type"].as_str().unwrap_or("").to_string();
    let now = now_ms();
    match ty.as_str() {
        "PONG" => {
            let rtt = now.saturating_sub(v["sentAtEpochMs"].as_u64().unwrap_or(0)) as f64;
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
        "CLIPBOARD_MSG" => {
            h.last_transfer_ms.store(now, Ordering::Relaxed);
            v["senderId"] = json!(id);
            v["senderName"] = json!(name);
            let target = v["targetId"].as_str().unwrap_or("ALL").to_string();
            if let Some(mid) = v["msgId"].as_str().map(|m| m.to_string()) {
                h.remember_owner(&mid, id, &target);
            }
            if target == "ALL" {
                h.seq = h.seq.saturating_add(1);
                v["seq"] = json!(h.seq);
                // Sensitive snippets are never kept for late joiners
                if v["isSecret"] != true {
                    h.push_history(v.clone());
                }
                h.broadcast(txt(v), Some(id));
            } else {
                h.send(&target, txt(v));
            }
        }
        "FILE_OFFER" => {
            h.last_transfer_ms.store(now, Ordering::Relaxed);
            let file_size = v["fileSize"].as_u64().unwrap_or(0);
            let wire_size = v["wireSize"].as_u64().unwrap_or(file_size);
            let Some(fid) = v["fileId"].as_str().map(|s| s.to_string()) else { return };
            if file_size > MAX_FILE_BYTES || wire_size < file_size || wire_size > MAX_WIRE_BYTES {
                h.send(
                    id,
                    txt(json!({
                        "type": "FILE_REJECT",
                        "fileId": fid,
                        "reason": format!("File exceeds the {} GB limit", MAX_FILE_BYTES / (1024 * 1024 * 1024))
                    })),
                );
                return;
            }
            if h.routes.contains_key(&fid) {
                h.send(
                    id,
                    txt(json!({
                        "type": "FILE_REJECT",
                        "fileId": fid,
                        "allRejected": true,
                        "reason": "File ID already active"
                    })),
                );
                return;
            }
            let target = v["targetId"].as_str().unwrap_or("ALL").to_string();
            h.remember_owner(&fid, id, &target);
            // Snapshot exact authorized recipients at FILE_OFFER time so late joiners don't get orphan chunks
            let recipients: HashSet<String> = if target == "ALL" {
                h.peers.keys().filter(|pid| pid.as_str() != id).cloned().collect()
            } else if h.peers.contains_key(&target) {
                [target.clone()].into_iter().collect()
            } else {
                HashSet::new()
            };
            if recipients.is_empty() {
                h.send(
                    id,
                    txt(json!({
                        "type": "FILE_REJECT",
                        "fileId": fid,
                        "allRejected": true,
                        "reason": "No available recipients for this transfer"
                    })),
                );
                return;
            }
            h.routes.insert(
                fid.clone(),
                FileRoute {
                    sender_id: id.to_string(),
                    recipients: recipients.clone(),
                    acked_by: HashSet::new(),
                    expected_bytes: wire_size,
                    relayed_bytes: 0,
                    completed: false,
                    last_activity_ms: now,
                },
            );
            v["senderId"] = json!(id);
            v["senderName"] = json!(name);
            if target == "ALL" {
                h.seq = h.seq.saturating_add(1);
                let file_seq = h.seq;
                h.push_history(json!({
                    "type": "HISTORY_FILE",
                    "seq": file_seq,
                    "fileId": fid,
                    "senderId": id,
                    "senderName": name,
                    "fileName": v["fileName"].as_str().unwrap_or("file"),
                    "fileSize": file_size,
                    "timestamp": now,
                }));
            }
            let m = txt(v);
            for rid in &recipients {
                h.send(rid, m.clone());
            }
        }
        "FILE_DONE" => {
            h.last_transfer_ms.store(now, Ordering::Relaxed);
            let Some(fid) = v["fileId"].as_str().map(|s| s.to_string()) else { return };
            let (recips, byte_mismatch) = match h.routes.get_mut(&fid) {
                Some(r) if r.sender_id == id => {
                    if r.relayed_bytes != r.expected_bytes {
                        (r.recipients.iter().cloned().collect::<Vec<_>>(), true)
                    } else {
                        r.completed = true;
                        r.last_activity_ms = now;
                        (r.recipients.iter().cloned().collect::<Vec<_>>(), false)
                    }
                }
                _ => return,
            };
            if byte_mismatch {
                h.routes.remove(&fid);
                let msg = txt(json!({
                    "type": "FILE_ABORT",
                    "fileId": fid,
                    "reason": "Incomplete transfer (byte count mismatch)"
                }));
                h.send(id, msg.clone());
                for rid in recips {
                    h.send(&rid, msg.clone());
                }
                return;
            }
            v["senderId"] = json!(id);
            v["senderName"] = json!(name);
            let m = txt(v);
            for rid in recips {
                h.send(&rid, m.clone());
            }
        }
        "FILE_ACK" => {
            let Some(fid) = v["fileId"].as_str().map(|s| s.to_string()) else { return };
            let (sender_id, done_all) = match h.routes.get_mut(&fid) {
                Some(r) if r.recipients.contains(id) => {
                    r.last_activity_ms = now;
                    r.acked_by.insert(id.to_string());
                    let all_done = r.completed && r.acked_by.len() >= r.recipients.len();
                    (r.sender_id.clone(), all_done)
                }
                _ => return,
            };
            v["senderId"] = json!(id);
            v["senderName"] = json!(name);
            h.send(&sender_id, txt(v));
            if done_all {
                h.routes.remove(&fid);
            }
        }
        "FILE_REJECT" => {
            let Some(fid) = v["fileId"].as_str().map(|s| s.to_string()) else { return };
            let (sender_id, all_rejected) = match h.routes.get_mut(&fid) {
                Some(r) if r.recipients.contains(id) => {
                    r.recipients.remove(id);
                    r.last_activity_ms = now;
                    let none_left = r.recipients.is_empty();
                    (r.sender_id.clone(), none_left)
                }
                _ => return,
            };
            v["senderId"] = json!(id);
            v["senderName"] = json!(name);
            v["allRejected"] = json!(all_rejected);
            h.send(&sender_id, txt(v));
            if all_rejected {
                h.routes.remove(&fid);
            }
        }
        "GET_HISTORY" => {
            let since_seq = v["sinceSeq"].as_u64().unwrap_or(0);
            let items: Vec<Value> = h
                .history
                .iter()
                .filter(|it| since_seq == 0 || it["seq"].as_u64().unwrap_or(0) > since_seq)
                .cloned()
                .collect();
            h.send(id, txt(json!({"type": "HISTORY", "items": items, "manual": true, "latestSeq": h.seq})));
        }
        "CLEAR_HISTORY" => {
            if !h.peers.get(id).map(|p| p.is_host).unwrap_or(false) {
                return;
            }
            h.history.clear();
            h.broadcast(txt(json!({"type": "ROOM_CLEARED", "by": name})), Some(id));
        }
        "CLOSE_ROOM" => {
            if !h.peers.get(id).map(|p| p.is_host).unwrap_or(false) {
                return;
            }
            h.broadcast(
                txt(json!({"type": "ROOM_CLOSED", "reason": "Room was closed by the host."})),
                Some(id),
            );
        }
        "DELETE_MSG" => {
            if let Some(mid) = v["msgId"].as_str() {
                // Only the original sender may delete; unknown ids are ignored (they cannot be verified).
                let owner = h.owners.get(mid).cloned();
                if let Some((sender, target)) = owner {
                    if sender == id {
                        h.history.retain(|it| {
                            it["msgId"].as_str() != Some(mid) && it["fileId"].as_str() != Some(mid)
                        });
                        h.owners.remove(mid);
                        let m = txt(json!({"type": "MSG_DELETED", "msgId": mid, "by": name}));
                        if target == "ALL" {
                            h.broadcast(m, None);
                        } else {
                            h.send(&target, m.clone());
                            h.send(id, m);
                        }
                    }
                }
            }
        }
        "RENAME" => {
            if let Some(raw) = v["displayName"].as_str() {
                let clean: String = raw
                    .trim()
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(16)
                    .collect();
                if !clean.is_empty() {
                    if let Some(p) = h.peers.get_mut(id) {
                        p.name = clean;
                    }
                    h.roster();
                }
            }
        }
        _ => {}
    }
}

async fn on_bin(hub: &Shared, id: &str, b: Vec<u8>) {
    if b.len() < 16 || b.len() > MAX_BIN_FRAME_BYTES {
        return;
    }
    let fid: String = b[..16].iter().map(|x| format!("{x:02x}")).collect();
    let payload_len = (b.len() - 16) as u64;
    let now = now_ms();

    let targets: Vec<(String, mpsc::Sender<Message>)> = {
        let mut h = hub.lock().unwrap_or_else(|e| e.into_inner());
        h.last_transfer_ms.store(now, Ordering::Relaxed);
        let (recips, overflow) = match h.routes.get_mut(&fid) {
            Some(route) if route.sender_id == id => {
                route.last_activity_ms = now;
                route.relayed_bytes = route.relayed_bytes.saturating_add(payload_len);
                if route.relayed_bytes > route.expected_bytes || route.relayed_bytes > MAX_WIRE_BYTES {
                    (route.recipients.iter().cloned().collect::<Vec<_>>(), true)
                } else {
                    if route.relayed_bytes == route.expected_bytes {
                        route.completed = true;
                    }
                    (route.recipients.iter().cloned().collect::<Vec<_>>(), false)
                }
            }
            _ => return,
        };
        if overflow {
            h.routes.remove(&fid);
            let msg = txt(json!({
                "type": "FILE_ABORT",
                "fileId": fid,
                "reason": "Sender exceeded declared file size"
            }));
            for rid in recips {
                h.send(&rid, msg.clone());
            }
            return;
        }
        recips
            .into_iter()
            .filter_map(|rid| h.peers.get(&rid).map(|p| (rid, p.bulk.clone())))
            .collect()
    };

    // Fail-fast non-blocking delivery so a single slow recipient never stalls the sender's reader loop
    // or inflates latency for other peers in the room.
    let m = Message::Binary(b);
    let mut dropped: Vec<String> = Vec::new();
    for (rid, tx) in targets {
        if tx.try_send(m.clone()).is_err() {
            dropped.push(rid);
        }
    }

    if !dropped.is_empty() {
        let mut h = hub.lock().unwrap_or_else(|e| e.into_inner());
        let mut all_gone = false;
        if let Some(route) = h.routes.get_mut(&fid) {
            for rid in &dropped {
                route.recipients.remove(rid);
            }
            all_gone = route.recipients.is_empty();
            if all_gone {
                h.routes.remove(&fid);
            }
        }
        for rid in dropped {
            h.send(
                &rid,
                txt(json!({
                    "type": "FILE_ABORT",
                    "fileId": fid,
                    "reason": "Transfer stopped: connection too slow to keep up"
                })),
            );
            h.send(
                id,
                txt(json!({
                    "type": "FILE_REJECT",
                    "fileId": fid,
                    "allRejected": all_gone,
                    "reason": "A recipient's connection was too slow"
                })),
            );
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use tokio_tungstenite::connect_async;

    #[test]
    fn auth_proof_is_case_insensitive_and_constant_time() {
        let p1 = compute_auth_proof("deadbeef", "a1b2c3");
        let p2 = compute_auth_proof("deadbeef", "A1B2C3");
        let p3 = compute_auth_proof("deadbeef", "ZZZZZZ");
        assert_eq!(p1.len(), 64);
        assert!(ct_eq(p1.as_bytes(), p2.as_bytes()));
        assert!(!ct_eq(p1.as_bytes(), p3.as_bytes()));
    }

    async fn spawn_test_hub(pin: &str) -> (u16, watch::Sender<bool>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (stop_tx, stop_rx) = watch::channel(false);
        let last_ms = Arc::new(AtomicU64::new(0));
        let peers = Arc::new(AtomicUsize::new(0));
        let pin_owned = pin.to_string();
        tokio::spawn(async move {
            run(listener, pin_owned, last_ms, peers, stop_rx).await;
        });
        (port, stop_tx)
    }

    async fn join_peer(
        port: u16,
        pin: &str,
        name: &str,
    ) -> (
        tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
        Value,
    ) {
        let (mut ws, _) = connect_async(format!("ws://127.0.0.1:{port}")).await.unwrap();
        let chal_txt = match ws.next().await.unwrap().unwrap() {
            Message::Text(t) => t,
            other => panic!("expected AUTH_CHALLENGE, got {other:?}"),
        };
        let chal: Value = serde_json::from_str(&chal_txt).unwrap();
        assert_eq!(chal["type"], "AUTH_CHALLENGE");
        let nonce = chal["nonce"].as_str().unwrap();
        let proof = compute_auth_proof(nonce, pin);
        ws.send(Message::Text(
            json!({
                "type": "AUTH_JOIN",
                "authProof": proof,
                "displayName": name,
                "protocolVersion": PROTOCOL_VERSION
            })
            .to_string(),
        ))
        .await
        .unwrap();
        let ok_txt = match ws.next().await.unwrap().unwrap() {
            Message::Text(t) => t,
            other => panic!("expected AUTH_OK, got {other:?}"),
        };
        let ok: Value = serde_json::from_str(&ok_txt).unwrap();
        (ws, ok)
    }

    #[tokio::test]
    async fn challenge_auth_accepts_valid_proof_and_rejects_plaintext_pin() {
        let (port, stop_tx) = spawn_test_hub("K7M9P2").await;

        let (mut bad_ws, _) = connect_async(format!("ws://127.0.0.1:{port}")).await.unwrap();
        let _ = bad_ws.next().await;
        bad_ws
            .send(Message::Text(
                json!({ "type": "AUTH_JOIN", "roomCode": "K7M9P2", "displayName": "Sniffer" }).to_string(),
            ))
            .await
            .unwrap();
        let fail_txt = match bad_ws.next().await.unwrap().unwrap() {
            Message::Text(t) => t,
            other => panic!("expected AUTH_FAIL, got {other:?}"),
        };
        let fail: Value = serde_json::from_str(&fail_txt).unwrap();
        assert_eq!(fail["type"], "AUTH_FAIL");

        let (_good_ws, ok) = join_peer(port, "k7m9p2", "Host").await;
        assert_eq!(ok["type"], "AUTH_OK");
        assert_eq!(ok["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(ok["roomSalt"].as_str().unwrap().len(), 32);

        let _ = stop_tx.send(true);
    }

    #[tokio::test]
    async fn disconnected_group_recipient_notifies_sender_and_history_file_has_seq() {
        let (port, stop_tx) = spawn_test_hub("Q4W8R2").await;
        let (mut ws_a, _) = join_peer(port, "Q4W8R2", "Alice").await;
        let (mut ws_b, _) = join_peer(port, "Q4W8R2", "Bob").await;
        let (ws_c, _) = join_peer(port, "Q4W8R2", "Charlie").await;

        let fid = "0123456789abcdef0123456789abcdef";
        ws_a.send(Message::Text(
            json!({
                "type": "FILE_OFFER",
                "fileId": fid,
                "targetId": "ALL",
                "fileName": "report.pdf",
                "fileSize": 1024,
                "wireSize": 1052,
                "encrypted": true
            })
            .to_string(),
        ))
        .await
        .unwrap();

        let mut saw_offer = false;
        for _ in 0..8 {
            if let Ok(Some(Ok(Message::Text(t)))) =
                tokio::time::timeout(Duration::from_secs(1), ws_b.next()).await
            {
                let v: Value = serde_json::from_str(&t).unwrap();
                if v["type"] == "FILE_OFFER" && v["fileId"] == fid {
                    saw_offer = true;
                    break;
                }
            }
        }
        assert!(saw_offer, "Bob should receive FILE_OFFER");

        drop(ws_c);

        let mut saw_reject = false;
        for _ in 0..10 {
            if let Ok(Some(Ok(Message::Text(t)))) =
                tokio::time::timeout(Duration::from_secs(1), ws_a.next()).await
            {
                let v: Value = serde_json::from_str(&t).unwrap();
                if v["type"] == "FILE_REJECT" && v["fileId"] == fid {
                    assert_eq!(v["allRejected"], false);
                    saw_reject = true;
                    break;
                }
            }
        }
        assert!(saw_reject, "Alice should be notified when Charlie disconnects");

        let (mut ws_d, _) = join_peer(port, "Q4W8R2", "Dave").await;
        let mut saw_hist_seq = false;
        for _ in 0..6 {
            if let Ok(Some(Ok(Message::Text(t)))) =
                tokio::time::timeout(Duration::from_secs(1), ws_d.next()).await
            {
                let v: Value = serde_json::from_str(&t).unwrap();
                if v["type"] == "HISTORY" {
                    let items = v["items"].as_array().unwrap();
                    if items.iter().any(|it| it["type"] == "HISTORY_FILE" && it["seq"].as_u64().unwrap_or(0) >= 1) {
                        saw_hist_seq = true;
                        break;
                    }
                }
            }
        }
        assert!(saw_hist_seq, "HISTORY_FILE should include a positive seq number");

        let _ = stop_tx.send(true);
    }
}
