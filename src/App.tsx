import { useEffect, useRef, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { readText, writeText, clear } from '@tauri-apps/plugin-clipboard-manager';

type Sig = 'High' | 'Mid' | 'Low';
type Peer = { id: string; name: string; pingMs: number; signal: Sig };
type FileInfo = {
  name: string;
  size: number;
  pct: number;
  sha?: string;
  url?: string;
  ok?: boolean;
  err?: string;
  isImage?: boolean;
};
type Msg = {
  key: string;
  sys?: boolean;
  me?: boolean;
  from?: string;
  to: string;
  text?: string;
  secret?: boolean;
  enc?: boolean;
  file?: FileInfo;
  t: string;
};
type RadioTelemetry = {
  roomId: string;
  pin: string;
  ip: string;
  bleAvailable: boolean;
  bleStatus: string;
  wifiBurstActive: boolean;
  alwaysOn: boolean;
  burstEpoch: number;
  ssid: string;
  passphrase: string;
  apError: string | null;
  secondsRemaining: number;
  cooldownSecs: number;
  connectedGuests: number;
};
type DiscoveredRoom = {
  roomId: string;
  ssid: string;
  source: string;
  signal: Sig;
  burstActive: boolean;
  burstNonce: string;
};
type Incoming = { chunks: Uint8Array[]; got: number; size: number; sha: string; pct: number; name: string };
type ConnState = 'connected' | 'reconnecting' | 'disconnected';

const hex = (b: ArrayBuffer | Uint8Array) =>
  Array.from(b instanceof Uint8Array ? b : new Uint8Array(b), (x) => x.toString(16).padStart(2, '0')).join('');
const clock = () => new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
const fmt = (n: number) => (n > 1e6 ? (n / 1e6).toFixed(1) + ' MB' : n > 1e3 ? (n / 1e3).toFixed(0) + ' KB' : n + ' B');
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const isImgName = (name: string) => /\.(png|jpe?g|gif|webp|bmp|svg)$/i.test(name);
const CHUNK = 64 * 1024;
const MAX_FILE_BYTES = 500 * 1024 * 1024; // 500 MB transfer limit (matches hub.rs)

// --- End-to-End AES-256-GCM encryption for LAN & Wi-Fi messages ---
const toB64 = (bytes: Uint8Array) => {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
};
const fromB64 = (b64: string) => {
  const s = atob(b64);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
};

async function deriveRoomKey(pin: string): Promise<CryptoKey | null> {
  if (!crypto?.subtle?.importKey || !crypto?.subtle?.deriveKey) return null;
  try {
    const enc = new TextEncoder();
    const base = await crypto.subtle.importKey('raw', enc.encode(`cliproom:e2ee:${pin}`), 'PBKDF2', false, ['deriveKey']);
    return await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: enc.encode('cliproom-salt-v1'), iterations: 100_000, hash: 'SHA-256' },
      base,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  } catch {
    return null;
  }
}

async function encryptText(key: CryptoKey, plaintext: string): Promise<{ iv: string; ct: string }> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ctBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(plaintext));
  return { iv: toB64(iv), ct: toB64(new Uint8Array(ctBuf)) };
}

async function decryptText(key: CryptoKey, ivB64: string, ctB64: string): Promise<string> {
  const ptBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64(ivB64) }, key, fromB64(ctB64));
  return new TextDecoder().decode(ptBuf);
}

const TAGLINES = [
  "Clipboard Share: Sharing is caring... unless it's your browser history.",
  "Clipboard Share: Sharing is caring — especially 5 minutes before a deadline.",
  "Clipboard Share: Sharing is caring, mostly because nobody carries a pendrive anymore.",
  "Sharing is caring. Copying is engineering. Do both 100% offline.",
  "Stop messaging yourself on WhatsApp just to move a link. Share offline.",
  "Ctrl+C on my screen, Ctrl+V on yours. Zero Wi-Fi, maximum laziness.",
  "My clipboard? No, OUR clipboard. No cables, no cloud, no drama.",
  "Zero internet. Zero pendrives. Just pure, wireless copy-paste magic.",
  "Because emailing yourself a 2-line code snippet is a cry for help.",
  "Officially retiring your 'Saved Messages' chat since 2026.",
  "AirDrop who? Works without selling a kidney or touching the cloud.",
  "Transferring files faster than college Wi-Fi can load a login page.",
  "No router, no internet, no 'bro send it on Telegram'.",
  "Ctrl+C, Ctrl+V, and pretend you wrote it from scratch. Offline.",
  "Saving your battery and your dignity — one offline snippet at a time.",
  "Peer-to-peer therapy for people tired of typing URLs letter by letter.",
  "Bluetooth takes the wheel while Wi-Fi naps. Peak lazy engineering.",
  "Because USB cables are always plugged in upside down anyway.",
  "Instant offline sharing. Zero cloud servers judging your variable names.",
  "Copy here, paste there. Even when the Wi-Fi goes on vacation."
];

function pickTagline(exclude?: string): string {
  const last = exclude ?? localStorage.getItem('cliproom_last_tagline') ?? '';
  const pool = TAGLINES.filter((t) => t !== last);
  const next = pool[Math.floor(Math.random() * pool.length)] ?? TAGLINES[0];
  localStorage.setItem('cliproom_last_tagline', next);
  return next;
}

const DEV_NAME = "Arijeet";

const SANSKRIT_JOKES = [
  "🤣 Chal Nikal",
  "😂 Sach mein maan liya? Compiler nahi, pandit ji chahiye phir toh!",
  "💀 Bhai Rust hai yeh... Sanskrit mein likhta toh abhi tak shloka debug kar raha hota.",
  "🤣 Sapne suhane ladakpan ke... ab wapas jaa aur file bhej.",
  "😂 NASA wale bahut khatarnak hain, par itne bhi nahi!",
  "🤡 Bro really clicked 'Sanskrit' expecting a Vedic compiler.",
  "💀 Error 404: Sanskrit.exe not found. Powered by pure Rust & caffeine instead.",
  "😂 Kahan se aate hain yeh log? Chup chaap Ctrl+C, Ctrl+V kar!",
  "🤣 Aap chronology samajhiye — pehle Rust, phir React, Sanskrit sirf hype ke liye hai.",
  "👀 Caught in 4K! Thought you found a secret Vedas-to-Binary transpiler?",
  "😂 Control Uday, control! Itna curious mat ban, wapas lobby jaa.",
  "💀 Semicolon bhoolne pe toh Rust rula deta hai, Sanskrit mein toh shraap lag jata.",
  "🤣 Humse na ho payega bhai... yeh sab Rust aur TypeScript ka chakkar hai.",
  "😂 Bilkul ricks nahi lene ka — seedha wapas jaake apna kaam kar.",
  "🤣 Nice try! Next update mein binary ko Morse code mein compile karenge."
];

function pickSanskritJoke(exclude?: string): string {
  const last = exclude ?? localStorage.getItem('cliproom_last_egg') ?? '';
  const pool = SANSKRIT_JOKES.filter((j) => j !== last);
  const next = pool[Math.floor(Math.random() * pool.length)] ?? SANSKRIT_JOKES[0];
  localStorage.setItem('cliproom_last_egg', next);
  return next;
}

export default function App() {
  const [screen, setScreen] = useState<'lobby' | 'room'>('lobby');
  const [tagline, setTagline] = useState(() => pickTagline());
  const [egg, setEgg] = useState<string | null>(null);
  const [tab, setTab] = useState<'host' | 'join'>('host');
  const [name, setName] = useState('');
  const [roomIdIn, setRoomIdIn] = useState('');
  const [pinIn, setPinIn] = useState('');
  const [nonceIn, setNonceIn] = useState('');
  const [hostIp, setHostIp] = useState('192.168.137.1');
  const [skipWifi, setSkip] = useState(false);
  const [alwaysOnPref, setAlwaysOnPref] = useState(false);
  const [rooms, setRooms] = useState<DiscoveredRoom[]>([]);
  const [scanning, setScanning] = useState(false);
  const [busy, setBusy] = useState('');
  const [err, setErr] = useState('');
  const [radio, setRadio] = useState<RadioTelemetry | null>(null);
  const [cooldown, setCooldown] = useState(15);
  const [isHost, setIsHost] = useState(false);
  const [pin, setPin] = useState('');
  const [peers, setPeers] = useState<Peer[]>([]);
  const [msgs, setMsgs] = useState<Msg[]>([]);
  const [target, setTarget] = useState('ALL');
  const [auto, setAuto] = useState(false);
  const [secret, setSecret] = useState(false);
  const [draft, setDraft] = useState('');
  const [toast, setToast] = useState('');
  const [drop, setDrop] = useState(false);
  const [connState, setConnState] = useState<ConnState>('connected');

  const ws = useRef<WebSocket | null>(null);
  const me = useRef('');
  const nameR = useRef('');
  const tgt = useRef('ALL');
  const autoR = useRef(false);
  const isHostR = useRef(false);
  const screenR = useRef<'lobby' | 'room'>('lobby');
  const radioR = useRef<RadioTelemetry | null>(null);
  const roomKeyR = useRef<CryptoKey | null>(null);
  const inc = useRef(new Map<string, Incoming>());
  const last = useRef('');
  const writingClip = useRef(false);
  const blobUrls = useRef<string[]>([]);
  const toastTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const reconnectAbort = useRef(false);
  const reconnecting = useRef(false);
  const activeJoinParams = useRef<{ host: string; code: string; roomId: string; skipWifi: boolean } | null>(null);
  const fileIn = useRef<HTMLInputElement>(null);
  const endRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    radioR.current = radio;
  }, [radio]);

  useEffect(() => {
    isHostR.current = isHost;
  }, [isHost]);

  useEffect(() => {
    screenR.current = screen;
  }, [screen]);

  const revokeAllBlobs = () => {
    for (const url of blobUrls.current) {
      URL.revokeObjectURL(url);
    }
    blobUrls.current = [];
  };

  const stopGuestScan = () => {
    invoke('stop_scan').catch(() => { });
  };

  useEffect(() => {
    return () => {
      reconnectAbort.current = true;
      if (toastTimer.current) clearTimeout(toastTimer.current);
      revokeAllBlobs();
      stopGuestScan();
      const s = ws.current;
      if (s) {
        s.onclose = null;
        s.close();
      }
    };
  }, []);

  const flash = (t: string, ms = 1800) => {
    if (toastTimer.current) clearTimeout(toastTimer.current);
    setToast(t);
    toastTimer.current = setTimeout(() => {
      setToast('');
      toastTimer.current = null;
    }, ms);
  };
  const add = (m: Omit<Msg, 't'>) => setMsgs((l) => [...l, { ...m, t: clock() }]);
  const sys = (text: string) => add({ key: crypto.randomUUID(), sys: true, to: 'ALL', text });
  const patch = (key: string, f: Partial<FileInfo>) =>
    setMsgs((l) => l.map((x) => (x.key === key && x.file ? { ...x, file: { ...x.file, ...f } } : x)));

  useEffect(() => {
    endRef.current?.scrollIntoView();
  }, [msgs]);

  // Poll host radio telemetry every 1s to show live BLE Standby vs Wi-Fi status
  useEffect(() => {
    if (screen !== 'room' || !isHost) return;
    const t = setInterval(async () => {
      try {
        const tel = await invoke<RadioTelemetry | null>('get_radio_telemetry');
        if (tel) setRadio(tel);
      } catch { }
    }, 1000);
    return () => clearInterval(t);
  }, [screen, isHost]);

  async function copySecretAware(text: string, isSecret?: boolean) {
    writingClip.current = true;
    try {
      await writeText(text);
      last.current = text;
      flash(isSecret ? 'Copied (auto-clears in 30s)' : 'Copied to clipboard');
      if (isSecret) {
        setTimeout(async () => {
          try {
            if ((await readText()) === text) {
              writingClip.current = true;
              await clear();
              last.current = '';
              writingClip.current = false;
            }
          } catch {
            writingClip.current = false;
          }
        }, 30000);
      }
    } finally {
      writingClip.current = false;
    }
  }

  const pick = (id: string) => {
    setTarget(id);
    tgt.current = id;
  };

  async function onFrame(d: string | ArrayBuffer) {
    if (typeof d !== 'string') {
      const u = new Uint8Array(d);
      if (u.length < 16) return;
      const id = hex(u.slice(0, 16));
      const f = inc.current.get(id);
      if (!f) return;
      f.chunks.push(u.slice(16));
      f.got += u.length - 16;
      const pct = f.size ? Math.min(100, Math.floor((f.got / f.size) * 100)) : 100;
      if (pct !== f.pct) {
        f.pct = pct;
        patch(id, { pct });
      }
      if (f.got >= f.size) {
        inc.current.delete(id);
        const blob = new Blob(f.chunks as BlobPart[]);
        const sha = hex(await crypto.subtle.digest('SHA-256', await blob.arrayBuffer()));
        const url = URL.createObjectURL(blob);
        blobUrls.current.push(url);
        patch(id, {
          pct: 100,
          ok: sha === f.sha,
          sha: sha.slice(0, 12) + '…',
          url,
          isImage: isImgName(f.name),
        });
      }
      return;
    }
    let m: Record<string, any>;
    try {
      m = JSON.parse(d);
    } catch {
      return;
    }
    if (m.type === 'PEER_LIST') {
      const nextPeers = (m.peers as Peer[]).filter((p) => p.id !== me.current);
      setPeers(nextPeers);
      if (tgt.current !== 'ALL' && !nextPeers.some((p) => p.id === tgt.current)) {
        pick('ALL');
        sys('Selected peer left — switched back to Everyone.');
      }
    } else if (m.type === 'PING') {
      if (ws.current?.readyState === WebSocket.OPEN) {
        ws.current.send(JSON.stringify({ type: 'PONG', sentAtEpochMs: m.sentAtEpochMs }));
      }
    } else if (m.type === 'CLIPBOARD_MSG') {
      let text: string = m.text ?? '';
      let enc = false;
      if (m.enc && m.iv && m.ct && roomKeyR.current) {
        try {
          text = await decryptText(roomKeyR.current, m.iv, m.ct);
          enc = true;
        } catch {
          text = '[Unable to decrypt message]';
        }
      }
      add({
        key: m.msgId,
        from: m.senderName,
        to: m.targetId === 'ALL' ? 'ALL' : 'ME',
        text,
        secret: m.isSecret,
        enc,
      });
      if (autoR.current && text && !text.startsWith('[Unable to decrypt')) {
        copySecretAware(text, m.isSecret).catch(() => { });
      }
    } else if (m.type === 'FILE_OFFER') {
      if (m.fileSize > MAX_FILE_BYTES) return;
      inc.current.set(m.fileId, { chunks: [], got: 0, size: m.fileSize, sha: m.sha256, pct: 0, name: m.fileName });
      add({
        key: m.fileId,
        from: m.senderName,
        to: m.targetId === 'ALL' ? 'ALL' : 'ME',
        file: { name: m.fileName, size: m.fileSize, pct: 0, isImage: isImgName(m.fileName) },
      });
    } else if (m.type === 'FILE_ABORT') {
      inc.current.delete(m.fileId);
      patch(m.fileId, { ok: false, err: m.reason || 'Transfer interrupted' });
    } else if (m.type === 'FILE_REJECT') {
      patch(m.fileId, { ok: false, err: m.reason || 'Rejected by hub' });
    }
  }

  async function autoReconnectGuest() {
    if (reconnecting.current || isHostR.current || screenR.current !== 'room') return;
    const params = activeJoinParams.current;
    if (!params) return;
    reconnecting.current = true;
    reconnectAbort.current = false;
    setConnState('reconnecting');
    sys('Connection lost — attempting to reconnect automatically…');

    for (let attempt = 1; attempt <= 10; attempt++) {
      if (reconnectAbort.current || screenR.current !== 'room') break;
      try {
        if (!params.skipWifi && params.roomId) {
          try {
            const found = await invoke<DiscoveredRoom[]>('scan_rooms');
            stopGuestScan();
            const match = found.find((r) => r.roomId.toUpperCase() === params.roomId.toUpperCase() && r.burstActive);
            if (match && match.burstNonce) {
              await invoke<string>('join_wifi', {
                roomId: match.roomId,
                pin: params.code,
                nonce: match.burstNonce,
              });
            }
          } catch { }
        }
        await connect(params.host, params.code);
        setConnState('connected');
        sys('Reconnected to room.');
        reconnecting.current = false;
        return;
      } catch (e) {
        if (/PIN|attempts/.test(String(e))) {
          sys(`Reconnect stopped: ${e instanceof Error ? e.message : String(e)}`);
          break;
        }
        await sleep(Math.min(4000, 1200 + attempt * 400));
      }
    }

    reconnecting.current = false;
    if (!reconnectAbort.current && screenR.current === 'room') {
      setConnState('disconnected');
      sys('Could not reconnect automatically. Click Reconnect when host is ready.');
    }
  }

  function connect(host: string, code: string): Promise<void> {
    return new Promise((res, rej) => {
      const s = new WebSocket(`ws://${host}:8765`);
      s.binaryType = 'arraybuffer';
      let ok = false;
      s.onopen = () =>
        s.send(JSON.stringify({ type: 'AUTH_JOIN', roomCode: code, peerId: '', displayName: nameR.current }));
      s.onerror = () => {
        if (!ok) rej(new Error('Cannot reach the host'));
      };
      s.onclose = () => {
        if (ok) {
          if (ws.current === s) ws.current = null;
          setConnState('disconnected');
          if (!isHostR.current && screenR.current === 'room' && !reconnectAbort.current) {
            autoReconnectGuest();
          } else {
            sys('Room socket closed.');
          }
        } else {
          rej(new Error('Connection closed'));
        }
      };
      s.onmessage = (e) => {
        if (!ok && typeof e.data === 'string') {
          let m: Record<string, any>;
          try {
            m = JSON.parse(e.data);
          } catch {
            return;
          }
          if (m.type === 'AUTH_OK') {
            ok = true;
            me.current = m.peerId;
            ws.current = s;
            setConnState('connected');
            res();
            return;
          }
          if (m.type === 'AUTH_FAIL') {
            rej(new Error(m.reason));
            s.close();
            return;
          }
        }
        onFrame(e.data);
      };
    });
  }

  async function enter(code: string, host: boolean, note?: string) {
    reconnectAbort.current = false;
    roomKeyR.current = await deriveRoomKey(code);
    setPin(code);
    setIsHost(host);
    isHostR.current = host;
    setTarget('ALL');
    tgt.current = 'ALL';
    setConnState('connected');
    setMsgs([
      {
        key: 's0',
        sys: true,
        to: 'ALL',
        t: clock(),
        text: host
          ? `Room ${code} active (${roomKeyR.current ? 'AES-256-GCM E2EE' : 'local'} · Wi-Fi stays awake 2 min for first guest & while anyone is connected).`
          : `Joined room ${code}${roomKeyR.current ? ' (AES-256-GCM encrypted)' : ''}.`,
      },
      ...(note ? [{ key: 's1', sys: true, to: 'ALL', t: clock(), text: note }] : []),
    ]);
    setScreen('room');
    screenR.current = 'room';
  }

  async function hostRoom() {
    setErr('');
    stopGuestScan();
    setBusy('Starting BLE beacon & initial Wi-Fi Direct burst…');
    nameR.current = name.trim() || 'Host';
    try {
      const tel = await invoke<RadioTelemetry>('create_room', {
        cooldownSecs: cooldown,
        alwaysOn: alwaysOnPref,
      });
      setRadio(tel);
      radioR.current = tel;
      await connect('127.0.0.1', tel.pin);
      await enter(
        tel.pin,
        true,
        tel.apError
          ? `Soft-AP notice: ${tel.apError}`
          : `Room ID: ${tel.roomId} · SSID: ${tel.ssid}${tel.alwaysOn ? ' (Always On)' : ''}`
      );
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
    setBusy('');
  }

  async function scanNearbyRooms() {
    setErr('');
    setScanning(true);
    try {
      const found = await invoke<DiscoveredRoom[]>('scan_rooms');
      setRooms(found);
      if (found.length === 0) {
        setErr('No nearby ClipRoom hosts found yet. Make sure host Wi-Fi/BLE is active, or tick LAN mode.');
      }
    } catch (e) {
      setRooms([]);
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      // Stop passive BLE watcher right after scan completes to save guest battery
      stopGuestScan();
      setScanning(false);
    }
  }

  async function joinRoom() {
    setErr('');
    stopGuestScan();
    nameR.current = name.trim() || 'Guest';
    const cleanHost = hostIp.trim() || '192.168.137.1';
    const cleanRid = roomIdIn.trim().toUpperCase();
    try {
      if (!skipWifi) {
        setBusy(`Connecting to Wi-Fi burst${cleanRid ? ` for room ${cleanRid}` : ''}…`);
        const joinedSsid = await invoke<string>('join_wifi', {
          roomId: cleanRid || null,
          pin: pinIn,
          nonce: nonceIn && nonceIn !== '0000' ? nonceIn : null,
        });
        setBusy(`Connected to ${joinedSsid}, opening room socket…`);
      }
      let lastErr: unknown = new Error('Could not connect');
      for (let i = 1; i <= 8; i++) {
        setBusy(`Handshaking with host (${i}/8)…`);
        try {
          await connect(cleanHost, pinIn);
          activeJoinParams.current = { host: cleanHost, code: pinIn, roomId: cleanRid, skipWifi };
          await enter(pinIn, false);
          setBusy('');
          return;
        } catch (e) {
          lastErr = e;
          if (/PIN|attempts/.test(String(e))) break;
          await sleep(1400);
        }
      }
      throw lastErr;
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
    setBusy('');
  }

  async function leave() {
    reconnectAbort.current = true;
    reconnecting.current = false;
    activeJoinParams.current = null;
    roomKeyR.current = null;
    stopGuestScan();
    const s = ws.current;
    ws.current = null;
    if (s) {
      s.onclose = null;
      s.close();
    }
    if (isHostR.current) {
      try {
        await invoke('close_room');
      } catch { }
    }
    inc.current.clear();
    revokeAllBlobs();
    setPeers([]);
    setMsgs([]);
    setRadio(null);
    radioR.current = null;
    setAuto(false);
    setConnState('disconnected');
    setScreen('lobby');
    screenR.current = 'lobby';
  }

  function clearStream() {
    revokeAllBlobs();
    setMsgs([{ key: crypto.randomUUID(), sys: true, to: 'ALL', t: clock(), text: 'Cleared local room history.' }]);
  }

  async function ensureBurstAwake() {
    if (!isHostR.current) return;
    try {
      const prevEpoch = radioR.current?.burstEpoch ?? 0;
      const tel = await invoke<RadioTelemetry>('wake_wifi_burst');
      setRadio(tel);
      radioR.current = tel;
      if (tel.burstEpoch > prevEpoch && !tel.apError) {
        sys(`Wi-Fi Burst #${tel.burstEpoch} awake → New SSID: ${tel.ssid}`);
      }
    } catch { }
  }

  async function share(text: string, isSecret: boolean): Promise<boolean> {
    if (!text) return false;
    if (ws.current?.readyState !== WebSocket.OPEN) {
      flash('Not connected — wait for reconnect');
      return false;
    }
    await ensureBurstAwake();
    if (ws.current?.readyState !== WebSocket.OPEN) {
      flash('Socket closed while sending');
      return false;
    }
    const msgId = crypto.randomUUID();
    let payload: Record<string, unknown> = {
      type: 'CLIPBOARD_MSG',
      msgId,
      senderId: me.current,
      senderName: nameR.current,
      targetId: tgt.current,
      isSecret,
      timestamp: Date.now(),
    };
    let enc = false;
    if (roomKeyR.current) {
      const { iv, ct } = await encryptText(roomKeyR.current, text);
      payload = { ...payload, enc: true, iv, ct };
      enc = true;
    } else {
      payload = { ...payload, text };
    }
    ws.current.send(JSON.stringify(payload));
    add({ key: msgId, me: true, to: tgt.current, text, secret: isSecret, enc });
    return true;
  }

  async function send() {
    const trimmed = draft.trim();
    if (!trimmed) return;
    const ok = await share(trimmed, secret);
    if (ok) {
      setDraft('');
      setSecret(false);
    }
  }

  async function sendFile(f: File) {
    const s = ws.current;
    if (!s || s.readyState !== WebSocket.OPEN) {
      flash('Not connected — cannot send file');
      return;
    }
    if (f.size > MAX_FILE_BYTES) {
      flash(`File too large (max ${MAX_FILE_BYTES / (1024 * 1024)} MB)`);
      return;
    }
    await ensureBurstAwake();
    if (s.readyState !== WebSocket.OPEN) {
      flash('Connection lost before transfer started');
      return;
    }
    const fullBuf = await f.arrayBuffer();
    const sha = hex(await crypto.subtle.digest('SHA-256', fullBuf));
    const idb = crypto.getRandomValues(new Uint8Array(16));
    const fid = hex(idb);
    const isImage = f.type.startsWith('image/') || isImgName(f.name);
    let previewUrl: string | undefined;
    if (isImage) {
      previewUrl = URL.createObjectURL(new Blob([fullBuf], { type: f.type || 'image/png' }));
      blobUrls.current.push(previewUrl);
    }
    s.send(
      JSON.stringify({
        type: 'FILE_OFFER',
        fileId: fid,
        senderName: nameR.current,
        targetId: tgt.current,
        fileName: f.name,
        fileSize: f.size,
        sha256: sha,
      })
    );
    add({
      key: fid,
      me: true,
      to: tgt.current,
      file: { name: f.name, size: f.size, pct: 0, sha: sha.slice(0, 12) + '…', isImage, url: previewUrl },
    });
    let pct = 0;
    for (let o = 0; o === 0 || o < fullBuf.byteLength; o += CHUNK) {
      if (s.readyState !== WebSocket.OPEN) {
        patch(fid, { ok: false, err: 'Disconnected mid-transfer' });
        return;
      }
      while (s.bufferedAmount > 1 << 20) await sleep(15);
      const c = new Uint8Array(fullBuf, o, Math.min(CHUNK, fullBuf.byteLength - o));
      const fr = new Uint8Array(16 + c.length);
      fr.set(idb);
      fr.set(c, 16);
      s.send(fr);
      const p = Math.floor((Math.min(o + CHUNK, fullBuf.byteLength) / Math.max(1, fullBuf.byteLength)) * 100);
      if (p !== pct) {
        pct = p;
        patch(fid, { pct });
      }
    }
    patch(fid, { pct: 100, ok: true });
  }

  function handlePaste(e: React.ClipboardEvent<HTMLInputElement>) {
    const items = e.clipboardData?.items;
    if (!items) return;
    for (let i = 0; i < items.length; i++) {
      const it = items[i];
      if (it.type.startsWith('image/')) {
        const blob = it.getAsFile();
        if (blob) {
          e.preventDefault();
          const ext = it.type.split('/')[1]?.replace('jpeg', 'jpg') || 'png';
          const stamp = new Date().toTimeString().slice(0, 8).replace(/:/g, '');
          const imgFile = new File([blob], `screenshot-${stamp}.${ext}`, { type: it.type });
          sendFile(imgFile);
          return;
        }
      }
    }
  }

  function toggleAutoSync() {
    if (!auto) {
      setAuto(true);
      flash('Auto-sync ON: anything you copy (including passwords) is shared with the room', 3200);
    } else {
      setAuto(false);
      flash('Auto-sync OFF');
    }
  }

  useEffect(() => {
    autoR.current = auto;
    if (!auto || screen !== 'room') return;
    readText()
      .then((t) => {
        last.current = t || '';
      })
      .catch(() => { });
    const id = setInterval(async () => {
      if (writingClip.current) return;
      try {
        const c = await readText();
        if (!writingClip.current && c && c !== last.current) {
          last.current = c;
          share(c, false);
        }
      } catch { }
    }, 800);
    return () => clearInterval(id);
  }, [auto, screen]);

  const nameOf = (id: string) => (id === 'ALL' ? 'Everyone' : peers.find((p) => p.id === id)?.name ?? 'peer');

  if (screen === 'lobby') {
    return (
      <div className="lobby">
        <h1>ClipRoom</h1>
        <p
          className="sub"
          style={{ cursor: 'pointer', userSelect: 'none' }}
          title="Click for another one"
          onClick={() => setTagline((prev) => pickTagline(prev))}
        >
          {tagline}
        </p>
        <div className="card">
          <input
            className="t"
            placeholder="Your display name"
            maxLength={16}
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
          <div className="tabs">
            <button
              className={tab === 'host' ? 'on' : ''}
              onClick={() => {
                stopGuestScan();
                setTab('host');
              }}
            >
              Host a room
            </button>
            <button className={tab === 'join' ? 'on' : ''} onClick={() => setTab('join')}>
              Join a room
            </button>
          </div>
          {tab === 'host' ? (
            <>
              <label className="fmeta row-between">
                <span>Wi-Fi auto-sleep timer (when alone):</span>
                <select
                  className="sel-box"
                  value={cooldown}
                  disabled={alwaysOnPref}
                  onChange={(e) => setCooldown(Number(e.target.value))}
                >
                  <option value={10}>10 sec</option>
                  <option value={15}>15 sec</option>
                  <option value={30}>30 sec</option>
                  <option value={60}>60 sec</option>
                </select>
              </label>
              <label className="fmeta">
                <input
                  type="checkbox"
                  checked={alwaysOnPref}
                  onChange={(e) => setAlwaysOnPref(e.target.checked)}
                />{' '}
                Keep Wi-Fi always on (disable auto-sleep)
              </label>
              <button className="btn" disabled={!!busy} onClick={hostRoom}>
                Host offline room
              </button>
            </>
          ) : (
            <>
              <div>
                {rooms.map((r) => (
                  <button
                    key={r.roomId + r.source}
                    className={'net' + (roomIdIn === r.roomId ? ' sel' : '')}
                    onClick={() => {
                      setRoomIdIn(r.roomId);
                      setNonceIn(r.burstActive && r.burstNonce !== '0000' ? r.burstNonce : '');
                      if (!r.burstActive) {
                        setErr(`Room ${r.roomId} is in BLE Standby — ask host to wake Wi-Fi before joining.`);
                      } else {
                        setErr('');
                      }
                    }}
                  >
                    <b>{r.ssid}</b> · <small>{r.source} ({r.signal})</small>
                  </button>
                ))}
              </div>
              <button className="btn ghost" disabled={scanning || !!busy} onClick={scanNearbyRooms}>
                {scanning ? 'Scanning BLE & Wi-Fi Direct…' : 'Scan BLE & Wi-Fi Direct rooms'}
              </button>
              {!skipWifi && (
                <input
                  className="t mono"
                  maxLength={4}
                  placeholder="Room ID (4 hex, auto-filled by Scan)"
                  value={roomIdIn}
                  onChange={(e) => {
                    setRoomIdIn(e.target.value.replace(/[^0-9a-fA-F]/g, '').toUpperCase());
                    setNonceIn('');
                  }}
                />
              )}
              <input
                className="t mono"
                inputMode="numeric"
                maxLength={6}
                placeholder="Secret 6-digit PIN (from host)"
                value={pinIn}
                onChange={(e) => setPinIn(e.target.value.replace(/\D/g, ''))}
              />
              <input
                className="t mono"
                placeholder="Host IP"
                value={hostIp}
                onChange={(e) => setHostIp(e.target.value)}
              />
              <label className="fmeta">
                <input type="checkbox" checked={skipWifi} onChange={(e) => setSkip(e.target.checked)} /> Already on host
                network (LAN / skip Wi-Fi join)
              </label>
              <button className="btn" disabled={!!busy || pinIn.length !== 6} onClick={joinRoom}>
                Join room
              </button>
            </>
          )}
          {busy && <div className="fmeta">{busy}</div>}
          {err && <div className="err">{err}</div>}
        </div>
        <footer className="dev-footer">
          Developed by <b>{DEV_NAME}</b>{' '}
          <button
            type="button"
            className="egg-link"
            onClick={() => setEgg(pickSanskritJoke())}
          >
            using Sanskrit
          </button>
        </footer>
        {egg && (
          <div className="egg-page" onClick={() => setEgg(null)}>
            <div className="egg-card" onClick={(e) => e.stopPropagation()}>
              <div className="egg-tag mono">SANSKRIT COMPILER v0.0.0</div>
              <h2 className="egg-text">{egg}</h2>
              <div className="egg-actions">
                <button
                  type="button"
                  className="btn"
                  onClick={() => setEgg(null)}
                >
                  Wapas Jao
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="room">
      <aside className="side">
        <div className="top">
          <div className="fmeta">Secret Room PIN</div>
          <div className="code mono">{pin}</div>
          {isHost && radio && (
            <div className="eco-box">
              <div className={'eco-pill ' + (radio.wifiBurstActive ? 'burst' : 'sleep')}>
                {radio.wifiBurstActive
                  ? radio.alwaysOn
                    ? 'Wi-Fi Always On'
                    : radio.connectedGuests > 0
                      ? `Wi-Fi Active (${radio.connectedGuests} guest${radio.connectedGuests > 1 ? 's' : ''})`
                      : `Wi-Fi Burst #${radio.burstEpoch} (${radio.secondsRemaining}s)`
                  : 'BLE Eco Standby (Wi-Fi Off)'}
              </div>
              <div className="fmeta mono" style={{ marginTop: 6 }}>
                Room ID: {radio.roomId} · IP: {radio.ip}
              </div>
              <div className="fmeta mono">
                {radio.wifiBurstActive ? `SSID: ${radio.ssid}` : 'Hotspot sleeping to save battery'}
              </div>
              {radio.wifiBurstActive && radio.passphrase && (
                <div className="fmeta mono">Key: {radio.passphrase}</div>
              )}
              <div className="eco-actions">
                <button
                  className={'mini-btn' + (radio.alwaysOn ? ' em' : '')}
                  onClick={async () => {
                    const tel = await invoke<RadioTelemetry>('set_wifi_always_on', { enabled: !radio.alwaysOn });
                    setRadio(tel);
                    radioR.current = tel;
                  }}
                >
                  {radio.alwaysOn ? 'Always On ✓' : 'Keep On'}
                </button>
                {radio.wifiBurstActive ? (
                  <button
                    className="mini-btn"
                    onClick={async () => {
                      const tel = await invoke<RadioTelemetry>('sleep_wifi_now');
                      setRadio(tel);
                      radioR.current = tel;
                    }}
                  >
                    Sleep Wi-Fi
                  </button>
                ) : (
                  <button className="mini-btn em" onClick={ensureBurstAwake}>
                    Wake New SSID
                  </button>
                )}
              </div>
              {!radio.alwaysOn && (
                <label className="fmeta row-between" style={{ marginTop: 8 }}>
                  <span>Idle sleep:</span>
                  <select
                    className="sel-box"
                    value={radio.cooldownSecs}
                    onChange={async (e) => {
                      const tel = await invoke<RadioTelemetry>('set_burst_cooldown', { seconds: Number(e.target.value) });
                      setRadio(tel);
                      radioR.current = tel;
                    }}
                  >
                    <option value={10}>10s</option>
                    <option value={15}>15s</option>
                    <option value={30}>30s</option>
                    <option value={60}>60s</option>
                    <option value={120}>2m</option>
                  </select>
                </label>
              )}
            </div>
          )}
          {!isHost && (
            <div className="fmeta">
              {connState === 'connected'
                ? `Connected to host · ${hostIp}:8765`
                : connState === 'reconnecting'
                  ? 'Reconnecting to host…'
                  : 'Disconnected from host'}
            </div>
          )}
        </div>

        <div className="peers">
          <button className={'peer' + (target === 'ALL' ? ' on' : '')} onClick={() => pick('ALL')}>
            <div className="av">★</div>
            <div className="pi">
              <b>Everyone</b>
              <small>Broadcast to room</small>
            </div>
          </button>
          {peers.map((p) => (
            <button key={p.id} className={'peer' + (target === p.id ? ' on' : '')} onClick={() => pick(p.id)}>
              <div className="av">{p.name[0] || '?'}</div>
              <div className="pi">
                <b>{p.name}</b>
                <small className="mono">{p.pingMs} ms</small>
              </div>
              <span className={'badge ' + p.signal}>{p.signal}</span>
            </button>
          ))}
        </div>
      </aside>

      <section
        className={'main' + (drop ? ' drop' : '')}
        onDragOver={(e) => {
          e.preventDefault();
          setDrop(true);
        }}
        onDragLeave={() => setDrop(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDrop(false);
          const f = e.dataTransfer.files[0];
          if (f) sendFile(f);
        }}
      >
        <div className="head">
          <h3>Room workspace</h3>
          {!isHost && connState !== 'connected' && (
            <button className="mini-btn em" disabled={connState === 'reconnecting'} onClick={autoReconnectGuest}>
              {connState === 'reconnecting' ? 'Reconnecting…' : 'Reconnect'}
            </button>
          )}
          <button
            className={'sw' + (auto ? ' on' : '')}
            title="Warning: shares anything you copy (including passwords) while enabled"
            onClick={toggleAutoSync}
          >
            Auto-sync clipboard
            <i />
          </button>
          <button className="btn ghost" title="Clear local messages" onClick={clearStream}>
            Clear
          </button>
          <button className="btn ghost" onClick={leave}>
            {isHost ? 'Close room' : 'Leave room'}
          </button>
        </div>

        {auto && (
          <div className="auto-warn">
            Auto-sync is active — anything you copy (including passwords) is automatically sent to{' '}
            <b>{nameOf(target)}</b>.
          </div>
        )}

        <div className="stream">
          {msgs.map((m) =>
            m.sys ? (
              <div key={m.key} className="b sys">
                {m.text}
              </div>
            ) : (
              <div
                key={m.key}
                className={'b' + (m.me ? ' me' : '')}
                onClick={() => m.text && copySecretAware(m.text, m.secret)}
              >
                <div className="who">
                  {m.me ? `You → ${nameOf(m.to)}` : `${m.from} → ${m.to === 'ALL' ? 'Everyone' : 'You'}`} · {m.t}
                  {m.enc && ' · E2EE'}
                </div>
                {m.secret && <div className="lock">Sensitive: clipboard clears after 30 s</div>}
                {m.text}
                {m.file && (
                  <>
                    <b>{m.file.name}</b>
                    {m.file.isImage && m.file.url && m.file.ok !== false && (
                      <img className="img-preview" src={m.file.url} alt={m.file.name} />
                    )}
                    <div className="bar">
                      <span style={{ width: m.file.pct + '%' }} />
                    </div>
                    <div className="fmeta">
                      {fmt(m.file.size)} ·{' '}
                      {m.file.err
                        ? m.file.err
                        : m.file.pct < 100
                          ? m.file.pct + '%'
                          : m.file.ok === false
                            ? 'SHA-256 mismatch, discard'
                            : 'Verified ' + (m.file.sha ?? '')}
                      {m.file.url && m.file.ok && (
                        <>
                          {' '}
                          ·{' '}
                          <a href={m.file.url} download={m.file.name} onClick={(e) => e.stopPropagation()}>
                            Save file
                          </a>
                        </>
                      )}
                    </div>
                  </>
                )}
              </div>
            )
          )}
          <div ref={endRef} />
        </div>

        <div className="comp">
          <div className="tgt">
            {target === 'ALL' ? (
              <>
                Sending to <b>Everyone</b>
              </>
            ) : (
              <>
                Direct: only <b>{nameOf(target)}</b> receives this
              </>
            )}
          </div>
          <div className="row">
            <button className="ic" title="Attach file (max 500 MB)" onClick={() => fileIn.current?.click()}>
              ＋
            </button>
            <input
              ref={fileIn}
              type="file"
              hidden
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) sendFile(f);
                e.target.value = '';
              }}
            />
            <input
              className="t"
              placeholder="Type, paste code, or Ctrl+V a screenshot"
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              onPaste={handlePaste}
              onKeyDown={(e) => e.key === 'Enter' && send()}
            />
            <button
              className={'ic' + (secret ? ' on' : '')}
              title="Mark as sensitive (30s auto-wipe)"
              onClick={() => setSecret(!secret)}
            >
              🔒
            </button>
            <button className="btn" onClick={send}>
              Send
            </button>
          </div>
        </div>
      </section>
      {toast && <div className="toast">{toast}</div>}
    </div>
  );
}
