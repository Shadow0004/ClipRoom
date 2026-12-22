import QRCode from 'qrcode';
import { Sha256 } from './sha256';
import { openSink, freeSpace, purgeStore, type Sink } from './diskstore';
import { useEffect, useRef, useState } from 'react';
import { invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { nextLocaleSlot, getLocaleLabel } from './localePack';
import { readText, writeText, clear } from '@tauri-apps/plugin-clipboard-manager';

type Sig = 'High' | 'Mid' | 'Low';
type Peer = { id: string; name: string; pingMs: number; signal: Sig; web?: boolean; mobile?: boolean };
type NetworkDiagnostics = {
  lanIp: string | null;
  p2pIp: string | null;
  broadcastAddrs: string[];
  currentWifi: string | null;
  wifiAdapterCount: number;
  dualInterfaceReady: boolean;
  wifiDirectSupported: boolean;
  mobileHotspotActive: boolean;
  wifiDirectActive: boolean;
  bleAvailable: boolean;
  bleStatus: string;
  hubActive: boolean;
  wsPort: number;
  udpDiscoveryPort: number;
};
type FileInfo = {
  name: string;
  size: number;
  pct: number;
  sha?: string;
  url?: string;
  ok?: boolean;
  err?: string;
  isImage?: boolean;
  delivered?: boolean;
  acks?: string[];
  expectedAcks?: number;
};
type Msg = {
  key: string;
  sys?: boolean;
  me?: boolean;
  from?: string;
  to: string;
  text?: string;
  secret?: boolean;
  ttlSecs?: number;
  expiresAt?: number;
  enc?: boolean;
  file?: FileInfo;
  t: string;
};
type ThemeMode = 'solid' | 'wallpaper' | 'translucent';
type ThemeConfig = {
  mode: ThemeMode;
  primary: string;
  accent: string;
  dim: number;
};
const DEFAULT_THEME: ThemeConfig = { mode: 'solid', primary: '#000000', accent: '#10b981', dim: 0.62 };

function hexToRgb(hexColor: string): [number, number, number] {
  const clean = hexColor.replace('#', '').trim();
  if (!/^[0-9a-fA-F]{6}$/.test(clean)) return [16, 185, 129];
  return [
    parseInt(clean.slice(0, 2), 16),
    parseInt(clean.slice(2, 4), 16),
    parseInt(clean.slice(4, 6), 16),
  ];
}

function loadSavedTheme(): ThemeConfig {
  try {
    const raw = localStorage.getItem('cliproom_theme_v1');
    if (!raw) return DEFAULT_THEME;
    const p = JSON.parse(raw) as Partial<ThemeConfig>;
    return {
      mode: p.mode === 'wallpaper' || p.mode === 'translucent' ? p.mode : 'solid',
      primary: typeof p.primary === 'string' && /^#[0-9a-fA-F]{6}$/.test(p.primary) ? p.primary : DEFAULT_THEME.primary,
      accent: typeof p.accent === 'string' && /^#[0-9a-fA-F]{6}$/.test(p.accent) ? p.accent : DEFAULT_THEME.accent,
      dim: typeof p.dim === 'number' && p.dim >= 0.15 && p.dim <= 0.92 ? p.dim : DEFAULT_THEME.dim,
    };
  } catch {
    return DEFAULT_THEME;
  }
}
type RadioTelemetry = {
  roomId: string;
  pin: string;
  ip: string;
  lanIp: string | null;
  staticWifi: boolean;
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
  transportMode?: string;
};
type TransportMode = 'auto' | 'internet_sharing' | 'wifi_direct' | 'lan_only';
type DiscoveredRoom = {
  roomId: string;
  ssid: string;
  source: string;
  signal: Sig;
  burstActive: boolean;
  staticWifi?: boolean;
  burstNonce: string;
  lanIp?: string | null;
};
type Incoming = {
  got: number; size: number; pct: number; name: string; from: string;
  sink: Sink; hasher: Sha256; expect: string; local: string; full: boolean; file?: Blob;
  encrypted?: boolean;
};
type ConnState = 'connected' | 'reconnecting' | 'disconnected';

const hex = (b: ArrayBuffer | Uint8Array) =>
  Array.from(b instanceof Uint8Array ? b : new Uint8Array(b), (x) => x.toString(16).padStart(2, '0')).join('');
const clock = () => new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
const fmt = (n: number) => (n > 1e6 ? (n / 1e6).toFixed(1) + ' MB' : n > 1e3 ? (n / 1e3).toFixed(0) + ' KB' : n + ' B');
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const isImgName = (name: string) => /\.(png|jpe?g|gif|webp|bmp|svg)$/i.test(name);
const CHUNK = 64 * 1024;
const MAX_FILE_BYTES = 64 * 1024 * 1024 * 1024; // 64 GB sanity cap (matches hub.rs); real limit = free disk space
const IMG_PREVIEW_MAX = 25 * 1024 * 1024; // only preview small images
const READ_CHUNK = 1 << 20; // stream the source file in 1 MB reads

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

function computeAuthProof(nonce: string, pin: string): string {
  const h = new Sha256();
  h.update(new TextEncoder().encode(`cliproom:auth:v3:${nonce}:${pin.toUpperCase()}`));
  return h.hex();
}

async function deriveRoomKey(pin: string, roomSalt?: string): Promise<CryptoKey | null> {
  if (!crypto?.subtle?.importKey || !crypto?.subtle?.deriveKey) return null;
  try {
    const norm = pin.toUpperCase();
    const enc = new TextEncoder();
    const saltStr = roomSalt ? `cliproom-salt-v3:${roomSalt}` : `cliproom-salt-v2:${norm}`;
    const base = await crypto.subtle.importKey('raw', enc.encode(`cliproom:e2ee:${norm}`), 'PBKDF2', false, ['deriveKey']);
    return await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: enc.encode(saltStr), iterations: 100_000, hash: 'SHA-256' },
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
  const ctBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as Uint8Array<ArrayBuffer> },
    key,
    new TextEncoder().encode(plaintext) as Uint8Array<ArrayBuffer>
  );
  return { iv: toB64(iv), ct: toB64(new Uint8Array(ctBuf)) };
}

async function decryptText(key: CryptoKey, ivB64: string, ctB64: string): Promise<string> {
  const ptBuf = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: fromB64(ivB64) as Uint8Array<ArrayBuffer> },
    key,
    fromB64(ctB64) as Uint8Array<ArrayBuffer>
  );
  return new TextDecoder().decode(ptBuf);
}

async function encryptBytes(key: CryptoKey, plain: Uint8Array): Promise<Uint8Array> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ctBuf = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv as Uint8Array<ArrayBuffer> },
    key,
    plain as Uint8Array<ArrayBuffer>
  );
  const ct = new Uint8Array(ctBuf);
  const out = new Uint8Array(12 + ct.length);
  out.set(iv, 0);
  out.set(ct, 12);
  return out;
}

async function decryptBytes(key: CryptoKey, box: Uint8Array): Promise<Uint8Array> {
  if (box.length < 28) throw new Error('Encrypted chunk too short');
  const iv = box.subarray(0, 12);
  const ct = box.subarray(12);
  const ptBuf = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: iv as Uint8Array<ArrayBuffer> },
    key,
    ct as Uint8Array<ArrayBuffer>
  );
  return new Uint8Array(ptBuf);
}

const APP_VERSION = "0.7.2";
const GITHUB_REPO = "Shadow0004/ClipRoom";
const UPDATE_API_URL = `https://api.github.com/repos/${GITHUB_REPO}/releases/latest`;
const RELEASES_PAGE_URL = `https://github.com/${GITHUB_REPO}/releases/latest`;

type UpdateInfo = {
  version: string;
  title: string;
  downloadUrl: string;
  releaseUrl: string;
};

function parseSemver(raw: string): [number, number, number] | null {
  const cleaned = raw.trim().replace(/^[vV]/, '').split('-')[0];
  const parts = cleaned.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length < 2 || parts.some((n) => !Number.isFinite(n) || n < 0)) return null;
  return [parts[0] ?? 0, parts[1] ?? 0, parts[2] ?? 0];
}

function isNewerVersion(latest: string, current: string): boolean {
  const a = parseSemver(latest);
  const b = parseSemver(current);
  if (!a || !b) return false;
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return a[i] > b[i];
  }
  return false;
}
const DEV_NAME = "Arijeet";

export default function App() {
  const [screen, setScreen] = useState<'lobby' | 'room'>('lobby');
  const [heroCopy] = useState(() => nextLocaleSlot('a'));
  const [localeNote, setLocaleNote] = useState<string | null>(null);
  const [tab, setTab] = useState<'host' | 'join'>('host');
  const [rememberName, setRememberName] = useState(() => localStorage.getItem('cliproom_remember_name') === '1');
  const [name, setName] = useState(() =>
    localStorage.getItem('cliproom_remember_name') === '1'
      ? localStorage.getItem('cliproom_saved_name') ?? ''
      : ''
  );
  const [roomIdIn, setRoomIdIn] = useState('');
  const [pinIn, setPinIn] = useState('');
  const [nonceIn, setNonceIn] = useState('');
  const [hostIp, setHostIp] = useState('192.168.137.1');
  const [discoveredLanIp, setDiscoveredLanIp] = useState('');
  const [skipWifi, setSkip] = useState(false);
  const [alwaysOnPref, setAlwaysOnPref] = useState(false);
  const [staticWifi, setStaticWifi] = useState(() => localStorage.getItem('cliproom_static_wifi') === '1');
  const [customSsid, setCustomSsid] = useState(() => localStorage.getItem('cliproom_static_ssid') ?? '');
  const [customKey, setCustomKey] = useState(() => localStorage.getItem('cliproom_static_key') ?? '');
  const [showPasteMeta, setShowPasteMeta] = useState(false);
  const [pasteMetaIn, setPasteMetaIn] = useState('');
  const [showQr, setShowQr] = useState(false);
  const [qrTab, setQrTab] = useState<'wifi' | 'app' | 'room' | 'lan'>('app');
  const [qrUri, setQrUri] = useState('');
  const [fileQueue, setFileQueue] = useState<File[]>([]);
  const fileQueueR = useRef<File[]>([]);
  const drainingQueueR = useRef(false);
  const [lightboxImg, setLightboxImg] = useState<{ key: string; url: string; name: string } | null>(null);
  const [showDiag, setShowDiag] = useState(false);
  const [diagData, setDiagData] = useState<NetworkDiagnostics | null>(null);
  const [diagBusy, setDiagBusy] = useState(false);
  const lastSeqR = useRef(0);
  const [qrSvg, setQrSvg] = useState('');
  const [rooms, setRooms] = useState<DiscoveredRoom[]>([]);
  const [scanning, setScanning] = useState(false);
  const [busy, setBusy] = useState('');
  const [err, setErr] = useState('');
  const [radio, setRadio] = useState<RadioTelemetry | null>(null);
  const [cooldown, setCooldown] = useState(15);
  const [isHost, setIsHost] = useState(false);
  const [pin, setPin] = useState('');
  const [peers, setPeers] = useState<Peer[]>([]);
  const [mePeer, setMePeer] = useState<Peer | null>(null);
  const [showSettings, setShowSettings] = useState(false);
  const [transportMode, setTransportMode] = useState<TransportMode>(() => {
    const v = localStorage.getItem('cliproom_transport_mode');
    return v === 'internet_sharing' || v === 'wifi_direct' || v === 'lan_only' ? v : 'auto';
  });
  const [askWifiSwitch, setAskWifiSwitch] = useState<boolean>(() => localStorage.getItem('cliproom_ask_wifi_switch') !== '0');
  const [wifiSwitchPrompt, setWifiSwitchPrompt] = useState<{ roomLabel: string; resolve: (ok: boolean) => void } | null>(null);
  const [theme, setTheme] = useState<ThemeConfig>(() => loadSavedTheme());
  const [wallpaperUrl, setWallpaperUrl] = useState<string>(() => localStorage.getItem('cliproom_theme_wp') ?? '');
  const [secretTtl, setSecretTtl] = useState<number>(() => {
    const n = Number(localStorage.getItem('cliproom_secret_ttl') ?? '30');
    return Number.isFinite(n) && n >= 5 && n <= 300 ? n : 30;
  });
  const [nowTick, setNowTick] = useState(() => Date.now());
  const [editingName, setEditingName] = useState(false);
  const [renameDraft, setRenameDraft] = useState('');
  const [updateInfo, setUpdateInfo] = useState<UpdateInfo | null>(null);
  const [updateDismissed, setUpdateDismissed] = useState(false);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [updateStatus, setUpdateStatus] = useState('');
  const [installingUpdate, setInstallingUpdate] = useState(false);
  const [updateInstallErr, setUpdateInstallErr] = useState('');
  const [updateProgress, setUpdateProgress] = useState<{ downloaded: number; total: number; percent: number; stage: string } | null>(null);
  const updateCheckedOk = useRef(false);
  const [saveDir, setSaveDir] = useState(() => localStorage.getItem('cliproom_save_dir') ?? '');
  const [defaultSaveDir, setDefaultSaveDir] = useState('');
  const [msgs, setMsgs] = useState<Msg[]>([]);
  const [target, setTarget] = useState('ALL');
  const [auto, setAuto] = useState(false);
  const [secret, setSecret] = useState(false);
  const [draft, setDraft] = useState('');
  const [toast, setToast] = useState('');
  const [confirmClear, setConfirmClear] = useState(false);
  const [confirmClose, setConfirmClose] = useState(false);
  const [undoItem, setUndoItem] = useState<{ text: string; secret: boolean; to: string } | null>(null);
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
  const fileBlobs = useRef(new Map<string, Blob>());
  const seenMsgIds = useRef<Set<string>>(new Set());
  const abortedFiles = useRef<Set<string>>(new Set());
  const frameQ = useRef<Promise<void>>(Promise.resolve());
  const hasWebPeer = useRef(false);
  useEffect(() => {
    void purgeStore(); // clear leftovers from a previous crashed session
    invoke<string>('get_default_save_dir').then((d) => setDefaultSaveDir(d)).catch(() => { });
  }, []);

  // Apply user theme (Primary color, Secondary accent/border, Wallpaper or Translucent mode)
  useEffect(() => {
    const root = document.documentElement;
    const [pr, pg, pb] = hexToRgb(theme.primary);
    const [ar, ag, ab] = hexToRgb(theme.accent);
    const panelSolid = `rgb(${Math.min(255, pr + 10)}, ${Math.min(255, pg + 10)}, ${Math.min(255, pb + 13)})`;
    root.style.setProperty('--bg', theme.primary);
    root.style.setProperty('--em', theme.accent);
    root.style.setProperty('--line', `rgba(${ar}, ${ag}, ${ab}, 0.34)`);
    root.style.setProperty('--me-bg', `rgba(${ar}, ${ag}, ${ab}, 0.24)`);
    root.style.setProperty('--me-line', `rgba(${ar}, ${ag}, ${ab}, 0.55)`);
    root.style.setProperty('--wp-dim', String(theme.dim));
    if (theme.mode === 'translucent') {
      root.style.setProperty('--panel', `rgba(${pr}, ${pg}, ${pb}, 0.52)`);
      root.style.setProperty('--wp-img', 'none');
    } else if (theme.mode === 'wallpaper' && wallpaperUrl) {
      root.style.setProperty('--panel', `rgba(${pr}, ${pg}, ${pb}, 0.72)`);
      root.style.setProperty('--wp-img', `url("${wallpaperUrl}")`);
    } else {
      root.style.setProperty('--panel', panelSolid);
      root.style.setProperty('--wp-img', 'none');
    }
    document.body.classList.toggle('theme-wallpaper', theme.mode === 'wallpaper' && !!wallpaperUrl);
    document.body.classList.toggle('theme-translucent', theme.mode === 'translucent');
    try {
      localStorage.setItem('cliproom_theme_v1', JSON.stringify(theme));
    } catch { }
  }, [theme, wallpaperUrl]);

  // Live countdown & universal auto-delete for expired sensitive messages
  useEffect(() => {
    const hasExpiring = msgs.some((m) => typeof m.expiresAt === 'number');
    if (!hasExpiring) return;
    const id = window.setInterval(() => {
      const now = Date.now();
      setNowTick(now);
      setMsgs((prev) => {
        const expired = prev.filter((m) => typeof m.expiresAt === 'number' && now >= m.expiresAt);
        if (expired.length === 0) return prev;
        for (const m of expired) {
          seenMsgIds.current.delete(m.key);
          if (m.me && ws.current?.readyState === WebSocket.OPEN) {
            try {
              ws.current.send(JSON.stringify({ type: 'DELETE_MSG', msgId: m.key }));
            } catch { }
          }
          if (m.text) {
            const secretText = m.text;
            readText()
              .then((cur) => {
                if (cur === secretText) {
                  writingClip.current = true;
                  return clear().finally(() => {
                    last.current = '';
                    writingClip.current = false;
                  });
                }
              })
              .catch(() => { });
          }
        }
        return prev.filter((m) => !(typeof m.expiresAt === 'number' && now >= m.expiresAt));
      });
    }, 1000);
    return () => window.clearInterval(id);
  }, [msgs]);
  const toastTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const reconnectAbort = useRef(false);
  const connGen = useRef(0);
  const reconnecting = useRef(false);
  const activeJoinParams = useRef<{ host: string; code: string; roomId: string; skipWifi: boolean } | null>(null);
  const fileIn = useRef<HTMLInputElement>(null);
  const draftRef = useRef<HTMLTextAreaElement>(null);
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
    setUndoItem(null);
    setToast(t);
    toastTimer.current = setTimeout(() => {
      setToast('');
      toastTimer.current = null;
    }, ms);
  };
  const msgsR = useRef<Msg[]>([]);
  msgsR.current = msgs;
  const add = (m: Omit<Msg, 't'>) =>
    setMsgs((l) => (l.some((x) => x.key === m.key) ? l : [...l, { ...m, t: clock() }]));
  const sys = (text: string) => add({ key: crypto.randomUUID(), sys: true, to: 'ALL', text });
  const patch = (key: string, f: Partial<FileInfo>) =>
    setMsgs((l) => l.map((x) => (x.key === key && x.file ? { ...x, file: { ...x.file, ...f } } : x)));

  useEffect(() => {
    endRef.current?.scrollIntoView();
  }, [msgs]);

  useEffect(() => {
    if (!showQr || !radio) {
      setQrSvg('');
      setQrUri('');
      return;
    }
    let payload = '';
    if (qrTab === 'wifi') {
      const esc = (v: string) => v.replace(/([\\;,:"])/g, '\\$1');
      payload = `WIFI:T:WPA;S:${esc(radio.ssid)};P:${esc(radio.passphrase)};;`;
    } else if (qrTab === 'app') {
      const primary = radio.lanIp || radio.ip;
      const params = new URLSearchParams({
        v: '2',
        host: primary,
        port: '8765',
        room: radio.roomId || '',
        pin,
      });
      if (radio.lanIp && radio.ip && radio.lanIp !== radio.ip) params.set('alt', radio.ip);
      if (radio.wifiBurstActive && radio.ssid) {
        params.set('ssid', radio.ssid);
        if (radio.passphrase) params.set('pass', radio.passphrase);
      }
      payload = `cliproom://join?${params.toString()}`;
    } else if (qrTab === 'lan' && radio.lanIp) {
      payload = `http://${radio.lanIp}:8765/?pin=${pin}`;
    } else {
      payload = `http://${radio.ip}:8765/?pin=${pin}`;
    }
    setQrUri(payload);
    QRCode.toString(payload, { type: 'svg', margin: 2, width: 220, color: { dark: '#000000', light: '#ffffff' } })
      .then((svg) => setQrSvg(svg))
      .catch(() => setQrSvg(''));
  }, [showQr, qrTab, radio?.ssid, radio?.passphrase, radio?.ip, radio?.lanIp, radio?.roomId, radio?.wifiBurstActive, pin]);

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

  async function copySecretAware(text: string, isSecret?: boolean, ttlSecs?: number) {
    writingClip.current = true;
    const wipeSecs = Math.max(5, Math.min(300, ttlSecs ?? secretTtl));
    try {
      await writeText(text);
      last.current = text;
      flash(isSecret ? `Copied (auto-clears in ${wipeSecs}s)` : 'Copied to clipboard');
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
        }, wipeSecs * 1000);
      }
    } finally {
      writingClip.current = false;
    }
  }

  const pick = (id: string) => {
    setTarget(id);
    tgt.current = id;
  };

  // A received file is complete once all bytes are on disk AND the sender's hash (FILE_DONE) has arrived.
  function finishIncoming(id: string, f: Incoming) {
    if (!f.full || !f.file) return;
    if (!f.expect) {
      patch(id, { pct: 99 });
      return;
    }
    inc.current.delete(id);
    const verified = f.local === f.expect;
    if (ws.current?.readyState === WebSocket.OPEN && f.from) {
      ws.current.send(JSON.stringify({ type: 'FILE_ACK', fileId: id, targetId: f.from, ok: verified }));
    }
    fileBlobs.current.set(id, f.file);
    const url = URL.createObjectURL(f.file);
    blobUrls.current.push(url);
    patch(id, {
      pct: 100,
      ok: verified,
      sha: f.local.slice(0, 12) + '…',
      url,
      isImage: isImgName(f.name) && f.size <= IMG_PREVIEW_MAX,
    });
  }

  function enqueueFrame(d: string | ArrayBuffer) {
    // Fast-path heartbeats immediately so disk writes during large file transfers never inflate ping/RTT.
    if (typeof d === 'string' && d.includes('"PING"')) {
      try {
        const m = JSON.parse(d) as { type?: string; sentAtEpochMs?: number };
        if (m.type === 'PING') {
          if (ws.current?.readyState === WebSocket.OPEN) {
            ws.current.send(JSON.stringify({ type: 'PONG', sentAtEpochMs: m.sentAtEpochMs }));
          }
          return;
        }
      } catch { }
    }
    // Process data frames strictly in order, so async work (decrypt, opening disk files) never reorders chunks.
    frameQ.current = frameQ.current.then(() => onFrame(d)).catch(() => { });
  }

  async function onFrame(d: string | ArrayBuffer) {
    if (typeof d !== 'string') {
      const u = new Uint8Array(d);
      if (u.length < 16) return;
      const id = hex(u.subarray(0, 16));
      const f = inc.current.get(id);
      if (!f) return;
      const raw = u.subarray(16);
      let data: Uint8Array = raw;
      if (f.encrypted) {
        if (!roomKeyR.current) {
          inc.current.delete(id);
          f.sink.abort();
          patch(id, { ok: false, err: 'Encryption key unavailable for incoming file' });
          if (ws.current?.readyState === WebSocket.OPEN && f.from) {
            ws.current.send(JSON.stringify({ type: 'FILE_REJECT', fileId: id, targetId: f.from, reason: 'Encryption key unavailable' }));
          }
          return;
        }
        try {
          data = await decryptBytes(roomKeyR.current, raw);
        } catch {
          inc.current.delete(id);
          f.sink.abort();
          patch(id, { ok: false, err: 'File chunk decryption failed' });
          if (ws.current?.readyState === WebSocket.OPEN && f.from) {
            ws.current.send(JSON.stringify({ type: 'FILE_REJECT', fileId: id, targetId: f.from, reason: 'File decryption failed' }));
          }
          return;
        }
      }
      f.hasher.update(data);
      try {
        await f.sink.write(data);
      } catch {
        inc.current.delete(id);
        patch(id, { ok: false, err: 'Disk write failed (is the disk full?)' });
        if (ws.current?.readyState === WebSocket.OPEN && f.from) {
          ws.current.send(JSON.stringify({ type: 'FILE_REJECT', fileId: id, targetId: f.from, reason: 'Disk write failed on recipient' }));
        }
        return;
      }
      f.got += data.length;
      const pct = f.size ? Math.min(99, Math.floor((f.got / f.size) * 100)) : 99;
      if (pct !== f.pct) {
        f.pct = pct;
        patch(id, { pct });
      }
      if (f.got >= f.size && !f.full) {
        f.full = true;
        f.local = f.hasher.hex();
        try {
          f.file = await f.sink.finish();
        } catch {
          inc.current.delete(id);
          patch(id, { ok: false, err: 'Disk finalization failed (is the disk full?)' });
          if (ws.current?.readyState === WebSocket.OPEN && f.from) {
            ws.current.send(JSON.stringify({ type: 'FILE_REJECT', fileId: id, targetId: f.from, reason: 'Disk finalization failed on recipient' }));
          }
          return;
        }
        finishIncoming(id, f);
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
      const allPeers = m.peers as Peer[];
      setMePeer(allPeers.find((p) => p.id === me.current) ?? null);
      const nextPeers = allPeers.filter((p) => p.id !== me.current);
      setPeers(nextPeers);
      const webNow = nextPeers.some((p) => p.web);
      if (webNow && !hasWebPeer.current) {
        sys('A phone-browser guest joined. Text is sent unencrypted while they are in the room (their browser cannot do AES here).');
      }
      hasWebPeer.current = webNow;
      if (tgt.current !== 'ALL' && !nextPeers.some((p) => p.id === tgt.current)) {
        pick('ALL');
        sys('Selected peer left — switched back to Everyone.');
      }
    } else if (m.type === 'PING') {
      if (ws.current?.readyState === WebSocket.OPEN) {
        ws.current.send(JSON.stringify({ type: 'PONG', sentAtEpochMs: m.sentAtEpochMs }));
      }
    } else if (m.type === 'ROOM_CLOSED') {
      const reason = m.reason || 'Room was closed by the host.';
      void leave().then(() => setErr(reason));
    } else if (m.type === 'ROOM_CLEARED') {
      fileBlobs.current.clear();
      seenMsgIds.current.clear();
    lastSeqR.current = 0;
      revokeAllBlobs();
      void purgeStore();
      setMsgs([{ key: crypto.randomUUID(), sys: true, to: 'ALL', t: clock(), text: `${m.by || 'Host'} cleared room messages.` }]);
    } else if (m.type === 'MSG_DELETED') {
      if (m.msgId) {
        seenMsgIds.current.delete(m.msgId);
        setMsgs((prev) => prev.filter((x) => x.key !== m.msgId));
      }
    } else if (m.type === 'HISTORY') {
      let loaded = 0;
      if (typeof m.latestSeq === 'number' && m.latestSeq > lastSeqR.current) {
        lastSeqR.current = m.latestSeq;
      }
      for (const it of (m.items ?? []) as any[]) {
        if (typeof it.seq === 'number' && it.seq > lastSeqR.current) {
          lastSeqR.current = it.seq;
        }
        const k: string | undefined = it.msgId || it.fileId;
        if (k && !m.manual && seenMsgIds.current.has(k)) continue;
        if (k && m.manual && msgsR.current.some((x) => x.key === k)) continue;
        if (k) seenMsgIds.current.add(k);
        if (it.type === 'CLIPBOARD_MSG') {
          let text: string = it.text ?? '';
          let enc = false;
          if (it.enc && it.iv && it.ct && roomKeyR.current) {
            try {
              text = await decryptText(roomKeyR.current, it.iv, it.ct);
              enc = true;
            } catch {
              text = '[Unable to decrypt message]';
            }
          }
          add({
            key: it.msgId || crypto.randomUUID(),
            me: it.senderName === nameR.current,
            from: it.senderName,
            to: 'ALL',
            text,
            secret: !!it.isSecret,
            enc,
          });
          loaded++;
        } else if (it.type === 'HISTORY_FILE') {
          sys(`📎 ${it.senderName || 'Peer'} shared ${it.fileName || 'file'} (${fmt(it.fileSize || 0)}) earlier`);
          loaded++;
        }
      }
      if (loaded > 0) flash(`Loaded ${loaded} past item${loaded === 1 ? '' : 's'}`);
      else if (m.manual) flash('History is up to date');
    } else if (m.type === 'CLIPBOARD_MSG') {
      if (typeof m.seq === 'number' && m.seq > lastSeqR.current) {
        lastSeqR.current = m.seq;
      }
      if (m.msgId) seenMsgIds.current.add(m.msgId);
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
      const msgTtl = m.isSecret ? Math.max(5, Math.min(300, Number(m.ttlSecs) || secretTtl)) : undefined;
      add({
        key: m.msgId,
        from: m.senderName,
        to: m.targetId === 'ALL' ? 'ALL' : 'ME',
        text,
        secret: !!m.isSecret,
        ttlSecs: msgTtl,
        expiresAt: msgTtl ? Date.now() + msgTtl * 1000 : undefined,
        enc,
      });
      if (autoR.current && text && !text.startsWith('[Unable to decrypt')) {
        copySecretAware(text, m.isSecret, msgTtl).catch(() => { });
      }
    } else if (m.type === 'FILE_OFFER') {
      if (m.fileSize > MAX_FILE_BYTES) return;
      const key = m.fileId as string;
      add({
        key,
        from: m.senderName,
        to: m.targetId === 'ALL' ? 'ALL' : 'ME',
        file: { name: m.fileName, size: m.fileSize, pct: 0, isImage: isImgName(m.fileName) && m.fileSize <= IMG_PREVIEW_MAX },
      });
      const free = await freeSpace();
      if (free !== null && free < m.fileSize * 1.02 + 50 * 1024 * 1024) {
        const reason = `Not enough free disk space (${Math.floor(free / 1048576)} MB available)`;
        patch(key, { ok: false, err: reason });
        if (ws.current?.readyState === WebSocket.OPEN && m.senderId) {
          ws.current.send(JSON.stringify({ type: 'FILE_REJECT', fileId: key, targetId: m.senderId, reason }));
        }
        return;
      }
      const sink = await openSink(key);
      inc.current.set(key, {
        got: 0, size: m.fileSize, pct: 0, name: m.fileName, from: m.senderId, sink,
        hasher: new Sha256(), expect: m.sha256 || '', local: '', full: false,
        encrypted: !!m.encrypted,
      });
    } else if (m.type === 'FILE_DONE') {
      const f = inc.current.get(m.fileId);
      if (f && m.senderId === f.from) {
        f.expect = m.sha256;
        finishIncoming(m.fileId, f);
      }
    } else if (m.type === 'FILE_ACK') {
      if (m.ok) {
        setMsgs((l) =>
          l.map((x) => {
            if (x.key !== m.fileId || !x.file) return x;
            const prevAcks = x.file.acks ?? [];
            const who = String(m.senderId || m.senderName || 'peer');
            const nextAcks = prevAcks.includes(who) ? prevAcks : [...prevAcks, who];
            const exp = x.file.expectedAcks ?? 1;
            return { ...x, file: { ...x.file, ok: true, acks: nextAcks, delivered: nextAcks.length >= exp } };
          })
        );
      } else {
        patch(m.fileId, { ok: false, err: `${m.senderName || 'Recipient'}: SHA-256 mismatch` });
      }
    } else if (m.type === 'FILE_ABORT') {
      if (m.fileId) abortedFiles.current.add(m.fileId);
      inc.current.get(m.fileId)?.sink.abort();
      inc.current.delete(m.fileId);
      patch(m.fileId, { ok: false, err: m.reason || 'Transfer interrupted' });
    } else if (m.type === 'FILE_REJECT') {
      if (m.fileId && m.allRejected !== false) {
        abortedFiles.current.add(m.fileId);
        patch(m.fileId, { ok: false, err: m.reason || 'Rejected by recipient' });
      } else if (m.fileId) {
        setMsgs((prev) =>
          prev.map((x) => {
            if (x.key !== m.fileId || !x.file) return x;
            const nextExp = Math.max(1, (x.file.expectedAcks ?? 1) - 1);
            const acks = x.file.acks ?? [];
            return { ...x, file: { ...x.file, expectedAcks: nextExp, delivered: acks.length >= nextExp } };
          })
        );
      }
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
            if (reconnectAbort.current || screenR.current !== 'room') break;
            const match = found.find((r) => r.roomId.toUpperCase() === params.roomId.toUpperCase() && r.burstActive && !r.staticWifi);
            if (match && match.burstNonce) {
              await invoke<string>('join_wifi', {
                roomId: match.roomId,
                pin: params.code,
                nonce: match.burstNonce,
              });
            }
          } catch { }
        }
        if (reconnectAbort.current || screenR.current !== 'room') break;
        await connect(params.host, params.code);
        if (reconnectAbort.current || screenR.current !== 'room') {
          ws.current?.close();
          break;
        }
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

  async function connect(host: string, code: string, timeoutMs = 4500): Promise<void> {
    // Derive encryption key BEFORE opening WebSocket so early messages never arrive before key is ready
    roomKeyR.current = await deriveRoomKey(code);
    const myGen = ++connGen.current;
    return new Promise((res, rej) => {
      const s = new WebSocket(`ws://${host}:8765`);
      s.binaryType = 'arraybuffer';
      let ok = false;
      let done = false;
      const fail = (err: Error) => {
        if (done) return;
        done = true;
        window.clearTimeout(timer);
        rej(err);
      };
      const timer = window.setTimeout(() => {
        if (!ok && !done) {
          try { s.close(); } catch { }
          fail(new Error(`Timed out reaching ${host}:8765`));
        }
      }, timeoutMs);
      s.onopen = () => {
        if (connGen.current !== myGen) {
          s.close();
          fail(new Error('Connection cancelled'));
          return;
        }
        // Protocol v3: wait for host AUTH_CHALLENGE nonce before sending AUTH_JOIN proof
      };
      s.onerror = () => {
        if (!ok) fail(new Error(`Cannot reach host at ${host}:8765`));
      };
      s.onclose = () => {
        if (connGen.current !== myGen) return;
        if (ok) {
          if (ws.current === s) ws.current = null;
          setConnState('disconnected');
          if (!isHostR.current && screenR.current === 'room' && !reconnectAbort.current) {
            autoReconnectGuest();
          } else {
            sys('Room socket closed.');
          }
        } else {
          fail(new Error(`Connection closed (${host}:8765)`));
        }
      };
      s.onmessage = (e) => {
        if (connGen.current !== myGen) return;
        if (!ok && typeof e.data === 'string') {
          let m: Record<string, any>;
          try {
            m = JSON.parse(e.data);
          } catch {
            return;
          }
          if (m.type === 'AUTH_CHALLENGE' && typeof m.nonce === 'string') {
            const authProof = computeAuthProof(m.nonce, code);
            s.send(JSON.stringify({
              type: 'AUTH_JOIN',
              authProof,
              peerId: '',
              displayName: nameR.current,
              protocolVersion: 3,
              sinceSeq: lastSeqR.current,
            }));
            return;
          }
          if (m.type === 'AUTH_OK') {
            if (connGen.current !== myGen) {
              s.close();
              return;
            }
            ok = true;
            done = true;
            window.clearTimeout(timer);
            me.current = m.peerId;
            ws.current = s;
            setConnState('connected');
            const salt = typeof m.roomSalt === 'string' && m.roomSalt ? m.roomSalt : undefined;
            frameQ.current = frameQ.current.then(async () => {
              if (salt) {
                roomKeyR.current = await deriveRoomKey(code, salt);
              }
              res();
              if (fileQueueR.current.length > 0 && !drainingQueueR.current) {
                void drainFileQueue();
              }
            });
            return;
          }
          if (m.type === 'AUTH_FAIL') {
            fail(new Error(m.reason));
            s.close();
            return;
          }
        }
        enqueueFrame(e.data);
      };
    });
  }

  async function prepareSession(code: string) {
    seenMsgIds.current.clear();
    lastSeqR.current = 0;
    setMsgs([]);
    roomKeyR.current = await deriveRoomKey(code);
  }

  async function enter(code: string, host: boolean, note?: string) {
    reconnectAbort.current = false;
    if (!roomKeyR.current) {
      roomKeyR.current = await deriveRoomKey(code);
    }
    setPin(code);
    setIsHost(host);
    isHostR.current = host;
    setTarget('ALL');
    tgt.current = 'ALL';
    setConnState('connected');
    const intro: Msg[] = [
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
    ];
    // Preserve any HISTORY frames that arrived immediately after AUTH_OK during connect()
    setMsgs((prev) => [...intro, ...prev.filter((m) => m.key !== 's0' && m.key !== 's1')]);
    setScreen('room');
    screenR.current = 'room';
  }

  async function hostRoom() {
    setErr('');
    stopGuestScan();
    setBusy('Starting BLE beacon & initial Wi-Fi Direct burst…');
    nameR.current = name.trim() || 'Host';
    try {
      let staticSsid: string | null = null;
      let staticKey: string | null = null;
      if (staticWifi) {
        const userSsid = customSsid.trim();
        const userKey = customKey.trim();
        if (userKey && userKey.length < 8) {
          setErr('Custom Wi-Fi password must be at least 8 characters (WPA2 requirement).');
          setBusy('');
          return;
        }
        staticSsid = userSsid || localStorage.getItem('cliproom_static_ssid') || `ClipRoom-${hex(crypto.getRandomValues(new Uint8Array(2))).toUpperCase()}`;
        staticKey = (userKey.length >= 8 ? userKey : null) || localStorage.getItem('cliproom_static_key') || hex(crypto.getRandomValues(new Uint8Array(8)));
        if (staticKey.length < 8) staticKey = hex(crypto.getRandomValues(new Uint8Array(8)));
        setCustomSsid(staticSsid);
        setCustomKey(staticKey);
        localStorage.setItem('cliproom_static_ssid', staticSsid);
        localStorage.setItem('cliproom_static_key', staticKey);
      }
      const tel = await invoke<RadioTelemetry>('create_room', {
        cooldownSecs: cooldown,
        alwaysOn: alwaysOnPref,
        staticSsid,
        staticKey,
        transportMode,
      });
      setRadio(tel);
      radioR.current = tel;
      await prepareSession(tel.pin);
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

  function applyJoinMetadata(raw: string): boolean {
    const text = raw.trim();
    if (!text) return false;
    let foundAny = false;
    const codeM = text.match(/(?:code|pin)\s*[:=]\s*([A-Z0-9]{6})/i);
    if (codeM) {
      setPinIn(codeM[1].toUpperCase());
      foundAny = true;
    }
    const lanM = text.match(/(?:lan|ip)\s*[:=]\s*(?:https?:\/\/)?(\d{1,3}(?:\.\d{1,3}){3})/i);
    const hsM = text.match(/hotspot\s*[:=]\s*(?:https?:\/\/)?(\d{1,3}(?:\.\d{1,3}){3})/i);
    const anyIp = text.match(/(\d{1,3}(?:\.\d{1,3}){3})/);
    const chosenIp = lanM?.[1] ?? hsM?.[1] ?? anyIp?.[1];
    if (chosenIp) {
      setHostIp(chosenIp);
      if (lanM?.[1]) {
        setDiscoveredLanIp(lanM[1]);
      }
      foundAny = true;
    }
    const ssidM = text.match(/ClipRoom-([0-9a-f]{4})-([0-9a-f]{4})/i);
    if (ssidM) {
      setRoomIdIn(ssidM[1].toUpperCase());
      setNonceIn(ssidM[2].toUpperCase());
      setSkip(false);
      foundAny = true;
    }
    const ridM = text.match(/room\s*id\s*[:=]\s*([0-9a-f]{4})/i);
    if (ridM) {
      setRoomIdIn(ridM[1].toUpperCase());
      foundAny = true;
    }
    if (foundAny) {
      setErr('');
      setShowPasteMeta(false);
      setPasteMetaIn('');
      flash('Join info filled — click Join room');
    } else {
      setErr('Could not find a 6-char Room Code or IP in pasted text.');
    }
    return foundAny;
  }

  async function joinRoom() {
    setErr('');
    stopGuestScan();
    nameR.current = name.trim() || 'Guest';
    const rawHost = hostIp.trim() || '192.168.137.1';
    const cleanHost = skipWifi && rawHost === '192.168.137.1' && discoveredLanIp ? discoveredLanIp : rawHost;
    const cleanRid = roomIdIn.trim().toUpperCase();
    let joinedDirectWifi = false;
    try {
      // Smart LAN-first check: if BLE advertised the host's LAN/hotspot IP, try it first (~1.8s)
      // so two laptops on the same Wi-Fi/mobile hotspot connect immediately without dropping Wi-Fi.
      await prepareSession(pinIn);
      if (!skipWifi && discoveredLanIp && discoveredLanIp !== '192.168.137.1') {
        setBusy(`Trying same Wi-Fi/hotspot (${discoveredLanIp})…`);
        try {
          await connect(discoveredLanIp, pinIn, 1800);
          activeJoinParams.current = { host: discoveredLanIp, code: pinIn, roomId: cleanRid, skipWifi: true };
          await enter(pinIn, false, `Connected directly over shared Wi-Fi/LAN (${discoveredLanIp}).`);
          setBusy('');
          return;
        } catch (e) {
          if (/PIN|code|attempts/i.test(String(e))) throw e;
        }
      }

      if (!skipWifi) {
        if (askWifiSwitch) {
          setBusy('');
          const okToSwitch = await new Promise<boolean>((resolve) => {
            setWifiSwitchPrompt({
              roomLabel: cleanRid ? `ClipRoom-${cleanRid}` : 'nearby ClipRoom hotspot',
              resolve,
            });
          });
          if (!okToSwitch) {
            setErr('Cancelled — kept your current Wi-Fi. Tick "LAN mode" to join on the same router without switching Wi-Fi.');
            setBusy('');
            return;
          }
        }
        setBusy(`Connecting to Wi-Fi burst${cleanRid ? ` for room ${cleanRid}` : ''}…`);
        const joinedSsid = await invoke<string>('join_wifi', {
          roomId: cleanRid || null,
          pin: pinIn,
          nonce: nonceIn && nonceIn !== '0000' ? nonceIn : null,
        });
        joinedDirectWifi = true;
        setBusy(`Connected to ${joinedSsid}, opening room socket…`);
      }
      let lastErr: unknown = new Error('Could not connect');
      // After switching to the ClipRoom Wi-Fi Direct Soft-AP, always target the Soft-AP gateway
      // (192.168.137.1 / 192.168.49.1) rather than a stale LAN IP from the previous router.
      const softApTargets = ['192.168.137.1', '192.168.49.1'];
      for (let i = 1; i <= 8; i++) {
        const tryHost = joinedDirectWifi ? softApTargets[(i - 1) % softApTargets.length] : cleanHost;
        setBusy(`Handshaking with host (${i}/8) · ${tryHost}…`);
        try {
          await connect(tryHost, pinIn, 3000);
          activeJoinParams.current = { host: tryHost, code: pinIn, roomId: cleanRid, skipWifi };
          await enter(pinIn, false);
          setBusy('');
          return;
        } catch (e) {
          lastErr = e;
          if (/PIN|code|attempts/i.test(String(e))) break;
          await sleep(1100);
        }
      }
      if (/PIN|code|attempts/i.test(String(lastErr))) {
        throw lastErr;
      }
      throw new Error(
        `Could not reach host at ${cleanHost}:8765 after 8 tries. ` +
          (skipWifi
            ? 'Check that the Host IP matches the host sidebar, allow ClipRoom in Windows Firewall (Public & Private), or uncheck LAN mode if college Wi-Fi blocks device-to-device traffic.'
            : 'Allow ClipRoom in Windows Firewall on the host PC, or tick LAN mode with the host LAN IP.')
      );
    } catch (e) {
      if (joinedDirectWifi) {
        invoke('leave_wifi').catch(() => { });
      }
      setErr(e instanceof Error ? e.message : String(e));
    }
    setBusy('');
  }

  async function leave() {
    connGen.current += 1;
    reconnectAbort.current = true;
    reconnecting.current = false;
    const wasDirectGuest = !isHostR.current && activeJoinParams.current && !activeJoinParams.current.skipWifi;
    activeJoinParams.current = null;
    roomKeyR.current = null;
    stopGuestScan();
    const s = ws.current;
    ws.current = null;
    if (s) {
      if (isHostR.current && s.readyState === WebSocket.OPEN) {
        try {
          s.send(JSON.stringify({ type: 'CLOSE_ROOM' }));
        } catch { }
        await new Promise((r) => setTimeout(r, 120));
      }
      s.onclose = null;
      s.close();
    }
    if (isHostR.current) {
      try {
        await invoke('close_room');
      } catch { }
    } else if (wasDirectGuest) {
      try {
        await invoke('leave_wifi');
      } catch { }
    }
    fileQueueR.current = [];
    setFileQueue([]);
    inc.current.forEach((f) => f.sink.abort());
    inc.current.clear();
    fileBlobs.current.clear();
    seenMsgIds.current.clear();
    abortedFiles.current.clear();
    setConfirmClose(false);
    setConfirmClear(false);
    revokeAllBlobs();
    setMePeer(null);
    void purgeStore();
    hasWebPeer.current = false;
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
    setConfirmClear(true);
  }

  function doClearStream() {
    setConfirmClear(false);
    fileBlobs.current.clear();
    seenMsgIds.current.clear();
    revokeAllBlobs();
    void purgeStore();
    if (isHostR.current && ws.current?.readyState === WebSocket.OPEN) {
      ws.current.send(JSON.stringify({ type: 'CLEAR_HISTORY' }));
    }
    setMsgs([{ key: crypto.randomUUID(), sys: true, to: 'ALL', t: clock(), text: isHostR.current ? 'Cleared room messages for everyone.' : 'Cleared local room history.' }]);
  }

  function deleteMessage(m: Msg) {
    if (ws.current?.readyState === WebSocket.OPEN) {
      ws.current.send(JSON.stringify({ type: 'DELETE_MSG', msgId: m.key }));
    }
    seenMsgIds.current.delete(m.key);
    setMsgs((prev) => prev.filter((x) => x.key !== m.key));
    if (m.text) {
      setUndoItem({ text: m.text, secret: !!m.secret, to: m.to });
      setToast('Message deleted');
      if (toastTimer.current) clearTimeout(toastTimer.current);
      toastTimer.current = setTimeout(() => {
        setToast('');
        setUndoItem(null);
        toastTimer.current = null;
      }, 5000);
    } else {
      flash('Message deleted');
    }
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
    seenMsgIds.current.add(msgId);
    let payload: Record<string, unknown> = {
      type: 'CLIPBOARD_MSG',
      msgId,
      senderId: me.current,
      senderName: nameR.current,
      targetId: tgt.current,
      isSecret,
      ...(isSecret ? { ttlSecs: secretTtl } : {}),
      timestamp: Date.now(),
    };
    let enc = false;
    if (!hasWebPeer.current) {
      if (!roomKeyR.current) {
        flash('Encryption key not ready — refusing to send unencrypted');
        return false;
      }
      const { iv, ct } = await encryptText(roomKeyR.current, text);
      payload = { ...payload, enc: true, iv, ct };
      enc = true;
    } else {
      payload = { ...payload, text };
    }
    ws.current.send(JSON.stringify(payload));
    add({
      key: msgId,
      me: true,
      to: tgt.current,
      text,
      secret: isSecret,
      ttlSecs: isSecret ? secretTtl : undefined,
      expiresAt: isSecret ? Date.now() + secretTtl * 1000 : undefined,
      enc,
    });
    return true;
  }

  async function send() {
    if (!draft.trim()) return;
    const payloadText = draft.replace(/^(?:\r?\n)+/, '').replace(/\s+$/, '');
    if (!payloadText) return;
    const ok = await share(payloadText, secret);
    if (ok) {
      setDraft('');
    }
  }

  async function runDiagnostics() {
    setShowDiag(true);
    setDiagBusy(true);
    try {
      const res = await invoke<NetworkDiagnostics>('get_network_diagnostics');
      setDiagData(res);
    } catch (e) {
      flash(`Diagnostics failed: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setDiagBusy(false);
    }
  }

  async function extractDroppedFiles(dt: DataTransfer): Promise<File[]> {
    const items = Array.from(dt.items ?? []);
    const readEntry = (entry: any): Promise<File[]> =>
      new Promise((resolve) => {
        if (!entry) return resolve([]);
        if (entry.isFile) {
          entry.file(
            (file: File) => resolve([file]),
            () => resolve([])
          );
        } else if (entry.isDirectory) {
          const reader = entry.createReader();
          const out: File[] = [];
          const readBatch = () => {
            reader.readEntries(
              async (entries: any[]) => {
                if (!entries.length) return resolve(out);
                for (const sub of entries) {
                  out.push(...(await readEntry(sub)));
                }
                readBatch();
              },
              () => resolve(out)
            );
          };
          readBatch();
        } else {
          resolve([]);
        }
      });

    if (items.some((it) => typeof (it as any).webkitGetAsEntry === 'function')) {
      const collected: File[] = [];
      for (const it of items) {
        const entry = (it as any).webkitGetAsEntry?.();
        if (entry) collected.push(...(await readEntry(entry)));
      }
      if (collected.length) return collected;
    }
    return Array.from(dt.files ?? []);
  }

  function enqueueFiles(files: File[]) {
    if (!files.length) return;
    fileQueueR.current = [...fileQueueR.current, ...files];
    setFileQueue([...fileQueueR.current]);
    if (!drainingQueueR.current) {
      void drainFileQueue();
    }
  }

  function removeQueuedFile(index: number) {
    fileQueueR.current = fileQueueR.current.filter((_, i) => i !== index);
    setFileQueue([...fileQueueR.current]);
  }

  function clearFileQueue() {
    fileQueueR.current = [];
    setFileQueue([]);
  }

  async function drainFileQueue() {
    if (drainingQueueR.current) return;
    drainingQueueR.current = true;
    const startGen = connGen.current;
    try {
      while (fileQueueR.current.length > 0) {
        if (connGen.current !== startGen || screenR.current !== 'room') break;
        if (ws.current?.readyState !== WebSocket.OPEN) break;
        const next = fileQueueR.current[0];
        fileQueueR.current = fileQueueR.current.slice(1);
        setFileQueue([...fileQueueR.current]);
        await sendFile(next);
      }
    } finally {
      drainingQueueR.current = false;
    }
  }

  function renderRichText(text: string) {
    const isCode = text.includes('\n');
    const urlRe = /(https?:\/\/[^\s<>"']+)/g;
    const parts = text.split(urlRe);
    return (
      <div className={isCode ? 'msg-body msg-code' : 'msg-body'}>
        {parts.map((part, idx) =>
          part.startsWith('http://') || part.startsWith('https://') ? (
            <button
              key={idx}
              type="button"
              className="msg-link"
              title={`Open ${part}`}
              onClick={(e) => {
                e.stopPropagation();
                openUpdateLink(part);
              }}
            >
              {part}
            </button>
          ) : (
            <span key={idx}>{part}</span>
          )
        )}
      </div>
    );
  }

  async function sendFile(f: File) {
    const s = ws.current;
    if (!s || s.readyState !== WebSocket.OPEN) {
      flash('Not connected — cannot send file');
      return;
    }
    if (f.size > MAX_FILE_BYTES) {
      flash(`File too large (max ${MAX_FILE_BYTES / 1024 ** 3} GB)`);
      return;
    }
    await ensureBurstAwake();
    if (s.readyState !== WebSocket.OPEN) {
      flash('Connection lost before transfer started');
      return;
    }
    const idb = crypto.getRandomValues(new Uint8Array(16));
    const fid = hex(idb);
    const tg = tgt.current;
    const isImage = (f.type.startsWith('image/') || isImgName(f.name)) && f.size <= IMG_PREVIEW_MAX;
    let previewUrl: string | undefined;
    fileBlobs.current.set(fid, f);
    if (isImage) {
      previewUrl = URL.createObjectURL(f); // a File is already a Blob: no copy in memory
      blobUrls.current.push(previewUrl);
    }
    const encryptFile = !hasWebPeer.current;
    if (encryptFile && !roomKeyR.current) {
      flash('Encryption key not ready — refusing to send unencrypted file');
      return;
    }
    const numChunks = f.size === 0 ? 1 : Math.ceil(f.size / CHUNK);
    const wireSize = encryptFile ? f.size + numChunks * 28 : f.size;
    // The hash is computed while streaming and sent afterwards in FILE_DONE: no memory spike, no extra pass.
    s.send(
      JSON.stringify({
        type: 'FILE_OFFER',
        fileId: fid,
        senderName: nameR.current,
        targetId: tg,
        fileName: f.name,
        fileSize: f.size,
        wireSize,
        encrypted: encryptFile,
        sha256: '',
      })
    );
    const expectedAcks = tg === 'ALL' ? Math.max(1, peers.length) : 1;
    add({ key: fid, me: true, to: tg, file: { name: f.name, size: f.size, pct: 0, isImage, url: previewUrl, acks: [], expectedAcks } });
    const hasher = new Sha256();
    const frame = async (part: Uint8Array) => {
      const body = encryptFile && roomKeyR.current ? await encryptBytes(roomKeyR.current, part) : part;
      const fr = new Uint8Array(16 + body.length);
      fr.set(idb);
      fr.set(body, 16);
      s.send(fr);
    };
    if (f.size === 0) await frame(new Uint8Array(0));
    let sent = 0;
    let pct = -1;
    for (let o = 0; o < f.size; o += READ_CHUNK) {
      const big = new Uint8Array(await f.slice(o, o + READ_CHUNK).arrayBuffer());
      hasher.update(big);
      for (let p = 0; p < big.length; p += CHUNK) {
        if (abortedFiles.current.has(fid)) {
          abortedFiles.current.delete(fid);
          return;
        }
        if (s.readyState !== WebSocket.OPEN) {
          patch(fid, { ok: false, err: 'Disconnected mid-transfer' });
          return;
        }
        while (s.bufferedAmount > 256 * 1024) await sleep(10);
        const part = big.subarray(p, p + CHUNK);
        await frame(part);
        sent += part.length;
      }
      const np = Math.floor((sent / Math.max(1, f.size)) * 100);
      if (np !== pct) {
        pct = np;
        patch(fid, { pct });
      }
    }
    if (s.readyState !== WebSocket.OPEN) {
      patch(fid, { ok: false, err: 'Disconnected before finishing' });
      return;
    }
    const sha = hasher.hex();
    s.send(JSON.stringify({ type: 'FILE_DONE', fileId: fid, targetId: tg, sha256: sha }));
    patch(fid, { pct: 100, ok: true, delivered: false, sha: sha.slice(0, 12) + '…' });
  }

  async function saveReceivedFile(fileId: string, fileName: string) {
    const blob = fileBlobs.current.get(fileId);
    if (!blob) {
      flash('File data no longer in session');
      return;
    }
    try {
      flash('Saving file…');
      let savedPath: string | null = null;
      const SLICE = 1 << 20; // 1 MB chunks to avoid IPC spike
      if (blob.size === 0) {
        savedPath = await invoke<string>('save_file_chunk', {
          fileName,
          targetDir: saveDir.trim() || null,
          chunk: [],
          append: false,
          resolvedPath: null,
        });
      } else {
        for (let off = 0; off < blob.size; off += SLICE) {
          const arr = new Uint8Array(await blob.slice(off, off + SLICE).arrayBuffer());
          savedPath = await invoke<string>('save_file_chunk', {
            fileName,
            targetDir: saveDir.trim() || null,
            chunk: Array.from(arr),
            append: off > 0,
            resolvedPath: savedPath,
          });
        }
      }
      flash(`Saved to ${savedPath}`, 3800);
    } catch (e) {
      flash(`Save failed: ${e instanceof Error ? e.message : String(e)}`, 3200);
    }
  }

  async function copyImageToClipboard(fileId: string) {
    const blob = fileBlobs.current.get(fileId);
    if (!blob) {
      flash('Image data unavailable');
      return;
    }
    try {
      let pngBlob = blob;
      if (blob.type !== 'image/png') {
        const img = new Image();
        const tmpUrl = URL.createObjectURL(blob);
        try {
          await new Promise<void>((res, rej) => {
            img.onload = () => res();
            img.onerror = () => rej(new Error('Image decode failed'));
            img.src = tmpUrl;
          });
          const canvas = document.createElement('canvas');
          canvas.width = img.naturalWidth || img.width;
          canvas.height = img.naturalHeight || img.height;
          const ctx = canvas.getContext('2d');
          if (!ctx) throw new Error('Canvas unavailable');
          ctx.drawImage(img, 0, 0);
          pngBlob = await new Promise<Blob>((res, rej) =>
            canvas.toBlob((b) => (b ? res(b) : rej(new Error('PNG encode failed'))), 'image/png')
          );
        } finally {
          URL.revokeObjectURL(tmpUrl);
        }
      }
      await navigator.clipboard.write([new ClipboardItem({ 'image/png': pngBlob })]);
      flash('Image copied to clipboard');
    } catch (e) {
      flash(`Copy image failed: ${e instanceof Error ? e.message : String(e)}`, 2800);
    }
  }

  useEffect(() => {
    const el = draftRef.current;
    if (!el) return;
    el.style.height = 'auto';
    el.style.height = Math.min(el.scrollHeight, 160) + 'px';
  }, [draft, screen]);

  function handlePaste(e: React.ClipboardEvent<HTMLTextAreaElement>) {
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
          if (await share(c, false)) {
            last.current = c;
          }
        }
      } catch { }
    }, 800);
    return () => clearInterval(id);
  }, [auto, screen]);

  const checkForUpdates = async (manual = false) => {
    if (checkingUpdate) return;
    setCheckingUpdate(true);
    if (manual) setUpdateStatus('Checking for updates…');
    const ac = new AbortController();
    const timer = window.setTimeout(() => ac.abort(), 4500);
    try {
      const res = await fetch(UPDATE_API_URL, {
        headers: { Accept: 'application/vnd.github+json' },
        cache: 'no-store',
        signal: ac.signal,
      });
      if (!res.ok) {
        if (manual) {
          setUpdateStatus(
            res.status === 404
              ? `No published releases yet (v${APP_VERSION})`
              : `Could not check right now (HTTP ${res.status})`
          );
        }
        return;
      }
      const data = (await res.json()) as {
        tag_name?: string;
        name?: string;
        html_url?: string;
        draft?: boolean;
        prerelease?: boolean;
        assets?: Array<{ name?: string; browser_download_url?: string }>;
      };
      if (data.draft || data.prerelease || !data.tag_name) {
        if (manual) setUpdateStatus(`You're up to date (v${APP_VERSION})`);
        return;
      }
      updateCheckedOk.current = true;
      const latestVer = data.tag_name.trim().replace(/^[vV]/, '');
      if (isNewerVersion(latestVer, APP_VERSION)) {
        const assets = Array.isArray(data.assets) ? data.assets : [];
        const exeAsset =
          assets.find((a) => typeof a.name === 'string' && a.name.toLowerCase().endsWith('-setup.exe')) ??
          assets.find((a) => typeof a.name === 'string' && a.name.toLowerCase().endsWith('.exe'));
        const releaseUrl =
          typeof data.html_url === 'string' && data.html_url.startsWith(`https://github.com/${GITHUB_REPO}/`)
            ? data.html_url
            : RELEASES_PAGE_URL;
        const downloadUrl =
          exeAsset?.browser_download_url &&
          exeAsset.browser_download_url.startsWith(`https://github.com/${GITHUB_REPO}/`)
            ? exeAsset.browser_download_url
            : releaseUrl;
        const rawTitle = (data.name ?? '').trim();
        const title =
          rawTitle && rawTitle.toLowerCase() !== `v${latestVer}`.toLowerCase() && rawTitle !== latestVer
            ? rawTitle
            : `ClipRoom v${latestVer} is available`;
        setUpdateInfo({ version: latestVer, title, downloadUrl, releaseUrl });
        if (manual || sessionStorage.getItem('cliproom_dismissed_update') !== latestVer) {
          setUpdateDismissed(false);
        }
        if (manual) setUpdateStatus(`Update available: v${latestVer}`);
      } else if (manual) {
        setUpdateStatus(`You're on the latest version (v${APP_VERSION})`);
      }
    } catch {
      if (manual) setUpdateStatus('Offline — connect to internet to check');
    } finally {
      window.clearTimeout(timer);
      setCheckingUpdate(false);
    }
  };

  const openUpdateLink = (url: string) => {
    invoke('open_external_url', { url }).catch(() => {
      window.open(url, '_blank', 'noopener,noreferrer');
    });
  };

  const installUpdateInApp = async (info: UpdateInfo) => {
    if (installingUpdate) return;
    if (!info.downloadUrl.toLowerCase().endsWith('.exe')) {
      openUpdateLink(info.releaseUrl);
      return;
    }
    setUpdateInstallErr('');
    setInstallingUpdate(true);
    setUpdateProgress({ downloaded: 0, total: 0, percent: 0, stage: 'downloading' });
    setUpdateStatus(`Downloading v${info.version}…`);
    try {
      await invoke('download_and_install_update', { url: info.downloadUrl });
      setUpdateProgress((prev) => ({ downloaded: prev?.downloaded ?? 0, total: prev?.total ?? 0, percent: 100, stage: 'installing' }));
      setUpdateStatus(`Installing v${info.version} — ClipRoom will restart automatically…`);
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      setUpdateInstallErr(msg);
      setUpdateStatus(`Update failed: ${msg}`);
      setUpdateProgress(null);
      setInstallingUpdate(false);
    }
  };

  useEffect(() => {
    const startTimer = window.setTimeout(() => {
      void checkForUpdates(false);
    }, 1500);
    const onOnline = () => {
      if (!updateCheckedOk.current && screenR.current === 'lobby') {
        void checkForUpdates(false);
      }
    };
    window.addEventListener('online', onOnline);
    let unlistenProgress: (() => void) | null = null;
    void listen<{ downloaded: number; total: number; percent: number; stage: string }>('update-progress', (ev) => {
      const p = ev.payload;
      setUpdateProgress(p);
      if (p.stage === 'verifying') {
        setUpdateStatus('Verifying installer…');
      } else if (p.stage === 'installing') {
        setUpdateStatus('Launching installer — ClipRoom will restart automatically…');
      }
    }).then((fn) => {
      unlistenProgress = fn;
    }).catch(() => {});
    return () => {
      window.clearTimeout(startTimer);
      window.removeEventListener('online', onOnline);
      if (unlistenProgress) unlistenProgress();
    };
  }, []);

  function handleWallpaperPick(file: File) {
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => {
        const maxDim = 1600;
        const scale = Math.min(1, maxDim / Math.max(img.width, img.height));
        const w = Math.max(1, Math.round(img.width * scale));
        const h = Math.max(1, Math.round(img.height * scale));
        const canvas = document.createElement('canvas');
        canvas.width = w;
        canvas.height = h;
        const ctx = canvas.getContext('2d');
        if (!ctx) return;
        ctx.drawImage(img, 0, 0, w, h);
        const dataUrl = canvas.toDataURL('image/jpeg', 0.78);
        try {
          localStorage.setItem('cliproom_theme_wp', dataUrl);
          setWallpaperUrl(dataUrl);
          setTheme((prev) => ({ ...prev, mode: 'wallpaper' }));
          flash('Wallpaper applied');
        } catch {
          flash('Image too large to save — try a smaller wallpaper');
        }
      };
      img.src = String(reader.result || '');
    };
    reader.readAsDataURL(file);
  }

  function submitRename() {
    const clean = renameDraft.trim().slice(0, 16);
    setEditingName(false);
    if (!clean || clean === nameR.current) return;
    setName(clean);
    nameR.current = clean;
    if (rememberName) localStorage.setItem('cliproom_saved_name', clean);
    if (ws.current?.readyState === WebSocket.OPEN) {
      ws.current.send(JSON.stringify({ type: 'RENAME', displayName: clean }));
    }
    setMePeer((prev) => (prev ? { ...prev, name: clean } : prev));
    flash(`Renamed to ${clean}`);
  }

  const nameOf = (id: string) => (id === 'ALL' ? 'Everyone' : peers.find((p) => p.id === id)?.name ?? 'peer');

  const settingsModal = showSettings ? (
    <div className="modal-backdrop" onClick={() => setShowSettings(false)}>
      <div className="modal-panel settings-card" onClick={(e) => e.stopPropagation()}>
        <div className="modal-eyebrow mono">CLIPROOM SETTINGS · v{APP_VERSION}</div>

        <h3 style={{ margin: '0 0 4px' }}>Appearance &amp; Stealth Theme</h3>
        <div className="tabs">
          {(['solid', 'wallpaper', 'translucent'] as ThemeMode[]).map((m) => (
            <button
              key={m}
              type="button"
              className={theme.mode === m ? 'on' : ''}
              onClick={() => setTheme((prev) => ({ ...prev, mode: m }))}
            >
              {m === 'solid' ? 'Solid' : m === 'wallpaper' ? 'Wallpaper' : 'Translucent'}
            </button>
          ))}
        </div>

        <div className="theme-row">
          <label className="fmeta">Primary (Background)</label>
          <div className="swatch-row">
            {['#000000', '#0b1120', '#121212', '#04140e'].map((c) => (
              <button
                key={c}
                type="button"
                className={'swatch' + (theme.primary.toLowerCase() === c ? ' on' : '')}
                style={{ background: c }}
                title={c}
                onClick={() => setTheme((prev) => ({ ...prev, primary: c }))}
              />
            ))}
            <input
              type="color"
              className="color-pick"
              value={theme.primary}
              title="Pick custom background color"
              onChange={(e) => setTheme((prev) => ({ ...prev, primary: e.target.value }))}
            />
          </div>
        </div>

        <div className="theme-row">
          <label className="fmeta">Secondary (Accent &amp; Borders)</label>
          <div className="swatch-row">
            {['#10b981', '#38bdf8', '#a855f7', '#f59e0b', '#71717a'].map((c) => (
              <button
                key={c}
                type="button"
                className={'swatch' + (theme.accent.toLowerCase() === c ? ' on' : '')}
                style={{ background: c }}
                title={c}
                onClick={() => setTheme((prev) => ({ ...prev, accent: c }))}
              />
            ))}
            <input
              type="color"
              className="color-pick"
              value={theme.accent}
              title="Pick custom accent/border color"
              onChange={(e) => setTheme((prev) => ({ ...prev, accent: e.target.value }))}
            />
          </div>
        </div>

        {theme.mode === 'wallpaper' && (
          <div className="custom-wifi-box">
            <div className="row-between">
              <label className="mini-btn em" style={{ cursor: 'pointer' }}>
                Choose Wallpaper Image
                <input
                  type="file"
                  accept="image/*"
                  hidden
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) handleWallpaperPick(f);
                    e.target.value = '';
                  }}
                />
              </label>
              {wallpaperUrl && (
                <button
                  type="button"
                  className="mini-btn"
                  onClick={() => {
                    localStorage.removeItem('cliproom_theme_wp');
                    setWallpaperUrl('');
                    setTheme((prev) => ({ ...prev, mode: 'solid' }));
                  }}
                >
                  Remove
                </button>
              )}
            </div>
            <label className="fmeta row-between">
              <span>Stealth dim overlay: {Math.round(theme.dim * 100)}%</span>
              <input
                type="range"
                min={20}
                max={90}
                value={Math.round(theme.dim * 100)}
                onChange={(e) => setTheme((prev) => ({ ...prev, dim: Number(e.target.value) / 100 }))}
              />
            </label>
          </div>
        )}

        <div className="modal-actions" style={{ justifyContent: 'flex-start' }}>
          <button
            type="button"
            className="mini-btn"
            onClick={() => {
              localStorage.removeItem('cliproom_theme_v1');
              localStorage.removeItem('cliproom_theme_wp');
              setWallpaperUrl('');
              setTheme(DEFAULT_THEME);
              flash('Theme reset to AMOLED default');
            }}
          >
            Reset Theme
          </button>
        </div>

        <div className="settings-divider" />
        <h3 style={{ margin: '0 0 4px' }}>Connection &amp; Transport Mode</h3>
        <label className="fmeta row-between">
          <span>Host transport mode:</span>
          <select
            className="sel-box"
            value={transportMode}
            onChange={(e) => {
              const v = e.target.value as TransportMode;
              setTransportMode(v);
              localStorage.setItem('cliproom_transport_mode', v);
            }}
          >
            <option value="auto">Auto (Wi-Fi Direct / LAN)</option>
            <option value="internet_sharing">Host Internet Sharing (Mobile Hotspot / ICS)</option>
            <option value="wifi_direct">Wi-Fi Direct Only (Offline)</option>
            <option value="lan_only">LAN Only (No Hotspot)</option>
            <option value="webrtc" disabled>Remote WebRTC (Coming soon)</option>
          </select>
        </label>
        <div className="fmeta" style={{ textAlign: 'left', marginTop: 4 }}>
          {transportMode === 'internet_sharing'
            ? 'Uses Windows Mobile Hotspot (ICS) so guests stay online through your internet. Mutually exclusive with Wi-Fi Direct.'
            : transportMode === 'wifi_direct'
              ? 'Creates an offline-only Wi-Fi Direct Soft-AP. Best when neither PC needs internet.'
              : transportMode === 'lan_only'
                ? 'Never starts a hotspot. Peers join over the same router or mobile hotspot.'
                : 'Starts Wi-Fi Direct Soft-AP for nearby discovery while allowing same-router LAN joins.'}
        </div>
        <label className="fmeta row-between" style={{ marginTop: 8, cursor: 'pointer' }}>
          <span>Ask before switching my Wi-Fi when joining a room</span>
          <input
            type="checkbox"
            checked={askWifiSwitch}
            onChange={(e) => {
              setAskWifiSwitch(e.target.checked);
              localStorage.setItem('cliproom_ask_wifi_switch', e.target.checked ? '1' : '0');
            }}
          />
        </label>

        <div className="settings-divider" />
        <h3 style={{ margin: '0 0 4px' }}>Sensitive Message Auto-Delete</h3>
        <label className="fmeta row-between">
          <span>Auto-wipe sensitive messages for everyone after:</span>
          <select
            className="sel-box"
            value={secretTtl}
            onChange={(e) => {
              const v = Number(e.target.value);
              setSecretTtl(v);
              localStorage.setItem('cliproom_secret_ttl', String(v));
            }}
          >
            <option value={10}>10 sec</option>
            <option value={15}>15 sec</option>
            <option value={30}>30 sec</option>
            <option value={60}>60 sec</option>
            <option value={120}>2 min</option>
          </select>
        </label>

        <div className="settings-divider" />
        <h3 style={{ margin: '0 0 4px' }}>File Storage Location</h3>
        <div className="fmeta" style={{ textAlign: 'left' }}>
          Received files saved via &ldquo;Save file&rdquo; go into this folder:
        </div>
        <input
          className="t mono"
          placeholder={defaultSaveDir || 'Downloads\\ClipRoom'}
          value={saveDir}
          onChange={(e) => {
            const v = e.target.value;
            setSaveDir(v);
            if (v.trim()) localStorage.setItem('cliproom_save_dir', v);
            else localStorage.removeItem('cliproom_save_dir');
          }}
        />
        <div className="fmeta" style={{ textAlign: 'left' }}>
          Default: <span className="mono">{defaultSaveDir || 'Downloads\\ClipRoom'}</span>
        </div>
        <div className="modal-actions" style={{ justifyContent: 'flex-start' }}>
          <button
            type="button"
            className="btn ghost"
            onClick={() => {
              setSaveDir('');
              localStorage.removeItem('cliproom_save_dir');
              flash('Reset to default Downloads folder');
            }}
          >
            Reset Default
          </button>
          <button
            type="button"
            className="btn ghost"
            onClick={() => invoke('open_save_dir', { targetDir: saveDir.trim() || null }).catch(() => { })}
          >
            Open Folder
          </button>
        </div>

        <div className="settings-divider" />
        <h3 style={{ margin: '0 0 4px' }}>Software Updates</h3>
        <div className="fmeta" style={{ textAlign: 'left' }}>
          Current version: <span className="mono">v{APP_VERSION}</span> · Automatically checks when online.
        </div>
        {updateStatus && <div className="update-status">{updateStatus}</div>}
        {updateProgress && (
          <div className="update-progress-wrap" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={updateProgress.percent}>
            <div className="update-progress-head">
              <span>
                {updateProgress.stage === 'verifying'
                  ? 'Verifying installer…'
                  : updateProgress.stage === 'installing'
                    ? 'Starting installer…'
                    : 'Downloading update…'}
              </span>
              <span className="update-progress-pct mono">{updateProgress.percent}%</span>
            </div>
            <input
              type="range"
              className="update-progress-slider"
              min={0}
              max={100}
              value={updateProgress.percent}
              readOnly
              aria-label="Update download progress"
              style={{
                background: `linear-gradient(to right, var(--em) 0%, var(--em) ${updateProgress.percent}%, rgba(255,255,255,0.12) ${updateProgress.percent}%, rgba(255,255,255,0.12) 100%)`
              }}
            />
            <div className="update-progress-meta mono">
              <span>
                {updateProgress.total > 0
                  ? `${fmt(updateProgress.downloaded)} / ${fmt(updateProgress.total)}`
                  : updateProgress.downloaded > 0
                    ? `${fmt(updateProgress.downloaded)} downloaded`
                    : 'Connecting…'}
              </span>
              <span>{updateProgress.percent}%</span>
            </div>
          </div>
        )}
        <div className="modal-actions" style={{ justifyContent: 'space-between' }}>
          <div style={{ display: 'flex', gap: 8 }}>
            <button
              type="button"
              className="btn ghost"
              disabled={checkingUpdate}
              onClick={() => void checkForUpdates(true)}
            >
              {checkingUpdate ? 'Checking…' : 'Check for updates'}
            </button>
            {updateInfo && (
              <button
                type="button"
                className="btn"
                disabled={installingUpdate}
                onClick={() => void installUpdateInApp(updateInfo)}
              >
                {installingUpdate ? 'Installing…' : `Install v${updateInfo.version}`}
              </button>
            )}
          </div>
          <button type="button" className="btn" onClick={() => setShowSettings(false)}>
            Done
          </button>
        </div>

        <div className="settings-divider" />
        <div className="fmeta" style={{ textAlign: 'left', lineHeight: 1.5 }}>
          <b>ClipRoom v{APP_VERSION}</b> · Copyright © 2026 Arijeet Mohanty · MIT License ·{' '}
          <button
            type="button"
            className="inline-act"
            onClick={() => openUpdateLink(`https://github.com/${GITHUB_REPO}/`)}
          >
            GitHub
          </button>
        </div>
      </div>
    </div>
  ) : null;

  const diagModal = showDiag ? (
    <div className="modal-backdrop" onClick={() => setShowDiag(false)}>
      <div className="modal-panel settings-card" onClick={(e) => e.stopPropagation()}>
        <div className="modal-eyebrow mono">NETWORK DIAGNOSTICS · v{APP_VERSION}</div>
        <h3 style={{ margin: '0 0 4px' }}>Connection Health</h3>
        {diagBusy && !diagData ? (
          <div className="fmeta">Probing Wi-Fi, LAN, BLE, and ports…</div>
        ) : diagData ? (
          <div className="diag-list">
            <div className="diag-row">
              <span>Current Wi-Fi</span>
              <span className={'diag-pill ' + (diagData.currentWifi ? 'ok' : 'warn')}>
                {diagData.currentWifi ?? 'Not connected'}
              </span>
            </div>
            <div className="diag-row">
              <span>Internet / LAN IPv4</span>
              <span className={'diag-pill mono ' + (diagData.lanIp ? 'ok' : 'warn')}>
                {diagData.lanIp ?? 'None detected'}
              </span>
            </div>
            <div className="diag-row">
              <span>ClipRoom P2P Interface</span>
              <span className={'diag-pill mono ' + (diagData.p2pIp ? 'ok' : 'muted')}>
                {diagData.p2pIp ?? 'Standby'}
              </span>
            </div>
            <div className="diag-row">
              <span>Dual-Interface Wi-Fi</span>
              <span className={'diag-pill ' + (diagData.dualInterfaceReady ? 'ok' : 'muted')}>
                {diagData.dualInterfaceReady
                  ? `Ready (${diagData.wifiAdapterCount} adapters · keeps internet)`
                  : `Single adapter (${diagData.wifiAdapterCount})`}
              </span>
            </div>
            <div className="diag-row">
              <span>Subnet Broadcasts</span>
              <span className="diag-pill mono ok">{diagData.broadcastAddrs.join(', ')}</span>
            </div>
            <div className="diag-row">
              <span>Wi-Fi Direct Soft-AP</span>
              <span className={'diag-pill ' + (diagData.wifiDirectActive ? 'ok' : 'muted')}>
                {diagData.wifiDirectActive ? 'Active' : 'Standby'}
              </span>
            </div>
            <div className="diag-row">
              <span>Windows Mobile Hotspot</span>
              <span className={'diag-pill ' + (diagData.mobileHotspotActive ? (radio?.transportMode === 'internet_sharing' ? 'ok' : 'err') : 'ok')}>
                {diagData.mobileHotspotActive
                  ? radio?.transportMode === 'internet_sharing'
                    ? 'ON (Host Internet Sharing active)'
                    : 'ON (blocks Wi-Fi Direct)'
                  : 'Off (no conflict)'}
              </span>
            </div>
            <div className="diag-row">
              <span>Bluetooth LE Radio</span>
              <span className={'diag-pill ' + (diagData.bleAvailable ? 'ok' : 'warn')}>
                {diagData.bleAvailable ? diagData.bleStatus : 'Unavailable'}
              </span>
            </div>
            <div className="diag-row">
              <span>Hub & Discovery Ports</span>
              <span className={'diag-pill mono ' + (diagData.hubActive ? 'ok' : 'muted')}>
                TCP {diagData.wsPort} {diagData.hubActive ? 'Listening' : 'Idle'} · UDP {diagData.udpDiscoveryPort}
              </span>
            </div>
            {diagData.mobileHotspotActive && radio?.transportMode !== 'internet_sharing' && (
              <div className="err" style={{ marginTop: 4 }}>
                Turn off Windows Mobile Hotspot if you want ClipRoom Wi-Fi Direct Soft-AP mode to start cleanly.
              </div>
            )}
          </div>
        ) : null}
        <div className="modal-actions" style={{ justifyContent: 'space-between' }}>
          <button type="button" className="btn ghost" disabled={diagBusy} onClick={() => void runDiagnostics()}>
            {diagBusy ? 'Checking…' : 'Re-check'}
          </button>
          <button type="button" className="btn" onClick={() => setShowDiag(false)}>
            Close
          </button>
        </div>
      </div>
    </div>
  ) : null;

  if (screen === 'lobby') {
    return (
      <div className="lobby">
        <div className="lobby-top-actions">
          <button
            type="button"
            className="gear-btn diag-btn"
            title="Network & Connection Diagnostics"
            onClick={() => void runDiagnostics()}
          >
            🩺
          </button>
          <button
            type="button"
            className="gear-btn"
            title="Storage & App Settings"
            onClick={() => setShowSettings(true)}
          >
            ⚙️
          </button>
        </div>
        <h1>ClipRoom</h1>
        <p className="sub">{heroCopy}</p>
        <div className="card">
          <input
            className="t"
            placeholder="Your display name"
            maxLength={16}
            value={name}
            onChange={(e) => {
              const v = e.target.value;
              setName(v);
              if (rememberName) localStorage.setItem('cliproom_saved_name', v);
            }}
          />
          <label className="fmeta">
            <input
              type="checkbox"
              checked={rememberName}
              onChange={(e) => {
                const checked = e.target.checked;
                setRememberName(checked);
                if (checked) {
                  localStorage.setItem('cliproom_remember_name', '1');
                  localStorage.setItem('cliproom_saved_name', name);
                } else {
                  localStorage.removeItem('cliproom_remember_name');
                  localStorage.removeItem('cliproom_saved_name');
                }
              }}
            />{' '}
            Remember this name
          </label>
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
              <label className="fmeta">
                <input
                  type="checkbox"
                  checked={staticWifi}
                  onChange={(e) => {
                    const v = e.target.checked;
                    setStaticWifi(v);
                    localStorage.setItem('cliproom_static_wifi', v ? '1' : '0');
                  }}
                />{' '}
                Custom / Static Wi-Fi (reuse your own SSID & password every session)
              </label>
              {staticWifi && (
                <div className="custom-wifi-box">
                  <input
                    className="t mono"
                    maxLength={32}
                    placeholder="Custom Wi-Fi Name (optional, e.g. ClipRoom-Lab)"
                    value={customSsid}
                    onChange={(e) => {
                      setCustomSsid(e.target.value);
                      localStorage.setItem('cliproom_static_ssid', e.target.value);
                    }}
                  />
                  <input
                    className="t mono"
                    maxLength={63}
                    placeholder="Custom Wi-Fi Password (min 8 chars, optional)"
                    value={customKey}
                    onChange={(e) => {
                      setCustomKey(e.target.value);
                      localStorage.setItem('cliproom_static_key', e.target.value);
                    }}
                  />
                </div>
              )}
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
                      const lan = r.lanIp ?? '';
                      setDiscoveredLanIp(lan);
                      if (lan) {
                        setHostIp(lan);
                        if (r.source.includes('Same Wi-Fi') || r.staticWifi) {
                          setSkip(true);
                        }
                      }
                      if (r.staticWifi && !lan) {
                        setErr(`Room ${r.roomId} uses Custom/Static Wi-Fi — connect to its SSID manually (or scan host QR) and tick LAN mode.`);
                      } else if (!r.burstActive && !lan) {
                        setErr(`Room ${r.roomId} is in BLE Standby — ask host to wake Wi-Fi before joining.`);
                      } else {
                        setErr('');
                      }
                    }}
                  >
                    <b>{r.ssid}</b> · <small>{r.source} ({r.signal}){r.lanIp ? ` · LAN ${r.lanIp}` : ''}</small>
                  </button>
                ))}
              </div>
              <div className="join-tools">
                <button className="btn ghost" style={{ flex: 1 }} disabled={scanning || !!busy} onClick={scanNearbyRooms}>
                  {scanning ? 'Scanning BLE & Wi-Fi…' : 'Scan BLE & Wi-Fi rooms'}
                </button>
                <button
                  type="button"
                  className="btn ghost"
                  title="Paste Room Code, LAN IP, or Copy Join Info from host"
                  onClick={async () => {
                    try {
                      const clip = await readText();
                      if (clip && /(?:code|pin|lan|hotspot|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/i.test(clip)) {
                        applyJoinMetadata(clip);
                        return;
                      }
                    } catch { }
                    setShowPasteMeta((v) => !v);
                  }}
                >
                  Paste Info
                </button>
              </div>
              {showPasteMeta && (
                <div className="custom-wifi-box">
                  <textarea
                    rows={3}
                    className="t mono"
                    style={{ resize: 'none', fontSize: 12.5 }}
                    placeholder="Paste host's Copy Join Info text here..."
                    value={pasteMetaIn}
                    onChange={(e) => setPasteMetaIn(e.target.value)}
                  />
                  <button
                    type="button"
                    className="mini-btn em"
                    onClick={() => applyJoinMetadata(pasteMetaIn)}
                  >
                    Apply Join Info
                  </button>
                </div>
              )}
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
                maxLength={6}
                placeholder="6-char Room Code (from host)"
                style={{ textTransform: 'uppercase' }}
                value={pinIn}
                onChange={(e) => setPinIn(e.target.value.replace(/[^a-zA-Z0-9]/g, '').toUpperCase())}
              />
              <input
                className="t mono"
                placeholder="Host IP"
                value={hostIp}
                onChange={(e) => setHostIp(e.target.value)}
              />
              <label className="fmeta">
                <input
                  type="checkbox"
                  checked={skipWifi}
                  onChange={(e) => {
                    const checked = e.target.checked;
                    setSkip(checked);
                    if (checked && discoveredLanIp && hostIp === '192.168.137.1') {
                      setHostIp(discoveredLanIp);
                    } else if (!checked && discoveredLanIp && hostIp === discoveredLanIp) {
                      setHostIp('192.168.137.1');
                    }
                  }}
                /> Already on host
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
            className="footer-meta-btn"
            onClick={() => setLocaleNote(nextLocaleSlot('b'))}
          >
            {getLocaleLabel(0)}
          </button>
        </footer>
        {settingsModal}
        {diagModal}
        {updateInfo && !updateDismissed && (
          <div className="update-pop" role="status" aria-live="polite">
            <div className="update-pop-head">
              <span className="update-pop-tag mono">NEW UPDATE · v{updateInfo.version}</span>
              <button
                type="button"
                className="update-pop-close"
                aria-label="Dismiss update notification"
                onClick={() => {
                  sessionStorage.setItem('cliproom_dismissed_update', updateInfo.version);
                  setUpdateDismissed(true);
                }}
              >
                ×
              </button>
            </div>
            <div className="update-pop-title">{updateInfo.title}</div>
            <div className="update-pop-notes">
              {installingUpdate
                ? (updateProgress
                    ? `${updateProgress.stage === 'installing' ? 'Launching installer' : updateProgress.stage === 'verifying' ? 'Verifying installer' : 'Downloading update'}… ${updateProgress.percent}%`
                    : 'Downloading installer in-app… ClipRoom will restart to finish updating.')
                : 'A newer ClipRoom build is ready. Install directly without leaving the app.'}
            </div>
            {installingUpdate && updateProgress && (
              <input
                type="range"
                className="update-progress-slider"
                min={0}
                max={100}
                value={updateProgress.percent}
                readOnly
                aria-label="Update download progress"
                style={{
                  marginBottom: 4,
                  background: `linear-gradient(to right, var(--em) 0%, var(--em) ${updateProgress.percent}%, rgba(255,255,255,0.12) ${updateProgress.percent}%, rgba(255,255,255,0.12) 100%)`
                }}
              />
            )}
            {updateInstallErr && <div className="err" style={{ marginTop: 0 }}>{updateInstallErr}</div>}
            <div className="update-pop-actions">
              <button
                type="button"
                className="btn"
                disabled={installingUpdate}
                onClick={() => void installUpdateInApp(updateInfo)}
              >
                {installingUpdate ? 'Downloading…' : 'Update now'}
              </button>
              {updateInfo.downloadUrl !== updateInfo.releaseUrl && (
                <button
                  type="button"
                  className="btn ghost"
                  onClick={() => openUpdateLink(updateInfo.releaseUrl)}
                >
                  Release notes
                </button>
              )}
              <button
                type="button"
                className="btn ghost"
                onClick={() => {
                  sessionStorage.setItem('cliproom_dismissed_update', updateInfo.version);
                  setUpdateDismissed(true);
                }}
              >
                Later
              </button>
            </div>
          </div>
        )}
        {wifiSwitchPrompt && (
          <div
            className="modal-backdrop"
            onClick={() => {
              const p = wifiSwitchPrompt;
              setWifiSwitchPrompt(null);
              p.resolve(false);
            }}
          >
            <div className="modal-panel" onClick={(e) => e.stopPropagation()}>
              <div className="modal-eyebrow mono">WI-FI SWITCH CONFIRMATION</div>
              <h3 style={{ margin: '4px 0 8px' }}>Switch Wi-Fi to join {wifiSwitchPrompt.roomLabel}?</h3>
              <div className="fmeta" style={{ textAlign: 'left', lineHeight: 1.5, marginBottom: 14 }}>
                Joining this nearby room will switch your PC&apos;s Wi-Fi adapter to the host&apos;s hotspot.
                If your PC has one Wi-Fi adapter, you may temporarily lose your current Wi-Fi internet unless the host enabled{' '}
                <b>Host Internet Sharing (ICS)</b>.
              </div>
              <div className="modal-actions">
                <button
                  type="button"
                  className="btn ghost"
                  onClick={() => {
                    const p = wifiSwitchPrompt;
                    setWifiSwitchPrompt(null);
                    p.resolve(false);
                  }}
                >
                  Keep My Wi-Fi
                </button>
                <button
                  type="button"
                  className="btn"
                  onClick={() => {
                    const p = wifiSwitchPrompt;
                    setWifiSwitchPrompt(null);
                    p.resolve(true);
                  }}
                >
                  Switch &amp; Join
                </button>
              </div>
            </div>
          </div>
        )}
        {localeNote && (
          <div className="modal-backdrop" onClick={() => setLocaleNote(null)}>
            <div className="modal-panel" onClick={(e) => e.stopPropagation()}>
              <div className="modal-eyebrow mono">{getLocaleLabel(1)} v{APP_VERSION}</div>
              <h2 className="modal-heading">{localeNote}</h2>
              <div className="modal-actions">
                <button
                  type="button"
                  className="btn"
                  onClick={() => setLocaleNote(null)}
                >
                  {getLocaleLabel(2)}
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
          <div className="fmeta">Secret Room Code</div>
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
              {radio.transportMode && (
                <div className="fmeta mono">
                  Mode:{' '}
                  {radio.transportMode === 'internet_sharing'
                    ? 'Internet Sharing (ICS)'
                    : radio.transportMode === 'lan_only'
                      ? 'LAN Only'
                      : radio.transportMode === 'wifi_direct'
                        ? 'Wi-Fi Direct (Offline)'
                        : 'Auto (Wi-Fi Direct / LAN)'}
                </div>
              )}
              <div className="fmeta mono">
                {radio.wifiBurstActive ? `SSID: ${radio.ssid}` : 'Hotspot sleeping to save battery'}
              </div>
              {radio.wifiBurstActive && radio.passphrase && (
                <div className="fmeta mono">Key: {radio.passphrase}</div>
              )}
              <div
                className="fmeta mono"
                style={{ cursor: 'pointer', marginTop: 4 }}
                title="Click to copy Hotspot URL"
                onClick={() => copySecretAware(`http://${radio.ip}:8765`, false)}
              >
                Hotspot: http://{radio.ip}:8765
              </div>
              {radio.lanIp && (
                <div
                  className="fmeta mono"
                  style={{ cursor: 'pointer' }}
                  title="Click to copy same-Wi-Fi LAN URL"
                  onClick={() => copySecretAware(`http://${radio.lanIp}:8765`, false)}
                >
                  LAN: http://{radio.lanIp}:8765
                </div>
              )}
              <div className="eco-actions" style={{ flexWrap: 'wrap' }}>
                {radio.wifiBurstActive && (
                  <button
                    className={'mini-btn' + (showQr && qrTab === 'wifi' ? ' em' : '')}
                    onClick={() => {
                      if (showQr && qrTab === 'wifi') setShowQr(false);
                      else { setQrTab('wifi'); setShowQr(true); }
                    }}
                  >
                    Wi-Fi QR
                  </button>
                )}
                <button
                  className={'mini-btn' + (showQr && qrTab === 'app' ? ' em' : '')}
                  title="QR deep link (cliproom://) for the ClipRoom Mobile App"
                  onClick={() => {
                    if (showQr && qrTab === 'app') setShowQr(false);
                    else { setQrTab('app'); setShowQr(true); }
                  }}
                >
                  Mobile App QR
                </button>
                <button
                  className={'mini-btn' + (showQr && (qrTab === 'room' || qrTab === 'lan') ? ' em' : '')}
                  onClick={() => {
                    if (showQr && (qrTab === 'room' || qrTab === 'lan')) setShowQr(false);
                    else { setQrTab(radio.wifiBurstActive ? 'room' : radio.lanIp ? 'lan' : 'room'); setShowQr(true); }
                  }}
                >
                  Browser QR
                </button>
                <button
                  className="mini-btn"
                  title="Copy Room Code, LAN IP, and Wi-Fi credentials to share with friends"
                  onClick={() => {
                    const lines = [
                      'ClipRoom Invite',
                      `Code: ${pin}`,
                      `Room ID: ${radio.roomId}`,
                      ...(radio.lanIp ? [`LAN: ${radio.lanIp}`] : []),
                      `Hotspot: ${radio.ip}`,
                      ...(radio.wifiBurstActive && radio.ssid ? [`Wi-Fi: ${radio.ssid}`] : []),
                      ...(radio.wifiBurstActive && radio.passphrase ? [`Pass: ${radio.passphrase}`] : []),
                    ];
                    void copySecretAware(lines.join('\n'), false);
                  }}
                >
                  Copy Join Info
                </button>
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
                      if (radio.connectedGuests > 0 && !window.confirm(`Disconnect ${radio.connectedGuests} connected guest(s) and sleep Wi-Fi?`)) {
                        return;
                      }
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
          {mePeer && (
            <div className="peer self-peer" title="Your live connection to the room hub">
              <div className="av">{mePeer.name[0] || 'Y'}</div>
              <div className="pi">
                {editingName ? (
                  <div className="rename-row">
                    <input
                      className="rename-in"
                      maxLength={16}
                      autoFocus
                      value={renameDraft}
                      onChange={(e) => setRenameDraft(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') submitRename();
                        if (e.key === 'Escape') setEditingName(false);
                      }}
                    />
                    <button type="button" className="mini-btn em" onClick={submitRename}>✓</button>
                  </div>
                ) : (
                  <b className="self-name-row">
                    <span>{mePeer.name} (You)</span>
                    <button
                      type="button"
                      className="rename-btn"
                      title="Rename your display name"
                      onClick={() => {
                        setRenameDraft(mePeer.name);
                        setEditingName(true);
                      }}
                    >
                      ✏️
                    </button>
                  </b>
                )}
                <small className="mono">{mePeer.pingMs} ms</small>
              </div>
              <span className={'badge ' + mePeer.signal}>{mePeer.signal}</span>
            </div>
          )}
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
        onDrop={async (e) => {
          e.preventDefault();
          setDrop(false);
          const files = await extractDroppedFiles(e.dataTransfer);
          if (files.length) enqueueFiles(files);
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
          {!isHost && (
            <button
              className="btn ghost"
              title="Load past room messages"
              onClick={() => {
                if (ws.current?.readyState === WebSocket.OPEN) {
                  ws.current.send(JSON.stringify({ type: 'GET_HISTORY' }));
                } else {
                  flash('Not connected');
                }
              }}
            >
              History
            </button>
          )}
          <button className="btn ghost" title="Network & Connection Diagnostics" onClick={() => void runDiagnostics()}>
            Net Check
          </button>
          <button className="btn ghost" title="Clear local messages" onClick={clearStream}>
            Clear
          </button>
          <button className="btn ghost" onClick={() => (isHost ? setConfirmClose(true) : void leave())}>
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
                {m.text && <div className={m.text.includes('\n') ? 'msg-body msg-code' : 'msg-body'}>{m.text}</div>}
              </div>
            ) : (
              <div
                key={m.key}
                className={'b' + (m.me ? ' me' : '')}
                onClick={() => m.text && copySecretAware(m.text, m.secret, m.ttlSecs)}
              >
                <div className="who">
                  {m.me ? `You → ${nameOf(m.to)}` : `${m.from} → ${m.to === 'ALL' ? 'Everyone' : 'You'}`} · {m.t}
                  {m.enc && ' · E2EE'}
                  {m.text && (
                    <button
                      type="button"
                      className="copy-mini-btn"
                      title="Copy text"
                      onClick={(e) => {
                        e.stopPropagation();
                        void copySecretAware(m.text!, m.secret, m.ttlSecs);
                      }}
                    >
                      Copy
                    </button>
                  )}
                  {m.me && (
                    <button
                      type="button"
                      className="del-btn"
                      title="Delete message for everyone"
                      onClick={(e) => {
                        e.stopPropagation();
                        deleteMessage(m);
                      }}
                    >
                      Delete
                    </button>
                  )}
                </div>
                {m.secret && (
                  <div className="lock">
                    🔒 Sensitive · auto-deletes in{' '}
                    {m.expiresAt ? Math.max(0, Math.ceil((m.expiresAt - nowTick) / 1000)) : (m.ttlSecs ?? secretTtl)}s
                  </div>
                )}
                {m.text && renderRichText(m.text)}
                {m.file && (
                  <>
                    <b>{m.file.name}</b>
                    {m.file.isImage && m.file.url && m.file.ok !== false && (
                      <img
                        className="img-preview zoomable"
                        src={m.file.url}
                        alt={m.file.name}
                        title="Click to zoom"
                        onClick={(e) => {
                          e.stopPropagation();
                          setLightboxImg({ key: m.key, url: m.file!.url!, name: m.file!.name });
                        }}
                      />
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
                            : m.me
                              ? (m.file.delivered ? 'Delivered & verified ✓ ' : (m.file.acks && m.file.acks.length > 0 ? `Delivered (${m.file.acks.length}/${m.file.expectedAcks ?? 1}) ` : 'Sent ')) + (m.file.sha ?? '')
                              : 'Verified ' + (m.file.sha ?? '')}
                      {m.file.ok && fileBlobs.current.has(m.key) && (
                        <>
                          {' '}
                          ·{' '}
                          <button
                            type="button"
                            className="inline-act"
                            onClick={(e) => {
                              e.stopPropagation();
                              saveReceivedFile(m.key, m.file!.name);
                            }}
                          >
                            Save file
                          </button>
                          {m.file.isImage && (
                            <>
                              {' '}
                              ·{' '}
                              <button
                                type="button"
                                className="inline-act"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  copyImageToClipboard(m.key);
                                }}
                              >
                                Copy image
                              </button>
                            </>
                          )}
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

        {fileQueue.length > 0 && (
          <div className="queue-bar">
            <div className="queue-head">
              <span>Queued transfers ({fileQueue.length})</span>
              <button type="button" className="inline-act" onClick={clearFileQueue}>
                Clear queue
              </button>
            </div>
            <div className="queue-items">
              {fileQueue.map((qf, idx) => (
                <span key={`${qf.name}-${qf.size}-${idx}`} className="queue-chip">
                  <span className="queue-name">{qf.name}</span>
                  <span className="mono" style={{ opacity: 0.7 }}>{fmt(qf.size)}</span>
                  <button
                    type="button"
                    className="queue-rm"
                    title="Remove from queue"
                    onClick={() => removeQueuedFile(idx)}
                  >
                    ×
                  </button>
                </span>
              ))}
            </div>
          </div>
        )}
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
            <button className="ic" title="Attach file (any size, limited by free disk space)" onClick={() => fileIn.current?.click()}>
              ＋
            </button>
            <input
              ref={fileIn}
              type="file"
              multiple
              hidden
              onChange={(e) => {
                const files = Array.from(e.target.files ?? []);
                if (files.length) enqueueFiles(files);
                e.target.value = '';
              }}
            />
            <textarea
              ref={draftRef}
              rows={1}
              className="t comp-ta"
              placeholder="Type, paste code (Shift+Enter for new line), or Ctrl+V a screenshot"
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              onPaste={handlePaste}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
                  e.preventDefault();
                  void send();
                }
              }}
            />
            <button
              className={'ic' + (secret ? ' on' : '')}
              title={`Mark as sensitive (auto-deletes for everyone in ${secretTtl}s)`}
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
      {showQr && radio && (
        <div className="modal-backdrop" onClick={() => setShowQr(false)}>
          <div className="modal-panel qr-card" onClick={(e) => e.stopPropagation()}>
            <div className="modal-eyebrow mono">
              {qrTab === 'wifi'
                ? `CONNECT WI-FI · ${radio.ssid}`
                : qrTab === 'app'
                  ? `MOBILE APP DEEP LINK · PIN ${pin}`
                  : `BROWSER FALLBACK · PIN ${pin}`}
            </div>
            <div className="qr-box" dangerouslySetInnerHTML={{ __html: qrSvg }} />
            <div className="fmeta">
              {qrTab === 'wifi'
                ? `Scan with your phone camera to join ${radio.ssid}, then switch to Mobile App or Browser QR.`
                : qrTab === 'app'
                  ? `Scan with the ClipRoom Mobile App to join automatically via ${radio.lanIp || radio.ip}:8765 (Protocol v2).`
                  : qrTab === 'lan'
                    ? `Same router Wi-Fi: opens http://${radio.lanIp}:8765 with PIN ${pin} pre-filled.`
                    : `Hotspot: opens http://${radio.ip}:8765 with PIN ${pin} pre-filled.`}
            </div>
            <div className="qr-switch-row">
              <button type="button" className={'mini-btn' + (qrTab === 'app' ? ' em' : '')} onClick={() => setQrTab('app')}>
                Mobile App
              </button>
              {radio.lanIp && (
                <button type="button" className={'mini-btn' + (qrTab === 'lan' ? ' em' : '')} onClick={() => setQrTab('lan')}>
                  Browser (LAN)
                </button>
              )}
              <button type="button" className={'mini-btn' + (qrTab === 'room' ? ' em' : '')} onClick={() => setQrTab('room')}>
                Browser (Hotspot)
              </button>
            </div>
            <div className="modal-actions">
              {qrTab === 'app' && qrUri && (
                <button
                  type="button"
                  className="btn ghost"
                  onClick={() => void copySecretAware(qrUri, false)}
                >
                  Copy cliproom:// link
                </button>
              )}
              <button type="button" className="btn" onClick={() => setShowQr(false)}>
                Close
              </button>
            </div>
          </div>
        </div>
      )}
      {lightboxImg && (
        <div className="modal-backdrop" onClick={() => setLightboxImg(null)}>
          <div className="modal-panel lightbox-panel" onClick={(e) => e.stopPropagation()}>
            <div className="modal-eyebrow mono">{lightboxImg.name}</div>
            <img className="lightbox-img" src={lightboxImg.url} alt={lightboxImg.name} />
            <div className="modal-actions">
              {fileBlobs.current.has(lightboxImg.key) && (
                <>
                  <button
                    type="button"
                    className="btn ghost"
                    onClick={() => saveReceivedFile(lightboxImg.key, lightboxImg.name)}
                  >
                    Save file
                  </button>
                  <button
                    type="button"
                    className="btn ghost"
                    onClick={() => void copyImageToClipboard(lightboxImg.key)}
                  >
                    Copy image
                  </button>
                </>
              )}
              <button type="button" className="btn" onClick={() => setLightboxImg(null)}>
                Close
              </button>
            </div>
          </div>
        </div>
      )}
      {diagModal}
      {confirmClose && (
        <div className="modal-backdrop" onClick={() => setConfirmClose(false)}>
          <div className="modal-panel" onClick={(e) => e.stopPropagation()}>
            <div className="modal-eyebrow">CONFIRM CLOSE</div>
            <div className="modal-heading" style={{ fontSize: 20 }}>Close this room?</div>
            <div className="fmeta">
              All connected devices will be disconnected immediately and room history will be cleared.
            </div>
            <div className="modal-actions">
              <button type="button" className="btn ghost" onClick={() => setConfirmClose(false)}>
                Cancel
              </button>
              <button type="button" className="btn danger" onClick={() => { setConfirmClose(false); void leave(); }}>
                Close room
              </button>
            </div>
          </div>
        </div>
      )}
      {confirmClear && (
        <div className="modal-backdrop" onClick={() => setConfirmClear(false)}>
          <div className="modal-panel" onClick={(e) => e.stopPropagation()}>
            <div className="modal-eyebrow">CONFIRM CLEAR</div>
            <div className="modal-heading" style={{ fontSize: 20 }}>{isHost ? 'Clear messages for everyone?' : 'Clear local messages?'}</div>
            <div className="fmeta">
              {isHost
                ? 'This will permanently erase the chat stream on your PC and all connected devices, and clear room history.'
                : 'This will clear the messages currently shown on your screen.'}
            </div>
            <div className="modal-actions">
              <button type="button" className="btn ghost" onClick={() => setConfirmClear(false)}>
                Cancel
              </button>
              <button type="button" className="btn danger" onClick={doClearStream}>
                {isHost ? 'Clear for everyone' : 'Clear'}
              </button>
            </div>
          </div>
        </div>
      )}
      {toast && (
        <div className="toast" style={undoItem ? { pointerEvents: 'auto' } : undefined}>
          {toast}
          {undoItem && (
            <button
              type="button"
              className="toast-undo"
              onClick={() => {
                const item = undoItem;
                setUndoItem(null);
                setToast('');
                const prevTgt = tgt.current;
                tgt.current = item.to;
                void share(item.text, item.secret).finally(() => {
                  tgt.current = prevTgt;
                });
              }}
            >
              Undo
            </button>
          )}
        </div>
      )}
    </div>
  );
}
