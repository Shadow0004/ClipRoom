// Disk-backed buffers for incoming files. OPFS (WebView2/Chromium) keeps bytes on disk so the
// largest receivable file is limited by free disk space, not RAM. Writes are batched into 2 MB
// blocks to avoid per-64KB IPC flush overhead (~32x faster on Windows WebView2).
export type Sink = { write(u: Uint8Array): void; finish(): Promise<Blob>; abort(): Promise<void> };
const DIR = 'cliproom-incoming';
const WRITE_BATCH = 2 * 1024 * 1024; // 2 MB batched OPFS flushes

function concatChunks(parts: Uint8Array[], total: number): Uint8Array {
  if (parts.length === 1) return parts[0];
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

async function dir(): Promise<any> {
  const root = await (navigator.storage as any).getDirectory();
  return root.getDirectoryHandle(DIR, { create: true });
}

export async function freeSpace(): Promise<number | null> {
  try {
    const e = await navigator.storage.estimate();
    return e.quota != null && e.usage != null ? e.quota - e.usage : null;
  } catch {
    return null;
  }
}

export async function openSink(id: string): Promise<Sink> {
  try {
    const d = await dir();
    const fh = await d.getFileHandle(id, { create: true });
    const w = await fh.createWritable();
    let chain: Promise<void> = Promise.resolve();
    let failed: unknown = null;
    let buf: Uint8Array[] = [];
    let bufLen = 0;

    const flush = () => {
      if (bufLen === 0) return;
      const merged = concatChunks(buf, bufLen);
      buf = [];
      bufLen = 0;
      chain = chain.then(() => w.write(merged)).catch((e: unknown) => { failed = e; });
    };

    return {
      write(u) {
        // Copy subarray so underlying WebSocket ArrayBuffer can be GC'd immediately
        buf.push(u.slice());
        bufLen += u.length;
        if (bufLen >= WRITE_BATCH) flush();
      },
      async finish() {
        flush();
        await chain;
        if (failed) throw failed;
        await w.close();
        return (await fh.getFile()) as Blob;
      },
      async abort() {
        buf = [];
        bufLen = 0;
        try { await chain; await w.abort(); } catch { /* ignore */ }
        try { await d.removeEntry(id); } catch { /* ignore */ }
      },
    };
  } catch {
    let blob = new Blob([]);
    let pend: Uint8Array[] = [];
    let pb = 0;
    return {
      write(u) {
        pend.push(u.slice());
        pb += u.length;
        if (pb >= 8 << 20) { blob = new Blob([blob, ...pend] as BlobPart[]); pend = []; pb = 0; }
      },
      async finish() { return new Blob([blob, ...pend] as BlobPart[]); },
      async abort() { pend = []; blob = new Blob([]); },
    };
  }
}

/** Remove every received file kept on disk (zero-persistence: call when leaving a room and on startup). */
export async function purgeStore(): Promise<void> {
  try {
    const root = await (navigator.storage as any).getDirectory();
    await root.removeEntry(DIR, { recursive: true });
  } catch { /* nothing to purge */ }
}
