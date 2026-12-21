// Disk-backed buffers for incoming files. OPFS (WebView2/Chromium) keeps bytes on disk so the
// largest receivable file is limited by free disk space, not RAM. Writes are batched into 2 MB
// blocks and awaited on flush for real disk-write backpressure (~32x faster on Windows WebView2).
export type Sink = { write(u: Uint8Array): Promise<void>; finish(): Promise<Blob>; abort(): Promise<void> };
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
    let failed: unknown = null;
    let buf: Uint8Array[] = [];
    let bufLen = 0;

    const flush = async () => {
      if (bufLen === 0) return;
      const merged = concatChunks(buf, bufLen);
      buf = [];
      bufLen = 0;
      try {
        await w.write(merged);
      } catch (e: unknown) {
        failed = e;
        throw e;
      }
    };

    return {
      async write(u) {
        if (failed) throw failed;
        buf.push(u.slice());
        bufLen += u.length;
        if (bufLen >= WRITE_BATCH) await flush();
      },
      async finish() {
        await flush();
        if (failed) throw failed;
        await w.close();
        return (await fh.getFile()) as Blob;
      },
      async abort() {
        buf = [];
        bufLen = 0;
        try { await w.abort(); } catch { /* ignore */ }
        try { await d.removeEntry(id); } catch { /* ignore */ }
      },
    };
  } catch {
    const MAX_MEMORY_BYTES = 256 * 1024 * 1024; // 256 MB cap when OPFS is unavailable
    let blob = new Blob([]);
    let pend: Uint8Array[] = [];
    let pb = 0;
    let total = 0;
    return {
      async write(u) {
        total += u.length;
        if (total > MAX_MEMORY_BYTES) {
          pend = [];
          blob = new Blob([]);
          throw new Error('File exceeds 256 MB in-memory fallback limit (OPFS unavailable)');
        }
        pend.push(u.slice());
        pb += u.length;
        if (pb >= 8 << 20) { blob = new Blob([blob, ...pend] as BlobPart[]); pend = []; pb = 0; }
      },
      async finish() { return new Blob([blob, ...pend] as BlobPart[]); },
      async abort() { pend = []; pb = 0; total = 0; blob = new Blob([]); },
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
