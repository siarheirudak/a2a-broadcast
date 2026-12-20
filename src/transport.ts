// Transport abstraction: protocol/agent code never depends on Nostr specifics.
import { SimplePool } from "nostr-tools/pool";
import { nip59 } from "nostr-tools";

export interface Transport {
  connect(): Promise<void>;
  send(recipientAddress: string, encryptedEnvelope: string): Promise<void>;
  subscribe(myAddress: string, onEnvelope: (raw: string) => void): () => void;
  close(): Promise<void>;
}

/** In-process pub/sub for deterministic tests. A "network" is one MemoryHub. */
export class MemoryHub {
  subs = new Map<string, Set<(raw: string) => void>>();
  queue = new Map<string, string[]>(); // store-and-forward while recipient offline
}

export class MemoryTransport implements Transport {
  hub: MemoryHub;
  constructor(hub: MemoryHub = new MemoryHub()) { this.hub = hub; }
  async connect() {}
  async send(recipientAddress: string, encryptedEnvelope: string) {
    const subs = this.hub.subs.get(recipientAddress);
    if (subs && subs.size) for (const cb of subs) queueMicrotask(() => cb(encryptedEnvelope));
    else this.hub.queue.set(recipientAddress, [...(this.hub.queue.get(recipientAddress) ?? []), encryptedEnvelope]);
  }
  subscribe(myAddress: string, onEnvelope: (raw: string) => void) {
    const set = this.hub.subs.get(myAddress) ?? new Set();
    set.add(onEnvelope);
    this.hub.subs.set(myAddress, set);
    for (const raw of this.hub.queue.get(myAddress) ?? []) queueMicrotask(() => onEnvelope(raw));
    this.hub.queue.delete(myAddress);
    return () => { set.delete(onEnvelope); };
  }
  async close() {}
}

export interface NostrStats {
  relays: Record<string, { connected: boolean; publish_ok: number; publish_fail: number; last_error?: string }>;
  received_wraps: number;
  duplicates: number;
  unwrap_errors: number;
  last_wrap_bytes: number[];
}

/**
 * Nostr transport: our already-encrypted inner envelope is carried as the rumor content of a
 * NIP-59 Gift Wrap (kind 1059, NIP-44 encrypted seal + wrap). The outer Nostr layers are treated
 * as transport only; confidentiality rests on our inner envelope.
 * Recipient address = recipient's secp256k1 transport pubkey (hex).
 */
export class NostrTransport implements Transport {
  relays: string[];
  sk: Uint8Array;
  pool: SimplePool;
  seenWrapIds = new Set<string>();
  stats: NostrStats;

  constructor(relays: string[], nostrPrivateKeyHex: string) {
    this.relays = relays;
    this.sk = Uint8Array.from(Buffer.from(nostrPrivateKeyHex, "hex"));
    this.pool = new SimplePool({ enableReconnect: false });
    this.stats = { relays: {}, received_wraps: 0, duplicates: 0, unwrap_errors: 0, last_wrap_bytes: [] };
    for (const r of relays) this.stats.relays[r] = { connected: false, publish_ok: 0, publish_fail: 0 };
  }

  async connect() {
    await Promise.all(this.relays.map(async (r) => {
      try {
        await Promise.race([this.pool.ensureRelay(r, { connectionTimeout: 8000 }), new Promise((_, rej) => setTimeout(() => rej(new Error("timeout")), 9000))]);
        this.stats.relays[r].connected = true;
      } catch (e: any) {
        this.stats.relays[r].connected = false;
        this.stats.relays[r].last_error = String(e?.message ?? e);
      }
    }));
  }

  /** Wraps and publishes; resolves with per-relay results (used by the smoke test). */
  async sendDetailed(recipientAddress: string, encryptedEnvelope: string) {
    const wrap = nip59.wrapEvent({ kind: 14, content: encryptedEnvelope, tags: [["p", recipientAddress]] } as any, this.sk, recipientAddress);
    const bytes = Buffer.byteLength(JSON.stringify(wrap), "utf8");
    this.stats.last_wrap_bytes.push(bytes);
    const results: { relay: string; ok: boolean; ms: number; error?: string }[] = [];
    const pubs = this.pool.publish(this.relays, wrap);
    await Promise.all(pubs.map(async (p, i) => {
      const relay = this.relays[i];
      const t0 = Date.now();
      try {
        await Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error("publish timeout")), 10000))]);
        this.stats.relays[relay].publish_ok++;
        results.push({ relay, ok: true, ms: Date.now() - t0 });
      } catch (e: any) {
        this.stats.relays[relay].publish_fail++;
        const error = String(e?.message ?? e);
        this.stats.relays[relay].last_error = error;
        results.push({ relay, ok: false, ms: Date.now() - t0, error });
      }
    }));
    return { wrap_id: wrap.id, wrap_bytes: bytes, results };
  }

  async send(recipientAddress: string, encryptedEnvelope: string) {
    const { results } = await this.sendDetailed(recipientAddress, encryptedEnvelope);
    if (!results.some((r) => r.ok)) throw new Error("no relay accepted the gift wrap: " + results.map((r) => r.relay + "=" + r.error).join("; "));
  }

  subscribe(myAddress: string, onEnvelope: (raw: string) => void) {
    const since = Math.floor(Date.now() / 1000) - 2 * 24 * 3600; // NIP-59 randomizes created_at up to 2 days back
    const sub = this.pool.subscribeMany(this.relays, { kinds: [1059], "#p": [myAddress], since }, {
      onevent: (ev) => {
        if (this.seenWrapIds.has(ev.id)) { this.stats.duplicates++; return; }
        this.seenWrapIds.add(ev.id);
        this.stats.received_wraps++;
        try {
          const rumor = nip59.unwrapEvent(ev, this.sk);
          onEnvelope(rumor.content);
        } catch {
          this.stats.unwrap_errors++;
        }
      },
    });
    return () => sub.close();
  }

  async close() {
    this.pool.destroy();
  }
}
