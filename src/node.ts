// Node logic: handshake, broadcast, inbound pipeline (allowlist -> signature -> suite checks ->
// decrypt -> replay dedup -> per-contact quota -> Semantic Gate).
import { randomBytes } from "node:crypto";
import {
  createHandshakeCard, decodeInvite, encodeInvite, isDowngrade, negotiateSuite, openEnvelope,
  sealEnvelope, verifyEnvelopeSignature, verifyHandshakeCard, IMPLEMENTED_SUITES,
  type BroadcastPayload, type Envelope,
} from "./crypto.ts";
import { runGate, type ModelCaller } from "./gate.ts";
import type { Store, Contact } from "./store.ts";
import type { Transport } from "./transport.ts";

export interface HandshakeResult { ok: boolean; contact?: Contact; reason?: string }

export function makeInvite(store: Store): string {
  const cfg = store.config();
  return encodeInvite(createHandshakeCard(store.identity(), cfg.relays));
}

/** Verify peer card, negotiate suite (with downgrade protection), save/update contact. */
export function acceptHandshake(store: Store, invite: string, quota?: number): HandshakeResult {
  let card: any;
  try { card = decodeInvite(invite); } catch { return { ok: false, reason: "invite_not_decodable" }; }
  const v = verifyHandshakeCard(card);
  if (!v.ok) {
    store.appendEvent({ event: "handshake_rejected", reason: v.reason, from: card?.from });
    return { ok: false, reason: v.reason };
  }
  const me = store.identity();
  if (card.from === me.agent_id) return { ok: false, reason: "cannot_handshake_self" };
  const contacts = store.contacts();
  const existing = contacts.find((c) => c.agent_id === card.from);
  // Re-handshake must be signed by the already-known signature key.
  if (existing) {
    const known = existing.sig_keys.find((k) => k.alg === "ed25519")?.public;
    const offered = card.sig_keys.find((k: any) => k.alg === "ed25519")?.public;
    if (known !== offered) return { ok: false, reason: "sig_key_changed" };
  }
  const neg = negotiateSuite(me.supported_suites, card.supported_suites, existing?.min_suite);
  if (!neg.ok || !neg.suite) {
    store.appendEvent({ event: "handshake_rejected", reason: neg.reason, from: card.from });
    return { ok: false, reason: neg.reason };
  }
  const cfg = store.config();
  const contact: Contact = {
    agent_id: card.from,
    ...(card.name ? { name: card.name } : {}),
    sig_keys: card.sig_keys,
    enc_keys: card.enc_keys,
    supported_suites: card.supported_suites,
    negotiated_suite: neg.suite,
    min_suite: existing?.min_suite ?? neg.suite,
    daily_quota: quota ?? existing?.daily_quota ?? cfg.default_quota,
    nostr_pubkey: card.transport?.nostr?.pubkey ?? "",
    relays: card.transport?.nostr?.relays ?? [],
    added_at: existing?.added_at ?? new Date().toISOString(),
  };
  store.saveContacts([...contacts.filter((c) => c.agent_id !== card.from), contact]);
  store.appendEvent({ event: "handshake_accepted", from: card.from, suite: neg.suite });
  return { ok: true, contact };
}

export interface SendReport { msg_id: string; to: string; ok: boolean; error?: string; wrap_bytes?: number; relays?: any[] }

/** Broadcast: one inner envelope per contact, encrypted to that contact's key. */
export async function broadcast(store: Store, transport: Transport, text: string, topic?: string): Promise<SendReport[]> {
  const me = store.identity();
  const msgId = Buffer.from(randomBytes(16)).toString("base64url");
  const payload: BroadcastPayload = { v: 1, type: "broadcast", text, ...(topic ? { topic } : {}), sent_at: new Date().toISOString() };
  const reports: SendReport[] = [];
  for (const c of store.contacts()) {
    if (c.blocked) continue;
    const suite = c.negotiated_suite;
    const enc = c.enc_keys.find((k) => k.alg === "x25519");
    if (!IMPLEMENTED_SUITES.includes(suite) || !enc) {
      reports.push({ msg_id: msgId, to: c.agent_id, ok: false, error: "unsupported_suite_or_missing_enc_key" });
      continue;
    }
    const env = sealEnvelope({ sender: me, recipientEncPub: enc.public, recipientKid: enc.kid, payload, suite, msgId });
    try {
      const raw = JSON.stringify(env);
      if ("sendDetailed" in transport) {
        const d = await (transport as any).sendDetailed(c.nostr_pubkey, raw);
        const ok = d.results.some((r: any) => r.ok);
        reports.push({ msg_id: msgId, to: c.agent_id, ok, wrap_bytes: d.wrap_bytes, relays: d.results, ...(ok ? {} : { error: "no relay accepted" }) });
      } else {
        await transport.send(c.nostr_pubkey, raw);
        reports.push({ msg_id: msgId, to: c.agent_id, ok: true });
      }
    } catch (e: any) {
      reports.push({ msg_id: msgId, to: c.agent_id, ok: false, error: String(e?.message ?? e) });
    }
  }
  store.appendEvent({ event: "broadcast_sent", msg_id: msgId, recipients: reports.length, ok: reports.filter((r) => r.ok).length, topic });
  return reports;
}

export type InboundStatus = "gated" | "rejected_unknown_sender" | "rejected_bad_signature" | "rejected_downgrade"
  | "skipped_unknown_suite" | "skipped_duplicate" | "rejected_quota" | "dropped_malformed" | "decrypt_failed" | "ignored_self";

export class Receiver {
  store: Store;
  caller: ModelCaller;
  seen = new Set<string>();
  gateCalls = 0;
  chain: Promise<unknown> = Promise.resolve();

  constructor(store: Store, caller: ModelCaller) {
    this.store = store;
    this.caller = caller;
    for (const e of store.readJsonl("events.jsonl")) if (e.event === "inbound_gated" && e.msg_id) this.seen.add(e.from + "|" + e.msg_id);
    for (const g of store.readJsonl("gate-decisions.jsonl")) if (g.msg_id) this.seen.add(g.sender_id + "|" + g.msg_id);
  }

  /** Serializes processing so dedup/quota are race-free. */
  handle(raw: string): Promise<{ status: InboundStatus; msg_id?: string; from?: string; decision?: string }> {
    const p = this.chain.then(() => this.process(raw));
    this.chain = p.catch(() => undefined);
    return p;
  }

  private done(status: InboundStatus, env: any, extra: Record<string, unknown> = {}) {
    this.store.appendEvent({ event: "inbound_" + status, msg_id: env?.msg_id, from: env?.from, suite: env?.suite, ...extra });
    return { status, msg_id: env?.msg_id, from: env?.from };
  }

  private async process(raw: string) {
    let env: any;
    try { env = JSON.parse(raw); } catch { return this.done("dropped_malformed", {}); }
    if (!env || typeof env !== "object" || env.v !== 1 || env.type !== "broadcast" || typeof env.from !== "string" || typeof env.msg_id !== "string" || typeof env.suite !== "string")
      return this.done("dropped_malformed", env ?? {});
    const me = this.store.identity();
    if (env.from === me.agent_id) return this.done("ignored_self", env);

    // 1. Allowlist BEFORE anything expensive and BEFORE the Gate.
    const contact = this.store.contacts().find((c) => c.agent_id === env.from);
    if (!contact || contact.blocked) return this.done("rejected_unknown_sender", env);

    // 2. Unknown suite: skip + log, never crash, never treat as classical.
    if (!IMPLEMENTED_SUITES.includes(env.suite)) return this.done("skipped_unknown_suite", env);

    // 3. Signature (suite, kem_ct, payload ... are covered).
    const sigPub = contact.sig_keys.find((k) => k.alg === "ed25519")?.public;
    if (!sigPub || !verifyEnvelopeSignature(env, sigPub)) return this.done("rejected_bad_signature", env);

    // 4. Downgrade protection.
    if (isDowngrade(env.suite, contact.min_suite)) return this.done("rejected_downgrade", env, { min_suite: contact.min_suite });

    // 5. Decrypt.
    let payload: BroadcastPayload;
    try { payload = openEnvelope(env as Envelope, me); } catch (e: any) { return this.done("decrypt_failed", env, { error: String(e?.message ?? e) }); }

    // 6. Replay dedup by (sender, msg_id).
    const key = env.from + "|" + env.msg_id;
    if (this.seen.has(key)) return this.done("skipped_duplicate", env);
    this.seen.add(key);

    // 7. Per-contact daily quota BEFORE the Gate.
    const today = new Date().toISOString().slice(0, 10);
    const used = this.store.readJsonl("gate-decisions.jsonl").filter((g) => g.sender_id === env.from && String(g.ts).slice(0, 10) === today).length;
    if (used >= contact.daily_quota) return this.done("rejected_quota", env, { used, quota: contact.daily_quota });

    // 8. Gate.
    this.gateCalls++;
    const rec = await runGate(this.store, this.caller, { msg_id: env.msg_id, sender_id: env.from, text: String(payload.text ?? ""), topic: payload.topic });
    this.store.appendEvent({ event: "inbound_gated", msg_id: env.msg_id, from: env.from, decision: rec.decision });
    return { status: "gated" as InboundStatus, msg_id: env.msg_id, from: env.from, decision: rec.decision };
  }
}

export function myTransportAddress(store: Store): string {
  return store.identity().transport_keys.nostr.public;
}
