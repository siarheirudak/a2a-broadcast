// Crypto + crypto-agility for Centripetal A2A v0.1.
// Inner envelope suite: "cp1-x25519-ed25519" (ephemeral X25519 DHKEM + HKDF-SHA256 +
// ChaCha20-Poly1305 + Ed25519 signature). Only node:crypto is used.
import {
  createCipheriv, createDecipheriv, createHash, createPrivateKey, createPublicKey,
  diffieHellman, generateKeyPairSync, hkdfSync, randomBytes, sign as edSign, verify as edVerify,
  type KeyObject,
} from "node:crypto";
import { generateSecretKey, getPublicKey } from "nostr-tools/pure";

export const SUITE_CLASSICAL = "cp1-x25519-ed25519";
// Ordered strongest -> weakest. Future suites are appended/prepended; v0.1 only implements classical.
export const SUITE_STRENGTH: Record<string, number> = {
  "cp1-xwing-ed25519-mldsa65": 3,
  "cp1-xwing-ed25519": 2,
  "cp1-x25519-ed25519": 1,
};
export const IMPLEMENTED_SUITES = [SUITE_CLASSICAL];

export const b64u = (b: Uint8Array | Buffer) => Buffer.from(b).toString("base64url");
export const unb64u = (s: string) => Buffer.from(s, "base64url");

/** Deterministic JSON (sorted keys) used for signatures. */
export function canonical(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonical(obj[k])).join(",") + "}";
}

// ---- key import/export (raw 32-byte keys <-> KeyObject) ----
const PKCS8_ED = Buffer.from("302e020100300506032b657004220420", "hex");
const PKCS8_X = Buffer.from("302e020100300506032b656e04220420", "hex");
const SPKI_ED = Buffer.from("302a300506032b6570032100", "hex");
const SPKI_X = Buffer.from("302a300506032b656e032100", "hex");

function privFromRaw(prefix: Buffer, raw: string): KeyObject {
  return createPrivateKey({ key: Buffer.concat([prefix, unb64u(raw)]), format: "der", type: "pkcs8" });
}
function pubFromRaw(prefix: Buffer, raw: string): KeyObject {
  return createPublicKey({ key: Buffer.concat([prefix, unb64u(raw)]), format: "der", type: "spki" });
}
const rawPriv = (k: KeyObject) => b64u(k.export({ format: "der", type: "pkcs8" }).subarray(-32));
const rawPub = (k: KeyObject) => b64u(k.export({ format: "der", type: "spki" }).subarray(-32));

export interface KeyEntry { kid: string; alg: string; public: string; private?: string }

export interface Identity {
  v: 1;
  agent_id: string;
  name?: string;
  created_at: string;
  sig_keys: KeyEntry[];
  enc_keys: KeyEntry[];
  transport_keys: { nostr: { alg: "secp256k1"; public: string; private: string } };
  supported_suites: string[];
}

export function agentIdFromSigPub(sigPubB64u: string): string {
  return "ed25519:" + b64u(createHash("sha256").update(unb64u(sigPubB64u)).digest());
}

export function generateIdentity(name?: string): Identity {
  const s = generateKeyPairSync("ed25519");
  const e = generateKeyPairSync("x25519");
  const nsec = generateSecretKey();
  const sigPub = rawPub(s.publicKey);
  return {
    v: 1,
    agent_id: agentIdFromSigPub(sigPub),
    ...(name ? { name } : {}),
    created_at: new Date().toISOString(),
    sig_keys: [{ kid: "s1", alg: "ed25519", public: sigPub, private: rawPriv(s.privateKey) }],
    enc_keys: [{ kid: "e1", alg: "x25519", public: rawPub(e.publicKey), private: rawPriv(e.privateKey) }],
    transport_keys: { nostr: { alg: "secp256k1", public: getPublicKey(nsec), private: Buffer.from(nsec).toString("hex") } },
    supported_suites: [SUITE_CLASSICAL],
  };
}

function findKey(keys: KeyEntry[], alg: string, kid?: string): KeyEntry | undefined {
  return keys.find((k) => k.alg === alg && (kid === undefined || k.kid === kid));
}

// ---- signatures ----
export interface Sig { kid: string; alg: string; value: string }

function signObject(obj: Record<string, unknown>, id: Identity, domain: string): Sig {
  const sk = findKey(id.sig_keys, "ed25519");
  if (!sk?.private) throw new Error("no ed25519 signing key");
  const bytes = Buffer.from(domain + canonical(obj), "utf8");
  const sig = edSign(null, bytes, privFromRaw(PKCS8_ED, sk.private));
  return { kid: sk.kid, alg: "ed25519", value: b64u(sig) };
}

function verifyObject(obj: Record<string, unknown>, sig: Sig | undefined, sigPubB64u: string, domain: string): boolean {
  try {
    if (!sig || sig.alg !== "ed25519") return false;
    const bytes = Buffer.from(domain + canonical(obj), "utf8");
    return edVerify(null, bytes, pubFromRaw(SPKI_ED, sigPubB64u), unb64u(sig.value));
  } catch {
    return false;
  }
}

// ---- Handshake card ----
export interface HandshakeCard {
  v: 1;
  type: "handshake";
  from: string;
  name?: string;
  sig_keys: { kid: string; alg: string; public: string }[];
  enc_keys: { kid: string; alg: string; public: string }[];
  supported_suites: string[];
  transport: { nostr: { pubkey: string; relays: string[] } };
  nonce: string;
  sig?: Sig;
  [extra: string]: unknown;
}

export function createHandshakeCard(id: Identity, relays: string[]): HandshakeCard {
  const card: HandshakeCard = {
    v: 1,
    type: "handshake",
    from: id.agent_id,
    ...(id.name ? { name: id.name } : {}),
    sig_keys: id.sig_keys.map(({ kid, alg, public: p }) => ({ kid, alg, public: p })),
    enc_keys: id.enc_keys.map(({ kid, alg, public: p }) => ({ kid, alg, public: p })),
    supported_suites: [...id.supported_suites],
    transport: { nostr: { pubkey: id.transport_keys.nostr.public, relays } },
    nonce: b64u(randomBytes(16)),
  };
  card.sig = signObject(card, id, "centripetal-a2a/handshake/v1\n");
  return card;
}

/** Verify a handshake card. Unknown fields are tolerated (rule: ignore unknown fields). */
export function verifyHandshakeCard(card: any): { ok: boolean; reason?: string } {
  if (!card || typeof card !== "object") return { ok: false, reason: "not_an_object" };
  if (card.v !== 1) return { ok: false, reason: "unsupported_version" };
  if (card.type !== "handshake") return { ok: false, reason: "not_a_handshake" };
  if (!Array.isArray(card.sig_keys) || !Array.isArray(card.enc_keys) || !Array.isArray(card.supported_suites))
    return { ok: false, reason: "missing_keys" };
  const sk = findKey(card.sig_keys, "ed25519");
  if (!sk) return { ok: false, reason: "no_ed25519_sig_key" };
  if (agentIdFromSigPub(sk.public) !== card.from) return { ok: false, reason: "agent_id_mismatch" };
  const { sig, ...rest } = card;
  if (!verifyObject(rest, sig, sk.public, "centripetal-a2a/handshake/v1\n")) return { ok: false, reason: "bad_signature" };
  return { ok: true };
}

export function encodeInvite(card: HandshakeCard): string {
  return "cpinv1_" + b64u(Buffer.from(JSON.stringify(card), "utf8"));
}
export function decodeInvite(invite: string): any {
  const s = invite.trim();
  if (s.startsWith("{")) return JSON.parse(s);
  const body = s.startsWith("cpinv1_") ? s.slice(7) : s;
  return JSON.parse(unb64u(body).toString("utf8"));
}

// ---- suite negotiation ----
export interface Negotiation { ok: boolean; suite?: string; reason?: string }

/**
 * Intersection of both supported lists, restricted to suites we implement; pick the strongest
 * in our preference order. If the result is weaker than an existing min_suite -> downgrade reject.
 */
export function negotiateSuite(mine: string[], theirs: string[], minSuite?: string): Negotiation {
  const common = mine.filter((s) => theirs.includes(s) && IMPLEMENTED_SUITES.includes(s));
  if (common.length === 0) {
    const anyCommon = mine.filter((s) => theirs.includes(s));
    return { ok: false, reason: anyCommon.length ? "no_implemented_common_suite" : "no_common_suite" };
  }
  common.sort((a, b) => (SUITE_STRENGTH[b] ?? 0) - (SUITE_STRENGTH[a] ?? 0));
  const suite = common[0];
  if (minSuite && (SUITE_STRENGTH[suite] ?? 0) < (SUITE_STRENGTH[minSuite] ?? 0))
    return { ok: false, reason: "downgrade_below_min_suite" };
  return { ok: true, suite };
}

export function isDowngrade(suite: string, minSuite: string | undefined): boolean {
  if (!minSuite) return false;
  return (SUITE_STRENGTH[suite] ?? 0) < (SUITE_STRENGTH[minSuite] ?? 0);
}

// ---- inner envelope ----
export interface Envelope {
  v: 1;
  type: "broadcast";
  suite: string;
  msg_id: string;
  ts: number;
  from: string;
  to_kid: string;
  kem_ct: string;
  nonce: string;
  payload: string;
  sig?: Sig;
  [extra: string]: unknown;
}

export interface BroadcastPayload { v: 1; type: "broadcast"; text: string; topic?: string; sent_at: string }

const ENV_DOMAIN = "centripetal-a2a/envelope/v1\n";
const SIGNED_FIELDS = ["v", "type", "suite", "msg_id", "ts", "from", "to_kid", "kem_ct", "nonce", "payload"] as const;

function signedPart(env: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const f of SIGNED_FIELDS) out[f] = env[f];
  return out;
}
const aadOf = (env: Record<string, unknown>) => Buffer.from(ENV_DOMAIN + canonical(signedPart({ ...env, payload: undefined, nonce: undefined })), "utf8");

function deriveKey(shared: Buffer, kemCt: string, recipientPub: string, suite: string): Buffer {
  const salt = createHash("sha256").update(Buffer.concat([unb64u(kemCt), unb64u(recipientPub)])).digest();
  return Buffer.from(hkdfSync("sha256", shared, salt, "centripetal-a2a/" + suite, 32));
}

export function sealEnvelope(opts: {
  sender: Identity; recipientEncPub: string; recipientKid: string; payload: BroadcastPayload; suite?: string; msgId?: string;
}): Envelope {
  const suite = opts.suite ?? SUITE_CLASSICAL;
  if (suite !== SUITE_CLASSICAL) throw new Error("suite not implemented in v0.1: " + suite);
  const eph = generateKeyPairSync("x25519");
  const kemCt = rawPub(eph.publicKey);
  const shared = diffieHellman({ privateKey: eph.privateKey, publicKey: pubFromRaw(SPKI_X, opts.recipientEncPub) });
  const key = deriveKey(shared, kemCt, opts.recipientEncPub, suite);
  const nonce = randomBytes(12);
  const env: Envelope = {
    v: 1, type: "broadcast", suite,
    msg_id: opts.msgId ?? b64u(randomBytes(16)),
    ts: Math.floor(Date.now() / 1000),
    from: opts.sender.agent_id,
    to_kid: opts.recipientKid,
    kem_ct: kemCt,
    nonce: b64u(nonce),
    payload: "",
  };
  const cipher = createCipheriv("chacha20-poly1305", key, nonce, { authTagLength: 16 });
  cipher.setAAD(aadOf(env));
  const ct = Buffer.concat([cipher.update(Buffer.from(JSON.stringify(opts.payload), "utf8")), cipher.final(), cipher.getAuthTag()]);
  env.payload = b64u(ct);
  env.sig = signObject(signedPart(env), opts.sender, ENV_DOMAIN);
  return env;
}

export function verifyEnvelopeSignature(env: any, senderSigPub: string): boolean {
  return verifyObject(signedPart(env), env?.sig, senderSigPub, ENV_DOMAIN);
}

export function openEnvelope(env: Envelope, me: Identity): BroadcastPayload {
  if (env.suite !== SUITE_CLASSICAL) throw new Error("suite not implemented: " + env.suite);
  const ek = findKey(me.enc_keys, "x25519", env.to_kid) ?? findKey(me.enc_keys, "x25519");
  if (!ek?.private) throw new Error("no x25519 decryption key");
  const shared = diffieHellman({ privateKey: privFromRaw(PKCS8_X, ek.private), publicKey: pubFromRaw(SPKI_X, env.kem_ct) });
  const key = deriveKey(shared, env.kem_ct, ek.public, env.suite);
  const blob = unb64u(env.payload);
  const decipher = createDecipheriv("chacha20-poly1305", key, unb64u(env.nonce), { authTagLength: 16 });
  decipher.setAAD(aadOf(env));
  decipher.setAuthTag(blob.subarray(-16));
  const pt = Buffer.concat([decipher.update(blob.subarray(0, -16)), decipher.final()]);
  return JSON.parse(pt.toString("utf8"));
}
