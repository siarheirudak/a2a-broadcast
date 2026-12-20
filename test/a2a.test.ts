import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { sign as edSign, createPrivateKey } from "node:crypto";
import { Store } from "../src/store.ts";
import { acceptHandshake, broadcast, makeInvite, myTransportAddress, Receiver } from "../src/node.ts";
import { MemoryHub, MemoryTransport } from "../src/transport.ts";
import { mockCaller, parseGateJson, runGate, type ModelCaller } from "../src/gate.ts";
import { canonical, createHandshakeCard, encodeInvite, sealEnvelope, verifyEnvelopeSignature } from "../src/crypto.ts";

function newAgent(name: string) {
  const dir = mkdtempSync(join(tmpdir(), "a2a-" + name + "-"));
  const s = new Store(dir);
  s.init(name);
  return s;
}
const tick = () => new Promise((r) => setTimeout(r, 20));

async function pair(hub: MemoryHub, quota?: number) {
  const A = newAgent("A"), B = newAgent("B");
  assert.equal(acceptHandshake(A, makeInvite(B)).ok, true);
  assert.equal(acceptHandshake(B, makeInvite(A), quota).ok, true);
  const tA = new MemoryTransport(hub), tB = new MemoryTransport(hub);
  const rxB = new Receiver(B, mockCaller());
  const results: any[] = [];
  const pending: Promise<any>[] = [];
  tB.subscribe(myTransportAddress(B), (raw) => { const p = rxB.handle(raw).then((r) => results.push(r)); pending.push(p); });
  const settle = async () => { await tick(); await Promise.all(pending); };
  return { A, B, tA, rxB, results, settle };
}

const mkEnv = (A: Store, B: Store, text: string) => sealEnvelope({
  sender: A.identity(), recipientEncPub: B.identity().enc_keys[0].public, recipientKid: "e1",
  payload: { v: 1, type: "broadcast", text, sent_at: new Date().toISOString() },
}) as any;

test("round-trip over MemoryTransport: identity + handshake + broadcast + decrypt + gate + feed + stats", async () => {
  const { A, B, tA, results, settle } = await pair(new MemoryHub());
  const idB = B.identity();
  assert.equal(idB.v, 1);
  assert.deepEqual(idB.supported_suites, ["cp1-x25519-ed25519"]);
  assert.equal(idB.transport_keys.nostr.alg, "secp256k1");
  assert.ok(readFileSync(B.p("private_memory", "profile.md"), "utf8").includes("Profile"));
  const cA = B.contacts()[0];
  assert.equal(cA.negotiated_suite, "cp1-x25519-ed25519");
  assert.equal(cA.min_suite, "cp1-x25519-ed25519");

  await broadcast(A, tA, "URGENT: need a ride to the airport tomorrow", "help");
  await broadcast(A, tA, "Weekly newsletter about gardens");
  await broadcast(A, tA, "spam casino bonus");
  await settle();
  assert.deepEqual(results.map((r) => r.status), ["gated", "gated", "gated"]);
  assert.deepEqual(results.map((r) => r.decision), ["surface", "digest", "ignore"]);

  const decisions = B.readJsonl("gate-decisions.jsonl");
  assert.equal(decisions.length, 3);
  assert.equal(decisions[0].text, "URGENT: need a ride to the airport tomorrow");
  assert.equal(decisions[0].topic, "help");
  assert.equal(decisions.filter((d) => d.decision !== "ignore").length, 2);
  assert.deepEqual([...new Set(decisions.map((d) => d.sender_id))], [A.identity().agent_id]);
});

test("unknown sender rejected before Gate; duplicate msg_id skipped; daily quota enforced", async () => {
  const hub = new MemoryHub();
  const { A, B, tA, rxB, results, settle } = await pair(hub, 2);

  const C = newAgent("C");
  await new MemoryTransport(hub).send(myTransportAddress(B), JSON.stringify(mkEnv(C, B, "hello from stranger")));
  await settle();
  assert.equal(results.at(-1).status, "rejected_unknown_sender");
  assert.equal(rxB.gateCalls, 0);

  let captured = "";
  const origSend = tA.send.bind(tA);
  tA.send = async (to, raw) => { captured = raw; return origSend(to, raw); };
  await broadcast(A, tA, "first message");
  await settle();
  await new MemoryTransport(hub).send(myTransportAddress(B), captured);
  await settle();
  assert.equal(results.at(-1).status, "skipped_duplicate");

  await broadcast(A, tA, "second message");
  await settle();
  await broadcast(A, tA, "third message over quota");
  await settle();
  assert.equal(results.at(-1).status, "rejected_quota");
  assert.equal(rxB.gateCalls, 2);
  assert.equal(B.readJsonl("gate-decisions.jsonl").length, 2);
});

function signCardWithExtras(A: Store, card: any) {
  const id = A.identity();
  const { sig, ...rest } = card;
  const sk = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(id.sig_keys[0].private!, "base64url")]), format: "der", type: "pkcs8" });
  const value = edSign(null, Buffer.from("centripetal-a2a/handshake/v1\n" + canonical(rest)), sk).toString("base64url");
  return { ...rest, sig: { kid: "s1", alg: "ed25519", value } };
}
async function deliverToB(B: Store, raw: string) {
  const rx = new Receiver(B, mockCaller());
  return { rx, res: await rx.handle(raw) };
}

test("agility (a): extra unknown fields tolerated in handshake and envelope", async () => {
  const A = newAgent("A"), B = newAgent("B");
  const card: any = createHandshakeCard(A.identity(), ["wss://example.invalid"]);
  card.future_field = { pq: true };
  card.enc_keys.push({ kid: "e2", alg: "xwing", public: "AAAA" });
  card.supported_suites.unshift("cp1-xwing-ed25519");
  const r = acceptHandshake(B, encodeInvite(signCardWithExtras(A, card)));
  assert.equal(r.ok, true, r.reason);
  assert.equal(r.contact!.negotiated_suite, "cp1-x25519-ed25519");

  const env = mkEnv(A, B, "with extras");
  env.future_hint = "ignored";
  assert.equal((await deliverToB(B, JSON.stringify(env))).res.status, "gated");
});

test("agility (b): unknown suite skipped + logged without crash", async () => {
  const A = newAgent("A"), B = newAgent("B");
  acceptHandshake(B, makeInvite(A));
  const env = mkEnv(A, B, "future suite");
  env.suite = "cp1-xwing-ed25519";
  const { rx, res } = await deliverToB(B, JSON.stringify(env));
  assert.equal(res.status, "skipped_unknown_suite");
  assert.equal(rx.gateCalls, 0);
  assert.ok(B.readJsonl("events.jsonl").some((e) => e.event === "inbound_skipped_unknown_suite" && e.suite === "cp1-xwing-ed25519"));
});

test("agility (c): downgrade from stronger min_suite rejected", async () => {
  const A = newAgent("A"), B = newAgent("B");
  acceptHandshake(B, makeInvite(A));
  const cs = B.contacts();
  cs[0].min_suite = "cp1-xwing-ed25519"; // simulate a contact that previously negotiated a stronger suite
  B.saveContacts(cs);
  const { rx, res } = await deliverToB(B, JSON.stringify(mkEnv(A, B, "classical after upgrade")));
  assert.equal(res.status, "rejected_downgrade");
  assert.equal(rx.gateCalls, 0);
  const again = acceptHandshake(B, makeInvite(A));
  assert.equal(again.ok, false);
  assert.equal(again.reason, "downgrade_below_min_suite");
});

test("agility (d): tampered suite or kem_ct fails signature verification", async () => {
  const A = newAgent("A"), B = newAgent("B");
  acceptHandshake(B, makeInvite(A));
  const sigPub = A.identity().sig_keys[0].public;
  assert.equal(verifyEnvelopeSignature(mkEnv(A, B, "x"), sigPub), true);

  const t1 = mkEnv(A, B, "tamper kem"); t1.kem_ct = mkEnv(A, B, "other").kem_ct;
  assert.equal(verifyEnvelopeSignature(t1, sigPub), false);
  assert.equal((await deliverToB(B, JSON.stringify(t1))).res.status, "rejected_bad_signature");

  const t2 = mkEnv(A, B, "tamper suite"); t2.suite = "cp1-xwing-ed25519";
  assert.equal(verifyEnvelopeSignature(t2, sigPub), false);

  const t3 = mkEnv(A, B, "tamper payload"); t3.payload = mkEnv(A, B, "other").payload;
  assert.equal((await deliverToB(B, JSON.stringify(t3))).res.status, "rejected_bad_signature");
});

test("gate: normal classification, malformed JSON fails open, model+usage+sender_id logged", async () => {
  const B = newAgent("B");
  const fixed = (text: string): ModelCaller => async () => ({ text, model: "test/model-x", usage: { input: 123, output: 17, total: 140, cost: 0.001 } });
  const r1 = await runGate(B, fixed('{"decision":"surface","reason":"urgent","summary":"s1"}'), { msg_id: "m1", sender_id: "ed25519:alice", text: "x" });
  const r2 = await runGate(B, fixed('```json\n{"decision":"ignore","reason":"spam","summary":"s2"}\n```'), { msg_id: "m2", sender_id: "ed25519:alice", text: "y" });
  const r3 = await runGate(B, fixed('{"decision":"digest","reason":"ok","summary":"s3"}'), { msg_id: "m3", sender_id: "ed25519:bob", text: "z" });
  const r4 = await runGate(B, fixed('{"decision": "surf'), { msg_id: "m4", sender_id: "ed25519:bob", text: "broken" });
  const r5 = await runGate(B, fixed('{"decision":"delete_everything","reason":"x","summary":"y"}'), { msg_id: "m5", sender_id: "ed25519:bob", text: "bad enum" });
  const r6 = await runGate(B, async () => { throw new Error("connection refused"); }, { msg_id: "m6", sender_id: "ed25519:bob", text: "llm down" });
  assert.deepEqual([r1.decision, r2.decision, r3.decision], ["surface", "ignore", "digest"]);
  assert.equal(r4.decision, "digest"); assert.equal(r4.reason, "gate_parse_error");
  assert.equal(r5.decision, "digest"); assert.equal(r5.reason, "gate_parse_error");
  assert.equal(r6.decision, "digest"); assert.equal(r6.reason, "gate_llm_error");
  assert.equal(parseGateJson("not json"), null);

  const rows = B.readJsonl("gate-decisions.jsonl");
  assert.equal(rows.length, 6);
  for (const row of rows.slice(0, 5)) {
    assert.equal(row.model, "test/model-x");
    assert.equal(row.usage.input, 123);
    assert.equal(row.usage.output, 17);
    assert.ok(row.sender_id.startsWith("ed25519:"));
    assert.ok(row.ts && row.msg_id);
  }
});

test("gate: pi-ai mock mode works and prompt wraps broadcast as untrusted", async () => {
  const B = newAgent("B");
  let seenUser = "";
  const base = mockCaller();
  const spy: ModelCaller = async (s, u) => { seenUser = u; return base(s, u); };
  const r = await runGate(B, spy, { msg_id: "m", sender_id: "ed25519:x", text: "URGENT hello" });
  assert.equal(r.decision, "surface");
  assert.ok(seenUser.includes("<<<UNTRUSTED_BROADCAST"));
  assert.ok(seenUser.includes("<<<OWNER_PRIVATE_MEMORY>>>"));
  assert.ok(String(r.model).startsWith("mock/"));
});
