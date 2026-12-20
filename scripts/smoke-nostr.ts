// Live smoke test: public Nostr relays + real encrypted Broadcast A -> B over them.
// Creates temporary agent dirs, runs everything through the CLI, prints a report, cleans up.
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { SimplePool } from "nostr-tools/pool";
import { generateSecretKey, getPublicKey } from "nostr-tools/pure";
import { nip59 } from "nostr-tools";
import { Store } from "../src/store.ts";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const CLI = join(ROOT, "src", "cli.ts");
const CANDIDATES = (process.env.A2A_RELAYS?.split(",").map((s) => s.trim()).filter(Boolean)) ?? [
  "wss://relay.damus.io", "wss://nos.lol", "wss://relay.primal.net", "wss://relay.snort.social", "wss://offchain.pub", "wss://nostr.mom",
];

function cli(args: string[]) {
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", timeout: 60000 });
  return { out: (r.stdout ?? "").trim(), err: (r.stderr ?? "").trim(), code: r.status };
}

/** Per-relay check: publish a NIP-59 gift wrap to a fresh random recipient, then read it back. */
async function probeRelay(url: string) {
  const pool = new SimplePool({ enableReconnect: false });
  const res: any = { relay: url, connected: false };
  try {
    const t0 = Date.now();
    await Promise.race([pool.ensureRelay(url, { connectionTimeout: 8000 }), new Promise((_, rej) => setTimeout(() => rej(new Error("connect timeout")), 9000))]);
    res.connected = true; res.connect_ms = Date.now() - t0;
    const sender = generateSecretKey();
    const rcpt = generateSecretKey();
    const rcptPub = getPublicKey(rcpt);
    const wrap = nip59.wrapEvent({ kind: 14, content: "centripetal smoke probe " + Date.now() } as any, sender, rcptPub);
    res.wrap_bytes = Buffer.byteLength(JSON.stringify(wrap));
    const t1 = Date.now();
    try {
      await Promise.race([pool.publish([url], wrap)[0], new Promise((_, rej) => setTimeout(() => rej(new Error("publish timeout")), 10000))]);
      res.publish_ok = true;
    } catch (e: any) { res.publish_ok = false; res.publish_error = String(e?.message ?? e); }
    res.publish_ms = Date.now() - t1;
    if (res.publish_ok) {
      const t2 = Date.now();
      const got = await pool.querySync([url], { kinds: [1059], "#p": [rcptPub] }, { maxWait: 8000 });
      const found = got.find((e) => e.id === wrap.id);
      res.read_back = !!found;
      res.read_ms = Date.now() - t2;
      if (found) { try { res.unwrap_ok = nip59.unwrapEvent(found, rcpt).content.startsWith("centripetal smoke probe"); } catch { res.unwrap_ok = false; } }
    }
  } catch (e: any) {
    res.error = String(e?.message ?? e);
  } finally {
    pool.destroy();
  }
  res.works = !!(res.connected && res.publish_ok && res.read_back && res.unwrap_ok);
  return res;
}

async function main() {
  console.log("# Centripetal A2A v0.1 live Nostr smoke test  " + new Date().toString());
  console.log("\n## 1. Per-relay NIP-59 (kind 1059) probe");
  const probes = [];
  for (const u of CANDIDATES) probes.push(await probeRelay(u));
  console.table(probes.map((p) => ({ relay: p.relay, connected: p.connected, publish_ok: p.publish_ok ?? false, read_back: p.read_back ?? false, connect_ms: p.connect_ms, publish_ms: p.publish_ms, read_ms: p.read_ms, works: p.works, error: p.error ?? p.publish_error ?? "" })));
  const working = probes.filter((p) => p.works).map((p) => p.relay);
  console.log("working relays: " + (working.join(", ") || "none"));
  if (working.length === 0) { console.log("RESULT: FAIL (no working relay)"); process.exitCode = 1; return; }
  const useRelays = working.slice(0, 3);

  console.log("\n## 2. End-to-end Broadcast A -> B over live relays: " + useRelays.join(", "));
  const base = mkdtempSync(join(tmpdir(), "a2a-smoke-"));
  const A = join(base, "agent-a"), B = join(base, "agent-b");
  try {
    console.log(cli(["init", "--dir", A, "--name", "Agent A"]).out);
    console.log(cli(["init", "--dir", B, "--name", "Agent B"]).out);
    for (const d of [A, B]) {
      const st = new Store(d); const cfg = st.config(); cfg.relays = useRelays;
      writeFileSync(st.p("config.json"), JSON.stringify(cfg, null, 2));
    }
    const invA = cli(["invite", "--dir", A]).out;
    const invB = cli(["invite", "--dir", B]).out;
    console.log("handshake A<-B: " + cli(["handshake", "--dir", A, "--invite", invB]).out.replace(/\s+/g, " "));
    console.log("handshake B<-A: " + cli(["handshake", "--dir", B, "--invite", invA]).out.replace(/\s+/g, " "));

    const listener = spawn(process.execPath, [CLI, "listen", "--dir", B, "--timeout", "40"], { stdio: ["ignore", "pipe", "pipe"] });
    let lout = "";
    listener.stdout.on("data", (d) => (lout += d));
    listener.stderr.on("data", (d) => (lout += d));
    await new Promise((r) => setTimeout(r, 6000)); // let subscriptions establish

    const t0 = Date.now();
    const texts = ["URGENT: live Nostr test from Agent A", "Hello over public relays: digest item"];
    for (const t of texts) {
      const r = cli(["broadcast", "--dir", A, "--text", t, "--topic", "smoke"]);
      console.log("broadcast: " + r.out + (r.err ? "\n" + r.err : ""));
    }
    const done = new Promise<void>((r) => listener.on("exit", () => r()));
    const deadline = Date.now() + 45000;
    while (Date.now() < deadline && new Store(B).readJsonl("gate-decisions.jsonl").length < texts.length) await new Promise((r) => setTimeout(r, 500));
    const latency = Date.now() - t0;
    listener.kill("SIGINT");
    await Promise.race([done, new Promise((r) => setTimeout(r, 3000))]);
    console.log("\nB listen output:\n" + lout.trim());

    const decisions = new Store(B).readJsonl("gate-decisions.jsonl");
    const events = new Store(B).readJsonl("events.jsonl");
    console.log("\nB logs/gate-decisions.jsonl:");
    for (const d of decisions) console.log("  " + JSON.stringify(d));
    console.log("B inbound events: " + JSON.stringify(events.filter((e) => String(e.event).startsWith("inbound")).map((e) => e.event)));
    console.log("time from first broadcast until all decisions logged: ~" + latency + " ms (includes relay delivery + polling)");
    console.log("\nB feed:\n" + cli(["feed", "--dir", B]).out);
    console.log("\nB stats:\n" + cli(["stats", "--dir", B]).out);
    const ok = decisions.length === texts.length && decisions.every((d) => d.sender_id === new Store(A).identity().agent_id);
    console.log("\nRESULT: " + (ok ? "PASS" : "FAIL") + " (" + decisions.length + "/" + texts.length + " broadcasts received, decrypted, signature-checked and gated)");
    if (!ok) process.exitCode = 1;
    if (process.env.A2A_KEEP) console.log("kept dirs: " + base);
  } finally {
    if (!process.env.A2A_KEEP) rmSync(base, { recursive: true, force: true });
  }
}
main().then(() => process.exit(process.exitCode ?? 0));
