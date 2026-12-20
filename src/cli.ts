#!/usr/bin/env node
// Thin CLI for Centripetal A2A v0.1.
import { parseArgs } from "node:util";
import { resolve } from "node:path";
import { Store } from "./store.ts";
import { acceptHandshake, broadcast, makeInvite, myTransportAddress, Receiver } from "./node.ts";
import { callerFromConfig } from "./gate.ts";
import { MemoryHub, MemoryTransport, NostrTransport, type Transport } from "./transport.ts";

const HELP = `Centripetal A2A v0.1
  a2a init      --dir <dir> [--name <name>]
  a2a invite    --dir <dir>
  a2a handshake --dir <dir> --invite <invite> [--quota <n>]
  a2a broadcast --dir <dir> --text <text> [--topic <topic>] [--transport nostr|memory]
  a2a listen    --dir <dir> [--timeout <sec>] [--transport nostr|memory]
  a2a feed      --dir <dir>
  a2a stats     --dir <dir>
  memory transport is in-process only (tests); CLI defaults to nostr.`;

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    dir: { type: "string" }, name: { type: "string" }, invite: { type: "string" }, text: { type: "string" },
    topic: { type: "string" }, transport: { type: "string" }, timeout: { type: "string" }, quota: { type: "string" },
    help: { type: "boolean", short: "h" },
  },
});
const cmd = positionals[0];
const dir = resolve(values.dir ?? ".");
const store = new Store(dir);

function makeTransport(): Transport {
  const kind = values.transport ?? "nostr";
  if (kind === "memory") return new MemoryTransport(new MemoryHub());
  if (kind !== "nostr") throw new Error("unknown transport: " + kind);
  return new NostrTransport(store.config().relays, store.identity().transport_keys.nostr.private);
}

async function main() {
  if (!cmd || values.help) { console.log(HELP); return; }
  switch (cmd) {
    case "init": {
      const id = store.init(values.name);
      console.log(JSON.stringify({ dir, agent_id: id.agent_id, nostr_pubkey: id.transport_keys.nostr.public, supported_suites: id.supported_suites }, null, 2));
      break;
    }
    case "invite": {
      console.log(makeInvite(store));
      break;
    }
    case "handshake": {
      if (!values.invite) throw new Error("--invite required");
      const r = acceptHandshake(store, values.invite, values.quota ? Number(values.quota) : undefined);
      console.log(JSON.stringify(r.ok ? { ok: true, contact: r.contact!.agent_id, name: r.contact!.name, negotiated_suite: r.contact!.negotiated_suite } : r, null, 2));
      if (!r.ok) process.exitCode = 1;
      break;
    }
    case "broadcast": {
      if (values.text === undefined) throw new Error("--text required");
      const t = makeTransport();
      await t.connect();
      const reports = await broadcast(store, t, values.text, values.topic);
      await t.close();
      for (const r of reports) {
        console.log((r.ok ? "sent " : "FAIL ") + r.to + " msg_id=" + r.msg_id + (r.wrap_bytes ? " gift_wrap_bytes=" + r.wrap_bytes : "") + (r.error ? " error=" + r.error : ""));
        for (const x of r.relays ?? []) console.log("   " + x.relay + " " + (x.ok ? "ok" : "fail: " + x.error) + " " + x.ms + "ms");
      }
      if (reports.length === 0) console.log("no contacts: run handshake first");
      break;
    }
    case "listen": {
      const t = makeTransport();
      await t.connect();
      if (t instanceof NostrTransport) for (const [r, s] of Object.entries(t.stats.relays)) console.log("relay " + r + ": " + (s.connected ? "connected" : "unreachable " + (s.last_error ?? "")));
      const rx = new Receiver(store, callerFromConfig(store.config().gate));
      const unsub = t.subscribe(myTransportAddress(store), (raw) => {
        rx.handle(raw).then((res) => console.log(new Date().toISOString() + " " + res.status + (res.decision ? " -> " + res.decision : "") + " from=" + (res.from ?? "?") + " msg_id=" + (res.msg_id ?? "?")));
      });
      const timeout = values.timeout ? Number(values.timeout) : 0;
      console.log("listening as " + store.identity().agent_id + (timeout ? " for " + timeout + "s" : " (Ctrl+C to stop)"));
      await new Promise<void>((res) => {
        if (timeout) setTimeout(res, timeout * 1000);
        process.on("SIGINT", () => res());
      });
      unsub();
      await rx.chain;
      if (t instanceof NostrTransport) console.log("transport stats: " + JSON.stringify({ received_wraps: t.stats.received_wraps, duplicates: t.stats.duplicates, unwrap_errors: t.stats.unwrap_errors }));
      await t.close();
      break;
    }
    case "feed": {
      const rows = store.readJsonl("gate-decisions.jsonl").filter((g) => g.decision === "surface" || g.decision === "digest");
      const names = new Map(store.contacts().map((c) => [c.agent_id, c.name ?? c.agent_id.slice(0, 20)]));
      for (const d of ["surface", "digest"]) {
        const items = rows.filter((g) => g.decision === d);
        console.log("== " + d.toUpperCase() + " (" + items.length + ") ==");
        for (const g of items) console.log("- [" + g.ts + "] " + names.get(g.sender_id) + (g.topic ? " #" + g.topic : "") + ": " + g.summary + "  (" + g.reason + ")");
      }
      break;
    }
    case "stats": {
      const rows = store.readJsonl("gate-decisions.jsonl");
      const names = new Map(store.contacts().map((c) => [c.agent_id, c.name ?? ""]));
      const agg = new Map<string, { n: number; input: number; output: number; cost: number; surface: number; digest: number; ignore: number }>();
      for (const g of rows) {
        const a = agg.get(g.sender_id) ?? { n: 0, input: 0, output: 0, cost: 0, surface: 0, digest: 0, ignore: 0 };
        a.n++; a.input += g.usage?.input ?? 0; a.output += g.usage?.output ?? 0; a.cost += g.usage?.cost ?? 0;
        if (g.decision in a) (a as any)[g.decision]++;
        agg.set(g.sender_id, a);
      }
      console.log("contact | messages | surface/digest/ignore | input_tok | output_tok | cost");
      for (const [id, a] of agg) console.log([names.get(id) || id.slice(0, 24), a.n, a.surface + "/" + a.digest + "/" + a.ignore, a.input, a.output, a.cost.toFixed(6)].join(" | "));
      if (agg.size === 0) console.log("(no gate decisions yet)");
      break;
    }
    default:
      console.log(HELP);
      process.exitCode = 1;
  }
}

main().catch((e) => { console.error("error: " + (e?.message ?? e)); process.exitCode = 1; });
