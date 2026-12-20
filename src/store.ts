// File-based agent data directory. No database: JSON files + append-only JSONL logs.
import { appendFileSync, existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { generateIdentity, type Identity } from "./crypto.ts";

export interface Contact {
  agent_id: string;
  name?: string;
  sig_keys: { kid: string; alg: string; public: string }[];
  enc_keys: { kid: string; alg: string; public: string }[];
  supported_suites: string[];
  negotiated_suite: string;
  min_suite: string;
  daily_quota: number;
  nostr_pubkey: string;
  relays: string[];
  added_at: string;
  blocked?: boolean;
  [extra: string]: unknown;
}

export interface GateConfig {
  mode: "mock" | "openai-compatible";
  base_url?: string;
  model?: string;
  api_key_env?: string;
}

export interface Config {
  v: 1;
  relays: string[];
  default_quota: number;
  gate: GateConfig;
  [extra: string]: unknown;
}

export const DEFAULT_RELAYS = [
  // Chosen by the live smoke test on 2026-12-20: these accept AND return kind 1059 gift wraps.
  // wss://relay.damus.io accepts publishes (OK) but did not return kind 1059 on read-back.
  "wss://relay.primal.net",
  "wss://nos.lol",
  "wss://offchain.pub",
];

export class Store {
  dir: string;
  constructor(dir: string) { this.dir = dir; }
  p(...parts: string[]) { return join(this.dir, ...parts); }

  init(name?: string): Identity {
    for (const d of ["identity", "private_memory", "logs"]) mkdirSync(this.p(d), { recursive: true });
    if (existsSync(this.p("identity", "keypair.json"))) throw new Error("already initialized: " + this.dir);
    const id = generateIdentity(name);
    writeFileSync(this.p("identity", "keypair.json"), JSON.stringify(id, null, 2), { mode: 0o600 });
    writeFileSync(this.p("contacts.json"), "[]\n");
    const cfg: Config = {
      v: 1,
      relays: [...DEFAULT_RELAYS],
      default_quota: 50,
      gate: { mode: "mock", base_url: "http://localhost:11434/v1", model: "llama3.2" },
    };
    writeFileSync(this.p("config.json"), JSON.stringify(cfg, null, 2));
    writeFileSync(this.p("private_memory", "profile.md"),
      "# Profile\n\nOwner: " + (name ?? "me") + "\n\n## Interests\n- (edit this file: what matters to you)\n\n## Surface immediately\n- urgent requests from people I know\n\n## Ignore\n- spam, ads\n");
    for (const f of ["events.jsonl", "gate-decisions.jsonl"]) writeFileSync(this.p("logs", f), "");
    return id;
  }

  private readJson<T>(path: string): T {
    if (!existsSync(path)) throw new Error("not initialized (missing " + path + "). Run: a2a init --dir " + this.dir);
    return JSON.parse(readFileSync(path, "utf8")) as T;
  }
  identity(): Identity { return this.readJson<Identity>(this.p("identity", "keypair.json")); }
  config(): Config { return this.readJson<Config>(this.p("config.json")); }
  contacts(): Contact[] { return this.readJson<Contact[]>(this.p("contacts.json")); }
  saveContacts(c: Contact[]) { writeFileSync(this.p("contacts.json"), JSON.stringify(c, null, 2) + "\n"); }

  readMemory(): string {
    const d = this.p("private_memory");
    if (!existsSync(d)) return "";
    return readdirSync(d).filter((f) => f.endsWith(".md")).sort()
      .map((f) => "## file: " + f + "\n" + readFileSync(join(d, f), "utf8")).join("\n\n");
  }

  appendEvent(ev: Record<string, unknown>) {
    appendFileSync(this.p("logs", "events.jsonl"), JSON.stringify({ ts: new Date().toISOString(), ...ev }) + "\n");
  }
  appendGate(rec: Record<string, unknown>) {
    appendFileSync(this.p("logs", "gate-decisions.jsonl"), JSON.stringify(rec) + "\n");
  }
  readJsonl(file: string): any[] {
    const p = this.p("logs", file);
    if (!existsSync(p)) return [];
    return readFileSync(p, "utf8").split("\n").filter((l) => l.trim()).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
  }
}
