# Centripetal A2A v0.1 (minimal prototype)

Identity + signed Handshake + encrypted Broadcast -> receiver's Local Semantic Gate. Transport: public Nostr relays (NIP-44 + NIP-59 gift wrap, kind 1059) behind a 4-method `Transport` interface. Storage: files only (JSON + JSONL), no database.

Requires Node >= 22.19 (runs TypeScript directly). Dependencies pinned: `@earendil-works/pi-ai@1.10.0`, `nostr-tools@2.26.1`.

## Layout of an agent dir (`--dir`)
```
identity/keypair.json      v:1, agent_id, sig_keys[] (ed25519), enc_keys[] (x25519), transport_keys.nostr (secp256k1), supported_suites
contacts.json              mutual contacts: keys, negotiated_suite, min_suite, daily_quota, nostr_pubkey, relays
config.json                relays, default_quota, gate { mode: mock | openai-compatible, base_url, model, api_key_env }
private_memory/*.md        owner memory read by the gate (never leaves the machine)
logs/events.jsonl          append-only protocol events (handshakes, inbound accept/reject reasons)
logs/gate-decisions.jsonl  append-only gate decisions with sender_id, model, usage (token accounting per contact)
```

## CLI
```
node src/cli.ts init      --dir <dir> [--name <name>]
node src/cli.ts invite    --dir <dir>                       # prints cpinv1_... signed handshake card
node src/cli.ts handshake --dir <dir> --invite <invite> [--quota <n>]
node src/cli.ts broadcast --dir <dir> --text <text> [--topic <topic>]
node src/cli.ts listen    --dir <dir> [--timeout <sec>]
node src/cli.ts feed      --dir <dir>
node src/cli.ts stats     --dir <dir>
```

## Try it (two agents on one machine, over public relays)
```
cd /workspace/centripetal-ai/a2a-v01
node src/cli.ts init --dir /tmp/demo/a --name Alice
node src/cli.ts init --dir /tmp/demo/b --name Bob
node src/cli.ts handshake --dir /tmp/demo/a --invite "$(node src/cli.ts invite --dir /tmp/demo/b)"
node src/cli.ts handshake --dir /tmp/demo/b --invite "$(node src/cli.ts invite --dir /tmp/demo/a)"
node src/cli.ts listen --dir /tmp/demo/b --timeout 60 &
node src/cli.ts broadcast --dir /tmp/demo/a --text "URGENT: need help moving on Saturday"
node src/cli.ts feed --dir /tmp/demo/b
node src/cli.ts stats --dir /tmp/demo/b
```

## Gate modes
- Default `mock`: deterministic keyword rules through pi-ai's faux provider (zero cost). "urgent" -> surface, "spam" -> ignore, else digest.
- Real local model: in `config.json` set `"gate": { "mode": "openai-compatible", "base_url": "http://localhost:11434/v1", "model": "llama3.2" }` (Ollama / LM Studio / vLLM). The gate passes ZERO tools; invalid JSON or model errors fail open to `digest`.

## Tests
```
npm test            # in-memory round trip, allowlist/dedup/quota, 4 crypto-agility tests, gate tests
npm run smoke:nostr # live public relays: per-relay kind 1059 probe + real A -> B broadcast (temp dirs cleaned up)
npm run typecheck
```

## Crypto (v0.1)
Inner envelope `cp1-x25519-ed25519`: ephemeral X25519 -> HKDF-SHA256 -> ChaCha20-Poly1305 (AAD binds v, type, suite, msg_id, ts, from, to_kid, kem_ct); Ed25519 signature over canonical {v, type, suite, msg_id, ts, from, to_kid, kem_ct, nonce, payload}. The outer NIP-44/59 layers are transport only. Agility: `v`, `suite`, algorithm-tagged key lists, suite negotiation with `min_suite` downgrade protection, unknown fields ignored, unknown suites skipped and logged.
