# signet

"Your agent doesn't need your keys. It needs a keyhole."

Cryptographic authorization delegation layer for local AI agents.
Lightweight implementation of South et al. "Authenticated Delegation and Authorized AI Agents" (MIT, 2025).
AI agents (Claude Code, OpenClaw, Cursor) get their own Ed25519 keypair. Users issue signed delegation tokens defining what each agent can do. Every action request is signed, every approval is signed. Tamper-evident audit trail (detects accidental corruption and simple edits; a same-UID process that can write to `~/.signet/` can recompute the whole chain — see README "What the audit log does and does not guarantee").

**Not a sandbox. Not a policy engine. A cryptographic trust layer.**

Details: `docs/signet-architecture.md` (module design, type definitions, data flow) and `docs/CONTEXT.md` (design rationale, competitive analysis).

## Commands

`npm run build` (bundle to `dist/` via `scripts/build.mjs`) / `npm test` (`vitest run`)

## Tech Stack

- **Runtime**: Node.js `20.x || 22.x || 23.x || 24.x || 25.x` (runtime dependencies, `engines`); `^20.19.0 || ^22.12.0 || 24.x || 25.x` to build/test from source; CI runs Node 22.24.0. Bun is in the Nix dev shell
- **Crypto**: tweetnacl (Ed25519); **Storage**: better-sqlite3 (audit logs); **CLI**: Commander.js; **Policy**: YAML (`yaml` package); **Distribution**: npm (`ai-signet`)

## Project Structure

```
src/crypto/    Ed25519 keypair management + delegation tokens
src/policy/    YAML parser + glob/pattern matching
src/engine/    Core evaluation loop + CLI approval prompt
src/vault/     Credential isolation (.env evacuation + temp injection)
src/audit/     SQLite logger with chain hashing
src/adapters/  Claude Code, Cursor, generic (PATH wrapper)
src/util/      Canonical serialization
src/index.ts   CLI entry point
templates/     Preset policy files (node.yml, python.yml, general.yml)
test/          Tests per module
```

## Next Steps

npm publish (0.1.0); OpenClaw / Cursor adapter improvements; LLM-based natural language → permission auto-generation; Slack/webhook approval flow; W3C DID/VC integration (multi-agent).

## Coding Conventions

- Target Node.js `20.x || 22.x || 23.x || 24.x || 25.x` at runtime and `^20.19.0 || ^22.12.0 || 24.x || 25.x` for build/test; do not depend on Bun-specific APIs
- Tests: `vitest` (`npm test`)
- Minimal dependencies: tweetnacl, better-sqlite3, commander, yaml
- Error messages: English
- Code comments: Japanese OK
- Type-first: define interfaces before implementation
- No classes unless necessary — prefer functions + interfaces
- All crypto operations must be synchronous (tweetnacl is sync)
- Every public function needs a test
