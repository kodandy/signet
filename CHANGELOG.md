# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.3] - 2026-12-27

This release changes documentation only. There are no code changes.

### Changed

- README: signet is marked as frozen (maintenance-only). It receives security fixes and dependency updates only, and no new features will be added. The unfinished Roadmap items (LLM-based permission generation, OpenClaw adapter, Slack/webhook approval flow, W3C DID/VC integration) will not be implemented

### Security

- README: corrected security claims that do not hold when the agent runs as your OS user. Non-repudiation: `signet eval` reads your key and the agent keys from `~/.signet/`, so a process running as your user, including a prompt-injected agent, can forge requests, decisions, and delegation tokens. Credential isolation: the vault key is stored in `~/.signet/vault.key` without a passphrase, so such a process can decrypt the vault; the encryption protects the files at rest only. The audit log claim no longer says "independently verifiable"

## [0.1.2] - 2026-12-27

### Changed

- Release to verify publishing to npm with Trusted Publishing
- README: install from npm (`npm install -g ai-signet`) in Quick Start, updated test counts, and npm publication marked done in Roadmap

## [0.1.1] - 2026-12-27

### Added

- `signet eval <target>`: evaluates a signed action request against a delegation token and records the decision in the audit log. Exits 0 when allowed, 1 when denied, 2 when it could not evaluate or could not record

### Changed

- Node.js requirement (`engines.node`) from `>=18` to `^22.12.0 || 23.x || 24.x || 25.x`. The lower bound 22.12.0 is the `>=22.12.0` that commander 15 requires

### Security

- Generic PATH wrapper: a `PATH` entry beginning with `-` (a relative directory such as `-a` holding a file named like the wrapped command) made `exec` read the real command's path as options.
  - When the entry is `-`, then any number of `c` and `l`, then `a` (`-a`, `-la`, `-cla`, and also `-ab` or `-a b`), `exec` takes the rest as a name and goes on to the command's arguments, and can start one of them as the program, while the line that was evaluated named the wrapped command. It reads options at the front of the arguments too (`-c`, `-l`, `-a name`, `--`, and groups such as `-cl` or `-aname`) and starts the first word after them: the first argument, when that does not begin with `-`. A lone `-` is not an option: `exec` looks for a program named `-`. The word right after `--` is the one it starts, even when that begins with `-` (a word with a `/` in it is taken as a path, any other is looked for on `PATH`), and the words after it are that program's arguments. An argument in that place that begins with `-` and is none of these makes `exec` fail, and so does `-a` with no word after it. When no word is left (no arguments, or only options), nothing runs and `exec` reports no error.
  - With any other entry beginning with `-`, `exec` fails and nothing runs.
  - A caller that controls `PATH` and the working directory could run a command that the policy was never asked about. The path now gets `./` in front.
  - Wrappers written by 0.1.0 have this fault where `which` prints the path as it is written in `PATH`: the `which` of macOS does; GNU `which` 2.25 prints an absolute path and the fault does not show; others have not been tried.
- Generic PATH wrapper: a wrapper written by 0.1.0 does not stop a denied command. It asks `signet check`, which prints the answer, writes nothing to the audit log and exits 0 whatever the answer. Such a wrapper blocks a command only when `signet check` itself fails (no `signet.yml` in the working directory, one that cannot be read or is not a valid policy, a `signet` that cannot start), and runs the command without asking when `signet` is not on `PATH`. Wrappers now call `signet eval` and run the command only when it answers "allow".

To replace wrappers written by 0.1.0, with a version of signet that has these changes, follow the steps in [docs/replacing-0.1.0-wrappers.md](docs/replacing-0.1.0-wrappers.md), in their order.

## [0.1.0] - 2026-03-11

### Changed

- npm package name from `signet` to `ai-signet` (CLI command remains `signet`)

### Added

- Ed25519 keypair generation, storage, and loading (`crypto/keys.ts`)
- Delegation token creation and verification with expiration, max_uses, revocation (`crypto/delegation.ts`)
- YAML policy parser with schema validation (`policy/parser.ts`)
- Glob pattern matching for filesystem, network, shell, and credential scopes (`policy/matcher.ts`)
- Core evaluation engine with signed action decisions (`engine/evaluator.ts`)
- SQLite audit logger with chain-hashed tamper-evident records (`audit/logger.ts`)
- Credential vault with AES-256-GCM encryption and per-command injection (`vault/manager.ts`)
- Claude Code adapter (settings.json generation) (`adapters/claude-code.ts`)
- Cursor adapter (`adapters/cursor.ts`)
- Generic PATH wrapper adapter (`adapters/generic.ts`)
- CLI with full command set: init, activate, check, log, delegate, keys, scan, demo, adapt
- Smart init with auto-detection of project type, .env files, git remotes (`--smart`)
- Interactive demo mode (`signet demo`)
- Policy templates: node.yml, python.yml, general.yml

### Security

- Timing-safe comparisons for all signature and key equality checks
- Replay attack prevention via nonce tracking and timestamp freshness (5-minute window)
- ReDoS prevention in glob pattern compilation
- Shell injection prevention in credential name validation
- Null byte handling in path matching
- Legacy CBC vault format rejected (AES-256-GCM only)
- File permissions enforced (0o600 for keys, 0o700 for vault directory)
- Secrets redacted from command output
