# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- Generic PATH wrapper: a `PATH` entry beginning with `-` (a relative directory such as `-a` holding a file named like the wrapped command) made `exec` read the real command's path as an option, so the first argument was started as the program while a different line had been evaluated. This happens with the options that end in `a` (`-a`, `-la`); with any other, `exec` fails and nothing runs. A caller that controls `PATH` and the working directory could run a command that the policy was never asked about. The path now gets `./` in front. Wrappers written by 0.1.0 have this fault where `which` prints the path as it is written in `PATH` (the `which` of macOS does; GNU `which` 2.25 prints an absolute path and the fault does not show).
- Generic PATH wrapper: a wrapper written by 0.1.0 runs the command without asking when `signet` is not on `PATH`, and asks with `signet check`, which writes nothing to the audit log. Wrappers now call `signet eval` and block the command when it cannot be run.

To replace wrappers written by 0.1.0: update signet first, then run `signet adapt generic` in every project that has a `signet.yml`. It rewrites only the wrappers for the commands named in the `deny` and `ask` rules of the `signet.yml` in the current directory, and all projects share one wrapper directory (`~/.signet/bin`). A wrapper there for a command that no policy names any more is not rewritten; remove it by hand.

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
