# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- Generic PATH wrapper: a `PATH` entry beginning with `-` (a relative directory such as `-a` holding a file named like the wrapped command) made `exec` read the real command's path as options.
  - When the entry is `-`, then any number of `c` and `l`, then `a` (`-a`, `-la`, `-cla`, and also `-ab` or `-a b`), `exec` takes the rest as a name and goes on to the command's arguments, and can start one of them as the program, while the line that was evaluated named the wrapped command. It reads options at the front of the arguments too (`-c`, `-l`, `-a name`, `--`, and groups such as `-cl` or `-aname`) and starts the first word after them: the first argument, when that does not begin with `-`. A lone `-` is not an option: `exec` looks for a program named `-`. The word right after `--` is the one it looks for on `PATH` and starts, even when that begins with `-`, and the words after it are that program's arguments. An argument in that place that begins with `-` and is none of these makes `exec` fail, and so does `-a` with no word after it. When no word is left (no arguments, or only options), nothing runs and `exec` reports no error.
  - With any other entry beginning with `-`, `exec` fails and nothing runs.
  - A caller that controls `PATH` and the working directory could run a command that the policy was never asked about. The path now gets `./` in front.
  - Wrappers written by 0.1.0 have this fault where `which` prints the path as it is written in `PATH`: the `which` of macOS does; GNU `which` 2.25 prints an absolute path and the fault does not show; others have not been tried.
- Generic PATH wrapper: a wrapper written by 0.1.0 does not stop a denied command. It asks `signet check`, which prints the answer, writes nothing to the audit log and exits 0 whatever the answer. Such a wrapper blocks a command only when `signet check` itself fails (no `signet.yml` in the working directory, one that cannot be read or is not a valid policy, a `signet` that cannot start), and runs the command without asking when `signet` is not on `PATH`. Wrappers now call `signet eval` and run the command only when it answers "allow".

To replace wrappers written by 0.1.0, with a version of signet that has these changes:

1. Run `signet adapt generic` in every project that has a `signet.yml`. It rewrites only the wrappers for the commands named in the `deny` and `ask` rules of the `signet.yml` in the current directory, and all projects share one wrapper directory (`~/.signet/bin`). It also removes wrappers for `bash`, `node` and `signet` that an earlier version left there, and names one of these that it could not read.
2. Run `find -L ~/.signet/bin/ -type f -exec grep -l 'signet check' {} +`. It names every file under the wrapper directory that holds the text `signet check`, and with `-L` it follows symbolic links: a 0.1.0 wrapper that was written through a link in `~/.signet/bin` still works, and `grep -r` does not read a file there that is a symbolic link, nor go into a directory there that is one. The 0.1.0 wrappers that are left are among the files named: those for a command that no policy names any more, and those for a name that is no longer wrapped (any name with a character other than ASCII letters, digits, `.`, `_`, `+` and `-`, or one that begins with `.`, `_`, `+` or `-`). No output means none is left in that directory; a "Permission denied" line names a file that could not be checked. A link whose target is missing is passed over without a line, and a link that leads back into its own directory is not followed again (GNU `find` says "File system loop detected"); neither hides a wrapper. A link to a directory elsewhere is searched as well, so a large one takes time and files that are not wrappers can be named. Look at each file named (the second line of a wrapper is `# signet wrapper for <command>`) and remove it by hand; when the path named is a symbolic link, the wrapper is the file it points to (`ls -l` shows it), and that file is the one to remove.
3. Give the wrappers an agent key and a token: `signet adapt generic` prints the commands (`signet keys generate`, `signet delegate`) and the two variables to set, `SIGNET_AGENT` and `SIGNET_TOKEN`, when it has written at least one wrapper. `signet delegate` needs the user key that `signet init` makes; `signet init` keeps a `signet.yml` that is already there. The new wrappers block every wrapped command until both are set, and again when the token has expired (after 4 hours unless `--expires` says otherwise). They judge a command against the scope signed into the token, not against the `signet.yml` in the working directory, so a changed policy counts only after a new `signet delegate`; a command that matches an `ask` rule is blocked, and so is a wrapped command that matches no `allow` rule (a 0.1.0 wrapper let such a command run).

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
