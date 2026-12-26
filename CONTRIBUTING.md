# Contributing to signet

## Setup

```bash
# Clone
git clone https://github.com/kodandy/signet.git
cd signet

# Install dependencies
npm install

# Run tests
npm test
```

Building and testing from source requires Node.js `^20.19.0 || ^22.12.0 || 24.x || 25.x`. Runtime dependencies support `20.x || 22.x || 23.x || 24.x || 25.x` (`engines` in `package.json`). CI runs Node 22.24.0.

## Project Structure

```
src/
  crypto/       — keys.ts (Ed25519 keypair management), delegation.ts (delegation tokens)
  policy/       — parser.ts (YAML parser), matcher.ts (glob/pattern matching), scope.ts (scope types)
  engine/       — evaluator.ts (core evaluation loop, signed requests/decisions)
  vault/        — manager.ts (credential isolation: .env evacuation + temp injection)
  audit/        — logger.ts (SQLite logger with chain hashing)
  adapters/     — claude-code.ts, cursor.ts, generic.ts (PATH wrapper)
  util/         — canonical.ts (canonical serialization)
  index.ts      — CLI entry point
scripts/        — build.mjs (esbuild bundle + type declarations)
templates/      — Preset policy files (node.yml, python.yml, general.yml)
test/           — Tests per module
```

## Development

- Runtime: Node.js `20.x || 22.x || 23.x || 24.x || 25.x` (runtime dependencies, `engines`); `^20.19.0 || ^22.12.0 || 24.x || 25.x` to build/test from source; CI runs Node 22.24.0. Bun is available in the Nix dev shell
- Tests: `vitest` (`npm test`)
- Type-first: define interfaces before implementation
- Prefer functions + interfaces over classes
- All crypto operations are synchronous (tweetnacl is sync)
- Minimal dependencies — avoid adding new ones unless necessary

## Testing

Every public function needs a test. Tests live in `test/` and follow the naming convention `<module>.test.ts`.

```bash
# Run all tests
npm test

# Run a specific test file
npx vitest run test/crypto-keys.test.ts
```

## Pull Requests

1. Fork and create a feature branch
2. Make your changes
3. Add/update tests
4. Run `npm test` and ensure all tests pass
5. Submit a PR with a clear description of the change

Keep PRs focused — one feature or fix per PR.

## Good First Issues

Look for issues labeled `good first issue`. Some areas where contributions are welcome:

- **Adapters**: Cursor, Windsurf, Aider, OpenClaw
- **Policy templates**: Django, Rails, Go, Rust, etc.
- **Documentation**: Tutorials, examples, translations

## Code Style

- Error messages in English
- Code comments in English or Japanese
- No unnecessary abstractions — three similar lines > premature helper function
- Keep diffs minimal — don't reformat unrelated code

## Security

If you find a security vulnerability, please report it privately rather than opening a public issue. Email the maintainers or use GitHub's security advisory feature.
