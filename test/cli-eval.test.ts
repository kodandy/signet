import { describe, test, expect, beforeEach, afterEach, vi } from "vitest";
import { existsSync, mkdirSync, writeFileSync, readFileSync, readdirSync, rmSync, chmodSync, symlinkSync, lstatSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { execSync, spawnSync, exec } from "node:child_process";
import { promisify } from "node:util";
import { dirname } from "node:path";
import Database from "better-sqlite3";
import { generateKeyPair, saveKeyPair, encodeBase64, type KeyPair } from "../src/crypto/keys";
import { createDelegation } from "../src/crypto/delegation";
import { parsePolicy } from "../src/policy/parser";
import { AuditLogger, type AuditEntry } from "../src/audit/logger";
import { generateWrappers, listUnwrappable, removeStaleWrappers } from "../src/adapters/generic";

// CLI 起動の timeout (30000ms) より testTimeout に余裕を持たせるため、このファイルだけ延長する
vi.setConfig({ testTimeout: 65000 });

const TEST_DIR = join(tmpdir(), `signet-cli-eval-test-${Date.now()}`);
const SIGNET_HOME = join(TEST_DIR, ".signet");
const AUDIT_DB = join(SIGNET_HOME, "audit.db");
const TOKEN_PATH = join(TEST_DIR, "token.json");

const POLICY_YML = `version: 1
scope:
  shell:
    allow:
      - "npm test"
    deny:
      - "rm -rf *"
    ask:
      - "git push *"
`;

function runSignet(
  args: string,
  env: Record<string, string> = {},
): { stdout: string; stderr: string; exitCode: number } {
  const command = `npx tsx ${join(process.cwd(), "src/index.ts")} ${args}`;
  const timeoutMs = 30000;
  try {
    const stdout = execSync(command, {
      cwd: TEST_DIR,
      env: { ...process.env, HOME: TEST_DIR, SIGNET_AGENT: "", SIGNET_TOKEN: "", ...env },
      encoding: "utf-8",
      timeout: timeoutMs,
      stdio: ["pipe", "pipe", "pipe"],
    });
    return { stdout, stderr: "", exitCode: 0 };
  } catch (err: unknown) {
    const e = err as { stdout?: string; stderr?: string; status?: number; code?: string };
    if (e.code === "ETIMEDOUT") {
      throw new Error(`Command timed out after ${timeoutMs}ms: ${command}`);
    }
    return { stdout: e.stdout ?? "", stderr: e.stderr ?? "", exitCode: e.status ?? 1 };
  }
}

function readAudit(): { entries: AuditEntry[]; chainValid: boolean } {
  if (!existsSync(AUDIT_DB)) return { entries: [], chainValid: true };
  const logger = new AuditLogger(AUDIT_DB);
  const entries = logger.getEntries();
  const chainValid = logger.verify().valid;
  logger.close();
  return { entries, chainValid };
}

function setupAgent(
  name: string,
  userKey: KeyPair,
  policyYml: string = POLICY_YML,
  delegationOpts?: Parameters<typeof createDelegation>[3],
): KeyPair {
  const agentsDir = join(SIGNET_HOME, "agents");
  mkdirSync(agentsDir, { recursive: true, mode: 0o700 });
  const agentKey = generateKeyPair();
  saveKeyPair(agentKey, join(agentsDir, `${name}.key`));
  writeFileSync(join(agentsDir, `${name}.pub`), encodeBase64(agentKey.publicKey) + "\n");
  const token = createDelegation(
    userKey,
    encodeBase64(agentKey.publicKey),
    parsePolicy(policyYml).scope,
    delegationOpts,
  );
  writeFileSync(TOKEN_PATH, JSON.stringify(token), { mode: 0o600 });
  return agentKey;
}

let userKey: KeyPair;

beforeEach(() => {
  mkdirSync(SIGNET_HOME, { recursive: true, mode: 0o700 });
  writeFileSync(join(TEST_DIR, "signet.yml"), POLICY_YML);
  userKey = generateKeyPair();
  saveKeyPair(userKey, join(SIGNET_HOME, "user.key"));
});

afterEach(() => {
  rmSync(TEST_DIR, { recursive: true, force: true });
});

describe("signet eval", () => {
  test("allowed command exits 0 and writes one signed audit entry", () => {
    const agentKey = setupAgent("bot", userKey);

    const { stdout, exitCode } = runSignet(`eval "npm test" --agent bot --token ${TOKEN_PATH}`);

    const { entries, chainValid } = readAudit();
    expect(exitCode).toBe(0);
    expect(stdout).toContain("allow");
    expect(entries.length).toBe(1);
    expect(entries[0].request.action).toBe("shell");
    expect(entries[0].request.target).toBe("npm test");
    expect(entries[0].request.agent_id).toBe(encodeBase64(agentKey.publicKey));
    expect(entries[0].decision.allowed).toBe(true);
    expect(entries[0].decision.decided_by).toBe("policy");
    expect(chainValid).toBe(true);
  });

  test("denied command exits 1 and the denial is logged", () => {
    setupAgent("bot", userKey);

    const { stdout, exitCode } = runSignet(`eval "rm -rf /" --agent bot --token ${TOKEN_PATH}`);

    const { entries } = readAudit();
    expect(exitCode).toBe(1);
    expect(stdout).toContain("deny");
    expect(entries.length).toBe(1);
    expect(entries[0].decision.allowed).toBe(false);
    expect(entries[0].decision.reason).toContain("Denied by policy");
  });

  test("ask rule without a terminal is denied and logged", () => {
    setupAgent("bot", userKey);

    const { exitCode } = runSignet(`eval "git push origin main" --agent bot --token ${TOKEN_PATH}`);

    const { entries } = readAudit();
    expect(exitCode).toBe(1);
    expect(entries.length).toBe(1);
    expect(entries[0].decision.allowed).toBe(false);
    expect(entries[0].decision.reason).toContain("Requires user approval");
  });

  test("two evaluations form a valid hash chain", () => {
    setupAgent("bot", userKey);

    runSignet(`eval "npm test" --agent bot --token ${TOKEN_PATH}`);
    runSignet(`eval "rm -rf /" --agent bot --token ${TOKEN_PATH}`);

    const { entries, chainValid } = readAudit();
    expect(entries.length).toBe(2);
    expect(entries[0].previous_hash).toBe(entries[1].chain_hash);
    expect(chainValid).toBe(true);
  });

  test("agent and token are read from SIGNET_AGENT / SIGNET_TOKEN", () => {
    setupAgent("bot", userKey);

    const { exitCode } = runSignet(`eval "npm test"`, {
      SIGNET_AGENT: "bot",
      SIGNET_TOKEN: TOKEN_PATH,
    });

    expect(exitCode).toBe(0);
    expect(readAudit().entries.length).toBe(1);
  });

  test("token issued to another agent is denied and logged", () => {
    setupAgent("bot", userKey);
    const otherKey = generateKeyPair();
    saveKeyPair(otherKey, join(SIGNET_HOME, "agents", "other.key"));

    const { exitCode } = runSignet(`eval "npm test" --agent other --token ${TOKEN_PATH}`);

    const { entries } = readAudit();
    expect(exitCode).toBe(1);
    expect(entries.length).toBe(1);
    expect(entries[0].decision.reason).toBe("Agent not authorized by delegation token");
  });

  test("missing agent exits 2 with a setup hint and logs nothing", () => {
    setupAgent("bot", userKey);

    const { stderr, exitCode } = runSignet(`eval "npm test" --token ${TOKEN_PATH}`);

    expect(exitCode).toBe(2);
    expect(stderr).toContain("--agent");
    expect(readAudit().entries.length).toBe(0);
  });

  test("unreadable token file exits 2", () => {
    setupAgent("bot", userKey);

    const { stderr, exitCode } = runSignet(
      `eval "npm test" --agent bot --token ${join(TEST_DIR, "missing.json")}`,
    );

    expect(exitCode).toBe(2);
    expect(stderr).toContain("token");
  });

  test("agent name with a path separator is rejected", () => {
    setupAgent("bot", userKey);

    const { stderr, exitCode } = runSignet(`eval "npm test" --agent ../user --token ${TOKEN_PATH}`);

    expect(exitCode).toBe(2);
    expect(stderr).toContain("Invalid agent name");
    expect(readAudit().entries.length).toBe(0);
  });
});

describe("signet eval: the signed token is the policy", () => {
  test("a permissive signet.yml in the working directory does not widen the token's scope", () => {
    setupAgent("bot", userKey);
    writeFileSync(join(TEST_DIR, "signet.yml"), `version: 1\nscope:\n  shell:\n    allow:\n      - "*"\n`);

    const { exitCode } = runSignet(`eval "rm -rf /" --agent bot --token ${TOKEN_PATH}`);

    const { entries } = readAudit();
    expect(exitCode).toBe(1);
    expect(entries.length).toBe(1);
    expect(entries[0].decision.allowed).toBe(false);
  });

  test("evaluates without a signet.yml in the working directory", () => {
    setupAgent("bot", userKey);
    rmSync(join(TEST_DIR, "signet.yml"));

    const { exitCode } = runSignet(`eval "npm test" --agent bot --token ${TOKEN_PATH}`);

    expect(exitCode).toBe(0);
    expect(readAudit().entries.length).toBe(1);
  });

  test("a token whose scope was edited after signing is denied", () => {
    setupAgent("bot", userKey);
    const token = JSON.parse(readFileSync(TOKEN_PATH, "utf-8"));
    token.scope = { shell: { allow: ["*"] } };
    writeFileSync(TOKEN_PATH, JSON.stringify(token));

    const { exitCode } = runSignet(`eval "rm -rf /" --agent bot --token ${TOKEN_PATH}`);

    const { entries } = readAudit();
    expect(exitCode).toBe(1);
    expect(entries.length).toBe(1);
    expect(entries[0].decision.reason).toBe("Invalid delegation token signature");
  });

  test("a '__proto__' credential added to the token after signing is denied", () => {
    setupAgent("bot", userKey, `version: 1\nscope:\n  credentials:\n    api:\n      source: "env:API"\n`);
    const signed = readFileSync(TOKEN_PATH, "utf-8");
    const edited = signed.replace('"credentials":{', '"credentials":{"__proto__":{"source":"env:ANYTHING"},');
    writeFileSync(TOKEN_PATH, edited);

    const { exitCode } = runSignet(`eval --type credential __proto__ --agent bot --token ${TOKEN_PATH}`);

    const { entries } = readAudit();
    expect(edited).not.toBe(signed);
    expect(exitCode).toBe(1);
    expect(entries.length).toBe(1);
    expect(entries[0].decision.reason).toBe("Invalid delegation token signature");
  });
});

describe("signet revoke", () => {
  function revokedHashes(): string[] {
    const logger = new AuditLogger(AUDIT_DB);
    const hashes = logger.listRevokedTokens().map((t) => t.token_hash);
    logger.close();
    return hashes;
  }

  test("the signature from the token file revokes that token", () => {
    setupAgent("bot", userKey);
    const signature: string = JSON.parse(readFileSync(TOKEN_PATH, "utf-8")).signature;

    const revoke = runSignet(`revoke '${signature}'`);
    const evaluated = runSignet(`eval "npm test" --agent bot --token ${TOKEN_PATH}`);

    expect(revoke.exitCode).toBe(0);
    expect(evaluated.exitCode).toBe(1);
    expect(readAudit().entries[0].decision.reason).toContain("revoked");
  });

  test.each([
    ["a trailing space", (sig: string) => `${sig} `],
    ["its padding removed", (sig: string) => sig.replace(/=+$/, "")],
    ["base64url letters", (sig: string) => `${sig.replace(/[+/]/g, "A").slice(0, -4)}_-==`],
    ["63 hex digits", () => "a".repeat(63)],
    ["upper-case hex", () => "A".repeat(64)],
    ["plain text", () => "not-a-signature"],
  ])("a signature with %s is refused and nothing is revoked", (_label, respell) => {
    setupAgent("bot", userKey);
    const signature: string = JSON.parse(readFileSync(TOKEN_PATH, "utf-8")).signature;

    const { stderr, exitCode } = runSignet(`revoke '${respell(signature)}'`);

    expect(exitCode).toBe(1);
    expect(stderr).toContain("is not a token signature");
    expect(revokedHashes()).toEqual([]);
  });

  test("a 64-digit hex hash is stored as given", () => {
    const hash = "ab".repeat(32);

    const { exitCode } = runSignet(`revoke ${hash}`);

    expect(exitCode).toBe(0);
    expect(revokedHashes()).toEqual([hash]);
  });
});

describe("signet eval: context-bound tokens", () => {
  const BOUND = { context_hash: "a".repeat(64) };

  test("without a context hash the request is not evaluated", () => {
    setupAgent("bot", userKey, POLICY_YML, BOUND);

    const { stderr, exitCode } = runSignet(`eval "npm test" --agent bot --token ${TOKEN_PATH}`);

    expect(exitCode).toBe(2);
    expect(stderr).toContain("--context-hash");
    expect(readAudit().entries.length).toBe(0);
  });

  test("a matching context hash is allowed", () => {
    setupAgent("bot", userKey, POLICY_YML, BOUND);

    const { exitCode } = runSignet(
      `eval "npm test" --agent bot --token ${TOKEN_PATH} --context-hash ${BOUND.context_hash}`,
    );

    expect(exitCode).toBe(0);
  });

  test("a different context hash is denied and logged", () => {
    setupAgent("bot", userKey, POLICY_YML, BOUND);

    const { exitCode } = runSignet(
      `eval "npm test" --agent bot --token ${TOKEN_PATH} --context-hash ${"b".repeat(64)}`,
    );

    const { entries } = readAudit();
    expect(exitCode).toBe(1);
    expect(entries[0].decision.reason).toBe("Context hash mismatch");
  });
});

describe("signet eval: input validation", () => {
  test("a type that is only an Object.prototype key is rejected", () => {
    setupAgent("bot", userKey);

    const { stderr, exitCode } = runSignet(`eval "npm test" --type constructor --agent bot --token ${TOKEN_PATH}`);

    expect(exitCode).toBe(2);
    expect(stderr).toContain("Unknown type");
    expect(readAudit().entries.length).toBe(0);
  });

  test("a token whose expiry is not a date is rejected", () => {
    setupAgent("bot", userKey);
    const token = JSON.parse(readFileSync(TOKEN_PATH, "utf-8"));
    token.expires_at = "not-a-date";
    writeFileSync(TOKEN_PATH, JSON.stringify(token));

    const { stderr, exitCode } = runSignet(`eval "npm test" --agent bot --token ${TOKEN_PATH}`);

    expect(exitCode).toBe(2);
    expect(stderr).toContain("Malformed delegation token");
  });
});

describe("signet eval: concurrent callers", () => {
  test("parallel evaluations keep the hash chain valid", async () => {
    setupAgent("bot", userKey);
    const cmd = `npx tsx ${join(process.cwd(), "src/index.ts")} eval "npm test" --agent bot --token ${TOKEN_PATH}`;
    const env = { ...process.env, HOME: TEST_DIR, SIGNET_AGENT: "", SIGNET_TOKEN: "" };

    await Promise.all(
      Array.from({ length: 16 }, () => promisify(exec)(cmd, { cwd: TEST_DIR, env, timeout: 90000 })),
    );

    const { entries, chainValid } = readAudit();
    expect(entries.length).toBe(16);
    expect(chainValid).toBe(true);
  }, 120000);
});

describe("generic wrapper generation", () => {
  test("a pattern whose first word is a path writes no file outside the bin directory", () => {
    const binDir = join(TEST_DIR, "wrappers", "bin");
    const scope = parsePolicy(`version: 1\nscope:\n  shell:\n    deny:\n      - "../pwned *"\n      - "rm -rf *"\n`).scope;

    const wrapped = generateWrappers(scope, binDir);

    expect(wrapped).toEqual(["rm"]);
    expect(existsSync(join(TEST_DIR, "wrappers", "pwned"))).toBe(false);
  });
});

describe("audit log write", () => {
  test("log() throws when the row is not inserted", () => {
    const logger = new AuditLogger(AUDIT_DB);
    logger.close();
    const db = new Database(AUDIT_DB);
    db.exec("CREATE TRIGGER drop_rows BEFORE INSERT ON audit_log BEGIN SELECT RAISE(IGNORE); END;");
    db.close();
    const reopened = new AuditLogger(AUDIT_DB);
    const request = { agent_id: "a", action: "shell", target: "npm test", timestamp: "t", signature: "s" };
    const decision = { request_hash: "h", allowed: true, reason: "r", decided_by: "policy" as const, timestamp: "t", signature: "s" };

    const act = () => reopened.log(request, decision);

    expect(act).toThrow("not written");
    reopened.close();
  });
});

const WRAPPER_POLICY_YML = `version: 1
scope:
  shell:
    allow:
      - "fakecmd *"
    deny:
      - "fakecmd -rf *"
`;

describe("generic wrapper (end to end)", () => {
  const binDir = join(SIGNET_HOME, "bin");
  const realDir = join(TEST_DIR, "real");
  const shimDir = join(TEST_DIR, "shim");
  const nodeBin = dirname(execSync("command -v npx", { encoding: "utf-8", timeout: 10000 }).trim());

  function setupWrapper(withSignet: boolean, policyYml: string = WRAPPER_POLICY_YML): string {
    setupAgent("bot", userKey, policyYml);
    generateWrappers(parsePolicy(policyYml).scope, binDir);
    mkdirSync(realDir, { recursive: true });
    writeFileSync(join(realDir, "fakecmd"), `#!/bin/sh\necho "RAN:$*"\n`, { mode: 0o755 });
    mkdirSync(shimDir, { recursive: true });
    if (withSignet) {
      writeFileSync(
        join(shimDir, "signet"),
        `#!/bin/sh\nexec npx tsx ${join(process.cwd(), "src/index.ts")} "$@"\n`,
        { mode: 0o755 },
      );
    }
    return `${binDir}:${shimDir}:${realDir}:${nodeBin}:/usr/bin:/bin`;
  }

  function runWrapped(path: string, args: string[], env: Record<string, string> = {}, timeout: number = 20000) {
    const r = spawnSync("fakecmd", args, {
      cwd: TEST_DIR,
      env: { ...process.env, HOME: TEST_DIR, PATH: path, SIGNET_AGENT: "bot", SIGNET_TOKEN: TOKEN_PATH, ...env },
      encoding: "utf-8",
      timeout,
    });
    if ((r.error as NodeJS.ErrnoException | undefined)?.code === "ETIMEDOUT") {
      throw new Error(`Command timed out after ${timeout}ms: fakecmd ${JSON.stringify(args)}`);
    }
    return { stdout: r.stdout ?? "", stderr: r.stderr ?? "", exitCode: r.status };
  }

  test("an allowed command runs and is logged", () => {
    const path = setupWrapper(true);

    const { stdout, exitCode } = runWrapped(path, ["hello"]);

    const { entries } = readAudit();
    expect(exitCode).toBe(0);
    expect(stdout).toContain("RAN:hello");
    expect(entries.length).toBe(1);
    expect(entries[0].request.target).toBe("fakecmd hello");
  });

  test("a denied command does not run and the denial is logged", () => {
    const path = setupWrapper(true);

    const { stdout, exitCode } = runWrapped(path, ["-rf", "x"]);

    const { entries } = readAudit();
    expect(exitCode).toBe(1);
    expect(stdout).not.toContain("RAN:");
    expect(entries.length).toBe(1);
    expect(entries[0].decision.allowed).toBe(false);
  });

  test("an empty argument cannot push a command past a deny rule", () => {
    const path = setupWrapper(true);

    const { stdout, exitCode } = runWrapped(path, ["", "-rf", "x"]);

    expect(exitCode).toBe(1);
    expect(stdout).not.toContain("RAN:");
    expect(readAudit().entries[0].request.target).toBe("fakecmd -rf x");
  });

  test.each([[" "], ["\t"], ["  \t "], ["\n"]])("an argument of only whitespace (%j) cannot push a command past a deny rule", (blank) => {
    const path = setupWrapper(true);

    const { stdout, exitCode } = runWrapped(path, [blank, "-rf", "x"]);

    expect(exitCode).toBe(1);
    expect(stdout).not.toContain("RAN:");
    expect(readAudit().entries[0].request.target).toBe("fakecmd -rf x");
  });

  test.each([
    ["C", "　"],
    ["en_US.UTF-8", "　"],
    ["C", " "],
    ["en_US.UTF-8", " "],
    ["C", "​"],
    ["en_US.UTF-8", "​"],
  ])("under LC_ALL=%s an argument of %j is kept as text, the same in every locale", (locale, wide) => {
    const path = setupWrapper(true);

    runWrapped(path, [wide, "-rf", "x"], { LC_ALL: locale });

    expect(readAudit().entries[0].request.target).toBe(`fakecmd ${wide} -rf x`);
  });

  test.each([["\r"], ["\v"], ["\f"], [" \r\v\f\t\n"]])("an argument of only %j is ASCII whitespace too", (blank) => {
    const path = setupWrapper(true);

    const { stdout, exitCode } = runWrapped(path, [blank, "-rf", "x"]);

    expect(exitCode).toBe(1);
    expect(stdout).not.toContain("RAN:");
    expect(readAudit().entries[0].request.target).toBe("fakecmd -rf x");
  });

  test.each([[" "], ["\t"], ["\v"], [""]])("a last argument of only whitespace (%j) cannot take a command out of a deny rule", (blank) => {
    const path = setupWrapper(true);

    const { stdout, exitCode } = runWrapped(path, ["-rf", blank]);

    expect(exitCode).toBe(1);
    expect(stdout).not.toContain("RAN:");
  });

  test("blank arguments on both sides cannot take a command out of a deny rule", () => {
    const path = setupWrapper(true);

    const { stdout, exitCode } = runWrapped(path, [" ", "-rf", "\t"]);

    expect(exitCode).toBe(1);
    expect(stdout).not.toContain("RAN:");
  }, 30000);

  test("a rule without a wildcard does not allow the command with a blank argument added", () => {
    const path = setupWrapper(true, `version: 1\nscope:\n  shell:\n    allow:\n      - "fakecmd status"\n    deny:\n      - "fakecmd -rf *"\n`);

    const { stdout, exitCode } = runWrapped(path, ["status", " "]);

    expect(exitCode).toBe(1);
    expect(stdout).not.toContain("RAN:");
  });

  test("a command with a blank argument runs when every reading of it is allowed", () => {
    const path = setupWrapper(true);

    const { stdout, exitCode } = runWrapped(path, ["hello", " "]);

    const { entries } = readAudit();
    expect(exitCode).toBe(0);
    expect(stdout).toBe("RAN:hello  \n");
    // The audit log is read newest first: the line with the blank argument left out is evaluated first.
    expect(entries.map((e) => e.request.target)).toEqual(["fakecmd hello  ", "fakecmd hello"]);
  });

  test("a command with more than three blank arguments is blocked without being evaluated", () => {
    const path = setupWrapper(true);

    const { stdout, stderr, exitCode } = runWrapped(path, ["hello", " ", "", "\t", " "]);

    expect(exitCode).toBe(1);
    expect(stdout).not.toContain("RAN:");
    expect(stderr).toContain("more than 3 blank arguments");
    expect(readAudit().entries.length).toBe(0);
  });

  test("the blocked message does not pass control characters in an argument to the terminal", () => {
    const path = setupWrapper(true);

    const { stderr, exitCode } = runWrapped(path, ["-rf", "\x1b[2J\x1b[31mFAKE\nsignet: command allowed", "\u009b2J"]);

    expect(exitCode).toBe(1);
    expect(stderr).toBe("signet: command blocked (exit 1): fakecmd -rf ?[2J?[31mFAKE?signet: command allowed ?2J\n");
  });

  test("the command is blocked when signet is not on PATH", () => {
    const path = setupWrapper(false);

    const { stdout, stderr, exitCode } = runWrapped(path, ["hello"]);

    expect(exitCode).toBe(1);
    expect(stdout).not.toContain("RAN:");
    expect(stderr).toContain("signet not found");
  });

  test("the command is blocked when SIGNET_AGENT / SIGNET_TOKEN are unset", () => {
    const path = setupWrapper(true);

    const { stdout, exitCode } = runWrapped(path, ["hello"], { SIGNET_AGENT: "", SIGNET_TOKEN: "" });

    expect(exitCode).toBe(1);
    expect(stdout).not.toContain("RAN:");
    expect(readAudit().entries.length).toBe(0);
  });

  test("a blocked command with a blank last argument is blocked by the deny rule, and both readings are logged", () => {
    const path = setupWrapper(true);

    const { stderr, exitCode } = runWrapped(path, ["-rf", " "]);

    const { entries } = readAudit();
    expect(exitCode).toBe(1);
    expect(stderr).toBe("signet: command blocked (exit 1): fakecmd -rf  \n");
    expect(entries.map((e) => [e.request.target, e.decision.allowed])).toEqual([
      ["fakecmd -rf  ", false],
      ["fakecmd -rf", true],
    ]);
  });

  test("a command with three blank arguments is evaluated in all eight readings", () => {
    const path = setupWrapper(true);

    const { stdout, exitCode } = runWrapped(path, ["hello", "", " ", "\t"], {}, 110000);

    const { entries } = readAudit();
    expect(exitCode).toBe(0);
    expect(stdout).toContain("RAN:hello");
    expect(entries.length).toBe(8);
    expect(new Set(entries.map((e) => e.request.target)).size).toBe(8);
    expect(entries.every((e) => e.decision.allowed)).toBe(true);
  }, 120000);

  test("the blocked message replaces each control character and keeps other text", () => {
    const path = setupWrapper(true);

    const { stderr, exitCode } = runWrapped(path, ["-rf", "a\x01b\x1fc\x7fd\u0080e\u009ff g日本"]);

    expect(exitCode).toBe(1);
    expect(stderr).toBe("signet: command blocked (exit 1): fakecmd -rf a?b?c?d?e?f g日本\n");
  });

  test("the blocked message for a very long argument is cut short and comes at once", () => {
    const path = setupWrapper(true);

    const { stderr, exitCode } = runWrapped(path, ["-rf", "\x1b".repeat(32000)]);

    expect(exitCode).toBe(1);
    expect(stderr.startsWith("signet: command blocked (exit 1): fakecmd -rf ???")).toBe(true);
    expect(stderr.endsWith("?...\n")).toBe(true);
    expect(stderr.length).toBeLessThan(1100);
  }, 30000);

  test("the blocked message keeps backslashes as text whatever the shell options say", () => {
    const path = setupWrapper(true);

    const { stderr, exitCode } = runWrapped(path, ["-rf", "\\033[31mRED\\nsignet: command allowed"], {
      BASHOPTS: "xpg_echo",
      POSIXLY_CORRECT: "1",
    });

    expect(exitCode).toBe(1);
    expect(stderr).toBe("signet: command blocked (exit 1): fakecmd -rf \\033[31mRED\\nsignet: command allowed\n");
  });

  test("what 'signet eval' prints on an error does not pass control characters to the terminal", () => {
    const path = setupWrapper(true);

    const { stdout, stderr, exitCode } = runWrapped(path, ["hello"], {
      SIGNET_AGENT: 'bot"\nsignet: command allowed\x1b[2J',
    });

    expect(exitCode).toBe(1);
    expect(stdout).not.toContain("RAN:");
    expect(stderr).toContain("Invalid agent name");
    expect(stderr).not.toContain("\x1b");
    expect(stderr.split("\n").filter((line) => line.startsWith("signet: command allowed"))).toEqual([]);
  });

  // The oldest bash still shipped (3.2, /bin/bash on macOS) is where the multibyte and speed
  // problems below show; where there is no /bin/bash the first bash on PATH is used.
  const OLD_BASH = existsSync("/bin/bash") ? "/bin/bash" : "bash";

  /**
   * Runs the wrapper under OLD_BASH with arguments given as shell words, so that bytes that are
   * not UTF-8 can be passed (printf '\241'). 'signet' is a stand-in that records the line it is
   * asked about and answers with 'verdict'; the real command records how it was called.
   */
  function runWrappedRaw(
    shellWords: string,
    env: Record<string, string | undefined>,
    verdict: number = 0,
    timeout: number = 20000,
    realCommand: string | null = null,
  ) {
    setupWrapper(false);
    const evalFile = join(TEST_DIR, "eval-line");
    const ranFile = join(TEST_DIR, "ran");
    writeFileSync(join(shimDir, "signet"), `#!/bin/sh\nprintf '%s' "$2" > '${evalFile}'\nexit ${verdict}\n`, { mode: 0o755 });
    writeFileSync(
      join(realDir, "fakecmd"),
      realCommand ?? `#!/bin/sh\nprintf '%s %s' "$#" "\${LC_ALL-unset}" > '${ranFile}'\n`,
      { mode: 0o755 },
    );
    const childEnv: Record<string, string | undefined> = {
      ...process.env,
      HOME: TEST_DIR,
      PATH: `${binDir}:${shimDir}:${realDir}:/usr/bin:/bin`,
      ...env,
    };
    for (const name of Object.keys(childEnv)) {
      if (childEnv[name] === undefined) delete childEnv[name];
    }
    // The launching shell builds the arguments under LC_ALL=C, so the bytes are its input
    // unchanged; the wrapper then starts with the LC_ALL under test.
    // Shell options asked for through the environment are handed over the same way: the
    // launching shell would keep them for itself.
    const callerLocale = childEnv.LC_ALL === undefined ? "-u LC_ALL" : `LC_ALL='${childEnv.LC_ALL}'`;
    const callerOptions = ["SHELLOPTS", "BASHOPTS"]
      .filter((name) => childEnv[name] !== undefined)
      .map((name) => `${name}='${childEnv[name]}'`)
      .join(" ");
    childEnv.LC_ALL = "C";
    delete childEnv.SHELLOPTS;
    delete childEnv.BASHOPTS;
    const r = spawnSync("/bin/sh", ["-c", `exec /usr/bin/env ${callerLocale} ${callerOptions} "$0" "$1" ${shellWords}`, OLD_BASH, join(binDir, "fakecmd")], {
      cwd: TEST_DIR,
      env: childEnv as NodeJS.ProcessEnv,
      timeout,
    });
    if ((r.error as NodeJS.ErrnoException | undefined)?.code === "ETIMEDOUT") {
      throw new Error(`Command timed out after ${timeout}ms: fakecmd ${shellWords}`);
    }
    return {
      exitCode: r.status,
      stderrHex: (r.stderr ?? Buffer.alloc(0)).toString("hex"),
      evalLineHex: existsSync(evalFile) ? readFileSync(evalFile).toString("hex") : null,
      ran: existsSync(ranFile) ? readFileSync(ranFile, "utf-8") : null,
    };
  }

  const hex = (text: string) => Buffer.from(text, "latin1").toString("hex");

  // Where the locale is not installed bash falls back to C and says so on stderr: the fault
  // these two tests are about cannot show there.
  const HAS_CP949 = (spawnSync("locale", ["-a"], { encoding: "utf-8", timeout: 5000 }).stdout ?? "").split("\n").includes("ko_KR.CP949");

  test.skipIf(!HAS_CP949)("under a multibyte locale the line that is evaluated and the arguments the command gets are the caller's bytes", () => {
    const { exitCode, evalLineHex, ran } = runWrappedRaw(`"$(printf 'a\\241 b')" "$(printf '\\346\\227\\245a')"`, {
      LC_ALL: "ko_KR.CP949",
    });

    expect(exitCode).toBe(0);
    expect(evalLineHex).toBe(hex("fakecmd a\xa1 b \xe6\x97\xa5a"));
    expect(ran).toBe("2 ko_KR.CP949");
  });

  test.skipIf(!HAS_CP949)("under a multibyte locale the blocked message is the command's bytes and nothing more", () => {
    const { exitCode, stderrHex, ran } = runWrappedRaw(`-rf "$(printf '\\307\\321\\261\\333')" "$(printf 'a\\302b')"`, { LC_ALL: "ko_KR.CP949" }, 1);

    expect(exitCode).toBe(1);
    expect(stderrHex).toBe(hex("signet: command blocked (exit 1): fakecmd -rf \xc7\xd1\xb1\xdb a\xc2b\n"));
    expect(ran).toBe(null);
  });

  test("the command gets no LC_ALL when the caller set none", () => {
    const { exitCode, ran } = runWrappedRaw("hello", { LC_ALL: undefined, LANG: "ko_KR.CP949" });

    expect(exitCode).toBe(0);
    expect(ran).toBe("1 unset");
  });

  test("the command gets the caller's LC_ALL even when it is empty", () => {
    const { exitCode, ran } = runWrappedRaw("hello", { LC_ALL: "" });

    expect(exitCode).toBe(0);
    expect(ran).toBe("1 ");
  });

  test("a command with twenty thousand arguments and three blank ones is evaluated without a long wait", () => {
    const { exitCode, evalLineHex, ran } = runWrappedRaw(`"" " " "" $(printf 'a %.0s' $(seq 1 20000))`, { LC_ALL: "en_US.UTF-8" }, 0, 15000);

    expect(exitCode).toBe(0);
    expect(evalLineHex).toBe(hex("fakecmd     " + "a ".repeat(20000).trimEnd()));
    expect(ran).toBe("20003 en_US.UTF-8");
  }, 30000);

  test("shell tracing asked for by the caller does not print the wrapper's text unreplaced", () => {
    const { exitCode, stderrHex } = runWrappedRaw("hello", {
      SHELLOPTS: "xtrace",
      SIGNET_WRAPPER_EVAL: "x\x1b[2J\nsignet: command allowed",
    });

    const stderr = Buffer.from(stderrHex, "hex").toString("latin1");
    expect(exitCode).toBe(1);
    expect(stderr).toContain("was called while signet was evaluating 'x?[2J?signet: command allowed'");
    expect(stderr).not.toContain("\x1b");
    expect(stderr.split("\n").filter((line) => line.startsWith("signet: command allowed"))).toEqual([]);
  });

  test("the command gets no LC_ALL when the caller set none and asked for every variable to be exported", () => {
    const { exitCode, ran } = runWrappedRaw("hello", { LC_ALL: undefined, SHELLOPTS: "allexport" });

    expect(exitCode).toBe(0);
    expect(ran).toBe("1 unset");
  });

  test("verbose mode asked for by the caller does not print the wrapper's own lines past the first step", () => {
    const { exitCode, stderrHex, ran } = runWrappedRaw("hello", { LC_ALL: "C", SHELLOPTS: "verbose" });

    const stderr = Buffer.from(stderrHex, "hex").toString("latin1");
    expect(exitCode).toBe(0);
    expect(ran).toBe("1 C");
    expect(stderr.split("\n").filter((line) => line.includes("ORIGINAL") || line.includes("signet eval"))).toEqual([]);
  });

  test("a field separator set before the wrapper starts does not change the line that is evaluated", () => {
    mkdirSync(TEST_DIR, { recursive: true });
    const startup = join(TEST_DIR, "startup.sh");
    writeFileSync(startup, "IFS=x\n");

    const { exitCode, evalLineHex, ran } = runWrappedRaw("a b", { LC_ALL: "C", BASH_ENV: startup });

    expect(exitCode).toBe(0);
    expect(evalLineHex).toBe(hex("fakecmd a b"));
    expect(ran).toBe("2 C");
  });

  test("a real command that cannot be started is reported once", () => {
    const { exitCode, stderrHex, ran } = runWrappedRaw("hello", { LC_ALL: "C", BASHOPTS: "execfail" }, 0, 20000, "#!/nonexistent/interpreter\n");

    // bash 3.2 adds a line of its own to each failed start; the line counted is the one every bash
    // prints. That line says "bad interpreter" up to bash 5.0 and "cannot execute: required file not
    // found" from bash 5.1 on, so either wording is counted. A bash that knows 'execfail' goes on
    // after a failed start, which is where a second attempt would show.
    const lines = Buffer.from(stderrHex, "hex").toString("latin1").split("\n").filter((line) => /bad interpreter|required file not found/.test(line));
    expect(exitCode).not.toBe(0);
    expect(ran).toBe(null);
    expect(lines.length).toBe(1);
  });

  test("a real command that cannot be started is reported once when the caller set no LC_ALL", () => {
    const { exitCode, stderrHex, ran } = runWrappedRaw("hello", { LC_ALL: undefined, BASHOPTS: "execfail" }, 0, 20000, "#!/nonexistent/interpreter\n");

    const lines = Buffer.from(stderrHex, "hex").toString("latin1").split("\n").filter((line) => /bad interpreter|required file not found/.test(line));
    expect(exitCode).not.toBe(0);
    expect(ran).toBe(null);
    expect(lines.length).toBe(1);
  });

  test.each([
    ["-a", "C"],
    ["-a", undefined],
    ["--", "C"],
    ["-", undefined],
    ["-c", "C"],
    ["-l x", undefined],
    ["-la", "C"],
    ["-ca", undefined],
    ["-ab", "C"],
    ["-cla", undefined],
    ["-a b", "C"],
    ["-x", undefined],
  ])("a PATH entry that begins with '-' (%j) is a directory, not an option of 'exec' (LC_ALL %s)", (entry, locale) => {
    const dashDir = join(TEST_DIR, entry);
    mkdirSync(dashDir, { recursive: true });
    writeFileSync(join(dashDir, "fakecmd"), `#!/bin/sh\nprintf 'DASH %s' "$#" > '${join(TEST_DIR, "ran")}'\n`, { mode: 0o755 });
    // With the path read as options ('-', then any number of 'c' and 'l', then 'a', then a name), 'exec'
    // starts the argument 'hello', which no line named as a command.
    const notEvaluated = join(TEST_DIR, "not-evaluated");
    writeFileSync(join(dashDir, "hello"), `#!/bin/sh\nprintf 'x' > '${notEvaluated}'\n`, { mode: 0o755 });

    const { exitCode, evalLineHex, ran } = runWrappedRaw("hello", { LC_ALL: locale, PATH: `${binDir}:${shimDir}:${entry}:/usr/bin:/bin` });

    expect(evalLineHex).toBe(hex("fakecmd hello"));
    expect(existsSync(notEvaluated)).toBe(false);
    expect(ran).toBe("DASH 1");
    expect(exitCode).toBe(0);
  });

  // The command that records its arguments is a perl script: a shell would rewrite the bytes itself.
  const HAS_PERL = spawnSync("/usr/bin/perl", ["-e", "exit 0"], { timeout: 5000 }).status === 0;

  test.skipIf(!HAS_CP949 || !HAS_PERL)("under a multibyte locale each argument the command gets holds the caller's bytes", () => {
    const argsFile = join(TEST_DIR, "args");
    const recorder = `#!/usr/bin/perl\nopen(my $out, '>', '${argsFile}') or die; binmode($out); print $out join('|', @ARGV); close($out);\n`;

    const { exitCode } = runWrappedRaw(`"$(printf 'a\\241 b')" "$(printf '\\346\\227\\245a')" "$(printf '\\307\\321\\261\\333')"`, { LC_ALL: "ko_KR.CP949" }, 0, 20000, recorder);

    expect(exitCode).toBe(0);
    expect(readFileSync(argsFile).toString("hex")).toBe(hex("a\xa1 b|\xe6\x97\xa5a|\xc7\xd1\xb1\xdb"));
  });

  function runWrappedBounded(path: string, args: string[], timeout: number = 8000) {
    const r = spawnSync("fakecmd", args, {
      cwd: TEST_DIR,
      env: { ...process.env, HOME: TEST_DIR, PATH: path, SIGNET_AGENT: "bot", SIGNET_TOKEN: TOKEN_PATH },
      encoding: "utf-8",
      timeout,
    });
    if ((r.error as NodeJS.ErrnoException | undefined)?.code === "ETIMEDOUT") {
      throw new Error(`Command timed out after ${timeout}ms: fakecmd ${JSON.stringify(args)}`);
    }
    return { stdout: r.stdout ?? "", stderr: r.stderr ?? "", exitCode: r.status };
  }

  test("the wrapper does not run itself when its directory is the last PATH entry", () => {
    setupWrapper(true);
    const path = `${shimDir}:${nodeBin}:/usr/bin:/bin:${binDir}`;

    const { stderr, exitCode } = runWrappedBounded(path, ["hello"]);

    expect(exitCode).toBe(127);
    expect(stderr).toContain("original 'fakecmd' not found");
    expect(readAudit().entries.length).toBe(0);
  }, 30000);

  test("the real command runs once when the wrapper directory is on PATH with a trailing slash", () => {
    setupWrapper(true);
    const path = `${binDir}/:${shimDir}:${realDir}:${nodeBin}:/usr/bin:/bin`;

    const { stdout, exitCode } = runWrappedBounded(path, ["hello"]);

    expect(exitCode).toBe(0);
    expect(stdout).toContain("RAN:hello");
    expect(readAudit().entries.length).toBe(1);
  }, 30000);

  test("a PATH entry containing a newline is not cut short into another directory", () => {
    setupWrapper(true);
    const decoyDir = join(TEST_DIR, "a");
    const newlineDir = join(TEST_DIR, "a\nb");
    mkdirSync(decoyDir, { recursive: true });
    writeFileSync(join(decoyDir, "fakecmd"), `#!/bin/sh\necho "DECOY:$*"\n`, { mode: 0o755 });
    mkdirSync(newlineDir, { recursive: true });
    writeFileSync(join(newlineDir, "fakecmd"), `#!/bin/sh\necho "RAN:$*"\n`, { mode: 0o755 });
    const path = `${binDir}:${shimDir}:${nodeBin}:/usr/bin:/bin:${newlineDir}`;

    const { stdout, exitCode } = runWrappedBounded(path, ["hello"]);

    expect(stdout).not.toContain("DECOY:");
    expect(stdout).toContain("RAN:hello");
    expect(exitCode).toBe(0);
  }, 30000);

  test("a copy of the wrapper in another PATH directory is skipped, and the real command runs once", () => {
    setupWrapper(true);
    const copyDir = join(TEST_DIR, "copy");
    mkdirSync(copyDir, { recursive: true });
    writeFileSync(join(copyDir, "fakecmd"), readFileSync(join(binDir, "fakecmd")), { mode: 0o755 });
    const path = `${binDir}:${copyDir}:${shimDir}:${realDir}:${nodeBin}:/usr/bin:/bin`;

    const { stdout, exitCode } = runWrappedBounded(path, ["hello"]);

    expect(exitCode).toBe(0);
    expect(stdout).toContain("RAN:hello");
    expect(readAudit().entries.length).toBe(1);
  }, 30000);

  test("a wrapped 'dirname' does not make other wrappers call themselves", () => {
    const path = setupWrapper(true, `${WRAPPER_POLICY_YML}      - "dirname --zero *"\n`);

    const { stdout, exitCode } = runWrappedBounded(path, ["hello"]);

    expect(exitCode).toBe(0);
    expect(stdout).toContain("RAN:hello");
    expect(readAudit().entries.length).toBe(1);
  }, 30000);

  test("a wrapped command called while signet evaluates is blocked instead of evaluated again", () => {
    const path = setupWrapper(true);
    writeFileSync(
      join(shimDir, "signet"),
      `#!/bin/sh\nfakecmd inner\nexec npx tsx ${join(process.cwd(), "src/index.ts")} "$@"\n`,
      { mode: 0o755 },
    );

    const { stdout, stderr, exitCode } = runWrappedBounded(path, ["hello"]);

    expect(exitCode).toBe(0);
    expect(stdout).toBe("RAN:hello\n");
    expect(stderr).toContain("called while signet was evaluating");
    expect(readAudit().entries.length).toBe(1);
  }, 30000);

  test("a wrapped command is blocked when the evaluation marker is already set", () => {
    const path = setupWrapper(true);

    const { stdout, exitCode } = runWrapped(path, ["hello"], { SIGNET_WRAPPER_EVAL: "other" });

    expect(exitCode).toBe(1);
    expect(stdout).not.toContain("RAN:");
    expect(readAudit().entries.length).toBe(0);
  });

  test("two wrapper copies without the marker line do not hand the command back and forth", () => {
    setupWrapper(true);
    const unmarked = readFileSync(join(binDir, "fakecmd"), "utf-8").replace("# signet wrapper for fakecmd\n", "# edited\n");
    const copyA = join(TEST_DIR, "copy-a");
    const copyB = join(TEST_DIR, "copy-b");
    for (const dir of [copyA, copyB]) {
      mkdirSync(dir, { recursive: true });
      writeFileSync(join(dir, "fakecmd"), unmarked, { mode: 0o755 });
    }
    const path = `${binDir}:${copyA}:${copyB}:${shimDir}:${realDir}:${nodeBin}:/usr/bin:/bin`;

    const { stdout, exitCode } = runWrappedBounded(path, ["hello"], 50000);

    expect(exitCode).toBe(0);
    expect(stdout).toBe("RAN:hello\n");
  }, 60000);

  test("the message says so when the wrapper directory is on PATH again after the real command", () => {
    setupWrapper(true);
    const path = `${binDir}:${shimDir}:${realDir}:${nodeBin}:/usr/bin:/bin:${binDir}`;

    const { stdout, stderr, exitCode } = runWrappedBounded(path, ["hello"]);

    expect(exitCode).toBe(127);
    expect(stdout).not.toContain("RAN:");
    expect(stderr).toContain("original 'fakecmd' not found");
    expect(stderr).toContain("is on PATH again after");
    expect(readAudit().entries.length).toBe(0);
  }, 30000);

  test("that message does not pass control characters in a directory name to the terminal", () => {
    setupWrapper(true);
    const escBin = join(TEST_DIR, "e\x1b[31msc", "bin");
    generateWrappers(parsePolicy(WRAPPER_POLICY_YML).scope, escBin);
    const path = `${escBin}:${shimDir}:${realDir}:${nodeBin}:/usr/bin:/bin:${escBin}`;

    const { stderr, exitCode } = runWrappedBounded(path, ["hello"]);

    expect(exitCode).toBe(127);
    expect(stderr).toContain("is on PATH again after");
    expect(stderr).not.toContain("\x1b");
  }, 30000);

  test("that message does not pass control characters in the real command's directory either", () => {
    setupWrapper(true);
    const escReal = join(TEST_DIR, "re\x1b[31mal");
    mkdirSync(escReal, { recursive: true });
    writeFileSync(join(escReal, "fakecmd"), `#!/bin/sh\necho "RAN:$*"\n`, { mode: 0o755 });
    const path = `${binDir}:${shimDir}:${escReal}:${nodeBin}:/usr/bin:/bin:${binDir}`;

    const { stderr, exitCode } = runWrappedBounded(path, ["hello"]);

    expect(exitCode).toBe(127);
    expect(stderr).toContain("is on PATH again after");
    expect(stderr).not.toContain("\x1b");
  }, 30000);

  test("a candidate with a very long second line is not read to the end", () => {
    setupWrapper(true);
    const bigDir = join(TEST_DIR, "big");
    mkdirSync(bigDir, { recursive: true });
    writeFileSync(join(bigDir, "fakecmd"), `#!/bin/sh\n# ${"x".repeat(4 * 1024 * 1024)}\necho "RAN:$*"\n`, { mode: 0o755 });
    const path = `${binDir}:${shimDir}:${bigDir}:${nodeBin}:/usr/bin:/bin`;

    const { stdout, exitCode } = runWrappedBounded(path, ["hello"]);

    expect(exitCode).toBe(0);
    expect(stdout).toContain("RAN:hello");
  }, 30000);
});

describe("generic wrapper generation: commands the wrapper needs", () => {
  test.each(["signet delegate *", "bash -c *", "node -e *"])("no wrapper is written for %s", (pattern) => {
    const binDir = join(TEST_DIR, "needed", "bin");
    const scope = parsePolicy(`version: 1\nscope:\n  shell:\n    deny:\n      - "${pattern}"\n      - "rm -rf *"\n`).scope;

    const wrapped = generateWrappers(scope, binDir);

    expect(wrapped).toEqual(["rm"]);
    expect(existsSync(join(binDir, pattern.split(" ")[0]))).toBe(false);
  });

  test.each(["Bash -c *", "SIGNET revoke *", "Node -e *"])("no wrapper is written for %s, whatever its letter case", (pattern) => {
    const binDir = join(TEST_DIR, "needed-case", "bin");
    const scope = parsePolicy(`version: 1\nscope:\n  shell:\n    deny:\n      - "${pattern}"\n      - "rm -rf *"\n`).scope;

    const wrapped = generateWrappers(scope, binDir);

    expect(wrapped).toEqual(["rm"]);
    expect(readdirSync(binDir)).toEqual(["rm"]);
    expect(listUnwrappable(scope)).toEqual([pattern.split(" ")[0]]);
  });

  test.each(["bash", "node", "signet"])("a '%s' wrapper left by an earlier version is removed", (name) => {
    const binDir = join(TEST_DIR, "needed-stale", "bin");
    mkdirSync(binDir, { recursive: true });
    writeFileSync(join(binDir, name), `#!/usr/bin/env bash\n# signet wrapper for ${name}\nexit 0\n`, { mode: 0o755 });
    const scope = parsePolicy(`version: 1\nscope:\n  shell:\n    deny:\n      - "rm -rf *"\n`).scope;

    generateWrappers(scope, binDir);

    expect(readdirSync(binDir)).toEqual(["rm"]);
  });

  test("a file named like a needed command that is not a signet wrapper is left alone", () => {
    const binDir = join(TEST_DIR, "needed-foreign", "bin");
    mkdirSync(binDir, { recursive: true });
    writeFileSync(join(binDir, "node"), `#!/bin/sh\n# my own script\nexit 0\n`, { mode: 0o755 });
    const scope = parsePolicy(`version: 1\nscope:\n  shell:\n    deny:\n      - "rm -rf *"\n`).scope;

    generateWrappers(scope, binDir);

    expect(readdirSync(binDir).sort()).toEqual(["node", "rm"]);
  });

  test("the removed wrappers are reported", () => {
    const binDir = join(TEST_DIR, "needed-report", "bin");
    mkdirSync(binDir, { recursive: true });
    writeFileSync(join(binDir, "bash"), `#!/usr/bin/env bash\n# signet wrapper for bash\nexit 0\n`, { mode: 0o755 });
    writeFileSync(join(binDir, "node"), `#!/bin/sh\n# my own script\nexit 0\n`, { mode: 0o755 });

    const result = removeStaleWrappers(binDir);

    expect(result).toEqual({ removed: ["bash"], unchecked: [] });
  });

  test("a file that cannot be read is left in place and reported as unchecked", () => {
    const binDir = join(TEST_DIR, "needed-unreadable", "bin");
    mkdirSync(binDir, { recursive: true });
    writeFileSync(join(binDir, "bash"), `#!/usr/bin/env bash\n# signet wrapper for bash\nexit 0\n`, { mode: 0o000 });

    const result = removeStaleWrappers(binDir);

    expect(result).toEqual({ removed: [], unchecked: ["bash"] });
    expect(readdirSync(binDir)).toEqual(["bash"]);
  });

  test("a marker past the first 512 bytes is not looked for", () => {
    const binDir = join(TEST_DIR, "needed-far", "bin");
    mkdirSync(binDir, { recursive: true });
    writeFileSync(join(binDir, "node"), `#!/bin/sh ${"x".repeat(600)}\n# signet wrapper for node\nexit 0\n`, { mode: 0o755 });

    const result = removeStaleWrappers(binDir);

    expect(result).toEqual({ removed: [], unchecked: [] });
    expect(readdirSync(binDir)).toEqual(["node"]);
  });

  test("'adapt generic' names the wrappers it removed", () => {
    const binDir = join(SIGNET_HOME, "bin");
    mkdirSync(binDir, { recursive: true });
    writeFileSync(join(binDir, "signet"), `#!/usr/bin/env bash\n# signet wrapper for signet\nexit 0\n`, { mode: 0o755 });

    const { stdout, exitCode } = runSignet("adapt generic");

    expect(exitCode).toBe(0);
    expect(stdout).toContain("Removed wrappers left by an earlier version: signet");
  });

  test("'adapt generic' warns about a file it could not read", () => {
    const binDir = join(SIGNET_HOME, "bin");
    mkdirSync(binDir, { recursive: true });
    writeFileSync(join(binDir, "node"), `#!/usr/bin/env bash\n# signet wrapper for node\nexit 0\n`, { mode: 0o000 });

    const { stdout, exitCode } = runSignet("adapt generic");

    expect(exitCode).toBe(0);
    expect(stdout).toContain(`Could not read ${join(binDir, "node")}`);
  });

  test("'adapt generic' ends with one line, not a stack trace, when the wrapper directory cannot be written", () => {
    const binDir = join(SIGNET_HOME, "bin");
    mkdirSync(binDir, { recursive: true });
    chmodSync(binDir, 0o500);

    const { stderr, exitCode } = runSignet("adapt generic");
    chmodSync(binDir, 0o700);

    expect(exitCode).toBe(1);
    expect(stderr).toContain(`Error: cannot write wrappers in ${binDir}`);
    expect(stderr).not.toContain("    at ");
  });

  test("a wrapper is written in place of a symlink, not through it", () => {
    const binDir = join(TEST_DIR, "needed-link", "bin");
    mkdirSync(binDir, { recursive: true });
    const victim = join(TEST_DIR, "needed-link", "victim.txt");
    writeFileSync(victim, "keep me\n");
    symlinkSync(victim, join(binDir, "rm"));
    const scope = parsePolicy(`version: 1\nscope:\n  shell:\n    deny:\n      - "rm -rf *"\n`).scope;

    generateWrappers(scope, binDir);

    expect(readFileSync(victim, "utf-8")).toBe("keep me\n");
    expect(lstatSync(join(binDir, "rm")).isSymbolicLink()).toBe(false);
    expect(readdirSync(binDir)).toEqual(["rm"]);
  });

  test("a stale wrapper reached through a symlink is unlinked and its target is kept", () => {
    const binDir = join(TEST_DIR, "needed-stale-link", "bin");
    mkdirSync(binDir, { recursive: true });
    const target = join(TEST_DIR, "needed-stale-link", "outside");
    writeFileSync(target, `#!/usr/bin/env bash\n# signet wrapper for bash\nexit 0\n`);
    symlinkSync(target, join(binDir, "bash"));

    const result = removeStaleWrappers(binDir);

    expect(result).toEqual({ removed: ["bash"], unchecked: [] });
    expect(readdirSync(binDir)).toEqual([]);
    expect(existsSync(target)).toBe(true);
  });

  test("a FIFO named like a needed command is left alone and does not block", () => {
    const binDir = join(TEST_DIR, "needed-fifo", "bin");
    mkdirSync(binDir, { recursive: true });
    execSync(`mkfifo ${JSON.stringify(join(binDir, "node"))}`);

    const result = removeStaleWrappers(binDir);

    expect(result).toEqual({ removed: [], unchecked: [] });
    expect(readdirSync(binDir)).toEqual(["node"]);
  }, 5000);

  test("'adapt generic' names the wrappers it removed even when writing the new ones fails", () => {
    const binDir = join(SIGNET_HOME, "bin");
    mkdirSync(join(binDir, "rm"), { recursive: true });
    writeFileSync(join(binDir, "signet"), `#!/usr/bin/env bash\n# signet wrapper for signet\nexit 0\n`, { mode: 0o755 });

    const { stdout, stderr, exitCode } = runSignet("adapt generic");

    expect(exitCode).toBe(1);
    expect(stdout).toContain("Removed wrappers left by an earlier version: signet");
    expect(stderr).toContain(`Error: cannot write wrappers in ${binDir}`);
    expect(readdirSync(binDir)).toEqual(["rm"]);
  });

  test("a file already at the draft's place is not removed when writing a wrapper fails on it", () => {
    const binDir = join(TEST_DIR, "draft-taken", "bin");
    mkdirSync(binDir, { recursive: true });
    const taken = join(binDir, `fakecmd.${process.pid}.tmp`);
    writeFileSync(taken, "not signet's\n");

    const write = () => generateWrappers(parsePolicy(WRAPPER_POLICY_YML).scope, binDir);

    expect(write).toThrow(/EEXIST/);
    expect(readFileSync(taken, "utf-8")).toBe("not signet's\n");
  });

  test("'adapt generic' warns about a file it could not read even when writing the new wrappers fails", () => {
    const binDir = join(SIGNET_HOME, "bin");
    mkdirSync(join(binDir, "rm"), { recursive: true });
    writeFileSync(join(binDir, "node"), `#!/usr/bin/env bash\n# signet wrapper for node\nexit 0\n`, { mode: 0o000 });

    const { stdout, stderr, exitCode } = runSignet("adapt generic");
    chmodSync(join(binDir, "node"), 0o600);

    expect(exitCode).toBe(1);
    expect(stdout).toContain(`Could not read ${join(binDir, "node")}`);
    expect(stderr).toContain(`Error: cannot write wrappers in ${binDir}`);
  });

  test("the skipped commands are reported", () => {
    const scope = parsePolicy(`version: 1\nscope:\n  shell:\n    deny:\n      - "bash -c *"\n    ask:\n      - "signet revoke *"\n      - "rm -rf *"\n`).scope;

    const skipped = listUnwrappable(scope);

    expect(skipped).toEqual(["bash", "signet"]);
  });
});

describe("generic wrapper", () => {
  test("gates on signet eval, not the dry-run check", () => {
    const binDir = join(TEST_DIR, "bin");
    generateWrappers(parsePolicy(POLICY_YML).scope, binDir);

    const script = readFileSync(join(binDir, "rm"), "utf-8");

    expect(script).toContain('signet eval "$FULL_CMD"');
    expect(script).not.toContain("signet check");
  });
});
