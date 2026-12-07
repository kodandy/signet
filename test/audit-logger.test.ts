import { describe, test, expect, beforeEach, afterEach } from "vitest";
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { exec } from "node:child_process";
import { promisify } from "node:util";
import { generateKeyPair, encodeBase64 } from "../src/crypto/keys";
import { signActionRequest } from "../src/engine/evaluator";
import type { ActionRequest, ActionDecision } from "../src/engine/evaluator";
import { AuditLogger } from "../src/audit/logger";

function makeTestRequest(agentKey: ReturnType<typeof generateKeyPair>): ActionRequest {
  return signActionRequest(
    {
      agent_id: encodeBase64(agentKey.publicKey),
      action: "shell",
      target: "npm test",
      timestamp: new Date().toISOString(),
    },
    agentKey.secretKey,
  );
}

function makeTestDecision(requestHash: string = "abc123"): ActionDecision {
  return {
    request_hash: requestHash,
    allowed: true,
    reason: "Allowed by policy",
    decided_by: "policy",
    timestamp: new Date().toISOString(),
    signature: "test-signature",
  };
}

describe("audit/logger", () => {
  const testDir = join(tmpdir(), `signet-audit-test-${Date.now()}`);
  const dbPath = join(testDir, "test-audit.db");
  let logger: AuditLogger;

  beforeEach(() => {
    logger = new AuditLogger(dbPath);
  });

  afterEach(() => {
    logger.close();
    if (existsSync(testDir)) {
      rmSync(testDir, { recursive: true, force: true });
    }
  });

  describe("log", () => {
    test("logs an entry and returns it", () => {
      const agentKey = generateKeyPair();
      const request = makeTestRequest(agentKey);
      const decision = makeTestDecision();

      const entry = logger.log(request, decision);

      expect(entry.id).toBe(1);
      expect(entry.request).toEqual(request);
      expect(entry.decision).toEqual(decision);
      expect(entry.chain_hash).toMatch(/^[a-f0-9]{64}$/);
      expect(entry.previous_hash).toBe("genesis");
    });

    test("chains hashes sequentially", () => {
      const agentKey = generateKeyPair();

      const entry1 = logger.log(makeTestRequest(agentKey), makeTestDecision("h1"));
      const entry2 = logger.log(makeTestRequest(agentKey), makeTestDecision("h2"));
      const entry3 = logger.log(makeTestRequest(agentKey), makeTestDecision("h3"));

      expect(entry1.previous_hash).toBe("genesis");
      expect(entry2.previous_hash).toBe(entry1.chain_hash);
      expect(entry3.previous_hash).toBe(entry2.chain_hash);

      // 全て異なるハッシュ
      const hashes = [entry1.chain_hash, entry2.chain_hash, entry3.chain_hash];
      expect(new Set(hashes).size).toBe(3);
    });
  });

  describe("verify", () => {
    test("verifies empty log", () => {
      const result = logger.verify();

      expect(result.valid).toBe(true);
      expect(result.errors).toEqual([]);
      expect(result.entries_checked).toBe(0);
    });

    test("verifies valid chain", () => {
      const agentKey = generateKeyPair();
      logger.log(makeTestRequest(agentKey), makeTestDecision("h1"));
      logger.log(makeTestRequest(agentKey), makeTestDecision("h2"));
      logger.log(makeTestRequest(agentKey), makeTestDecision("h3"));

      const result = logger.verify();

      expect(result.valid).toBe(true);
      expect(result.entries_checked).toBe(3);
    });

    test("detects tampered data", () => {
      const agentKey = generateKeyPair();
      logger.log(makeTestRequest(agentKey), makeTestDecision("h1"));
      logger.log(makeTestRequest(agentKey), makeTestDecision("h2"));

      // 直接DBを改竄
      const db = (logger as any).db;
      db.prepare("UPDATE audit_log SET decision_json = ? WHERE id = 1").run(
        JSON.stringify({ ...makeTestDecision("h1"), allowed: false }),
      );

      const result = logger.verify();

      expect(result.valid).toBe(false);
      expect(result.errors.length).toBeGreaterThan(0);
      expect(result.errors[0]).toContain("chain_hash mismatch");
    });

    test("detects deleted entry (chain break)", () => {
      const agentKey = generateKeyPair();
      logger.log(makeTestRequest(agentKey), makeTestDecision("h1"));
      logger.log(makeTestRequest(agentKey), makeTestDecision("h2"));
      logger.log(makeTestRequest(agentKey), makeTestDecision("h3"));

      // 中間エントリを削除
      const db = (logger as any).db;
      db.prepare("DELETE FROM audit_log WHERE id = 2").run();

      const result = logger.verify();

      expect(result.valid).toBe(false);
      expect(result.errors.some((e: string) => e.includes("previous_hash mismatch"))).toBe(true);
    });
  });

  describe("exportLog", () => {
    test("exports as JSON", () => {
      const agentKey = generateKeyPair();
      logger.log(makeTestRequest(agentKey), makeTestDecision("h1"));
      logger.log(makeTestRequest(agentKey), makeTestDecision("h2"));

      const json = logger.exportLog("json");
      const parsed = JSON.parse(json);

      expect(parsed).toHaveLength(2);
      expect(parsed[0].id).toBe(1);
      expect(parsed[0].request.action).toBe("shell");
      expect(parsed[1].id).toBe(2);
    });

    test("exports as CSV", () => {
      const agentKey = generateKeyPair();
      logger.log(makeTestRequest(agentKey), makeTestDecision("h1"));

      const csv = logger.exportLog("csv");
      const lines = csv.split("\n");

      expect(lines[0]).toBe("id,timestamp,action,target,allowed,reason,decided_by,chain_hash");
      expect(lines[1]).toContain("shell");
      expect(lines[1]).toContain("npm test");
    });

    test("CSV escapes values containing commas and double quotes", () => {
      const agentKey = generateKeyPair();
      const decision: ActionDecision = {
        request_hash: "h1",
        allowed: false,
        reason: 'Denied: path "src/foo.ts", blocked',
        decided_by: "policy",
        timestamp: new Date().toISOString(),
        signature: "test-signature",
      };
      logger.log(makeTestRequest(agentKey), decision);

      const csv = logger.exportLog("csv");
      const lines = csv.split("\n");

      // ダブルクォートが "" にエスケープされること
      expect(lines[1]).toContain('""src/foo.ts""');
    });
  });

  describe("getEntries", () => {
    test("returns entries in reverse order", () => {
      const agentKey = generateKeyPair();
      logger.log(makeTestRequest(agentKey), makeTestDecision("h1"));
      logger.log(makeTestRequest(agentKey), makeTestDecision("h2"));
      logger.log(makeTestRequest(agentKey), makeTestDecision("h3"));

      const entries = logger.getEntries();

      expect(entries).toHaveLength(3);
      expect(entries[0].id).toBe(3);
      expect(entries[2].id).toBe(1);
    });

    test("respects limit parameter", () => {
      const agentKey = generateKeyPair();
      logger.log(makeTestRequest(agentKey), makeTestDecision("h1"));
      logger.log(makeTestRequest(agentKey), makeTestDecision("h2"));
      logger.log(makeTestRequest(agentKey), makeTestDecision("h3"));

      const entries = logger.getEntries(2);

      expect(entries).toHaveLength(2);
      expect(entries[0].id).toBe(3);
    });

    test("returns empty array for empty log", () => {
      const entries = logger.getEntries();
      expect(entries).toHaveLength(0);
    });

    test("getEntries(0) returns all entries (0 is falsy, no limit applied)", () => {
      const agentKey = generateKeyPair();
      logger.log(makeTestRequest(agentKey), makeTestDecision("h1"));

      // limit=0 is falsy, so getEntries treats it as "no limit"
      const entries = logger.getEntries(0);
      expect(entries).toHaveLength(1);
    });
  });

  describe("close", () => {
    test("throws when log() is called after close()", () => {
      const agentKey = generateKeyPair();
      logger.close();

      expect(() =>
        logger.log(makeTestRequest(agentKey), makeTestDecision("h1")),
      ).toThrow();
    });
  });

  describe("switching to WAL", () => {
    test.each(["SQLITE_BUSY", "SQLITE_BUSY_RECOVERY", "SQLITE_BUSY_SNAPSHOT"])("a %s from the switch is retried", (code) => {
      const db = (logger as any).db;
      let calls = 0;
      db.pragma = () => {
        calls++;
        if (calls <= 2) throw Object.assign(new Error("database is locked"), { code });
        return "wal";
      };

      (logger as any).enableWal();
      delete db.pragma;

      expect(calls).toBe(3);
    });

    test("an error that is not a busy one is thrown at once", () => {
      const db = (logger as any).db;
      let calls = 0;
      db.pragma = () => {
        calls++;
        throw Object.assign(new Error("disk I/O error"), { code: "SQLITE_IOERR" });
      };

      const act = () => (logger as any).enableWal();

      expect(act).toThrow("disk I/O error");
      delete db.pragma;
      expect(calls).toBe(1);
    });
  });

  describe("usage counter", () => {
    test("incrementUsage returns current count", () => {
      expect(logger.incrementUsage("test:key1")).toBe(1);
      expect(logger.incrementUsage("test:key1")).toBe(2);
      expect(logger.incrementUsage("test:key1")).toBe(3);
    });

    test("getUsageCount returns 0 for unknown key", () => {
      expect(logger.getUsageCount("nonexistent")).toBe(0);
    });

    test("getUsageCount returns correct count", () => {
      logger.incrementUsage("test:key2");
      logger.incrementUsage("test:key2");
      expect(logger.getUsageCount("test:key2")).toBe(2);
    });

    test("different keys are independent", () => {
      logger.incrementUsage("key:a");
      logger.incrementUsage("key:a");
      logger.incrementUsage("key:b");

      expect(logger.getUsageCount("key:a")).toBe(2);
      expect(logger.getUsageCount("key:b")).toBe(1);
    });

    test("consumeUsage counts a use while the key is under its limit", () => {
      const first = logger.consumeUsage([{ key: "limit:a", max: 2 }]);
      const second = logger.consumeUsage([{ key: "limit:a", max: 2 }]);

      expect(first).toBeNull();
      expect(second).toBeNull();
      expect(logger.getUsageCount("limit:a")).toBe(2);
    });

    test("consumeUsage names the key at its limit and leaves the count unchanged", () => {
      logger.consumeUsage([{ key: "limit:b", max: 1 }]);

      const refused = logger.consumeUsage([{ key: "limit:b", max: 1 }]);

      expect(refused).toBe("limit:b");
      expect(logger.getUsageCount("limit:b")).toBe(1);
    });

    test("consumeUsage refuses a limit of zero without creating a count", () => {
      const refused = logger.consumeUsage([{ key: "limit:zero", max: 0 }]);

      expect(refused).toBe("limit:zero");
      expect(logger.getUsageCount("limit:zero")).toBe(0);
    });

    test.each([
      ["NaN", Number.NaN],
      ["Infinity", Number.POSITIVE_INFINITY],
      ["a fraction", 1.5],
      ["a string", "abc" as unknown as number],
    ])("consumeUsage refuses a limit that is %s without creating a count", (_label, max) => {
      const refused = logger.consumeUsage([{ key: "limit:odd", max }]);

      expect(refused).toBe("limit:odd");
      expect(logger.getUsageCount("limit:odd")).toBe(0);
    });

    test.each([
      ["2^53", 9007199254740992],
      ["1e300", 1e300],
    ])("consumeUsage refuses a limit past the safe integers (%s) without creating a count", (_label, max) => {
      const refused = logger.consumeUsage([{ key: "limit:huge", max }]);

      expect(refused).toBe("limit:huge");
      expect(logger.getUsageCount("limit:huge")).toBe(0);
    });

    test("consumeUsage accepts the largest safe integer as a limit", () => {
      const refused = logger.consumeUsage([{ key: "limit:largest", max: Number.MAX_SAFE_INTEGER }]);

      expect(refused).toBeNull();
      expect(logger.getUsageCount("limit:largest")).toBe(1);
    });

    test("consumeUsage counts nothing when any one key is at its limit", () => {
      logger.consumeUsage([{ key: "limit:full", max: 1 }]);

      const refused = logger.consumeUsage([
        { key: "limit:open", max: 5 },
        { key: "limit:full", max: 1 },
      ]);

      expect(refused).toBe("limit:full");
      expect(logger.getUsageCount("limit:open")).toBe(0);
      expect(logger.getUsageCount("limit:full")).toBe(1);
    });
  });

  describe("nonce claim", () => {
    test("claimNonce succeeds once and fails for the same nonce afterwards", () => {
      const first = logger.claimNonce("nonce-1");
      const second = logger.claimNonce("nonce-1");

      expect(first).toBe(true);
      expect(second).toBe(false);
      expect(logger.isNonceUsed("nonce-1")).toBe(true);
    });
  });

  describe("token revocation", () => {
    test("revokeToken and isTokenRevoked", () => {
      const hash = "a".repeat(64);

      expect(logger.isTokenRevoked(hash)).toBe(false);
      logger.revokeToken(hash, "compromised");
      expect(logger.isTokenRevoked(hash)).toBe(true);
    });

    test("revokeToken without reason", () => {
      const hash = "b".repeat(64);
      logger.revokeToken(hash);
      expect(logger.isTokenRevoked(hash)).toBe(true);
    });

    test("listRevokedTokens returns all revoked tokens", () => {
      logger.revokeToken("c".repeat(64), "reason1");
      logger.revokeToken("d".repeat(64), "reason2");

      const tokens = logger.listRevokedTokens();
      expect(tokens).toHaveLength(2);
      const reasons = tokens.map(t => t.reason).sort();
      expect(reasons).toEqual(["reason1", "reason2"]);
    });

    test("listRevokedTokens returns empty for no revocations", () => {
      expect(logger.listRevokedTokens()).toHaveLength(0);
    });

    test("revoking same token twice is idempotent", () => {
      const hash = "e".repeat(64);
      logger.revokeToken(hash, "first");
      logger.revokeToken(hash, "second");

      expect(logger.isTokenRevoked(hash)).toBe(true);
      expect(logger.listRevokedTokens()).toHaveLength(1);
    });
  });

  describe("large chain verification", () => {
    test("verifies chain with 50+ entries", () => {
      const agentKey = generateKeyPair();

      for (let i = 0; i < 50; i++) {
        logger.log(makeTestRequest(agentKey), makeTestDecision(`h${i}`));
      }

      const result = logger.verify();
      expect(result.valid).toBe(true);
      expect(result.entries_checked).toBe(50);
    });
  });
});

describe("audit/logger: first open from several processes", () => {
  const raceDir = join(tmpdir(), `signet-audit-race-${Date.now()}`);

  afterEach(() => {
    rmSync(raceDir, { recursive: true, force: true });
  });

  test("every process opens a database that does not exist yet", async () => {
    mkdirSync(raceDir, { recursive: true });
    const script = join(raceDir, "open.ts");
    writeFileSync(
      script,
      `import { AuditLogger } from ${JSON.stringify(join(process.cwd(), "src/audit/logger"))};\n` +
        `for (const p of process.argv.slice(2)) new AuditLogger(p).close();\n`,
    );
    const dbPaths = Array.from({ length: 40 }, (_, i) => join(raceDir, `db-${i}`, "audit.db")).join(" ");
    const run = () => promisify(exec)(`npx tsx ${script} ${dbPaths}`, { timeout: 90000 }).then(
      () => "",
      (err: { stderr?: string }) => err.stderr ?? "failed",
    );

    const errors = await Promise.all(Array.from({ length: 8 }, run));

    expect(errors.filter((e) => e !== "")).toEqual([]);
  }, 120000);
});
