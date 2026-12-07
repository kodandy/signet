import { describe, test, expect, afterEach } from "vitest";
import { writeFileSync, mkdirSync, rmSync, existsSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { parsePolicy, parsePolicyFile } from "../src/policy/parser";

// ARCHITECTURE.mdのsignet.yml例
const fullYaml = `
version: 1
defaults:
  expires: "4h"

scope:
  filesystem:
    writable:
      - "./src/**"
      - "./test/**"
      - "./docs/**"
    readable:
      - "./**"
    blocked:
      - "./.env"
      - "./.env.*"
      - "~/.ssh/**"
      - "~/.aws/**"

  network:
    allow:
      - "github.com"
      - "registry.npmjs.org"
      - "api.anthropic.com"
    deny:
      - "*"

  credentials:
    github_token:
      source: "env:GITHUB_TOKEN"
      allowed_actions:
        - "git push"
        - "gh pr create"
      max_uses: 10
      require_approval: false

    aws:
      source: "file:~/.aws/credentials"
      allowed_actions:
        - "aws s3 ls"
      require_approval: true

  shell:
    deny:
      - "rm -rf *"
      - "sudo *"
      - "chmod 777 *"
    ask:
      - "git push *"
      - "npm publish *"
`;

describe("policy/parser: credential names", () => {
  test("a credential named '__proto__' is rejected instead of dropped", () => {
    const yml = `version: 1\nscope:\n  credentials:\n    api:\n      source: "env:API"\n    __proto__:\n      source: "env:SECRET"\n`;

    const act = () => parsePolicy(yml);

    expect(act).toThrow("'scope.credentials.__proto__' is not a usable credential name");
  });

  test("a credential named 'constructor' is kept as its own rule", () => {
    const yml = `version: 1\nscope:\n  credentials:\n    constructor:\n      source: "env:CTOR"\n`;

    const config = parsePolicy(yml);

    expect(Object.keys(config.scope.credentials ?? {})).toEqual(["constructor"]);
    expect(config.scope.credentials?.constructor).toEqual({ source: "env:CTOR" });
  });
});

describe("policy/parser", () => {
  describe("parsePolicy", () => {
    test("parses the full signet.yml example from ARCHITECTURE.md", () => {
      const config = parsePolicy(fullYaml);

      expect(config.version).toBe(1);
      expect(config.defaults?.expires).toBe("4h");
      expect(config.scope.filesystem?.writable).toEqual([
        "./src/**",
        "./test/**",
        "./docs/**",
      ]);
      expect(config.scope.filesystem?.readable).toEqual(["./**"]);
      expect(config.scope.filesystem?.blocked).toEqual([
        "./.env",
        "./.env.*",
        "~/.ssh/**",
        "~/.aws/**",
      ]);
      expect(config.scope.network?.allow).toEqual([
        "github.com",
        "registry.npmjs.org",
        "api.anthropic.com",
      ]);
      expect(config.scope.network?.deny).toEqual(["*"]);
      expect(config.scope.credentials?.github_token).toEqual({
        source: "env:GITHUB_TOKEN",
        allowed_actions: ["git push", "gh pr create"],
        max_uses: 10,
        require_approval: false,
      });
      expect(config.scope.credentials?.aws).toEqual({
        source: "file:~/.aws/credentials",
        allowed_actions: ["aws s3 ls"],
        require_approval: true,
      });
      expect(config.scope.shell?.deny).toEqual([
        "rm -rf *",
        "sudo *",
        "chmod 777 *",
      ]);
      expect(config.scope.shell?.ask).toEqual([
        "git push *",
        "npm publish *",
      ]);
    });

    test("parses minimal config", () => {
      const config = parsePolicy(`
version: 1
scope:
  shell:
    deny:
      - "rm -rf /"
`);

      expect(config.version).toBe(1);
      expect(config.defaults).toBeUndefined();
      expect(config.scope.shell?.deny).toEqual(["rm -rf /"]);
      expect(config.scope.filesystem).toBeUndefined();
    });

    test("throws on missing version", () => {
      expect(() =>
        parsePolicy(`
scope:
  shell:
    deny: ["rm"]
`),
      ).toThrow("missing 'version'");
    });

    test("throws on unsupported version", () => {
      expect(() =>
        parsePolicy(`
version: 2
scope:
  shell:
    deny: ["rm"]
`),
      ).toThrow("Unsupported signet config version: 2");
    });

    test("throws on missing scope", () => {
      expect(() =>
        parsePolicy(`
version: 1
`),
      ).toThrow("missing 'scope'");
    });

    test("throws on invalid YAML", () => {
      expect(() => parsePolicy("{{{{invalid")).toThrow();
    });

    test("throws on non-array shell.deny", () => {
      expect(() =>
        parsePolicy(`
version: 1
scope:
  shell:
    deny: "not-an-array"
`),
      ).toThrow("must be an array");
    });

    test("throws on non-string array element", () => {
      expect(() =>
        parsePolicy(`
version: 1
scope:
  shell:
    deny:
      - 123
`),
      ).toThrow("must be a string");
    });
  });

  describe("parsePolicyFile", () => {
    const testDir = join(tmpdir(), `signet-parser-test-${Date.now()}`);

    afterEach(() => {
      if (existsSync(testDir)) {
        rmSync(testDir, { recursive: true, force: true });
      }
    });

    test("reads and parses a YAML file", () => {
      mkdirSync(testDir, { recursive: true });
      const filePath = join(testDir, "signet.yml");
      writeFileSync(filePath, `version: 1\nscope:\n  shell:\n    deny:\n      - "rm -rf /"\n`);

      const config = parsePolicyFile(filePath);

      expect(config.version).toBe(1);
      expect(config.scope.shell?.deny).toEqual(["rm -rf /"]);
    });

    test("throws on non-existent file", () => {
      expect(() => parsePolicyFile("/nonexistent/signet.yml")).toThrow();
    });
  });
});

describe("policy/parser: credential max_uses", () => {
  test.each(["2.5", ".inf", ".nan", "-1", "0"])("max_uses %s is rejected", (value) => {
    const yml = `version: 1\nscope:\n  credentials:\n    api:\n      source: "env:API"\n      max_uses: ${value}\n`;

    const act = () => parsePolicy(yml);

    expect(act).toThrow("'scope.credentials.api.max_uses' must be a positive integer");
  });

  test.each(["1e300", "9007199254740993", "9007199254740992"])("max_uses %s, too large to count exactly, is rejected", (value) => {
    const yml = `version: 1\nscope:\n  credentials:\n    api:\n      source: "env:API"\n      max_uses: ${value}\n`;

    const act = () => parsePolicy(yml);

    expect(act).toThrow("'scope.credentials.api.max_uses' must be a positive integer");
  });

  test("the largest exactly countable max_uses is kept", () => {
    const yml = `version: 1\nscope:\n  credentials:\n    api:\n      source: "env:API"\n      max_uses: 9007199254740991\n`;

    const config = parsePolicy(yml);

    expect(config.scope.credentials?.api.max_uses).toBe(9007199254740991);
  });

  test("a positive integer max_uses is kept", () => {
    const yml = `version: 1\nscope:\n  credentials:\n    api:\n      source: "env:API"\n      max_uses: 3\n`;

    const config = parsePolicy(yml);

    expect(config.scope.credentials?.api.max_uses).toBe(3);
  });
});
