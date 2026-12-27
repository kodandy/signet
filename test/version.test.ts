import { describe, test, expect } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { execFileSync } from "node:child_process";

const ROOT = process.cwd();

function readJson(name: string): { version?: string; packages?: Record<string, { version?: string }> } {
  return JSON.parse(readFileSync(join(ROOT, name), "utf-8"));
}

const PACKAGE_VERSION = readJson("package.json").version;

describe("package version", () => {
  test("package.json has a semver version", () => {
    expect(PACKAGE_VERSION).toMatch(/^\d+\.\d+\.\d+$/);
  });

  test("package-lock.json records the same version at the top and for the root package", () => {
    const lock = readJson("package-lock.json");

    expect(lock.version).toBe(PACKAGE_VERSION);
    expect(lock.packages?.[""]?.version).toBe(PACKAGE_VERSION);
  });

  test("'signet --version' prints the package.json version", () => {
    const stdout = execFileSync("npx", ["tsx", join(ROOT, "src/index.ts"), "--version"], {
      cwd: ROOT,
      encoding: "utf-8",
      timeout: 30000,
    });

    expect(stdout.trim()).toBe(PACKAGE_VERSION);
  });

  test("CHANGELOG.md has a section for the package.json version", () => {
    const changelog = readFileSync(join(ROOT, "CHANGELOG.md"), "utf-8");
    const headings = changelog.split("\n").filter((line) => line.startsWith("## ["));

    expect(headings).toContainEqual(expect.stringMatching(new RegExp(`^## \\[${PACKAGE_VERSION?.replaceAll(".", "\\.")}\\] - \\d{4}-\\d{2}-\\d{2}$`)));
  });
});
