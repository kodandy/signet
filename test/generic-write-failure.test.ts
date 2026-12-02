import { describe, test, expect, vi, afterEach } from "vitest";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { parsePolicy } from "../src/policy/parser";

// The disk fills up after the file has been made: whichever call writes the script's text
// leaves the first bytes in place and fails.
vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  const full = () => Object.assign(new Error("ENOSPC: no space left on device, write"), { code: "ENOSPC" });
  return {
    ...actual,
    writeFileSync: (path: unknown, data: unknown, options: unknown) => {
      if (typeof path === "string" && path.includes("disk-full")) {
        actual.writeFileSync(path, String(data).slice(0, 100), options as never);
        throw full();
      }
      return actual.writeFileSync(path as never, data as never, options as never);
    },
    writeSync: () => {
      throw full();
    },
  };
});

const { generateWrappers } = await import("../src/adapters/generic");
const fs = await vi.importActual<typeof import("node:fs")>("node:fs");

describe("generic wrapper generation: the write fails part way", () => {
  const binDir = join(tmpdir(), `signet-disk-full-${process.pid}`, "bin");

  afterEach(() => {
    fs.rmSync(join(binDir, ".."), { recursive: true, force: true });
  });

  test("no part-written file is left in the wrapper directory", () => {
    fs.mkdirSync(binDir, { recursive: true });
    const scope = parsePolicy(`version: 1\nscope:\n  shell:\n    deny:\n      - "fakecmd -rf *"\n`).scope;

    const write = () => generateWrappers(scope, binDir);

    expect(write).toThrow(/ENOSPC/);
    expect(fs.readdirSync(binDir)).toEqual([]);
  });
});
