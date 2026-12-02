import { describe, test, expect, vi, afterEach, beforeEach } from "vitest";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { parsePolicy } from "../src/policy/parser";

// How the disk behaves for the script's text:
//   "full"            nothing more can be written
//   "full-after-part" the first hundred bytes go in, then nothing more can be written
//   "small-steps"     every write takes a hundred bytes at most
//   "plain"           every write takes all it is given
const disk = vi.hoisted(() => ({
  behaviour: "full" as "full" | "full-after-part" | "small-steps" | "plain",
  writes: 0,
  written: [] as number[],
  closed: [] as number[],
}));

// Whichever call writes the script's text meets the disk above.
vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  const full = () => Object.assign(new Error("ENOSPC: no space left on device, write"), { code: "ENOSPC" });
  return {
    ...actual,
    writeFileSync: (path: unknown, data: unknown, options: unknown) => {
      if (typeof path === "string" && path.includes("disk-full") && disk.behaviour !== "plain") {
        actual.writeFileSync(path, String(data).slice(0, 100), options as never);
        throw full();
      }
      return actual.writeFileSync(path as never, data as never, options as never);
    },
    writeSync: (fd: number, bytes: Uint8Array, offset: number, length: number) => {
      disk.writes += 1;
      disk.written.push(fd);
      if (disk.behaviour === "plain") return actual.writeSync(fd, bytes, offset, length);
      if (disk.behaviour === "full") throw full();
      if (disk.behaviour === "full-after-part" && disk.writes > 1) throw full();
      return actual.writeSync(fd, bytes, offset, Math.min(100, length));
    },
    closeSync: (fd: number) => {
      disk.closed.push(fd);
      return actual.closeSync(fd);
    },
  };
});

const { generateWrappers } = await import("../src/adapters/generic");
const fs = await vi.importActual<typeof import("node:fs")>("node:fs");

describe("generic wrapper generation: the write fails part way", () => {
  const root = join(tmpdir(), `signet-disk-full-${process.pid}`);
  const binDir = join(root, "bin");
  const scope = parsePolicy(`version: 1\nscope:\n  shell:\n    deny:\n      - "fakecmd -rf *"\n`).scope;

  beforeEach(() => {
    disk.behaviour = "full";
    disk.writes = 0;
    disk.written = [];
    disk.closed = [];
    fs.mkdirSync(binDir, { recursive: true });
  });

  afterEach(() => {
    fs.rmSync(root, { recursive: true, force: true });
  });

  test("no part-written file is left in the wrapper directory", () => {
    const write = () => generateWrappers(scope, binDir);

    expect(write).toThrow(/ENOSPC/);
    expect(fs.readdirSync(binDir)).toEqual([]);
  });

  test("no part-written file is left when the first bytes went in before the disk filled up", () => {
    disk.behaviour = "full-after-part";

    const write = () => generateWrappers(scope, binDir);

    expect(write).toThrow(/ENOSPC/);
    expect(disk.writes).toBe(2);
    expect(fs.readdirSync(binDir)).toEqual([]);
  });

  test("the file that could not be written is closed", () => {
    disk.behaviour = "full-after-part";

    expect(() => generateWrappers(scope, binDir)).toThrow(/ENOSPC/);

    expect(disk.closed).toContain(disk.written[0]);
  });

  test("a disk that takes the text a hundred bytes at a time gets the whole wrapper", () => {
    const plainDir = join(root, "plain-bin");
    fs.mkdirSync(plainDir, { recursive: true });
    disk.behaviour = "plain";
    generateWrappers(scope, plainDir);
    const whole = fs.readFileSync(join(plainDir, "fakecmd"), "utf-8");
    disk.behaviour = "small-steps";
    disk.writes = 0;

    generateWrappers(scope, binDir);

    const inSteps = fs.readFileSync(join(binDir, "fakecmd"), "utf-8");
    expect(whole.length).toBeGreaterThan(1000);
    expect(disk.writes).toBe(Math.ceil(Buffer.byteLength(whole) / 100));
    expect(inSteps).toBe(whole);
  });
});
