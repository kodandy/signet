import { describe, test, expect } from "vitest";
import { canonicalize } from "../src/util/canonical";

describe("util/canonical", () => {
  test("keys are sorted at every level", () => {
    const value = { b: 1, a: { d: [{ z: 1, y: 2 }], c: null } };

    const text = canonicalize(value);

    expect(text).toBe('{"a":{"c":null,"d":[{"y":2,"z":1}]},"b":1}');
  });

  test("a '__proto__' key is part of the output", () => {
    const value = JSON.parse('{"b":1,"__proto__":{"x":1},"a":2}');

    const text = canonicalize(value);

    expect(text).toBe('{"__proto__":{"x":1},"a":2,"b":1}');
  });

  test("a '__proto__' key nested in an object is part of the output", () => {
    const value = JSON.parse('{"scope":{"credentials":{"api":{},"__proto__":{"source":"env:X"}}}}');

    const text = canonicalize(value);

    expect(text).toBe('{"scope":{"credentials":{"__proto__":{"source":"env:X"},"api":{}}}}');
  });
});
