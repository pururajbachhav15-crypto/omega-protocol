import test from "node:test";
import assert from "node:assert/strict";
import { normalizeAnswer } from "../src/puzzle.js";

test("normalizes whitespace and Unicode compatibility forms", () => {
  assert.equal(normalizeAnswer("  １２  "), "12");
  assert.equal(normalizeAnswer("  4  2 "), "42");
});

test("rejects non-string and non-number answers", () => {
  assert.equal(normalizeAnswer(null), "");
  assert.equal(normalizeAnswer({ answer: 42 }), "");
});

test("caps answer length", () => {
  assert.equal(normalizeAnswer("1".repeat(40)).length, 24);
});
