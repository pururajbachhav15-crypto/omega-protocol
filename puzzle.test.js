
import test from "node:test";
import assert from "node:assert/strict";
import { createPuzzle, normalizeAnswer } from "./puzzle.js";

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

test("generates a valid puzzle", () => {
  const puzzle = createPuzzle();

  assert.equal(typeof puzzle.answer, "string");
  assert.equal(puzzle.observations.length, 4);
  assert.equal(typeof puzzle.prompt, "string");
  assert.equal(typeof puzzle.hint, "string");
  assert.ok(puzzle.target.x >= 21 && puzzle.target.x <= 35);
});

test("generates distinct observation inputs", () => {
  const puzzle = createPuzzle();
  const xs = puzzle.observations.map((item) => item.x);

  assert.equal(new Set(xs).size, 4);
});
