const MOD = 101;

function randInt(min, max) {
  const range = max - min + 1;
  const limit = Math.floor(0x100000000 / range) * range;
  const buffer = new Uint32Array(1);
  let value;
  do {
    crypto.getRandomValues(buffer);
    value = buffer[0];
  } while (value >= limit);
  return min + (value % range);
}

function evaluate(a, b, c, x) {
  return ((a * x * x) + (b * x) + c) % MOD;
}

/**
 * V1 is a deliberately transparent onboarding puzzle, not the final
 * extreme-difficulty engine. The answer is never sent to the browser.
 */
export function createPuzzle() {
  const a = randInt(1, 8);
  const b = randInt(1, 18);
  const c = randInt(0, 30);
  const xs = new Set();
  while (xs.size < 4) xs.add(randInt(1, 20));
  const values = [...xs].map((x) => ({ x, y: evaluate(a, b, c, x) }));
  const targetX = randInt(21, 35);

  return {
    prompt:
      "A hidden quadratic rule operates modulo 101. Use the observations to determine the missing output.",
    observations: values,
    target: { x: targetX },
    hint: "The same hidden rule is used for every row. Work modulo 101.",
    answer: String(evaluate(a, b, c, targetX))
  };
}

export function normalizeAnswer(value) {
  if (typeof value !== "string" && typeof value !== "number") return "";
  return String(value).normalize("NFKC").trim().replace(/\s+/g, "").slice(0, 24);
}
