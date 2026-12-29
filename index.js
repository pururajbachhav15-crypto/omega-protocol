import { createPuzzle, normalizeAnswer } from "./puzzle.js";
export class OmegaSecurity
const CHALLENGE_TTL = 600;
const GRANT_TTL = 900;
const MAX_BODY_BYTES = 2048;
const MAX_ATTEMPTS = 8;
const RATE_LIMIT = 30;
const RATE_WINDOW_MS = 60_000;

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      "x-frame-options": "DENY",
      "permissions-policy": "camera=(), microphone=(), geolocation=()",
      ...extraHeaders
    }
  });
}

function cors(origin, allowedOrigin) {
  if (!origin || !allowedOrigin || origin !== allowedOrigin) return {};
  return {
    "access-control-allow-origin": allowedOrigin,
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-allow-headers": "content-type",
    "access-control-max-age": "86400",
    "vary": "Origin"
  };
}

function randomHex(bytes = 32) {
  const data = new Uint8Array(bytes);
  crypto.getRandomValues(data);
  return [...data].map((x) => x.toString(16).padStart(2, "0")).join("");
}

async function sha256(value) {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map((x) => x.toString(16).padStart(2, "0")).join("");
}

async function readJson(request) {
  const type = (request.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
  if (type !== "application/json") return { error: "content_type" };

  const reader = request.body?.getReader();
  if (!reader) return { error: "body" };

  let size = 0;
  const chunks = [];
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_BODY_BYTES) {
        await reader.cancel();
        return { error: "too_large" };
      }
      chunks.push(value);
    }
  } catch {
    return { error: "body" };
  }

  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return { value: JSON.parse(new TextDecoder().decode(bytes)) };
  } catch {
    return { error: "json" };
  }
}

function validId(value) {
  return typeof value === "string" && /^[a-f0-9]{32}$/.test(value);
}

async function security(env, path, payload) {
  const id = env.OMEGA_SECURITY.idFromName("omega-global-security");
  const stub = env.OMEGA_SECURITY.get(id);
  return stub.fetch(`https://omega.internal/${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payload)
  });
}

async function api(request, env) {
  const origin = request.headers.get("origin");
  const allowedOrigin = env.ALLOWED_ORIGIN || "";
  const corsHeaders = cors(origin, allowedOrigin);

  if (request.method === "OPTIONS") {
    if (!origin || origin !== allowedOrigin) return json({ error: "origin_denied" }, 403);
    return new Response(null, { status: 204, headers: corsHeaders });
  }

  if (origin && origin !== allowedOrigin) return json({ error: "origin_denied" }, 403, corsHeaders);
  if (!env.OMEGA_SECURITY) return json({ error: "security_backend_unavailable" }, 503, corsHeaders);

  const url = new URL(request.url);
  if (url.pathname === "/api/health" && request.method === "GET") {
    const check = await security(env, "health", {});
    if (!check.ok) return json({ status: "degraded" }, 503, corsHeaders);
    return json({ status: "ok", service: "omega-engine", version: env.APP_VERSION || "1.0.0" }, 200, corsHeaders);
  }

  if (request.method !== "POST") return json({ error: "method_not_allowed" }, 405, corsHeaders);

  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  const ipKey = await sha256(`omega-ip-v1:${ip}`);
  const rate = await security(env, "rate", { key: ipKey, limit: RATE_LIMIT, windowMs: RATE_WINDOW_MS });
  if (!rate.ok) return json({ error: "rate_limited" }, 429, corsHeaders);

  const parsed = await readJson(request);
  if (parsed.error) {
    const status = parsed.error === "too_large" ? 413 : 400;
    return json({ error: parsed.error }, status, corsHeaders);
  }
  const body = parsed.value || {};

  if (url.pathname === "/api/challenge") {
    const path = body.path === "development" ? "development" : "personal";
    const puzzle = createPuzzle();
    const id = randomHex(16);
    const answerHash = await sha256(`${id}:${normalizeAnswer(puzzle.answer)}`);
    const stored = await security(env, "create", {
      id, answerHash, path, ttl: CHALLENGE_TTL
    });
    if (!stored.ok) return json({ error: "challenge_store_failed" }, 503, corsHeaders);

    return json({
      id,
      expiresIn: CHALLENGE_TTL,
      prompt: puzzle.prompt,
      observations: puzzle.observations,
      target: puzzle.target,
      hint: puzzle.hint
    }, 201, corsHeaders);
  }

  if (url.pathname === "/api/verify") {
    if (!validId(body.id) || typeof body.answer !== "string" || body.answer.length > 40) {
      return json({ error: "invalid_input" }, 400, corsHeaders);
    }
    const answerHash = await sha256(`${body.id}:${normalizeAnswer(body.answer)}`);
    const grant = randomHex(32);
    const result = await security(env, "verify", {
      id: body.id,
      answerHash,
      grantHash: await sha256(grant),
      grant,
      maxAttempts: MAX_ATTEMPTS,
      grantTtl: GRANT_TTL
    });
    const data = await result.json();
    return json(data, result.status, corsHeaders);
  }

  if (url.pathname === "/api/access") {
    if (typeof body.grant !== "string" || !/^[a-f0-9]{64}$/.test(body.grant)) {
      return json({ error: "invalid_grant" }, 400, corsHeaders);
    }
    const result = await security(env, "consume", { grantHash: await sha256(body.grant) });
    const data = await result.json();
    if (!result.ok) return json(data, result.status, corsHeaders);
    // Protected content must be served here, not placed in public static assets.
    const content = data.path === "development"
      ? { title: "Development Access", message: "Authorized development area." }
      : { title: "Personal Access", message: "Authorized personal area." };
    return json({ authorized: true, content }, 200, corsHeaders);
  }

  return json({ error: "not_found" }, 404, corsHeaders);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/api/")) {
      try {
        return await api(request, env);
      } catch {
        return json({ error: "internal_error" }, 500);
      }
    }
    return env.ASSETS.fetch(request);
  }
};

export class OmegaSecurity {
  constructor(ctx) {
    this.ctx = ctx;
    ctx.blockConcurrencyWhile(async () => {
      ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS challenges (
          id TEXT PRIMARY KEY,
          answer_hash TEXT NOT NULL,
          access_path TEXT NOT NULL,
          attempts INTEGER NOT NULL DEFAULT 0,
          expires_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS grants (
          grant_hash TEXT PRIMARY KEY,
          access_path TEXT NOT NULL,
          expires_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS rate_limits (
          rate_key TEXT PRIMARY KEY,
          window_start INTEGER NOT NULL,
          count INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS challenges_expiry ON challenges(expires_at);
        CREATE INDEX IF NOT EXISTS grants_expiry ON grants(expires_at);
      `);
    });
  }

  async fetch(request) {
    if (request.method !== "POST") return json({ error: "method_not_allowed" }, 405);
    const url = new URL(request.url);
    let body;
    try {
      body = await request.json();
    } catch {
      return json({ error: "invalid_json" }, 400);
    }

    switch (url.pathname) {
      case "/health":
        return json({ status: "ok" });
      case "/rate":
        return this.rate(body);
      case "/create":
        return this.create(body);
      case "/verify":
        return this.verify(body);
      case "/consume":
        return this.consume(body);
      default:
        return json({ error: "not_found" }, 404);
    }
  }

  cleanup(now) {
    this.ctx.storage.sql.exec("DELETE FROM challenges WHERE expires_at <= ?", now);
    this.ctx.storage.sql.exec("DELETE FROM grants WHERE expires_at <= ?", now);
    this.ctx.storage.sql.exec("DELETE FROM rate_limits WHERE window_start < ?", now - 3_600_000);
  }

  rate(body) {
    if (typeof body.key !== "string" || body.key.length !== 64) return json({ error: "invalid_key" }, 400);
    const now = Date.now();
    this.cleanup(now);
    const row = this.ctx.storage.sql.exec(
      "SELECT window_start, count FROM rate_limits WHERE rate_key = ?", body.key
    ).toArray()[0];;

    if (!row || now - row.window_start >= body.windowMs) {
      this.ctx.storage.sql.exec(
        "INSERT INTO rate_limits(rate_key, window_start, count) VALUES(?, ?, 1) ON CONFLICT(rate_key) DO UPDATE SET window_start=excluded.window_start, count=1",
        body.key, now
      );
      return json({ ok: true });
    }
    if (row.count >= body.limit) return json({ error: "rate_limited" }, 429);
    this.ctx.storage.sql.exec(
      "UPDATE rate_limits SET count = count + 1 WHERE rate_key = ?", body.key
    );
    return json({ ok: true });
  }

  create(body) {
    if (
      typeof body.id !== "string" || !/^[a-f0-9]{32}$/.test(body.id) ||
      typeof body.answerHash !== "string" || !/^[a-f0-9]{64}$/.test(body.answerHash) ||
      !["personal", "development"].includes(body.path)
    ) return json({ error: "invalid_challenge" }, 400);

    const now = Date.now();
    this.cleanup(now);
    this.ctx.storage.sql.exec(
      "INSERT INTO challenges(id, answer_hash, access_path, attempts, expires_at) VALUES(?, ?, ?, 0, ?)",
      body.id, body.answerHash, body.path, now + Math.min(600, Math.max(60, body.ttl || 600)) * 1000
    );
    return json({ ok: true });
  }

  verify(body) {
    if (
      typeof body.id !== "string" || typeof body.answerHash !== "string" ||
      typeof body.grantHash !== "string" || typeof body.grant !== "string"
    ) return json({ error: "invalid_verification" }, 400);

    const now = Date.now();
    let result = { status: 400, body: { error: "invalid_verification" } };

    this.ctx.storage.transactionSync(() => {
      const row = this.ctx.storage.sql.exec(
        "SELECT answer_hash, access_path, attempts, expires_at FROM challenges WHERE id = ?",
        body.id
      ).one();

      if (!row || row.expires_at <= now) {
        this.ctx.storage.sql.exec("DELETE FROM challenges WHERE id = ?", body.id);
        result = { status: 410, body: { error: "challenge_expired" } };
        return;
      }
      if (row.attempts >= Math.min(8, Math.max(1, body.maxAttempts || 8))) {
        this.ctx.storage.sql.exec("DELETE FROM challenges WHERE id = ?", body.id);
        result = { status: 429, body: { error: "attempt_limit_reached" } };
        return;
      }
      if (row.answer_hash !== body.answerHash) {
        const attempts = row.attempts + 1;
        if (attempts >= 8) {
          this.ctx.storage.sql.exec("DELETE FROM challenges WHERE id = ?", body.id);
          result = { status: 429, body: { error: "attempt_limit_reached" } };
        } else {
          this.ctx.storage.sql.exec("UPDATE challenges SET attempts = ? WHERE id = ?", attempts, body.id);
          result = { status: 401, body: { error: "incorrect_answer", attemptsRemaining: 8 - attempts } };
        }
        return;
      }

      this.ctx.storage.sql.exec("DELETE FROM challenges WHERE id = ?", body.id);
      this.ctx.storage.sql.exec(
        "INSERT INTO grants(grant_hash, access_path, expires_at) VALUES(?, ?, ?)",
        body.grantHash, row.access_path, now + GRANT_TTL * 1000
      );
      result = { status: 200, body: { verified: true, grant: body.grant, expiresIn: GRANT_TTL } };
    });

    return json(result.body, result.status);
  }

  consume(body) {
    if (typeof body.grantHash !== "string" || !/^[a-f0-9]{64}$/.test(body.grantHash)) {
      return json({ error: "invalid_grant" }, 400);
    }
    const now = Date.now();
    let result = { status: 401, body: { error: "invalid_or_expired_grant" } };

    this.ctx.storage.transactionSync(() => {
      const row = this.ctx.storage.sql.exec(
        "SELECT access_path, expires_at FROM grants WHERE grant_hash = ?", body.grantHash
      ).one();
      if (!row || row.expires_at <= now) {
        this.ctx.storage.sql.exec("DELETE FROM grants WHERE grant_hash = ?", body.grantHash);
        return;
      }
      this.ctx.storage.sql.exec("DELETE FROM grants WHERE grant_hash = ?", body.grantHash);
      result = { status: 200, body: { authorized: true, path: row.access_path } };
    });
    return json(result.body, result.status);
  }
}
