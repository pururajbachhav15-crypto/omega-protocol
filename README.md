# THE OMEGA PROTOCOL — Foundation v1

A clean, separate project for `pururajbachhav15-crypto/omega-protocol`.

## What is included

- Static frontend served by Cloudflare Workers Assets.
- Worker API for challenge creation, verification and access.
- SQLite-backed Durable Object for challenge state, attempt enforcement, rate limits and one-time grants.
- 10-minute challenge lifetime, 8 failed attempts maximum, 15-minute one-time access grant.
- Basic automated unit tests for answer normalization.

## Important security boundary

The current `personal` and `development` responses are demonstration content returned by the Worker. Do not put private files in `public/`. Anything placed in `public/` is public static content. Real protected content must be stored privately and delivered only after authorization.

The current puzzle is a V1 onboarding puzzle, not the final extreme adaptive engine. The architecture is intentionally separated so the puzzle generator can be upgraded without rewriting the security storage layer.

## Requirements

- Node.js 20 or newer
- A Cloudflare account
- Wrangler CLI (installed by `npm install`)

## Local checks

```sh
npm install
npm run check
npm test
npm run dev
```

Wrangler local mode will emulate the Worker and Durable Object. Set `ALLOWED_ORIGIN` to the exact origin used by the local frontend if browser CORS checks are enabled. For local development, you can set it in `.dev.vars`:

```ini
ALLOWED_ORIGIN=http://localhost:8787
```

Do not commit `.dev.vars`.

## Cloudflare configuration

`wrangler.jsonc` declares the `OMEGA_SECURITY` Durable Object binding and its first SQLite migration. Before deployment, configure `ALLOWED_ORIGIN` as a Worker secret/variable with the exact deployed frontend origin. Do not use `*`.

The included configuration has `workers_dev: true`; it does not itself deploy the Worker. Deployment is a separate, explicit step.

## API

- `GET /api/health`
- `POST /api/challenge` with `{ "path": "personal" | "development" }`
- `POST /api/verify` with `{ "id": "...", "answer": "..." }`
- `POST /api/access` with `{ "grant": "..." }`

## Security notes / known V1 limits

- The single global Durable Object is a simple initial coordination point and can become a throughput bottleneck. A later version should shard rate-limit state while preserving atomic challenge/grant state.
- IP-based rate limiting is coarse and may affect users behind shared networks.
- CORS is not authentication. Server-side validation and rate limiting remain necessary.
- The V1 puzzle is not intended to resist advanced automated solvers.
- Run the complete local and remote security test plan before any deployment.
- Automated CI testing is configured; some checks are still being fixed.
