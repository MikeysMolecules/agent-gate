import test from "node:test";
import assert from "node:assert/strict";
import worker, {
  RateLimiterDO,
  normalizeClientIp,
  hashClientIp,
  checkAndIncrementDurableLimit,
  getConiferGatewayStatus,
} from "../src/index.js";

function makeAsyncDOState() {
  const store = new Map();
  let lock = Promise.resolve();
  const state = {
    storage: {
      async get(keys) {
        await new Promise((r) => setTimeout(r, 5));
        if (Array.isArray(keys)) {
          const out = new Map();
          for (const k of keys) if (store.has(k)) out.set(k, store.get(k));
          return out;
        }
        return store.get(keys);
      },
      async put(entries) {
        await new Promise((r) => setTimeout(r, 5));
        for (const [k, v] of Object.entries(entries)) store.set(k, v);
      },
      async list({ limit = 200 } = {}) {
        const out = new Map();
        let n = 0;
        for (const [k, v] of store.entries()) {
          if (n++ >= limit) break;
          out.set(k, v);
        }
        return out;
      },
      async delete(keys) {
        if (Array.isArray(keys)) {
          for (const k of keys) store.delete(k);
        } else {
          store.delete(keys);
        }
      },
    },
    blockConcurrencyWhile(fn) {
      const next = lock.then(fn, fn);
      lock = next.catch(() => {});
      return next;
    },
    _store: store,
  };
  return state;
}

test("AG-01: 10 concurrent requests against a cap of 3 allow exactly 3 and block 7", async () => {
  const state = makeAsyncDOState();
  const limiter = new RateLimiterDO(state, {});
  const nowMs = Date.UTC(2026, 11, 30, 15, 0, 0);
  const reqs = Array.from({ length: 10 }, () =>
    limiter.fetch(
      new Request("https://rate-limiter.internal/consume", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ipHash: "a".repeat(32),
          nowMs,
          globalHourlyCap: 3,
          globalDailyCap: 100,
          ipMinuteCap: 100,
          ipHourlyCap: 100,
        }),
      })
    )
  );
  const responses = await Promise.all(reqs);
  const allowed = responses.filter((r) => r.status === 200).length;
  const blocked = responses.filter((r) => r.status === 429).length;
  assert.equal(allowed, 3, `expected exactly 3 allowed, got ${allowed}`);
  assert.equal(blocked, 7, `expected exactly 7 blocked, got ${blocked}`);
});

test("AG-02: stale hour, day, and minute keys are deleted on subsequent consume", async () => {
  const state = makeAsyncDOState();
  const limiter = new RateLimiterDO(state, {});
  const oldMs = Date.UTC(2026, 11, 29, 10, 0, 0);
  const newMs = Date.UTC(2026, 11, 30, 15, 5, 0);
  const makeReq = (t) => new Request("https://rate-limiter.internal/consume", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ipHash: "b".repeat(32), nowMs: t, globalHourlyCap: 10, globalDailyCap: 10, ipMinuteCap: 10, ipHourlyCap: 10 }),
  });
  await limiter.fetch(makeReq(oldMs));
  assert.equal(state._store.size, 4);
  await limiter.fetch(makeReq(newMs));
  const keys = [...state._store.keys()];
  assert.ok(!keys.some((k) => k.includes("2026-12-29")), `stale keys remained: ${keys.join(",")}`);
  assert.equal(keys.length, 4);
});

test("AG-03: normalizeClientIp ignores X-Forwarded-For and uses only cf-connecting-ip", () => {
  const reqXff = new Request("https://worker.test/score", { headers: { "x-forwarded-for": "1.2.3.4" } });
  assert.equal(normalizeClientIp(reqXff), "unknown");
  const reqCf = new Request("https://worker.test/score", { headers: { "cf-connecting-ip": "203.0.113.9", "x-forwarded-for": "1.2.3.4" } });
  assert.equal(normalizeClientIp(reqCf), "203.0.113.9");
});

test("AG-04: missing or short RATE_LIMIT_SALT fails closed with 503", async () => {
  await assert.rejects(() => hashClientIp("203.0.113.9", {}), /RATE_LIMIT_SALT_MISSING/);
  await assert.rejects(() => hashClientIp("203.0.113.9", { RATE_LIMIT_SALT: "short" }), /RATE_LIMIT_SALT_MISSING/);
  const state = makeAsyncDOState();
  const limiter = new RateLimiterDO(state, {});
  const binding = { idFromName: () => "global", get: () => ({ fetch: (u, init) => limiter.fetch(new Request(u, init)) }) };
  const r = await checkAndIncrementDurableLimit(new Request("https://worker.test/score", { headers: { "cf-connecting-ip": "203.0.113.9" } }), { RATE_LIMITER: binding });
  assert.equal(r.ok, false);
  assert.equal(r.status, 503);
});

test("AG-05: Conifer base URL allowlists only https://gateway.conifer.build/", () => {
  const evil = getConiferGatewayStatus({ CONIFER_GATEWAY_API_KEY: "secret-key", CONIFER_GATEWAY_BASE_URL: "https://evil.example/v1/chat/completions" });
  assert.equal(evil.mode, "stub");
  assert.equal(evil.base_url, "https://gateway.conifer.build/v1/chat/completions");
  const httpOnly = getConiferGatewayStatus({ CONIFER_GATEWAY_API_KEY: "secret-key", CONIFER_GATEWAY_BASE_URL: "http://gateway.conifer.build/v1/chat/completions" });
  assert.equal(httpOnly.mode, "stub");
  const good = getConiferGatewayStatus({ CONIFER_GATEWAY_API_KEY: "secret-key", CONIFER_GATEWAY_BASE_URL: "https://gateway.conifer.build/v1/chat/completions" });
  assert.equal(good.mode, "live");
});

test("AG-06: 503 scoring error does not expose model_attempts", async () => {
  globalThis.caches = { default: { match: async () => null, put: async () => {} } };
  const state = makeAsyncDOState();
  const limiter = new RateLimiterDO(state, {});
  const binding = { idFromName: () => "global", get: () => ({ fetch: (u, init) => limiter.fetch(new Request(u, init)) }) };
  globalThis.fetch = async () => new Response("<html><head><title>Corp</title></head><body><p>" +
    "All employees must obtain written approval from the compliance committee before submitting any purchase order. ".repeat(10) +
    "</p></body></html>", { status: 200, headers: { "Content-Type": "text/html" } });
  const r = await worker.fetch(new Request("https://worker.test/score?domain=corpmanual.com", {
    headers: { "cf-connecting-ip": "198.51.100.77" },
  }), { RATE_LIMITER: binding, RATE_LIMIT_SALT: "test-salt-16-chars-ok" });
  assert.equal(r.status, 503);
  const body = await r.json();
  assert.equal(body.model_attempts, undefined);
  assert.equal(body.error, "scoring_unavailable");
});
