import { test, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import worker, { RateLimiterDO, normalizeClientIp, hashClientIp, timingSafeEqualStr } from "../src/index.js";

function makeMemoryDO() {
  const store = new Map();
  const state = {
    storage: {
      async get(keys) {
        if (Array.isArray(keys)) {
          const out = new Map();
          for (const k of keys) if (store.has(k)) out.set(k, store.get(k));
          return out;
        }
        return store.get(keys);
      },
      async put(entries) {
        for (const [k, v] of Object.entries(entries)) store.set(k, v);
      },
    },
  };
  const doInst = new RateLimiterDO(state, {});
  const binding = {
    idFromName(name) { return name; },
    get() { return { fetch: (url, init) => doInst.fetch(new Request(url, init)) }; },
  };
  return { binding, store };
}

function makeMemoryCache() {
  const map = new Map();
  return {
    map,
    async match(req) {
      const hit = map.get(req.url);
      return hit ? hit.clone() : undefined;
    },
    async put(req, res) {
      map.set(req.url, res.clone());
    },
  };
}

let origFetch;
let origCaches;
let fetchCalls;

beforeEach(() => {
  origFetch = globalThis.fetch;
  origCaches = globalThis.caches;
  fetchCalls = [];
  globalThis.fetch = async (url, init) => {
    fetchCalls.push({ url: String(url), init });
    if (String(url).includes("chat/completions")) {
      return new Response(JSON.stringify({
        model: "mock-model",
        choices: [{ message: { content: JSON.stringify({ labels: {}, audits: [] }) } }],
      }), { status: 200, headers: { "Content-Type": "application/json" } });
    }
    return new Response("<html><head><title>Acme</title></head><body><h1>Acme Corp</h1><p>" + "We build simple fast tools for engineers. ".repeat(15) + "</p></body></html>", {
      status: 200,
      headers: { "Content-Type": "text/html" },
    });
  };
});

afterEach(() => {
  globalThis.fetch = origFetch;
  if (origCaches === undefined) delete globalThis.caches;
  else globalThis.caches = origCaches;
});

test("BI-01: fails closed with 503 when durable RATE_LIMITER binding is missing or errors", async () => {
  globalThis.caches = { default: makeMemoryCache() };
  const req = new Request("https://worker.test/score?domain=example.com", { headers: { "cf-connecting-ip": "198.51.100.1" } });
  const r1 = await worker.fetch(req, {});
  assert.equal(r1.status, 503);
  const b1 = await r1.json();
  assert.equal(b1.error, "rate_limiter_unavailable");
  assert.equal(fetchCalls.length, 0);

  const brokenEnv = {
    RATE_LIMITER: {
      idFromName: () => "global",
      get: () => ({ fetch: async () => { throw new Error("DO down"); } }),
    },
  };
  const r2 = await worker.fetch(req, brokenEnv);
  assert.equal(r2.status, 503);
  assert.equal(fetchCalls.length, 0);
});

test("BI-01: /mcp score_company uses the exact same 24h cache as /score and never bypasses cache", async () => {
  const memCache = makeMemoryCache();
  globalThis.caches = { default: memCache };
  const { binding } = makeMemoryDO();
  const env = { RATE_LIMITER: binding, RATE_LIMIT_SALT: "test-salt-16-chars-ok" };

  const r1 = await worker.fetch(new Request("https://worker.test/score?domain=example.com", {
    headers: { "cf-connecting-ip": "198.51.100.2" },
  }), env);
  assert.equal(r1.status, 200);
  assert.equal(r1.headers.get("X-BI-Cache"), "MISS");
  const callsAfterFirst = fetchCalls.length;
  assert.ok(callsAfterFirst > 0);

  // MCP call for same domain MUST hit the 24h cache with zero new outbound fetches
  const mcpReq = new Request("https://worker.test/mcp", {
    method: "POST",
    headers: { "Content-Type": "application/json", "cf-connecting-ip": "198.51.100.99" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "score_company", arguments: { url: "https://example.com" } } }),
  });
  const r2 = await worker.fetch(mcpReq, env);
  assert.equal(r2.status, 200);
  const rpc = await r2.json();
  assert.equal(rpc.result.isError, false);
  const toolObj = JSON.parse(rpc.result.content[0].text);
  assert.equal(toolObj.domain, "example.com");
  assert.ok(toolObj.deep_audit_cta);
  assert.equal(fetchCalls.length, callsAfterFirst, "MCP call must not perform fresh crawl on cache hit");
});

test("BI-01: unauthenticated refresh=1 (GET and POST) is rejected with 401 and cannot bypass cache", async () => {
  globalThis.caches = { default: makeMemoryCache() };
  const { binding } = makeMemoryDO();
  const env = { RATE_LIMITER: binding, RATE_LIMIT_SALT: "test-salt-16-chars-ok", ADMIN_REFRESH_TOKEN: "super-secret-operator-token-1234" };

  // Unauthenticated GET refresh=1
  const r1 = await worker.fetch(new Request("https://worker.test/score?domain=example.com&refresh=1", {
    headers: { "cf-connecting-ip": "198.51.100.3" },
  }), env);
  assert.equal(r1.status, 401);
  assert.equal((await r1.json()).error, "unauthorized_refresh");
  assert.equal(fetchCalls.length, 0);

  // Wrong token POST refresh:true
  const r2 = await worker.fetch(new Request("https://worker.test/score", {
    method: "POST",
    headers: { "Content-Type": "application/json", "Authorization": "Bearer wrong-token-value-1234" },
    body: JSON.stringify({ domain: "example.com", refresh: true }),
  }), env);
  assert.equal(r2.status, 401);
  assert.equal(fetchCalls.length, 0);

  // Missing ADMIN_REFRESH_TOKEN fails closed
  const r3 = await worker.fetch(new Request("https://worker.test/score?domain=example.com&refresh=1", {
    headers: { "Authorization": "Bearer super-secret-operator-token-1234" },
  }), { RATE_LIMITER: binding, RATE_LIMIT_SALT: "test-salt-16-chars-ok" });
  assert.equal(r3.status, 401);

  // Valid operator token succeeds with X-BI-Cache: REFRESH
  const r4 = await worker.fetch(new Request("https://worker.test/score?domain=example.com&refresh=1", {
    headers: { "Authorization": "Bearer super-secret-operator-token-1234", "cf-connecting-ip": "198.51.100.3" },
  }), env);
  assert.equal(r4.status, 200);
  assert.equal(r4.headers.get("X-BI-Cache"), "REFRESH");
});

test("BI-01: global hourly and daily fresh-score caps enforce 429 across distinct callers", async () => {
  globalThis.caches = { default: makeMemoryCache() };
  const { binding } = makeMemoryDO();
  const env = { RATE_LIMITER: binding, RATE_LIMIT_SALT: "test-salt-16-chars-ok", BI_HOURLY_CAP: "2", BI_DAILY_CAP: "10", BI_IP_MINUTE_CAP: "10", BI_IP_HOURLY_CAP: "10" };

  const d1 = await worker.fetch(new Request("https://worker.test/score?domain=alpha1.com", { headers: { "cf-connecting-ip": "203.0.113.1" } }), env);
  const d2 = await worker.fetch(new Request("https://worker.test/score?domain=alpha2.com", { headers: { "cf-connecting-ip": "203.0.113.2" } }), env);
  const d3 = await worker.fetch(new Request("https://worker.test/score?domain=alpha3.com", { headers: { "cf-connecting-ip": "203.0.113.3" } }), env);
  assert.equal(d1.status, 200);
  assert.equal(d2.status, 200);
  assert.equal(d3.status, 429);
  assert.ok(Number(d3.headers.get("Retry-After")) >= 60);

  // Daily cap test with separate DO
  const { binding: dailyBinding } = makeMemoryDO();
  const dailyEnv = { RATE_LIMITER: dailyBinding, RATE_LIMIT_SALT: "test-salt-16-chars-ok", BI_HOURLY_CAP: "10", BI_DAILY_CAP: "1" };
  const g1 = await worker.fetch(new Request("https://worker.test/score?domain=beta1.com", { headers: { "cf-connecting-ip": "203.0.113.10" } }), dailyEnv);
  const g2 = await worker.fetch(new Request("https://worker.test/score?domain=beta2.com", { headers: { "cf-connecting-ip": "203.0.113.11" } }), dailyEnv);
  assert.equal(g1.status, 200);
  assert.equal(g2.status, 429);
});

test("BI-01: per-IP rate limit enforces 429 and normalizes IPv6 to /64 without storing raw IPs", async () => {
  globalThis.caches = { default: makeMemoryCache() };
  const { binding, store } = makeMemoryDO();
  const env = { RATE_LIMITER: binding, RATE_LIMIT_SALT: "test-salt-16-chars-ok", BI_HOURLY_CAP: "100", BI_DAILY_CAP: "100", BI_IP_MINUTE_CAP: "2", BI_IP_HOURLY_CAP: "10" };

  const ip1 = "2001:db8:abcd:0012::1";
  const ip2 = "2001:db8:abcd:0012::9999";
  assert.equal(normalizeClientIp(new Request("https://t", { headers: { "cf-connecting-ip": ip1 } })),
               normalizeClientIp(new Request("https://t", { headers: { "cf-connecting-ip": ip2 } })));

  const r1 = await worker.fetch(new Request("https://worker.test/score?domain=v6one.com", { headers: { "cf-connecting-ip": ip1 } }), env);
  const r2 = await worker.fetch(new Request("https://worker.test/score?domain=v6two.com", { headers: { "cf-connecting-ip": ip2 } }), env);
  const r3 = await worker.fetch(new Request("https://worker.test/score?domain=v6three.com", { headers: { "cf-connecting-ip": ip2 } }), env);
  assert.equal(r1.status, 200);
  assert.equal(r2.status, 200);
  assert.equal(r3.status, 429);

  // Ensure raw IP is never stored in DO keys
  for (const k of store.keys()) {
    assert.ok(!k.includes("2001:db8"), "raw IP must not appear in storage key: " + k);
  }
  const h = await hashClientIp(ip1, env);
  assert.match(h, /^[0-9a-f]{32}$/);
  assert.equal(await timingSafeEqualStr("abc", "abc"), true);
  assert.equal(await timingSafeEqualStr("abc", "abd"), false);
});

test("Layer 1 fix: callModel passes redirect: manual to fetch", async () => {
  globalThis.caches = { default: makeMemoryCache() };
  const { binding } = makeMemoryDO();
  // Return page with bureaucracy candidate sentences so callModel is invoked
  globalThis.fetch = async (url, init) => {
    fetchCalls.push({ url: String(url), init });
    if (String(url).includes("chat/completions")) {
      return new Response(JSON.stringify({
        model: "mock-model",
        choices: [{ message: { content: JSON.stringify({ labels: {}, audits: [] }) } }],
      }), { status: 200, headers: { "Content-Type": "application/json" } });
    }
    return new Response("<html><head><title>Corp</title></head><body><p>" +
      "All employees must obtain written approval from the compliance committee before submitting any purchase order. ".repeat(10) +
      "</p></body></html>", { status: 200, headers: { "Content-Type": "text/html" } });
  };
  const env = { RATE_LIMITER: binding, RATE_LIMIT_SALT: "test-salt-16-chars-ok", CONIFER_GATEWAY_API_KEY: "test-conifer-key", CONIFER_WORKSPACE: "demo-workspace" };
  const r = await worker.fetch(new Request("https://worker.test/score?domain=corpmanual.com", {
    headers: { "cf-connecting-ip": "198.51.100.55" },
  }), env);
  assert.equal(r.status, 200);
  const modelCalls = fetchCalls.filter((c) => c.url.includes("chat/completions"));
  assert.ok(modelCalls.length >= 1, "expected at least one model call");
  for (const mc of modelCalls) {
    assert.equal(mc.init?.redirect, "manual", "callModel must pass redirect: manual");
    assert.equal(mc.init?.headers?.["X-Conifer-Workspace"], "demo-workspace", "Conifer lane must send X-Conifer-Workspace");
  }
});
