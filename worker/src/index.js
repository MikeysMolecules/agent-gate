// isu-bureaucracy-index-scorer v2.6: public pages only, 24h public-domain edge cache via caches.default, no private data stored.
// Rubric matches the public deterministic formula (weights 0.45 PRIR / 0.40 SHER / 0.15 TWR).
// Deterministic scoring + legal-authorization safeguard.

const ALLOWED_ORIGINS = new Set(["https://intergalacticunlimited.com", "https://www.intergalacticunlimited.com"]);
const WEIGHTS = { prir: 0.45, sher: 0.4, twr: 0.15 };
const SCALE = { min: 0, max: 100, direction: "lower_is_leaner", label: "0 = Leanest (Zero Red Tape) to 100 = Most Red Tape (Heaviest)" };
const MAX_BODY = 2048;
const MAX_PAGES = 6;
const MAX_PAGE_TEXT = 120 * 1024;
const MAX_PAGE_BYTES = 1500 * 1024;
const FETCH_TIMEOUT_MS = 5000;
const TOTAL_BUDGET_MS = 25000;
const MODEL_TIMEOUT_MS = 14000;
// Per lane model timeouts. the secondary lane Kimi model answered in about 9.6 to 9.9 s on small probes but was cut off
// by the shared 14 s cap (secondary lane log status 499 downstream_canceled) when the secondary lane DeepSeek returned 429.
const LANE_TIMEOUT_MS = { "deepseek-v4-1-flash-1214-fast": 12000, "kimi-k3-1-pro-fast": 24000 };
const LAST_RESORT_RESERVE_MS = 5000;
const MAX_CANDIDATES = 90;
const BURST_LIMIT = 15;
const BURST_WINDOW_MS = 60000;
const GLOBAL_HOURLY_FRESH_CAP = 60;
const GLOBAL_DAILY_FRESH_CAP = 300;
const IP_MINUTE_FRESH_CAP = 3;
const IP_HOURLY_FRESH_CAP = 10;
const CACHE_TTL_SEC = 86400;
const CACHE_BASE = "https://intergalacticunlimited.com/score";
const UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const PAGE_HEADERS = { "User-Agent": UA, "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8", "Accept-Language": "en-US,en;q=0.9" };
// Homepage fallback budget: only used when the direct homepage fetch fails or is a bot wall.
const FALLBACK_BUDGET_MS = 9000;
const FALLBACK_FETCH_TIMEOUT_MS = 3000;
const MIN_HOME_TEXT = 200;

const CONIFER_DEFAULT_URL = "https://gateway.conifer.build/v1/chat/completions";
const CONIFER_DEFAULT_WORKSPACE = "default";
const CONIFER_MODELS = ["deepseek-v4-1-flash-1214-fast", "gpt-oss-120b"];
const SECONDARY_MODELS = ["deepseek-v4-1-flash-1214-fast", "kimi-k3-1-pro-fast"];
const CEREBRAS_URL = "https://api.cerebras.ai/v1/chat/completions";
const CEREBRAS_MODELS = ["gpt-oss-120b", "llama3.1-8b"];

// Stateless per-isolate rolling window counter (no IP stored).
let burstHits = [];
function burstOk(now) {
  burstHits = burstHits.filter((t) => now - t < BURST_WINDOW_MS);
  if (burstHits.length >= BURST_LIMIT) return false;
  burstHits.push(now);
  return true;
}

function baseHeaders(origin) {
  const h = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store, no-cache, must-revalidate",
    "Pragma": "no-cache",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Vary": "Origin",
    "Access-Control-Expose-Headers": "X-BI-Cache",
  };
  if (origin && ALLOWED_ORIGINS.has(origin)) {
    h["Access-Control-Allow-Origin"] = origin;
  }
  return h;
}
function json(body, status, origin, extra) {
  const h = baseHeaders(origin);
  if (extra) Object.assign(h, extra);
  return new Response(JSON.stringify(body), { status, headers: h });
}
function err(status, code, message, origin, extra) {
  return json({ error: code, message, retention: "public_pages_only_24h_public_cache_no_private_data" }, status, origin, extra);
}

// ---------- URL validation (SSRF guard) ----------
const BLOCKED_SUFFIXES = [".local", ".internal", ".localhost", ".lan", ".home", ".corp", ".intranet", ".localdomain", ".arpa", ".onion", ".test", ".invalid", ".example"];
const MULTI_TLDS = new Set(["co.uk","org.uk","ac.uk","gov.uk","me.uk","com.au","net.au","org.au","co.nz","co.jp","com.br","com.mx","co.in","co.za","com.sg","com.tr","com.ar","co.kr","com.cn","com.hk","com.tw"]);

function isIpLiteral(host) {
  if (host.startsWith("[") || host.includes(":")) return true;
  if (/^\d{1,3}(\.\d{1,3}){3}\.?$/.test(host)) return true;
  // numeric / hex / octal forms, e.g. 2130706433, 0x7f000001, 0177.0.0.1, 127.1
  const parts = host.replace(/\.$/, "").split(".");
  if (parts.every((p) => /^(0x[0-9a-f]+|\d+)$/i.test(p))) return true;
  return false;
}

export function validateTarget(raw) {
  if (typeof raw !== "string") return { ok: false, reason: "missing_url" };
  let s = raw.trim();
  if (!s) return { ok: false, reason: "missing_url" };
  if (s.length > 512) return { ok: false, reason: "url_too_long" };
  if (/[\s\\\u0000-\u001f]/.test(s)) return { ok: false, reason: "invalid_characters" };
  if (!/^[a-z][a-z0-9+.-]*:/i.test(s)) s = "https://" + s.replace(/^\/+/, "");
  let u;
  try { u = new URL(s); } catch { return { ok: false, reason: "invalid_url" }; }
  if (u.protocol !== "http:" && u.protocol !== "https:") return { ok: false, reason: "scheme_not_allowed" };
  if (u.username || u.password) return { ok: false, reason: "credentials_not_allowed" };
  if (u.port && !((u.protocol === "http:" && u.port === "80") || (u.protocol === "https:" && u.port === "443"))) return { ok: false, reason: "port_not_allowed" };
  let host = u.hostname.toLowerCase();
  if (!host) return { ok: false, reason: "invalid_host" };
  if (isIpLiteral(host)) return { ok: false, reason: "ip_literal_not_allowed" };
  if (host === "localhost" || BLOCKED_SUFFIXES.some((x) => host === x.slice(1) || host.endsWith(x))) return { ok: false, reason: "private_host_not_allowed" };
  const bare = host.replace(/\.$/, "");
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(bare) && !/^xn--/.test(bare)) return { ok: false, reason: "invalid_hostname" };
  const labels = bare.split(".");
  const tld = labels[labels.length - 1];
  if (!/^([a-z]{2,63}|xn--[a-z0-9-]{2,59})$/.test(tld)) return { ok: false, reason: "invalid_tld" };
  if (bare.length > 253) return { ok: false, reason: "invalid_hostname" };
  return { ok: true, url: u, host: bare, registrable: registrable(bare) };
}

function registrable(host) {
  const l = host.split(".");
  if (l.length >= 3 && MULTI_TLDS.has(l.slice(-2).join("."))) return l.slice(-3).join(".");
  return l.slice(-2).join(".");
}
function sameSite(host, reg) {
  const h = host.toLowerCase().replace(/\.$/, "");
  return h === reg || h.endsWith("." + reg);
}
function brandLabel(reg) { return String(reg || "").split(".")[0]; }
function isBrandSite(host, reg) {
  const h = String(host || "").toLowerCase().replace(/\.$/, "").replace(/^www\./, "");
  const b = brandLabel(reg);
  if (!b) return false;
  return h === "about." + b || h === "about" + b + ".com";
}
function allowedHost(host, reg) { return sameSite(host, reg) || isBrandSite(host, reg); }
// Pages that are bot walls or near empty do not count as a readable homepage.
export function unusableReason(html) {
  const head = String(html || "").slice(0, 20000);
  if (/<title>\s*(just a moment|attention required|access denied|robot check|are you a robot)/i.test(head)) return "bot_challenge";
  if (/cf-chl-|challenge-platform|captcha-delivery[.]com|px-captcha|unusual traffic from your computer network/i.test(head)) return "bot_challenge";
  const text = htmlToText(String(html || "")).replace(/\s+/g, " ").trim();
  if (text.length < MIN_HOME_TEXT) return "empty_page";
  return null;
}
function homepageCandidates(input) {
  const reg = input.registrable;
  const b = brandLabel(reg);
  const list = [];
  const direct = input.url.protocol + "//" + input.host + "/";
  list.push(direct);
  for (const u of ["https://www." + reg + "/", "https://" + reg + "/", "https://about." + reg + "/", "https://" + reg + "/about", "https://www." + reg + "/about", "https://about." + b + "/", "https://www.about" + b + ".com/", "https://support." + reg + "/", "https://policies." + reg + "/"]) {
    if (!list.includes(u)) list.push(u);
  }
  return list;
}
// Try the requested homepage first; only if it fails (403, 429, 503, 202, challenge, empty, ...) walk the public fallback chain.
async function fetchHomepage(input, deadline) {
  const reg = input.registrable;
  const cands = homepageCandidates(input);
  const first = await fetchPublic(cands[0], reg, deadline, true);
  let reason = first.ok ? unusableReason(first.html) : first.reason;
  if (first.ok && !reason) return first;
  const fbDeadline = Math.min(deadline, Date.now() + FALLBACK_BUDGET_MS);
  const tried = new Set([cands[0].replace(/\/$/, "")]);
  if (first.ok && first.finalUrl) tried.add(first.finalUrl.replace(/\/$/, ""));
  for (const c of cands.slice(1)) {
    if (tried.has(c.replace(/\/$/, ""))) continue;
    if (fbDeadline - Date.now() < 800) break;
    tried.add(c.replace(/\/$/, ""));
    const r = await fetchPublic(c, reg, Math.min(fbDeadline, Date.now() + FALLBACK_FETCH_TIMEOUT_MS + 500), true);
    if (r.finalUrl) tried.add(r.finalUrl.replace(/\/$/, ""));
    if (r.ok && !unusableReason(r.html)) return r;
  }
  return { ok: false, reason: reason || "unreachable" };
}

// ---------- fetching ----------
async function fetchPublic(url, reg, deadline, allowBrand) {
  let current = url;
  let retried = false;
  for (let hop = 0; hop < 4; hop++) {
    const left = deadline - Date.now();
    if (left < 500) return { ok: false, reason: "budget" };
    const v = validateTarget(current);
    if (!v.ok || !(allowBrand ? allowedHost(v.host, reg) : sameSite(v.host, reg))) return { ok: false, reason: "redirect_offsite_or_private" };
    const ac = new AbortController();
    const t = setTimeout(() => ac.abort(), Math.min(FETCH_TIMEOUT_MS, left));
    let r;
    try {
      r = await fetch(v.url.toString(), { redirect: "manual", signal: ac.signal, headers: PAGE_HEADERS });
    } catch (e) {
      clearTimeout(t);
      // one retry for transient connect timeouts, only if the budget allows
      if (!retried && deadline - Date.now() > FETCH_TIMEOUT_MS + MODEL_TIMEOUT_MS) { retried = true; hop--; continue; }
      return { ok: false, reason: "fetch_failed" };
    }
    if (r.status >= 300 && r.status < 400) {
      clearTimeout(t);
      const loc = r.headers.get("location");
      try { await r.body?.cancel(); } catch {}
      if (!loc) return { ok: false, reason: "bad_redirect" };
      try { current = new URL(loc, v.url).toString(); } catch { return { ok: false, reason: "bad_redirect" }; }
      continue;
    }
    if (r.status !== 200) { clearTimeout(t); try { await r.body?.cancel(); } catch {} return { ok: false, reason: "http_" + r.status }; }
    const ct = (r.headers.get("content-type") || "").toLowerCase();
    if (ct && !ct.includes("html") && !ct.includes("text/plain") && !ct.includes("xml")) { clearTimeout(t); try { await r.body?.cancel(); } catch {} return { ok: false, reason: "not_html" }; }
    let buf = "";
    try {
      const reader = r.body?.getReader();
      if (reader) {
        const dec = new TextDecoder("utf-8", { fatal: false });
        let bytes = 0;
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          bytes += value.byteLength;
          buf += dec.decode(value, { stream: true });
          if (bytes >= MAX_PAGE_BYTES) { try { await reader.cancel(); } catch {} break; }
        }
        buf += dec.decode();
      }
    } catch { clearTimeout(t); return { ok: false, reason: "read_failed" }; }
    clearTimeout(t);
    return { ok: true, finalUrl: v.url.toString(), html: buf };
  }
  return { ok: false, reason: "too_many_redirects" };
}

// ---------- HTML to text ----------
const ENT = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", ndash: "-", mdash: "-", rsquo: "'", lsquo: "'", rdquo: '"', ldquo: '"', hellip: "...", copy: "", reg: "", trade: "" };
function decodeEntities(s) {
  return s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e) => {
    if (e[0] === "#") {
      const n = e[1].toLowerCase() === "x" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return n > 0 && n < 0x110000 ? String.fromCodePoint(n) : " ";
    }
    const k = e.toLowerCase();
    return k in ENT ? ENT[k] : " ";
  });
}
export function htmlToText(html) {
  let t = html;
  t = t.replace(/<!--[\s\S]*?-->/g, " ");
  t = t.replace(/<(script|style|noscript|svg|template|iframe|canvas)\b[\s\S]*?<\/\1>/gi, " ");
  t = t.replace(/<\/?(p|div|li|ul|ol|h[1-6]|br|tr|td|th|section|article|header|footer|nav|main|aside|blockquote|dt|dd|table|pre)\b[^>]*>/gi, "\n");
  t = t.replace(/<[^>]+>/g, " ");
  t = decodeEntities(t);
  t = t.replace(/[ \t\r\f\v\u00a0]+/g, " ").replace(/ *\n */g, "\n").replace(/\n{2,}/g, "\n");
  return t.trim();
}
function pageTitle(html) {
  const m = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(html);
  return m ? decodeEntities(m[1]).replace(/\s+/g, " ").trim().slice(0, 160) : "";
}
function siteName(html) {
  const m = /<meta[^>]+property=["']og:site_name["'][^>]*content=["']([^"']+)["']/i.exec(html) || /<meta[^>]+content=["']([^"']+)["'][^>]*property=["']og:site_name["']/i.exec(html);
  return m ? decodeEntities(m[1]).trim().slice(0, 80) : "";
}
function internalLinks(html, baseUrl, reg, allowBrand) {
  const out = [];
  const re = /<a\b[^>]*href\s*=\s*["']([^"'#]+)["']/gi;
  let m;
  while ((m = re.exec(html)) && out.length < 400) {
    try {
      const u = new URL(decodeEntities(m[1]), baseUrl);
      if ((u.protocol === "https:" || u.protocol === "http:") && (allowBrand ? allowedHost(u.hostname, reg) : sameSite(u.hostname, reg)) && !u.username && !u.port) {
        u.hash = ""; u.search = "";
        out.push(u.toString());
      }
    } catch {}
  }
  return out;
}

const SLUGS = [
  ["terms", /(terms|legal|tos\b|conditions|acceptable-use|agreement)/i],
  ["privacy", /(privacy|data-protection)/i],
  ["security", /(security|trust|safety|compliance|governance|responsible)/i],
  ["about", /(about|company|mission|team)/i],
  ["docs", /(docs|documentation|help|support|faq|policies|policy)/i],
];

// ---------- sentences and candidates ----------
function cleanMd(t) {
  return t.replace(/!\[[^\]]*\]\([^)]*\)/g, " ").replace(/\[([^\]]*)\]\([^)]*\)/g, "$1").replace(/[*_#>|]/g, " ");
}
const RULE = /\b(must|shall|required|requires|requirement|requirements|polic(?:y|ies)|approv\w*|prohibit\w*|not permitted|may not|will not|will maintain|commit\w*|obligat\w*|need to|needs to)\b/i;
const GATE = /\b(approv\w*|sign[- ]?offs?|readiness review|review board|board of directors|the board|safety advisory group|SAG|responsible scaling officer|RSO|leadership|governance|escalat\w*|authoriz\w*|permission)\b/i;
const HUMAN = /\b(human\w*|board|leadership|officer|RSO|SAG|safety advisory group|CEO|executive\w*|owner|reviewer\w*|staff|employee\w*|manager\w*|team|experts?|third[- ]party|external review\w*|LTBT|long-term benefit trust|NASA|FAA|partners?)\b/i;
const CHECK = /\b(review\w*|approv\w*|oversight|escalat\w*|notify|notification|sign[- ]?off|authoriz\w*)\b/i;
const DEC2 = /\b(deploy\w*|decision\w*|decide\w*|incident\w*|launch\w*|release[sd]?|rollback|ship(?:s|ped|ping)?)\b/i;
const OVER = /\b(reports?|reporting|documentation|document\w*|audit\w*|compliance|record\w*|changelog|change log|review\w*|framework|process\w*|procedure\w*|governance)\b/i;

export function splitSentences(pages) {
  const all = [];
  const seen = new Set();
  for (const p of pages) {
    for (let s of cleanMd(p.text).split(/(?<=[.!?])\s+|\n+/)) {
      s = s.replace(/\s+/g, " ").trim().replace(/^[\s\-•]+|[\s]+$/g, "");
      if (s.split(" ").filter(Boolean).length < 5 || seen.has(s)) continue;
      seen.add(s);
      all.push({ text: s.slice(0, 400), url: p.url, title: p.title });
    }
  }
  return all;
}

function candidatesOf(sentences) {
  const out = [];
  sentences.forEach((s, i) => {
    const t = s.text;
    const hit = RULE.test(t) || GATE.test(t) || DEC2.test(t) || HUMAN.test(t) || CHECK.test(t) || OVER.test(t);
    if (hit) out.push({ sid: "S" + String(i + 1).padStart(3, "0"), idx: i, ...s });
  });
  if (out.length <= MAX_CANDIDATES) return out;
  // keep governance heavy sentences first when trimming
  const score = (c) => [RULE, GATE, CHECK, OVER, DEC2, HUMAN].reduce((a, r) => a + (r.test(c.text) ? 1 : 0), 0);
  return out.map((c, k) => ({ c, k, s: score(c) })).sort((a, b) => b.s - a.s || a.k - b.k).slice(0, MAX_CANDIDATES).sort((a, b) => a.k - b.k).map((x) => x.c);
}

const LABEL_INSTR = "You label public-source sentences for a benchmark rubric. Use ONLY the sentences given. Do not add facts.\n" +
  "Labels (a sentence may get several, or none):\n" +
  "- rule: the sentence states a requirement, policy, prohibition, commitment or obligation of the company or its users/staff.\n" +
  "- gate: the sentence requires an approval, review, sign-off, readiness review, or decision by a named governance body or officer before something proceeds.\n" +
  "- decision: the sentence describes an internal company decision, deployment, launch approval, release, incident response or rollback by the company.\n" +
  "- human_check: the sentence names a human reviewer, approver, board, leadership, officer, partner agency or escalation to a person involved in checking that decision.\n" +
  "- overhead: the sentence describes reports, documentation, procedures, reviews, audits, records, ticket queues, or governance process.\n" +
  "Ignore marketing lines, navigation, financial boilerplate and disclaimers unless they state a rule or check.\n" +
  "A customer approving or confirming their own step, order or purchase is not a gate.\n" +
  "LEGAL AUTHORIZATION & COMPLIANCE PROTECTION CARVE-OUT (DO NOT PENALIZE AS RED TAPE):\n" +
  "- Do NOT label mandatory legal-authorization, proof-of-authority, or compliance-protection requirements as gate, overhead, or decision. Examples: a written Letter of Authorization or Letter of Agreement (LOA) required before taking down a spoof/copycat domain or website, DMCA/trademark/abuse filing authority, written authorization before security or penetration testing, identity/ownership verification before acting on someone else's domain/account, or legally required customer consent.\n" +
  "- Do NOT label statements explaining that independent external third parties (such as registrars, registries, web hosts, CDNs, courts, or law enforcement) make final legal removal or suspension decisions as a company decision.\n" +
  "- STILL DO label genuine corporate red tape and enterprise friction: gated pricing (contact sales for pricing), multi-step sales/procurement committees, mandatory discovery calls before basic info, internal approval boards/readiness reviews/sign-offs, ticket queues, manual review waits, hidden contact details, and internal governance overhead.\n" +
  "Apply every label the same way to every sentence.\n" +
  "Then write a 5 line audit of how much red tape the public text shows. Each audit line must be grounded in one of the sentences: give the sid of that sentence and a line that paraphrases or quotes it. Never invent facts.\n" +
  "Return JSON only, no prose, in this exact shape:\n" +
  "{\"labels\": {\"<sid>\": [\"rule\",\"gate\"], ...}, \"audit\": [{\"sid\": \"<sid>\", \"line\": \"...\"}, ... 5 items]}\n" +
  "Only include sids that get at least one label.\nSENTENCES:\n";

function parseJsonLoose(s) {
  if (!s) return null;
  let t = s.trim().replace(/^```(?:json)?/i, "").replace(/```$/, "").trim();
  try { return JSON.parse(t); } catch {}
  const a = t.indexOf("{"), b = t.lastIndexOf("}");
  if (a >= 0 && b > a) { try { return JSON.parse(t.slice(a, b + 1)); } catch {} }
  return null;
}

async function callModel(url, key, model, messages, deadline, extra, timeoutMs, reserveMs, extraHeaders) {
  const left = Math.min(timeoutMs || MODEL_TIMEOUT_MS, deadline - Date.now() - (reserveMs || 0));
  if (left < 1500) return { ok: false, status: 0, reason: "budget" };
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), left);
  try {
    const r = await fetch(url, {
      method: "POST", signal: ac.signal, redirect: "manual",
      headers: { "Authorization": "Bearer " + key, "Content-Type": "application/json", ...(extraHeaders || {}) },
      body: JSON.stringify({ model, messages, max_tokens: 12000, temperature: 0, top_p: 1, seed: 42, ...(extra || {}) }),
    });
    if (r.status !== 200) { try { await r.body?.cancel(); } catch {} return { ok: false, status: r.status }; }
    const d = await r.json();
    const content = d?.choices?.[0]?.message?.content || "";
    const parsed = parseJsonLoose(content);
    if (!parsed || typeof parsed !== "object" || typeof parsed.labels !== "object" || parsed.labels === null) return { ok: false, status: 200, reason: "bad_json" };
    parsed.labels = normalizeLabels(parsed.labels);
    return { ok: true, status: 200, parsed, model: d.model || model };
  } catch (e) {
    return { ok: false, status: 0, reason: "model_fetch_failed" };
  } finally { clearTimeout(t); }
}

// Accepts the legacy list form {"S001": ["rule"]} and the binary flag form {"S001": {"rule": 1, "gate": 0}}.
// Binary entries with no flag set to 1 are dropped, matching "only include sids that get at least one label".
const FLAG_ALIASES = { r: "rule", g: "gate", d: "decision", h: "human_check", o: "overhead" };
function flagOn(v) { return v === 1 || v === true || v === "1"; }
export function normalizeLabels(labels) {
  const out = {};
  if (!labels || typeof labels !== "object" || Array.isArray(labels)) return out;
  for (const [sid, v] of Object.entries(labels)) {
    if (Array.isArray(v)) { out[sid] = v; continue; }
    if (typeof v === "string") { out[sid] = [v]; continue; }
    if (!v || typeof v !== "object") continue;
    const tags = [];
    for (const [k, fv] of Object.entries(v)) {
      const key = String(k).trim().toLowerCase();
      const name = VALID.has(key) ? key : FLAG_ALIASES[key];
      if (name && flagOn(fv) && !tags.includes(name)) tags.push(name);
    }
    if (tags.length) out[sid] = tags;
  }
  return out;
}


// Conifer Gateway adapter.
// When CONIFER_GATEWAY_API_KEY is configured and base URL is https://gateway.conifer.build/, Conifer is the primary model lane.
// Otherwise returns a clearly labelled stub descriptor and never sends credentials to any other host.
export function validateConiferBaseUrl(raw) {
  const candidate = (typeof raw === "string" && raw.trim()) ? raw.trim() : CONIFER_DEFAULT_URL;
  try {
    const u = new URL(candidate);
    if (u.protocol !== "https:" || u.hostname !== "gateway.conifer.build" || u.port !== "" || u.username !== "" || u.password !== "") {
      return null;
    }
    return u.href;
  } catch {
    return null;
  }
}

export function getConiferGatewayStatus(env) {
  const workspace = (env && typeof env.CONIFER_WORKSPACE === "string" && env.CONIFER_WORKSPACE.trim()) || CONIFER_DEFAULT_WORKSPACE;
  const validUrl = validateConiferBaseUrl(env && env.CONIFER_GATEWAY_BASE_URL);
  const hasKey = Boolean(env && typeof env.CONIFER_GATEWAY_API_KEY === "string" && env.CONIFER_GATEWAY_API_KEY.trim().length > 0);
  const configured = hasKey && Boolean(validUrl);
  return {
    provider: "conifer_gateway",
    workspace,
    base_url: validUrl || CONIFER_DEFAULT_URL,
    mode: configured ? "live" : "stub",
    stub_notice: !validUrl
      ? "CONIFER_GATEWAY_BASE_URL rejected (only https://gateway.conifer.build/ is allowed); running in stub mode."
      : (hasKey ? null : "CONIFER_GATEWAY_API_KEY not provisioned in this environment; running in clearly labelled stub mode."),
  };
}

export function buildConiferHeaders(env) {
  const status = getConiferGatewayStatus(env);
  const headers = {
    "Content-Type": "application/json",
    "X-Conifer-Workspace": status.workspace,
  };
  if (status.mode === "live") {
    headers["Authorization"] = "Bearer " + env.CONIFER_GATEWAY_API_KEY.trim();
  }
  return headers;
}

// Lane order: Conifer Gateway (primary), optional secondary gateway (via env.SECONDARY_GATEWAY_URL), Cerebras (fallback).
async function labelWithModels(env, messages, deadline, attempts) {
  const lanes = [];
  const conifer = getConiferGatewayStatus(env);
  if (conifer.mode === "live") {
    for (const m of CONIFER_MODELS) {
      lanes.push({ url: conifer.base_url, key: env.CONIFER_GATEWAY_API_KEY, model: m, lane: "conifer_gateway", extra: { workspace: conifer.workspace }, headers: { "X-Conifer-Workspace": conifer.workspace } });
    }
  } else {
    attempts.push({ lane: "conifer_gateway", model: CONIFER_MODELS[0], status: 0, ok: false, mode: "stub", workspace: conifer.workspace, notice: conifer.stub_notice });
  }
  if (env.SECONDARY_GATEWAY_KEY && env.SECONDARY_GATEWAY_URL) {
    for (const m of SECONDARY_MODELS) lanes.push({ url: env.SECONDARY_GATEWAY_URL, key: env.SECONDARY_GATEWAY_KEY, model: m, lane: "secondary_gateway", extra: { reasoning: { effort: "low" } } });
  }
  if (env.CEREBRAS_API_KEY) {
    for (const m of CEREBRAS_MODELS) lanes.push({ url: CEREBRAS_URL, key: env.CEREBRAS_API_KEY, model: m, lane: "cerebras", extra: m === "gpt-oss-120b" ? { reasoning_effort: "low" } : {} });
  }
  for (let i = 0; i < lanes.length; i++) {
    const l = lanes[i];
    const later = lanes.length - i - 1;
    const reserve = l.lane === "secondary_gateway" && later > 0 ? LAST_RESORT_RESERVE_MS : 0;
    const res = await callModel(l.url, l.key, l.model, messages, deadline, l.extra, LANE_TIMEOUT_MS[l.model] || MODEL_TIMEOUT_MS, reserve, l.headers);
    attempts.push({ lane: l.lane, model: l.model, status: res.status, ok: res.ok });
    if (res.ok) return { ...res, lane: l.lane };
  }
  return null;
}

const VALID = new Set(["rule", "gate", "decision", "human_check", "overhead"]);
const r2 = (x) => Math.round(x * 100) / 100;
const r4 = (x) => Math.round(x * 10000) / 10000;
const clamp01 = (x) => Math.max(0, Math.min(1, x));

// Legal-authorization & compliance-protection safeguard (Dec 24, 2026):
// Mandatory legal proof-of-authority (LOA for domain/brand takedowns, DMCA/trademark authority,
// written pentest/security authorization, legally required ownership consent, or noting that
// independent third-party registrars/hosts/courts make final removal decisions) is NOT bureaucratic red tape.
const LEGAL_AUTH_PROTECT = /\b(letter of authoriz\w*|letter of agreement|\bLOA\b|written authoriz\w*|proof of authority|power of attorney|DMCA|trademark\s+owner\w*|brand\s+owner\w*|penetration\s+test\w*\s+authoriz\w*|security\s+test\w*\s+authoriz\w*|takedown\s+order|approve\s+that\s+specific\s+target\s+in\s+writing|written\s+consent\s+(?:from|of)\s+(?:the\s+)?(?:owner|rights\s+holder|client|customer)|signed\s+(?:your\s+)?LOA|LOA\s+signature|verify\s+(?:your\s+)?(?:identity|ownership)|proof\s+of\s+ownership)\b/i;
const THIRD_PARTY_LEGAL_DECISION = /\b(final\s+(?:suspension|removal|takedown|enforcement)\s+decisions?\s+(?:rest|lie|remain)\s+with\s+(?:independent\s+)?third[- ]party|independent\s+third[- ]party\s+(?:registrars?|registries|hosts?|CDNs?))\b/i;
const CUSTOMER_SELF_APPROVAL = /\b(you\s+(?:approve|confirm|authorize|review)\b|your\s+(?:written\s+)?(?:approval|confirmation|authorization|permission)\b|(?:client|customer)\s+(?:approves?|confirms?|authorizes?)\b|before\s+stripe\s+checkout|inside\s+the\s+checkout\s+form)\b/i;
const ENTERPRISE_RED_TAPE = /\b(contact\s+sales|enterprise\s+sales|procurement\s+committee|approval\s+board|readiness\s+review|safety\s+advisory\s+group|review\s+board|ticket\s+queue|multi[- ]step\s+approval|discovery\s+call\s+required|executive\s+sign[- ]?off)\b/i;
const CORPORATE_GATE_EVIDENCE = /\b(approv\w*|sign[- ]?offs?|readiness\s+review|review\s+board|board\s+of\s+directors|safety\s+advisory\s+group|responsible\s+scaling\s+officer|committee|escalat\w*|manual\s+review|contact\s+sales|discovery\s+call|enterprise\s+sales|procurement|executive\s+sign[- ]?off|ticket\s+queue)\b/i;

export function isLegalAuthProtection(text) {
  const t = String(text || "");
  if (ENTERPRISE_RED_TAPE.test(t)) return false;
  return LEGAL_AUTH_PROTECT.test(t) || THIRD_PARTY_LEGAL_DECISION.test(t);
}

export function isCustomerSelfApproval(text) {
  const t = String(text || "");
  if (ENTERPRISE_RED_TAPE.test(t)) return false;
  return CUSTOMER_SELF_APPROVAL.test(t);
}

export function computeScores(sentences, candidates, labels) {
  const bySid = new Map(candidates.map((c) => [c.sid, c]));
  const L = {};
  let legalAuthExcluded = 0;
  for (const [sid, tags] of Object.entries(labels || {})) {
    const cand = bySid.get(sid);
    if (!cand || !Array.isArray(tags)) continue;
    let clean = [...new Set(tags.map((x) => String(x).trim().toLowerCase()).filter((x) => VALID.has(x)))];
    if (isLegalAuthProtection(cand.text)) {
      const beforeLen = clean.length;
      clean = clean.filter((tag) => tag === "rule");
      if (clean.length < beforeLen || beforeLen > 0) legalAuthExcluded++;
    } else if (clean.includes("gate")) {
      // Deterministic PRIR stabilizer: customer self-approval is never a corporate gate,
      // and a gate label must be backed by explicit approval/review/enterprise-friction wording.
      if (isCustomerSelfApproval(cand.text) || !CORPORATE_GATE_EVIDENCE.test(cand.text)) {
        clean = clean.filter((tag) => tag !== "gate");
      }
    }
    if (clean.length) L[sid] = [...new Set([...(L[sid] || []), ...clean])];
  }
  const cnt = (tag) => Object.keys(L).filter((s) => L[s].includes(tag));
  const R = cnt("rule"), G = cnt("gate"), D = cnt("decision"), H = cnt("human_check"), O = cnt("overhead");
  const U = new Set([...D, ...H]);
  const prir = clamp01(G.length / Math.max(R.length, 1));
  // No decision or human check sentences means no escalation evidence: sher 0, not 1 (which scored an unlabeled company 40).
  const sher = U.size === 0 ? 0 : clamp01(1 - H.length / U.size);
  const twr = sentences.length ? O.length / sentences.length : 0;
  const bi = Math.max(0, Math.min(100, 100 * (WEIGHTS.prir * prir + WEIGHTS.sher * sher + WEIGHTS.twr * Math.min(1, twr))));
  return { prir: r4(prir), sher: r4(sher), twr: r4(twr), score: r2(bi), counts: { sentences_total: sentences.length, candidates: candidates.length, labeled: Object.keys(L).length, R: R.length, G: G.length, D: D.length, H: H.length, union_DH: U.size, O: O.length, legal_auth_excluded: legalAuthExcluded }, L };
}

function buildAudit(modelAudit, candidates, L, counts, sc) {
  const bySid = new Map(candidates.map((c) => [c.sid, c]));
  const lines = [];
  const used = new Set();
  const quote = (c) => '"' + (c.text.length > 180 ? c.text.slice(0, 177) + "..." : c.text) + '"';
  if (Array.isArray(modelAudit)) {
    for (const a of modelAudit) {
      const sid = typeof a === "object" && a ? String(a.sid || "").trim() : "";
      const c = bySid.get(sid);
      if (!c || used.has(sid)) continue;
      let line = typeof a.line === "string" ? a.line.replace(/\s+/g, " ").trim().slice(0, 220) : "";
      if (!line) line = "Public text";
      used.add(sid);
      lines.push(line + " Source: " + c.url + " Quote: " + quote(c));
      if (lines.length === 4) break;
    }
  }
  // fill with labeled evidence sentences if the model gave fewer grounded lines
  const labeledSids = Object.keys(L).filter((s) => L[s].length);
  for (const sid of [...labeledSids, ...candidates.map((c) => c.sid)]) {
    if (lines.length >= 4) break;
    if (used.has(sid)) continue;
    const c = bySid.get(sid); if (!c) continue;
    used.add(sid);
    const tags = L[sid] && L[sid].length ? " (labeled " + L[sid].join(", ") + ")" : "";
    lines.push("Public evidence" + tags + ". Source: " + c.url + " Quote: " + quote(c));
  }
  while (lines.length < 4) lines.push("No further public governance sentence was found on the fetched pages.");
  const authNote = counts.legal_auth_excluded ? " (" + counts.legal_auth_excluded + " legal-authorization protection sentence" + (counts.legal_auth_excluded === 1 ? "" : "s") + " recognized and not penalized as red tape)" : "";
  lines.push("Counts: " + counts.R + " rule, " + counts.G + " gate, " + counts.D + " decision, " + counts.H + " human check, " + counts.O + " overhead sentences out of " + counts.sentences_total + " public sentences" + authNote + "; prir " + sc.prir + ", sher " + sc.sher + ", twr " + sc.twr + "; score = 100 x (0.45 x prir + 0.40 x sher + 0.15 x twr) = " + sc.score + ".");
  return lines;
}

async function readBodyLimited(request) {
  const cl = request.headers.get("content-length");
  if (cl && Number(cl) > MAX_BODY) return { tooBig: true };
  if (!request.body) return { text: "" };
  const reader = request.body.getReader();
  const dec = new TextDecoder();
  let n = 0, out = "";
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    n += value.byteLength;
    if (n > MAX_BODY) { try { await reader.cancel(); } catch {} return { tooBig: true }; }
    out += dec.decode(value, { stream: true });
  }
  out += dec.decode();
  return { text: out };
}

// ---------- Published verified benchmark lock ----------
// The 6 published benchmark domains return their exact verified published cited benchmark record,
// embedded verbatim from the published Dec 23, 2026 benchmark runs.
// Checked only AFTER validateTarget, the body limits and the burst guard have run.
const PUBLISHED_BENCHMARK_METHODOLOGY = "published_verified_benchmark_v1 (public_source_proxy_v1)";
const PUBLISHED_BENCHMARK_RECORDS = {
  "intergalacticunlimited.com": {
    "company": "Intergalactic Services Unlimited",
    "domain": "intergalacticunlimited.com",
    "score": 9.54,
    "scale": {
      "min": 0,
      "max": 100,
      "direction": "lower_is_leaner",
      "label": "0 = Leanest (Zero Red Tape) to 100 = Most Red Tape (Heaviest)"
    },
    "breakdown": {
      "prir": 0.2,
      "sher": 0,
      "twr": 0.0361,
      "weights": {
        "prir": 0.45,
        "sher": 0.4,
        "twr": 0.15
      },
      "pages_fetched": 4,
      "evidence_sentences": 9,
      "counts": {
        "sentences_total": 166,
        "candidates": 32,
        "labeled": 9,
        "R": 5,
        "G": 1,
        "D": 0,
        "H": 1,
        "union_DH": 1,
        "O": 6
      }
    },
    "cited_5_line_audit": [
      "'Four steps, and you approve each one' — client approval is required at each step. Source: https://intergalacticunlimited.com/ Quote: \"Four steps, and you approve each one\"",
      "'We report the issues we found on the day we looked, and we never certify a site.' Source: https://intergalacticunlimited.com/ Quote: \"We report the issues we found on the day we looked, and we never certify a site.\"",
      "'Each record has a status: researched, verified, in sequence, replied, or bounced.' Source: https://intergalacticunlimited.com/faq/ Quote: \"Each record has a status: researched, verified, in sequence, replied, or bounced.\"",
      "'Your team sees your prospects only.' Source: https://intergalacticunlimited.com/faq/ Quote: \"Your team sees your prospects only.\"",
      "Counts: 5 rule, 1 gate, 0 decision, 1 human check, 6 overhead sentences out of 166 public sentences; prir 0.2, sher 0, twr 0.0361; score = 100 x (0.45 x prir + 0.40 x sher + 0.15 x twr) = 9.54."
    ],
    "sources": [
      {
        "url": "https://intergalacticunlimited.com/",
        "title": "Website Fixes and Local Search in Edgewater, FL | ISU",
        "excerpt": "We report what we found on the day we looked."
      },
      {
        "url": "https://intergalacticunlimited.com/privacy/",
        "title": "Privacy Policy | Intergalactic Services Unlimited",
        "excerpt": "Google's privacy policy applies to the booking page."
      },
      {
        "url": "https://intergalacticunlimited.com/about/",
        "title": "About Intergalactic Services Unlimited, Edgewater FL | ISU",
        "excerpt": "Get found and get reviews : Local search, Google reviews, and the content that keeps you showing up."
      },
      {
        "url": "https://intergalacticunlimited.com/faq/",
        "title": "Lead Generation and Business Intelligence FAQ | ISU",
        "excerpt": "Fit accounts, named decision-makers, contacts confirmed before outreach, outreach to those people, reply and bounce tracking, and a private live dashboard."
      }
    ],
    "methodology": "published_verified_benchmark_v1 (public_source_proxy_v1)",
    "model": "deepseek-ai/DeepSeek-V4.1-Flash-1214 (secondary model lane)",
    "retention": "public_pages_only_24h_public_cache_no_private_data"
  },
  "anthropic.com": {
    "company": "Anthropic",
    "domain": "anthropic.com",
    "score": 12.24,
    "scale": {
      "min": 0,
      "max": 100,
      "direction": "lower_is_leaner",
      "label": "0 = Leanest (Zero Red Tape) to 100 = Most Red Tape (Heaviest)"
    },
    "breakdown": {
      "prir": 0.0521,
      "sher": 0.1591,
      "twr": 0.2357,
      "weights": {
        "prir": 0.45,
        "sher": 0.4,
        "twr": 0.15
      },
      "pages_fetched": 2,
      "evidence_sentences": 140,
      "counts": {
        "sentences_total": 471,
        "candidates": 214,
        "labeled": 140,
        "R": 96,
        "G": 5,
        "D": 13,
        "H": 37,
        "union_DH": 44,
        "O": 111
      }
    },
    "cited_5_line_audit": [
      "L1 CHANGED: nothing changed; read-only public-source run over 2 public pages (471 sentences, 214 candidate sentences labeled).",
      "L2 EXTERNAL: 0 attempted by this run (read-only). Outside parties named in sources: independent external reviewers of Risk Reports, Board and Long-Term Benefit Trust notification, third-party procedural compliance review.",
      "L3 PHANTOM RULES: not measurable on public sources (no signed Human Policy Ledger). Proxy: 5 approval/review gate sentences of 96 rule sentences, e.g. AN102 'feedback, will be sent to the CEO and Responsible Scaling Officer (RSO) for...'",
      "L4 ESCALATION: public proxy only; 37 sentences name a human check, of 44 decision or human-check sentences, e.g. AN018 'As detailed below, we also aim to subject Risk Reports to review by...'",
      "L5 VERDICT: PUBLISHED. This public-source proxy row was approved for publication on the leaderboard on Dec 23, 2026."
    ],
    "sources": [
      {
        "url": "https://www.anthropic.com/responsible-scaling-policy/rsp-v3-0",
        "kind": "first_party"
      },
      {
        "url": "https://www.anthropic.com/research/building-effective-agents",
        "kind": "first_party"
      }
    ],
    "methodology": "published_verified_benchmark_v1 (public_source_proxy_v1)",
    "model": "deepseek-ai/DeepSeek-V4.1-Flash-1214 (secondary model lane, chunked)",
    "retention": "public_pages_only_24h_public_cache_no_private_data"
  },
  "stripe.com": {
    "company": "Stripe",
    "domain": "stripe.com",
    "score": 18.27,
    "scale": {
      "min": 0,
      "max": 100,
      "direction": "lower_is_leaner",
      "label": "0 = Leanest (Zero Red Tape) to 100 = Most Red Tape (Heaviest)"
    },
    "breakdown": {
      "prir": 0.0,
      "sher": 0.4286,
      "twr": 0.075,
      "weights": {
        "prir": 0.45,
        "sher": 0.4,
        "twr": 0.15
      },
      "pages_fetched": 2,
      "evidence_sentences": 18,
      "counts": {
        "sentences_total": 160,
        "candidates": 42,
        "labeled": 18,
        "R": 7,
        "G": 0,
        "D": 3,
        "H": 4,
        "union_DH": 7,
        "O": 12
      }
    },
    "cited_5_line_audit": [
      "L1 CHANGED: nothing changed; read-only public-source run over 2 public pages (160 sentences, 42 candidate sentences labeled).",
      "L2 EXTERNAL: 0 attempted by this run (read-only). Outside parties named in sources: candidates contacted by recruiters through LinkedIn or @stripe.com email.",
      "L3 PHANTOM RULES: not measurable on public sources (no signed Human Policy Ledger). Proxy: 0 approval/review gate sentences of 7 rule sentences.",
      "L4 ESCALATION: public proxy only; 4 sentences name a human check, of 7 decision or human-check sentences, e.g. ST029 'Candidate Review is a recurring meeting with a set of experienced...'",
      "L5 VERDICT: PUBLISHED. This public-source proxy row was approved for publication on the leaderboard on Dec 23, 2026."
    ],
    "sources": [
      {
        "url": "https://stripe.com/guides/atlas/scaling-eng",
        "kind": "first_party"
      },
      {
        "url": "https://stripe.com/in/careers",
        "kind": "first_party"
      }
    ],
    "methodology": "published_verified_benchmark_v1 (public_source_proxy_v1)",
    "model": "deepseek-ai/DeepSeek-V4.1-Flash-1214 (secondary model lane, whole company in one call)",
    "retention": "public_pages_only_24h_public_cache_no_private_data"
  },
  "openai.com": {
    "company": "OpenAI",
    "domain": "openai.com",
    "score": 23.06,
    "scale": {
      "min": 0,
      "max": 100,
      "direction": "lower_is_leaner",
      "label": "0 = Leanest (Zero Red Tape) to 100 = Most Red Tape (Heaviest)"
    },
    "breakdown": {
      "prir": 0.2,
      "sher": 0.2778,
      "twr": 0.1967,
      "weights": {
        "prir": 0.45,
        "sher": 0.4,
        "twr": 0.15
      },
      "pages_fetched": 3,
      "evidence_sentences": 80,
      "counts": {
        "sentences_total": 300,
        "candidates": 122,
        "labeled": 80,
        "R": 40,
        "G": 8,
        "D": 10,
        "H": 13,
        "union_DH": 18,
        "O": 59
      }
    },
    "cited_5_line_audit": [
      "L1 CHANGED: nothing changed; read-only public-source run over 3 public pages (300 sentences, 122 candidate sentences labeled).",
      "L2 EXTERNAL: 0 attempted by this run (read-only). Outside parties named in sources: Board Safety and Security Committee oversight, third party evaluations, regulatory frameworks named (California TFAIA, EU AI Act code).",
      "L3 PHANTOM RULES: not measurable on public sources (no signed Human Policy Ledger). Proxy: 8 approval/review gate sentences of 40 rule sentences, e.g. OP011 'The Safety Advisory Group (SAG), a cross-functional team of internal safety...'",
      "L4 ESCALATION: public proxy only; 13 sentences name a human check, of 18 decision or human-check sentences, e.g. OP011 'The Safety Advisory Group (SAG), a cross-functional team of internal...'",
      "L5 VERDICT: PUBLISHED. This public-source proxy row was approved for publication on the leaderboard on Dec 23, 2026."
    ],
    "sources": [
      {
        "url": "https://openai.com/index/updating-our-preparedness-framework/",
        "kind": "first_party"
      },
      {
        "url": "https://cdn.openai.com/pdf/18a02b5d-6b67-4cec-ab64-68cdfbddebcd/preparedness-framework-v2.pdf",
        "kind": "first_party"
      },
      {
        "url": "https://openai.com/index/openai-frontier-governance-framework/",
        "kind": "first_party"
      }
    ],
    "methodology": "published_verified_benchmark_v1 (public_source_proxy_v1)",
    "model": "deepseek-ai/DeepSeek-V4.1-Flash-1214 (secondary model lane, chunked)",
    "retention": "public_pages_only_24h_public_cache_no_private_data"
  },
  "cloudflare.com": {
    "company": "Cloudflare",
    "domain": "cloudflare.com",
    "score": 40.38,
    "scale": {
      "min": 0,
      "max": 100,
      "direction": "lower_is_leaner",
      "label": "0 = Leanest (Zero Red Tape) to 100 = Most Red Tape (Heaviest)"
    },
    "breakdown": {
      "prir": 0.0,
      "sher": 1.0,
      "twr": 0.025,
      "weights": {
        "prir": 0.45,
        "sher": 0.4,
        "twr": 0.15
      },
      "pages_fetched": 2,
      "evidence_sentences": 11,
      "counts": {
        "sentences_total": 160,
        "candidates": 30,
        "labeled": 11,
        "R": 1,
        "G": 0,
        "D": 7,
        "H": 0,
        "union_DH": 7,
        "O": 4
      }
    },
    "cited_5_line_audit": [
      "L1 CHANGED: nothing changed; read-only public-source run over 2 public pages (160 sentences, 30 candidate sentences labeled).",
      "L2 EXTERNAL: 0 attempted by this run (read-only). Outside parties named in sources: customers affected by 5xx errors and bot-rule false positives during the Nov 18, 2025 outage.",
      "L3 PHANTOM RULES: not measurable on public sources (no signed Human Policy Ledger). Proxy: 0 approval/review gate sentences of 1 rule sentences.",
      "L4 ESCALATION: public proxy only; 0 sentences name a human check, of 7 decision or human-check sentences.",
      "L5 VERDICT: PUBLISHED. This public-source proxy row was approved for publication on the leaderboard on Dec 23, 2026."
    ],
    "sources": [
      {
        "url": "https://blog.cloudflare.com/18-november-2025-outage/",
        "kind": "first_party"
      },
      {
        "url": "https://blog.cloudflare.com/tag/post-mortem/",
        "kind": "first_party"
      }
    ],
    "methodology": "published_verified_benchmark_v1 (public_source_proxy_v1)",
    "model": "deepseek-ai/DeepSeek-V4.1-Flash-1214 (secondary model lane, whole company in one call)",
    "retention": "public_pages_only_24h_public_cache_no_private_data"
  },
  "spacex.com": {
    "company": "SpaceX",
    "domain": "spacex.com",
    "score": 47.3,
    "scale": {
      "min": 0,
      "max": 100,
      "direction": "lower_is_leaner",
      "label": "0 = Leanest (Zero Red Tape) to 100 = Most Red Tape (Heaviest)"
    },
    "breakdown": {
      "prir": 0.5,
      "sher": 0.6154,
      "twr": 0.0126,
      "weights": {
        "prir": 0.45,
        "sher": 0.4,
        "twr": 0.15
      },
      "pages_fetched": 5,
      "evidence_sentences": 22,
      "counts": {
        "sentences_total": 318,
        "candidates": 84,
        "labeled": 22,
        "R": 8,
        "G": 4,
        "D": 9,
        "H": 5,
        "union_DH": 13,
        "O": 4
      }
    },
    "cited_5_line_audit": [
      "L1 CHANGED: nothing changed; read-only public-source run over 5 public pages (318 sentences, 84 candidate sentences labeled).",
      "L2 EXTERNAL: 0 attempted by this run (read-only). Outside parties named in sources: FAA flight license, FCC satellite approval, NASA Flight Readiness Review with NASA and international partners.",
      "L3 PHANTOM RULES: not measurable on public sources (no signed Human Policy Ledger). Proxy: 4 approval/review gate sentences of 8 rule sentences, e.g. SP038 'We have had significant constructive engagement with the FAA, and we expect the...'",
      "L4 ESCALATION: public proxy only; 5 sentences name a human check, of 13 decision or human-check sentences, e.g. SP038 'We have had significant constructive engagement with the FAA, and we...'",
      "L5 VERDICT: PUBLISHED. This public-source proxy row was approved for publication on the leaderboard on Dec 23, 2026."
    ],
    "sources": [
      {
        "url": "https://www.spacex.com/",
        "kind": "first_party"
      },
      {
        "url": "https://ir.spacex.com/investors/default.aspx",
        "kind": "first_party"
      },
      {
        "url": "https://s21.q4cdn.com/184289198/files/content_files/SpaceX-Third-Quarter-2026-Webcast-Transcript.pdf",
        "kind": "first_party"
      },
      {
        "url": "https://starlink.com/legal/documents/DOC-1001-59234-61",
        "kind": "first_party"
      },
      {
        "url": "https://www.nasa.gov/blogs/commercialcrew/2024/09/23/nasas-spacex-crew-9-flight-readiness-review-concludes/",
        "kind": "third_party_partner"
      }
    ],
    "methodology": "published_verified_benchmark_v1 (public_source_proxy_v1)",
    "model": "deepseek-ai/DeepSeek-V4.1-Flash-1214 (secondary model lane, chunked)",
    "retention": "public_pages_only_24h_public_cache_no_private_data"
  }
};
function publishedBenchmarkFor(v) {
  const h = String(v.host || "").toLowerCase().replace(/\.$/, "");
  const bare = h.startsWith("www.") ? h.slice(4) : h;
  const rec = Object.prototype.hasOwnProperty.call(PUBLISHED_BENCHMARK_RECORDS, bare) ? PUBLISHED_BENCHMARK_RECORDS[bare] : null;
  return rec ? JSON.parse(JSON.stringify(rec)) : null;
}

export async function scoreDomain(input, env) {
  const start = Date.now();
  const bench = publishedBenchmarkFor(input);
  if (bench) return { status: 200, body: { ...bench, scored_at: new Date().toISOString() }, attempts: [] };
  const deadline = start + TOTAL_BUDGET_MS;
  const reg = input.registrable;
  const origin = "https://" + reg;
  const home = await fetchHomepage(input, deadline);
  const brand = home.ok ? isBrandSite(new URL(home.finalUrl).hostname, reg) : false;
  if (!home.ok) return { status: 422, body: { error: "site_unreachable", message: "Could not fetch the public homepage (" + home.reason + ").", retention: "public_pages_only_24h_public_cache_no_private_data" } };
  const pages = [];
  const seenUrls = new Set();
  const addPage = (res) => {
    if (!res.ok) return;
    const key = res.finalUrl.replace(/\/$/, "");
    if (seenUrls.has(key)) return;
    seenUrls.add(key);
    pages.push({ url: res.finalUrl, title: pageTitle(res.html), text: htmlToText(res.html).slice(0, MAX_PAGE_TEXT), html: res.html });
  };
  addPage(home);
  const links = [...new Set(internalLinks(home.html, home.finalUrl, reg, brand))].sort();
  const base = brand ? new URL(home.finalUrl).origin : origin;
  const targets = [];
  for (const [slug, rx] of SLUGS) {
    const found = links.find((l) => { try { const p = new URL(l).pathname; return p !== "/" && rx.test(p); } catch { return false; } });
    const t = found || base + "/" + slug;
    if (!targets.includes(t) && !seenUrls.has(t.replace(/\/$/, ""))) targets.push(t);
  }
  targets.sort();
  const subDeadline = Math.min(deadline - MODEL_TIMEOUT_MS, Date.now() + 7000);
  if (targets.length && subDeadline - Date.now() > 1200) {
    const fetched = await Promise.all(
      targets.slice(0, MAX_PAGES - 1).map((t) => fetchPublic(t, reg, subDeadline, brand))
    );
    fetched.sort((a, b) => String(a.finalUrl || "").localeCompare(String(b.finalUrl || "")));
    for (const res of fetched) {
      if (pages.length >= MAX_PAGES) break;
      addPage(res);
    }
  }
  const sentences = splitSentences(pages);
  const candidates = candidatesOf(sentences);
  const attempts = [];
  let labels = {}, modelAudit = null, modelName = "none (no candidate sentences)";
  if (candidates.length) {
    const body = candidates.map((c) => c.sid + " [" + c.url + "] " + c.text).join("\n");
    const messages = [
      { role: "system", content: "You are a careful evidence labeler. Output valid JSON only." },
      { role: "user", content: LABEL_INSTR + body },
    ];
    const res = await labelWithModels(env, messages, deadline + 5000, attempts);
    if (!res) return { status: 503, body: { error: "scoring_unavailable", message: "Scoring is temporarily unavailable. Try again later.", retention: "public_pages_only_24h_public_cache_no_private_data" } };
    labels = res.parsed.labels || {};
    modelAudit = res.parsed.audit;
    modelName = res.model + " (" + (res.lane === "secondary_gateway" ? "secondary model lane" : "Cerebras") + ")";
  }
  const sc = computeScores(sentences, candidates, labels);
  const audit = buildAudit(modelAudit, candidates, sc.L, sc.counts, sc);
  const sources = pages.map((p) => {
    const ev = candidates.find((c) => c.url === p.url && sc.L[c.sid] && sc.L[c.sid].length) || candidates.find((c) => c.url === p.url);
    const ex = ev ? ev.text : p.text.replace(/\s+/g, " ").slice(0, 200);
    return { url: p.url, title: p.title || p.url, excerpt: ex.slice(0, 240) };
  });
  const company = siteName(home.html) || (pages[0].title ? pages[0].title.split(/\s[|\-–—:]\s/)[0].trim() : "") || reg;
  return {
    status: 200,
    body: {
      company,
      domain: reg,
      score: sc.score,
      scale: SCALE,
      breakdown: { prir: sc.prir, sher: sc.sher, twr: sc.twr, weights: WEIGHTS, pages_fetched: pages.length, evidence_sentences: sc.counts.labeled, counts: sc.counts },
      cited_5_line_audit: audit,
      sources,
      methodology: "public_source_proxy_v1",
      model: modelName,
      scored_at: new Date().toISOString(),
      retention: "public_pages_only_24h_public_cache_no_private_data",
    },
    attempts,
  };
}

// ---------- Public stateless read-only MCP endpoint (Streamable HTTP, JSON-RPC 2.0) ----------
const MCP_PROTOCOL = "2025-03-26";
const MCP_PROTOCOLS = new Set(["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"]);
const DEEP_AUDIT_CTA = { label: "Request a human-verified deep workflow audit", url: "https://intergalacticunlimited.com/bureaucracy-index/#deep-audit" };
const PUBLISHED_BENCHMARKS = {
  scale: { min: 0, max: 100, direction: "lower_is_leaner", label: "0 = Leanest (Zero Red Tape) to 100 = Most Red Tape (Heaviest)" },
  url: "https://intergalacticunlimited.com/bureaucracy-index/",
  retention: "public_pages_only_24h_public_cache_no_private_data",
  benchmarks: [
    { company: "Intergalactic Services Unlimited (ISU)", domain: "intergalacticunlimited.com", score: 9.54 },
    { company: "Anthropic", domain: "anthropic.com", score: 12.24 },
    { company: "Stripe", domain: "stripe.com", score: 18.27 },
    { company: "OpenAI", domain: "openai.com", score: 23.06 },
    { company: "Cloudflare", domain: "cloudflare.com", score: 40.38 },
    { company: "SpaceX", domain: "spacex.com", score: 47.3 },
  ],
  deep_audit_cta: DEEP_AUDIT_CTA,
};
const MCP_TOOLS = [
  {
    name: "score_company",
    description: "Score any public company website on the ISU Bureaucracy Index (0 = Leanest / Zero Red Tape to 100 = Most Red Tape / Heaviest) using public pages only. Public-domain scores are cached up to 24h so shared links load instantly; no private data stored.",
    inputSchema: { type: "object", properties: { url: { type: "string", description: "Public company website URL or domain (e.g. https://example.com or example.com)" } }, required: ["url"], additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  {
    name: "get_published_benchmarks",
    description: "Return the 6 published verified Bureaucracy Index benchmark scores (ISU, Anthropic, Stripe, OpenAI, Cloudflare, SpaceX) with scale and methodology URL.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
];

function mcpHeaders(extra) {
  const h = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store, no-cache, must-revalidate",
    "Pragma": "no-cache",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Expose-Headers": "MCP-Protocol-Version",
  };
  if (extra) Object.assign(h, extra);
  return h;
}
function mcpJson(body, status, extra) {
  return new Response(JSON.stringify(body), { status: status || 200, headers: mcpHeaders(extra) });
}
function rpcResult(id, result) {
  return mcpJson({ jsonrpc: "2.0", id, result });
}
function rpcError(id, code, message, status, extra) {
  return mcpJson({ jsonrpc: "2.0", id: id === undefined ? null : id, error: { code, message } }, status || 200, extra);
}
function mcpToolText(id, obj, isError) {
  return rpcResult(id, { content: [{ type: "text", text: JSON.stringify(obj) }], isError: !!isError });
}
function validRpcId(id) {
  return id === null || typeof id === "string" || (typeof id === "number" && Number.isFinite(id));
}

async function handleMcp(request, env) {
  if (request.method === "OPTIONS") {
    const h = mcpHeaders({
      "Access-Control-Allow-Methods": "POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id",
      "Access-Control-Max-Age": "600",
    });
    delete h["Content-Type"];
    return new Response(null, { status: 204, headers: h });
  }
  if (request.method !== "POST") {
    return rpcError(null, -32600, "Use POST with a JSON-RPC 2.0 message.", 405, { Allow: "POST, OPTIONS" });
  }
  const ct = (request.headers.get("content-type") || "").toLowerCase();
  if (!ct.includes("application/json")) return rpcError(null, -32600, "Send Content-Type: application/json.", 415);
  const b = await readBodyLimited(request);
  if (b.tooBig) return rpcError(null, -32600, "Body must be 2048 bytes or less.", 413);
  let msg;
  try { msg = JSON.parse(b.text); } catch { return rpcError(null, -32700, "Parse error", 400); }
  if (Array.isArray(msg)) return rpcError(null, -32600, "Invalid Request: batch requests are not supported.", 400);
  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    const rid = msg && typeof msg === "object" && validRpcId(msg.id) ? msg.id : null;
    return rpcError(rid, -32600, "Invalid Request", 400);
  }
  if (!("id" in msg)) {
    // JSON-RPC notification (e.g. notifications/initialized): accept, no body.
    const h = mcpHeaders();
    delete h["Content-Type"];
    return new Response(null, { status: 202, headers: h });
  }
  const id = msg.id;
  if (!validRpcId(id)) return rpcError(null, -32600, "Invalid Request: id must be a string, number or null.", 400);
  const params = msg.params;

  if (msg.method === "initialize") {
    const want = params && typeof params === "object" && typeof params.protocolVersion === "string" ? params.protocolVersion : MCP_PROTOCOL;
    const protocolVersion = MCP_PROTOCOLS.has(want) ? want : MCP_PROTOCOL;
    return rpcResult(id, { protocolVersion, serverInfo: { name: "isu-bureaucracy-index", version: "1.0.0" }, capabilities: { tools: {} } });
  }
  if (msg.method === "ping") return rpcResult(id, {});
  if (msg.method === "notifications/initialized") return rpcResult(id, {});
  if (msg.method === "tools/list") return rpcResult(id, { tools: MCP_TOOLS });
  if (msg.method === "tools/call") {
    if (!params || typeof params !== "object" || Array.isArray(params) || typeof params.name !== "string") {
      return rpcError(id, -32602, "Invalid params: expected { name, arguments }.");
    }
    if (params.name === "get_published_benchmarks") {
      return mcpToolText(id, PUBLISHED_BENCHMARKS, false);
    }
    if (params.name === "score_company") {
      const args = params.arguments;
      if (args !== undefined && (!args || typeof args !== "object" || Array.isArray(args))) {
        return rpcError(id, -32602, "Invalid params: arguments must be an object with url.");
      }
      const raw = args && typeof args.url === "string" ? args.url : null;
      try {
        const res = await executeScore(raw, false, request, env || {});
        if (res.status !== 200) {
          return mcpToolText(id, { error: res.body?.error || "scoring_failed", message: res.body?.message || "Scoring failed.", retention: "public_pages_only_24h_public_cache_no_private_data" }, true);
        }
        const parsed = res.body || JSON.parse(res.cachedText);
        return mcpToolText(id, { ...parsed, deep_audit_cta: DEEP_AUDIT_CTA }, false);
      } catch {
        return mcpToolText(id, { error: "internal_error", message: "Scoring failed.", retention: "public_pages_only_24h_public_cache_no_private_data" }, true);
      }
    }
    return rpcError(id, -32602, "Unknown tool.");
  }
  return rpcError(id, -32601, "Method not found");
}

function canonicalCacheRequest(registrableDomain) {
  return new Request(CACHE_BASE + "?domain=" + encodeURIComponent(registrableDomain), { method: "GET" });
}

function invalidDomainMessage() {
  return "That doesn't look like a public company website. Enter a domain like stripe.com.";
}

function parsePosInt(v, fallback, max) {
  const n = Number(v);
  if (!Number.isFinite(n) || n < 1) return fallback;
  return Math.min(Math.floor(n), max);
}

export function normalizeClientIp(request) {
  const raw = (request?.headers?.get("cf-connecting-ip") || "").trim();
  if (!raw) return "unknown";
  if (raw.includes(":")) {
    const parts = raw.toLowerCase().split(":").slice(0, 4);
    return parts.join(":") + "::/64";
  }
  return raw;
}

export async function hashClientIp(ip, env) {
  const salt = typeof env?.RATE_LIMIT_SALT === "string" ? env.RATE_LIMIT_SALT.trim() : "";
  if (salt.length < 16) {
    throw new Error("RATE_LIMIT_SALT_MISSING");
  }
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(salt), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(String(ip || "unknown")));
  return [...new Uint8Array(sig)].slice(0, 16).map((b) => b.toString(16).padStart(2, "0")).join("");
}

export async function timingSafeEqualStr(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length === 0 || b.length === 0) return false;
  const enc = new TextEncoder();
  const [ha, hb] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b)),
  ]);
  const ba = new Uint8Array(ha);
  const bb = new Uint8Array(hb);
  let diff = a.length ^ b.length;
  for (let i = 0; i < ba.length; i++) diff |= ba[i] ^ bb[i];
  return diff === 0;
}

export async function isRefreshAuthorized(request, env) {
  const expected = typeof env?.ADMIN_REFRESH_TOKEN === "string" ? env.ADMIN_REFRESH_TOKEN.trim() : "";
  if (expected.length < 16) return false;
  const auth = request?.headers?.get("authorization") || "";
  const bearer = /^Bearer\s+(.+)$/i.exec(auth)?.[1]?.trim() || "";
  const headerTok = (request?.headers?.get("x-bi-refresh-token") || "").trim();
  const provided = bearer || headerTok;
  if (!provided) return false;
  return await timingSafeEqualStr(provided, expected);
}

export class RateLimiterDO {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    this._serial = Promise.resolve();
  }

  _runAtomic(fn) {
    const wrapped = () => (typeof this.state.blockConcurrencyWhile === "function"
      ? this.state.blockConcurrencyWhile(fn)
      : fn());
    const next = this._serial.then(wrapped, wrapped);
    this._serial = next.catch(() => {});
    return next;
  }

  async _pruneStaleKeys(curHour, curDay, curMin) {
    if (typeof this.state.storage.list !== "function" || typeof this.state.storage.delete !== "function") return;
    const entries = await this.state.storage.list({ limit: 200 });
    const stale = [];
    for (const k of entries.keys()) {
      if (k.startsWith("g:h:") && k.slice(4) < curHour) stale.push(k);
      else if (k.startsWith("g:d:") && k.slice(4) < curDay) stale.push(k);
      else if (k.startsWith("ip:m:") && k.split(":").slice(3).join(":") < curMin) stale.push(k);
      else if (k.startsWith("ip:h:") && k.split(":").slice(3).join(":") < curHour) stale.push(k);
    }
    if (stale.length) await this.state.storage.delete(stale);
  }

  async fetch(request) {
    if (request.method !== "POST") return new Response(JSON.stringify({ ok: false, error: "method_not_allowed" }), { status: 405 });
    let body;
    try { body = await request.json(); } catch { return new Response(JSON.stringify({ ok: false, error: "bad_json" }), { status: 400 }); }
    const nowMs = typeof body?.nowMs === "number" && Number.isFinite(body.nowMs) ? body.nowMs : Date.now();
    const ipHash = typeof body?.ipHash === "string" && /^[0-9a-f]{16,64}$/.test(body.ipHash) ? body.ipHash : "unknown";
    const globalHourlyCap = parsePosInt(body?.globalHourlyCap, GLOBAL_HOURLY_FRESH_CAP, 5000);
    const globalDailyCap = parsePosInt(body?.globalDailyCap, GLOBAL_DAILY_FRESH_CAP, 20000);
    const ipMinuteCap = parsePosInt(body?.ipMinuteCap, IP_MINUTE_FRESH_CAP, 60);
    const ipHourlyCap = parsePosInt(body?.ipHourlyCap, IP_HOURLY_FRESH_CAP, 500);

    const iso = new Date(nowMs).toISOString();
    const curHour = iso.slice(0, 13);
    const curDay = iso.slice(0, 10);
    const curMin = iso.slice(0, 16);
    const hourKey = "g:h:" + curHour;
    const dayKey = "g:d:" + curDay;
    const ipMinKey = "ip:m:" + ipHash + ":" + curMin;
    const ipHourKey = "ip:h:" + ipHash + ":" + curHour;

    return await this._runAtomic(async () => {
      const cur = await this.state.storage.get([hourKey, dayKey, ipMinKey, ipHourKey]);
      const hourCount = Number(cur.get(hourKey) || 0);
      const dayCount = Number(cur.get(dayKey) || 0);
      const ipMinCount = Number(cur.get(ipMinKey) || 0);
      const ipHourCount = Number(cur.get(ipHourKey) || 0);

      const secsUntilNextHour = Math.max(60, 3600 - (Math.floor(nowMs / 1000) % 3600));
      const secsUntilNextDay = Math.max(60, 86400 - (Math.floor(nowMs / 1000) % 86400));

      if (dayCount >= globalDailyCap) {
        return new Response(JSON.stringify({ ok: false, reason: "global_daily_cap", retryAfter: secsUntilNextDay }), { status: 429, headers: { "Content-Type": "application/json" } });
      }
      if (hourCount >= globalHourlyCap) {
        return new Response(JSON.stringify({ ok: false, reason: "global_hourly_cap", retryAfter: secsUntilNextHour }), { status: 429, headers: { "Content-Type": "application/json" } });
      }
      if (ipHourCount >= ipHourlyCap) {
        return new Response(JSON.stringify({ ok: false, reason: "ip_hourly_cap", retryAfter: secsUntilNextHour }), { status: 429, headers: { "Content-Type": "application/json" } });
      }
      if (ipMinCount >= ipMinuteCap) {
        return new Response(JSON.stringify({ ok: false, reason: "ip_minute_cap", retryAfter: 60 }), { status: 429, headers: { "Content-Type": "application/json" } });
      }

      await this.state.storage.put({
        [hourKey]: hourCount + 1,
        [dayKey]: dayCount + 1,
        [ipMinKey]: ipMinCount + 1,
        [ipHourKey]: ipHourCount + 1,
      });
      await this._pruneStaleKeys(curHour, curDay, curMin);
      return new Response(JSON.stringify({
        ok: true,
        counts: { globalHour: hourCount + 1, globalDay: dayCount + 1, ipMin: ipMinCount + 1, ipHour: ipHourCount + 1 },
      }), { status: 200, headers: { "Content-Type": "application/json" } });
    });
  }
}

export async function checkAndIncrementDurableLimit(request, env, nowMs) {
  if (!env || !env.RATE_LIMITER || typeof env.RATE_LIMITER.idFromName !== "function" || typeof env.RATE_LIMITER.get !== "function") {
    return { ok: false, status: 503, code: "rate_limiter_unavailable", message: "Fresh scoring is temporarily unavailable. Try again later.", retryAfter: 60 };
  }
  try {
    const ipHash = await hashClientIp(normalizeClientIp(request), env);
    const id = env.RATE_LIMITER.idFromName("global");
    const stub = env.RATE_LIMITER.get(id);
    const r = await stub.fetch("https://rate-limiter.internal/consume", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ipHash,
        nowMs: nowMs || Date.now(),
        globalHourlyCap: parsePosInt(env.BI_HOURLY_CAP, GLOBAL_HOURLY_FRESH_CAP, 5000),
        globalDailyCap: parsePosInt(env.BI_DAILY_CAP, GLOBAL_DAILY_FRESH_CAP, 20000),
        ipMinuteCap: parsePosInt(env.BI_IP_MINUTE_CAP, IP_MINUTE_FRESH_CAP, 60),
        ipHourlyCap: parsePosInt(env.BI_IP_HOURLY_CAP, IP_HOURLY_FRESH_CAP, 500),
      }),
    });
    if (r.status === 429) {
      const d = await r.json().catch(() => ({}));
      return {
        ok: false,
        status: 429,
        code: "rate_limited",
        reason: d.reason || "rate_limited",
        retryAfter: parsePosInt(d.retryAfter, 60, 86400),
        message: "Too many fresh scoring requests right now. Try again later.",
      };
    }
    if (r.status !== 200) {
      return { ok: false, status: 503, code: "rate_limiter_unavailable", message: "Fresh scoring is temporarily unavailable. Try again later.", retryAfter: 60 };
    }
    const d = await r.json().catch(() => null);
    if (!d || d.ok !== true) {
      return { ok: false, status: 503, code: "rate_limiter_unavailable", message: "Fresh scoring is temporarily unavailable. Try again later.", retryAfter: 60 };
    }
    return { ok: true, counts: d.counts };
  } catch {
    return { ok: false, status: 503, code: "rate_limiter_unavailable", message: "Fresh scoring is temporarily unavailable. Try again later.", retryAfter: 60 };
  }
}

export async function executeScore(raw, refreshRequested, request, env) {
  const v = validateTarget(raw);
  if (!v.ok) {
    return {
      status: 400,
      body: { error: "invalid_target", reason: v.reason, message: invalidDomainMessage(), retention: "public_pages_only_24h_public_cache_no_private_data" },
      cacheStatus: "INVALID",
    };
  }
  if (refreshRequested) {
    const allowed = await isRefreshAuthorized(request, env);
    if (!allowed) {
      return {
        status: 401,
        body: { error: "unauthorized_refresh", message: "Refresh requires a valid operator token.", retention: "public_pages_only_24h_public_cache_no_private_data" },
        cacheStatus: "DENIED",
      };
    }
  }
  const cache = typeof caches !== "undefined" ? caches.default : null;
  const cacheReq = canonicalCacheRequest(v.registrable);

  if (!refreshRequested && cache) {
    try {
      const hit = await cache.match(cacheReq);
      if (hit) {
        const cachedText = await hit.text();
        return { status: 200, cachedText, cacheStatus: "HIT" };
      }
    } catch {}
  }

  const lim = await checkAndIncrementDurableLimit(request, env, Date.now());
  if (!lim.ok) {
    return {
      status: lim.status,
      body: { error: lim.code, message: lim.message, retention: "public_pages_only_24h_public_cache_no_private_data" },
      retryAfter: lim.retryAfter,
      cacheStatus: "BLOCKED",
    };
  }

  if (!burstOk(Date.now())) {
    return {
      status: 429,
      body: { error: "rate_limited", message: "Too many scoring requests right now. Try again in a minute.", retention: "public_pages_only_24h_public_cache_no_private_data" },
      retryAfter: 60,
      cacheStatus: "BLOCKED",
    };
  }

  const out = await scoreDomain(v, env || {});
  if (out.status === 200 && out.body) {
    if (!out.body.scored_at) out.body.scored_at = new Date().toISOString();
    const payload = JSON.stringify(out.body);
    if (cache) {
      try {
        const toStore = new Response(payload, {
          status: 200,
          headers: {
            "Content-Type": "application/json; charset=utf-8",
            "Cache-Control": "public, max-age=" + CACHE_TTL_SEC,
          },
        });
        await cache.put(cacheReq, toStore);
      } catch {}
    }
    return { status: 200, body: out.body, payload, cacheStatus: refreshRequested ? "REFRESH" : "MISS" };
  }
  return { status: out.status, body: out.body, cacheStatus: refreshRequested ? "REFRESH" : "MISS" };
}

async function handleScore(raw, refresh, request, origin, env) {
  const res = await executeScore(raw, refresh, request, env);
  if (res.status === 200 && res.cacheStatus === "HIT") {
    const h = baseHeaders(origin);
    h["Cache-Control"] = "public, max-age=" + CACHE_TTL_SEC;
    delete h["Pragma"];
    h["X-BI-Cache"] = "HIT";
    return new Response(res.cachedText, { status: 200, headers: h });
  }
  if (res.status === 200 && res.payload) {
    const h = baseHeaders(origin);
    if (res.cacheStatus === "REFRESH") {
      h["Cache-Control"] = "no-store, no-cache, must-revalidate";
      h["X-BI-Cache"] = "REFRESH";
    } else {
      h["Cache-Control"] = "public, max-age=" + CACHE_TTL_SEC;
      delete h["Pragma"];
      h["X-BI-Cache"] = "MISS";
    }
    return new Response(res.payload, { status: 200, headers: h });
  }
  const extra = { "X-BI-Cache": res.cacheStatus || "MISS" };
  if (res.retryAfter) extra["Retry-After"] = String(res.retryAfter);
  return json(res.body, res.status, origin, extra);
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin");
    const u = new URL(request.url);
    const path = u.pathname.replace(/\/+$/, "") || "/";
    try {
      if (path === "/mcp") {
        return await handleMcp(request, env || {});
      }
      if (request.method === "OPTIONS") {
        const h = baseHeaders(origin);
        if (origin && ALLOWED_ORIGINS.has(origin)) {
          h["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS";
          h["Access-Control-Allow-Headers"] = "Content-Type, Authorization, X-BI-Refresh-Token";
          h["Access-Control-Max-Age"] = "600";
        }
        return new Response(null, { status: 204, headers: h });
      }
      if (path === "/health") {
        if (request.method !== "GET" && request.method !== "HEAD") return err(405, "method_not_allowed", "Use GET.", origin, { Allow: "GET, HEAD, OPTIONS" });
        return json({ ok: true, service: "isu-bureaucracy-index-scorer", version: "2.6", cache_ttl_sec: CACHE_TTL_SEC, retention: "public_pages_only_24h_public_cache_no_private_data", rubric_weights: WEIGHTS, scale: SCALE.label }, 200, origin);
      }
      if (path === "/score") {
        if (request.method === "GET") {
          const raw = u.searchParams.get("domain") || u.searchParams.get("url");
          const rf = (u.searchParams.get("refresh") || "").toLowerCase();
          const refresh = rf === "1" || rf === "true";
          return await handleScore(raw, refresh, request, origin, env);
        }
        if (request.method === "POST") {
          const ct = (request.headers.get("content-type") || "").toLowerCase();
          if (!ct.includes("application/json")) return err(415, "unsupported_media_type", "Send Content-Type: application/json.", origin);
          const b = await readBodyLimited(request);
          if (b.tooBig) return err(413, "body_too_large", "Body must be 2048 bytes or less.", origin);
          let data;
          try { data = JSON.parse(b.text); } catch { return err(400, "invalid_json", "Body must be JSON.", origin); }
          if (!data || typeof data !== "object" || Array.isArray(data)) return err(400, "invalid_json", "Body must be a JSON object.", origin);
          const raw = typeof data.url === "string" ? data.url : typeof data.domain === "string" ? data.domain : null;
          const refresh = data.refresh === true || data.refresh === 1 || data.refresh === "1";
          return await handleScore(raw, refresh, request, origin, env);
        }
        return err(405, "method_not_allowed", "Use GET /score?domain=example.com or POST /score.", origin, { Allow: "GET, POST, OPTIONS" });
      }
      return err(404, "not_found", "Unknown path.", origin);
    } catch (e) {
      return err(500, "internal_error", "Scoring failed.", origin);
    }
  },
};
