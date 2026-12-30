(function () {
  "use strict";
  const LEADERBOARD = [
    {"company":"Intergalactic Services Unlimited","domain":"intergalacticunlimited.com","bi":9.54,"prir":0.2,"sher":0,"twr":0.0361,"source":"Verified live scorer run (Dec 23, 2026)"},
    {"company":"Anthropic","domain":"anthropic.com","bi":12.24,"prir":0.0521,"sher":0.1591,"twr":0.2357,"source":"Public-source benchmark (Dec 23, 2026)"},
    {"company":"Stripe","domain":"stripe.com","bi":18.27,"prir":0,"sher":0.4286,"twr":0.075,"source":"Public-source benchmark (Dec 23, 2026)"},
    {"company":"OpenAI","domain":"openai.com","bi":23.06,"prir":0.2,"sher":0.2778,"twr":0.1967,"source":"Public-source benchmark (Dec 23, 2026)"},
    {"company":"Cloudflare","domain":"cloudflare.com","bi":40.38,"prir":0,"sher":1,"twr":0.025,"source":"Public-source benchmark (Dec 23, 2026)"},
    {"company":"SpaceX","domain":"spacex.com","bi":47.3,"prir":0.5,"sher":0.6154,"twr":0.0126,"source":"Public-source benchmark (Dec 23, 2026)"}
  ];
  const BLOCKED_SUFFIXES = [".local", ".internal", ".localhost", ".lan", ".home", ".corp", ".intranet", ".arpa", ".onion", ".test", ".invalid", ".example"];
  const COL_LABELS = ["Rank", "Company", "BI Score", "PRIR (0.45)", "SHER (0.40)", "TWR (0.15)"];

  let sortAsc = true;
  function renderLeaderboard() {
    const tbody = document.getElementById("lb-body");
    if (!tbody) return;
    const rows = [...LEADERBOARD].sort((a, b) => sortAsc ? a.bi - b.bi : b.bi - a.bi);
    tbody.textContent = "";
    rows.forEach((row, idx) => {
      const tr = document.createElement("tr");
      const cells = [
        String(idx + 1),
        row.company + " (" + row.domain + ")",
        row.bi.toFixed(2),
        row.prir.toFixed(4),
        row.sher.toFixed(4),
        row.twr.toFixed(4),
      ];
      cells.forEach((txt, cIdx) => {
        const td = document.createElement("td");
        td.setAttribute("data-label", COL_LABELS[cIdx]);
        if (cIdx === 2) {
          const span = document.createElement("span");
          span.className = "score-pill";
          span.textContent = txt;
          td.appendChild(span);
        } else {
          td.textContent = txt;
        }
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
  }

  let lastResult = null;
  function computeRubric() {
    const R = Math.max(1, Number(document.getElementById("in-r").value) || 1);
    const G = Math.max(0, Number(document.getElementById("in-g").value) || 0);
    const D = Math.max(0, Number(document.getElementById("in-d").value) || 0);
    const H = Math.max(0, Number(document.getElementById("in-h").value) || 0);
    const O = Math.max(0, Number(document.getElementById("in-o").value) || 0);
    const N = Math.max(1, Number(document.getElementById("in-n").value) || 1);
    const unionDH = Math.max(1, D + H);
    const prir = Math.min(1, G / R);
    const sher = Math.max(0, Math.min(1, 1 - H / unionDH));
    const twr = Math.min(1, O / N);
    const bi = Number((100 * (0.45 * prir + 0.40 * sher + 0.15 * twr)).toFixed(2));
    lastResult = {
      bi,
      breakdown: { prir: Number(prir.toFixed(4)), sher: Number(sher.toFixed(4)), twr: Number(twr.toFixed(4)) },
      inputs: { R, G, D, H, O, N },
      formula: "100 * (0.45 * PRIR + 0.40 * SHER + 0.15 * TWR)",
    };
    const out = document.getElementById("sandbox-out");
    out.textContent = "Computed Bureaucracy Index: " + bi.toFixed(2) + " / 100  |  PRIR=" + prir.toFixed(4) + "  SHER=" + sher.toFixed(4) + "  TWR=" + twr.toFixed(4);
  }

  function validateDomain(raw) {
    const s = String(raw || "").trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
    if (!/^[a-z0-9][a-z0-9.-]{1,251}[a-z0-9]$/.test(s) || !s.includes(".")) return null;
    if (BLOCKED_SUFFIXES.some((suf) => s.endsWith(suf))) return null;
    return s;
  }

  function previewStub(raw) {
    const summary = document.getElementById("stub-summary");
    const out = document.getElementById("stub-out");
    const dom = validateDomain(raw);
    if (!dom) {
      const msg = "That doesn't look like a public company website. Enter a domain like stripe.com.";
      if (summary) summary.textContent = msg;
      out.textContent = JSON.stringify({ error: "invalid_domain", message: msg }, null, 2);
      return;
    }
    const plain = "Demo mode: " + dom + " passed domain validation. Live scoring is turned off on this preview.";
    if (summary) summary.textContent = plain;
    const payload = {
      domain: dom,
      status: "valid_public_domain",
      mode: "demo",
      message: plain,
      endpoint_contract: "POST /score { domain: \"" + dom + "\" }",
      retention: "public_pages_only_24h_public_cache_no_private_data"
    };
    out.textContent = JSON.stringify(payload, null, 2);
  }

  function copyJsonOutput() {
    const st = document.getElementById("copy-status");
    if (!lastResult) return;
    const text = JSON.stringify(lastResult, null, 2);
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(
        function () { if (st) st.textContent = "JSON copied."; },
        function () { if (st) st.textContent = "Copy blocked by browser permissions."; }
      );
    } else if (st) {
      st.textContent = "Clipboard API not available in this browser.";
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    renderLeaderboard();
    computeRubric();
    previewStub("stripe.com");
    document.getElementById("rubric-form").addEventListener("submit", function (e) {
      e.preventDefault();
      computeRubric();
    });
    document.getElementById("btn-copy-json").addEventListener("click", copyJsonOutput);
    document.getElementById("btn-sort").addEventListener("click", function (e) {
      sortAsc = !sortAsc;
      e.target.textContent = sortAsc ? "Sort: Leanest First" : "Sort: Heaviest First";
      renderLeaderboard();
    });
    document.getElementById("btn-csv").addEventListener("click", function () {
      const lines = ["company,domain,bi,prir,sher,twr", ...LEADERBOARD.map((r) => [r.company, r.domain, r.bi, r.prir, r.sher, r.twr].join(","))];
      const blob = new Blob([lines.join("\n")], { type: "text/csv" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "bureaucracy-index-verified.csv";
      a.click();
    });
    document.getElementById("stub-form").addEventListener("submit", function (e) {
      e.preventDefault();
      previewStub(document.getElementById("domain-in").value);
    });
  });
})();
