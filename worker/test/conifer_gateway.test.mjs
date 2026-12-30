import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import worker, { getConiferGatewayStatus, buildConiferHeaders } from "../src/index.js";

test("Conifer gateway defaults to clearly labelled stub mode when API key is unset", () => {
  const st = getConiferGatewayStatus({});
  assert.equal(st.provider, "conifer_gateway");
  assert.equal(st.workspace, "default");
  assert.equal(st.mode, "stub");
  assert.equal(st.vault_entry_ref, undefined);
  assert.ok(st.stub_notice && st.stub_notice.includes("stub mode"));
  const hdrs = buildConiferHeaders({});
  assert.equal(hdrs["X-Conifer-Workspace"], "default");
  assert.equal(hdrs["Authorization"], undefined);
});

test("Conifer gateway switches to live mode when CONIFER_GATEWAY_API_KEY is provided with allowlisted base URL", () => {
  const st = getConiferGatewayStatus({ CONIFER_GATEWAY_API_KEY: "test-key-not-real", CONIFER_WORKSPACE: "demo-workspace" });
  assert.equal(st.mode, "live");
  assert.equal(st.stub_notice, null);
  const hdrs = buildConiferHeaders({ CONIFER_GATEWAY_API_KEY: "test-key-not-real" });
  assert.equal(hdrs["Authorization"], "Bearer test-key-not-real");
  assert.equal(hdrs["X-Conifer-Workspace"], "default");
});

test("AG-07: Worker source does not contain vault reference number", () => {
  const src = fs.readFileSync(new URL("../src/index.js", import.meta.url), "utf8");
  assert.ok(!src.includes("1495" + "4599"));
});

test("Invalid domain message does not leak forbidden terms", async () => {
  const req = new Request("https://intergalacticunlimited.com/score?domain=not_a_domain");
  const res = await worker.fetch(req, {});
  const text = await res.text();
  assert.ok(!new RegExp(["ho"+"ld2","clay"+"ton","fault"+"line","ob"+"-rt1","star"+"lock"].join("|"), "i").test(text));
});
