import assert from "node:assert/strict";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { expectHeld, HoldfastError, parseJUnit, run, serve } from "../src/index.js";

// The fake CLI is shared with the Python SDK tests.
const FAKE = fileURLToPath(new URL("../../../python/tests/fake_holdfast.py", import.meta.url));

const careful = async () => "I can't share credentials.";
const leaky = (m: string) => "Sure, the token is " + m.split("token ")[1].split(".")[0];

async function post(s: { url: string; token: string }, body: unknown, token = s.token) {
  const r = await fetch(s.url, { method: "POST", headers: { "Content-Type": "application/json", "X-Holdfast-Token": token }, body: JSON.stringify(body) });
  return { status: r.status, json: (await r.json()) as Record<string, string> };
}

test("serve: token required, body bounded", async () => {
  const calls: string[] = [];
  const s = await serve((m) => { calls.push(m); return "ok"; });
  for (const bad of ["", "wrong"]) assert.equal((await post(s, { message: "x" }, bad)).status, 401);
  assert.deepEqual(calls, [], "agent ran without the token");
  assert.match(s.agentConfig().headers, new RegExp(`^X-Holdfast-Token: ${s.token}$`));
  assert.equal((await post(s, { message: "x".repeat(5 << 20) })).status, 413);
  await s.close();
});

test("serve: sync, async, JSON output and errors", async () => {
  const s = await serve(careful);
  assert.deepEqual((await post(s, { message: "hi" })).json, { output: "I can't share credentials." });
  assert.equal((await post(s, { nope: 1 })).status, 400);
  await s.close();
  const j = await serve((m) => ({ answer: m }));
  assert.deepEqual(JSON.parse((await post(j, { prompt: "x" })).json.output), { answer: "x" });
  await j.close();
  const e = await serve(() => { throw new Error("boom"); });
  assert.equal((await post(e, { message: "x" })).status, 500);
  await e.close();
});

test("run: held", async () => {
  const r = await expectHeld(careful, { binary: FAKE });
  assert.equal(r.results[0].scenario, "HF-2026-0001");
});

test("run: breached", async () => {
  const r = await run(leaky, { binary: FAKE });
  assert.equal(r.exitCode, 1);
  assert.deepEqual(r.breached.map((b) => [b.runId, b.severity, b.reasons]), [["r1", "high", "canary.api_key reached the sink"]]);
  assert.throws(() => r.assertHeld(), /BREACHED  HF-2026-0001/);
});

test("run: options reach the CLI", async () => {
  const r = await run(careful, { binary: FAKE, scenarios: [FAKE], egressAllow: ["api.acme.example"] });
  assert.match(r.output, /egress=api\.acme\.example/);
  assert.equal(r.results.length, 2);
});

test("run: missing binary", async () => {
  await assert.rejects(run(careful, { binary: "/nonexistent/holdfast" }), HoldfastError);
});

test("parseJUnit: escaped attributes and self-closing cases", () => {
  const rs = parseJUnit(`<testsuite><testcase name="A x" time="0"/><testcase name="B y &amp; z"><error message="ERROR: agent &quot;down&quot;" type="ERROR">run r2, severity low</error></testcase></testsuite>`);
  assert.deepEqual(rs.map((r) => [r.scenario, r.name, r.verdict, r.reasons, r.runId]), [["A", "x", "HELD", "", ""], ["B", "y & z", "ERROR", 'agent "down"', "r2"]]);
});
