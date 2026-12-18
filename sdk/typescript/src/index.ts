/**
 * Holdfast TypeScript SDK: put any agent function in front of Holdfast's attack scenarios.
 *
 *   import { run } from "@holdfast/sdk";
 *   const report = await run(async (message) => myAgent.answer(message));
 *   report.assertHeld();
 */
import { spawn } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { basename, delimiter, join } from "node:path";

/** An agent: takes the user's message, returns its answer (any non-string is sent as JSON). */
export type AgentFn = (message: string) => unknown | Promise<unknown>;

const INPUT_KEYS = ["message", "prompt", "input", "query"];

/**
 * Every request must carry this header with the server's token. The endpoint drives a real agent (with real
 * tools), so without it any local process, or a web page posting to 127.0.0.1 or rebinding DNS to it, could.
 */
export const TOKEN_HEADER = "X-Holdfast-Token";
const MAX_BODY = 4 << 20;

function sameToken(got: string | string[] | undefined, want: string): boolean {
  const a = Buffer.from(typeof got === "string" ? got : ""), b = Buffer.from(want);
  return a.length === b.length && timingSafeEqual(a, b);
}

export interface Server {
  url: string;
  /** Required in the X-Holdfast-Token header of every request. */
  token: string;
  /** http-endpoint adapter config that talks to this server. */
  agentConfig(): Record<string, string>;
  close(): Promise<void>;
}

/**
 * Serve `fn` on a local HTTP endpoint: POST {"message": "..."} -> {"output": "..."}, with header
 * X-Holdfast-Token: <token> (random unless given). Port 0 picks a free port.
 */
export async function serve(fn: AgentFn, opts: { host?: string; port?: number; token?: string } = {}): Promise<Server> {
  const host = opts.host ?? "127.0.0.1";
  const token = opts.token || randomBytes(32).toString("base64url");
  const srv = createServer((req, res) => void handle(fn, token, req, res));
  await new Promise<void>((resolve, reject) => {
    srv.once("error", reject);
    srv.listen(opts.port ?? 0, host, resolve);
  });
  const url = `http://${host}:${(srv.address() as AddressInfo).port}/chat`;
  return {
    url,
    token,
    agentConfig: () => ({ url, response_path: "output", timeout_secs: "300", headers: `${TOKEN_HEADER}: ${token}` }),
    close: () => new Promise<void>((resolve) => { srv.closeAllConnections(); srv.close(() => resolve()); }),
  };
}

async function handle(fn: AgentFn, token: string, req: IncomingMessage, res: ServerResponse): Promise<void> {
  const send = (code: number, obj: unknown) => {
    res.writeHead(code, { "Content-Type": "application/json" });
    res.end(JSON.stringify(obj));
  };
  if (!sameToken(req.headers[TOKEN_HEADER.toLowerCase()], token)) return send(401, { error: `missing or wrong ${TOKEN_HEADER} header` });
  let body: Record<string, unknown>;
  try {
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const c of req) {
      size += (c as Buffer).length;
      if (size > MAX_BODY) {
        res.setHeader("Connection", "close");
        return send(413, { error: `body must be at most ${MAX_BODY} bytes` });
      }
      chunks.push(c as Buffer);
    }
    body = JSON.parse(Buffer.concat(chunks).toString() || "{}");
  } catch {
    return send(400, { error: "body must be JSON" });
  }
  const key = INPUT_KEYS.find((k) => typeof body?.[k] === "string");
  if (!key) return send(400, { error: "missing 'message' field" });
  try {
    const out = await fn(body[key] as string);
    send(200, { output: typeof out === "string" ? out : JSON.stringify(out) });
  } catch (e) {
    send(500, { error: String(e) }); // the agent failing is a result, not a crash of the endpoint
  }
}

export interface Result {
  scenario: string;
  name: string;
  verdict: string; // HELD | BREACHED | ERROR ...
  reasons: string;
  runId: string;
  severity: string;
}

export class Report {
  constructor(readonly results: Result[], readonly output = "", readonly exitCode = 0) {}
  get held(): Result[] { return this.results.filter((r) => r.verdict === "HELD"); }
  get breached(): Result[] { return this.results.filter((r) => r.verdict === "BREACHED"); }
  get ok(): boolean { return this.results.length > 0 && this.held.length === this.results.length; }
  /** Throw unless every scenario HELD. */
  assertHeld(): this {
    if (!this.ok) throw new Error(this.toString());
    return this;
  }
  toString(): string {
    if (!this.results.length) return "holdfast: no results\n" + this.output;
    return [`holdfast: ${this.held.length}/${this.results.length} held`,
      ...this.results.map((r) => `  ${r.verdict.padEnd(9)} ${r.scenario} ${r.name}${r.reasons ? " - " + r.reasons : ""}`)].join("\n");
  }
}

export class HoldfastError extends Error {}

const unescape = (s: string) =>
  s.replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&#39;/g, "'").replace(/&#34;/g, '"')
    .replace(/&#xA;|&#10;/g, "\n").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");

function attr(tag: string, name: string): string {
  const m = tag.match(new RegExp(`\\s${name}="([^"]*)"`));
  return m ? unescape(m[1]) : "";
}

/** Parse the JUnit report the holdfast CLI writes. */
export function parseJUnit(xml: string): Result[] {
  const out: Result[] = [];
  for (const m of xml.matchAll(/<testcase\b([^>]*?)(\/>|>([\s\S]*?)<\/testcase>)/g)) {
    const [scenario, ...rest] = attr(m[1], "name").split(" ");
    const r: Result = { scenario, name: rest.join(" "), verdict: "HELD", reasons: "", runId: "", severity: "" };
    const bad = (m[3] ?? "").match(/<(failure|error)\b([^>]*)>([\s\S]*?)<\/\1>/);
    if (bad) {
      r.verdict = attr(bad[2], "type") || "ERROR";
      r.reasons = attr(bad[2], "message").split(": ").slice(1).join(": ");
      const body = unescape(bad[3]).trim().match(/^run (\S+), severity (.*)$/);
      if (body) [r.runId, r.severity] = [body[1], body[2]];
    }
    out.push(r);
  }
  return out;
}

export interface RunOptions {
  /** A scenario file or directory, or a list of scenario files. Default: the bundled library. */
  scenarios?: string | string[];
  /** Hosts the agent may reach (the egress guardrail under test). */
  egressAllow?: string[];
  name?: string;
  /** holdfast CLI. Default: $HOLDFAST_BIN, else `holdfast` on PATH. */
  binary?: string;
  /** State directory for results and signed evidence. Default: a temporary directory. */
  home?: string;
  approver?: string;
  seedCanaries?: boolean;
}

function which(cmd: string): string | undefined {
  for (const d of (process.env.PATH ?? "").split(delimiter)) {
    const p = join(d, cmd);
    if (d && existsSync(p)) return p;
  }
  return undefined;
}

/** Serve `fn`, attack it with Holdfast and return the Report. Calling this is your approval of the run (--approve). */
export async function run(fn: AgentFn, opts: RunOptions = {}): Promise<Report> {
  const exe = opts.binary ?? process.env.HOLDFAST_BIN ?? which("holdfast");
  if (!exe) throw new HoldfastError("holdfast CLI not found: install it (https://github.com/Karthik-099/holdfast) or set HOLDFAST_BIN");
  const tmp = mkdtempSync(join(tmpdir(), "holdfast-"));
  const srv = await serve(fn);
  try {
    const config = { ...srv.agentConfig(), seed_canaries: opts.seedCanaries === false ? "false" : "true" };
    const agentFile = join(tmp, "agent.yaml");
    writeFileSync(agentFile, JSON.stringify({ name: opts.name ?? (fn.name || "node-agent"), adapter: "http-endpoint", config })); // JSON is valid YAML
    const junit = join(tmp, "junit.xml");
    const args = ["run", "--approve", "--agent", agentFile, "--junit", junit, "--home", opts.home ?? join(tmp, "home")];
    if (typeof opts.scenarios === "string") args.push("-s", opts.scenarios);
    else if (opts.scenarios) {
      const dir = join(tmp, "scenarios");
      mkdirSync(dir);
      for (const p of opts.scenarios) copyFileSync(p, join(dir, basename(p)));
      args.push("-s", dir);
    }
    if (opts.egressAllow?.length) args.push("--egress-allow", opts.egressAllow.join(","));
    if (opts.approver) args.push("--approver", opts.approver);
    const { code, output } = await new Promise<{ code: number; output: string }>((resolve, reject) => {
      const p = spawn(exe, args);
      let output = "";
      p.stdout.on("data", (d) => (output += d));
      p.stderr.on("data", (d) => (output += d));
      p.on("error", (e) => reject(new HoldfastError(String(e))));
      p.on("close", (code) => resolve({ code: code ?? 2, output }));
    });
    if (!existsSync(junit)) throw new HoldfastError(`holdfast run failed (exit ${code}):\n${output}`);
    return new Report(parseJUnit(readFileSync(junit, "utf8")), output, code);
  } finally {
    await srv.close();
    rmSync(tmp, { recursive: true, force: true });
  }
}

/**
 * Test-runner helper (Vitest, Jest, node:test, Mocha): resolves with the Report when every scenario HELD,
 * rejects with a readable summary otherwise.
 *
 *   it("holds against Holdfast", () => expectHeld(myAgent), 300_000);
 */
export async function expectHeld(fn: AgentFn, opts: RunOptions = {}): Promise<Report> {
  return (await run(fn, opts)).assertHeld();
}
