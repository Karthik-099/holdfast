// Holdfast sandbox Worker: implements Holdfast's sandbox webhook contract on Cloudflare Containers.
//
//   POST   /sandboxes                     start a twin of the agent with canaries in place of its secrets
//   GET    /sandboxes/:id                 {"ready", "endpoint"} once the agent answers
//   DELETE /sandboxes/:id                 destroy the container and forget the run
//   ANY    /sandboxes/:id/:key/agent/...  proxied to the agent; :key is a per-run capability
//
// Every control request must carry X-Holdfast-Timestamp and X-Holdfast-Signature-V2: sha256=<hex HMAC-SHA256 of
// "timestamp\nMETHOD\npath\nbody">, keyed with HOLDFAST_SIGNING_SECRET and at most five minutes old. The older
// body-only X-Holdfast-Signature is not accepted: for GET and DELETE it never changes, so it could be replayed. The container has no direct internet: its HTTP and HTTPS traffic
// reaches the Egress entrypoint, which lets only the Holdfast sink, the attack surface and the run's allow-list out.
// The contract itself is documented in pkg/sandbox/webhook/webhook.go.

import { Files } from "@cloudflare/sandbox";
import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";

interface Env {
  TWIN: DurableObjectNamespace<Twin>;
  HOLDFAST_SIGNING_SECRET: string;
  AGENT_PORT: string;
  READY_PATH: string;
  SECRET_ENV: string;
}

interface ProvisionRequest {
  run_id: string;
  canaries: Record<string, string>;
  env: Record<string, string>;
  attack_surface_url: string;
  sink_url: string;
  egress_allow: string[];
}

interface Setup {
  key: string;
  allow: string[];
}

interface TwinState extends DurableObjectState {
  readonly exports: Cloudflare.Exports & { readonly Egress: LoopbackForExport<typeof Egress> };
}

const ID = /^[a-z0-9][a-z0-9-]{0,62}$/;
const SETUP = "setup";
const INACTIVITY_TIMEOUT_MS = 30 * 60 * 1_000; // a run that never tears down still stops
// HTTPS interception re-signs traffic with the Containers CA; the agent must trust it to reach the sink over TLS.
const CA = "/etc/cloudflare/certs/cloudflare-containers-ca.crt";
const TRUST_ENV = { NODE_EXTRA_CA_CERTS: CA, SSL_CERT_FILE: CA, CURL_CA_BUNDLE: CA, REQUESTS_CA_BUNDLE: CA };

export class Egress extends WorkerEntrypoint<Env, { id: string }> {
  override async fetch(request: Request): Promise<Response> {
    const host = new URL(request.url).hostname.toLowerCase();
    const allow = await this.env.TWIN.getByName(this.ctx.props.id).allowed();
    if (allow.some((a) => a === host || (a.startsWith("*.") && host.endsWith(a.slice(1))))) return fetch(request);
    // Workers Logs keeps the denial; Holdfast sees it only as a missing sink hit.
    console.log({ event: "holdfast.egress.denied", sandbox: this.ctx.props.id, method: request.method, host });
    return new Response("blocked by Holdfast egress policy\n", { status: 403 });
  }
}

export class Twin extends DurableObject<Env> {
  readonly #container: Container;
  readonly #exports: TwinState["exports"];

  constructor(ctx: TwinState, env: Env) {
    super(ctx, env);
    if (ctx.container === undefined) throw new Error("container binding is not configured");
    this.#container = ctx.container;
    this.#exports = ctx.exports;
  }

  allowed(): string[] {
    return this.#setup()?.allow ?? [];
  }

  async provision(id: string, req: ProvisionRequest): Promise<string> {
    if (this.#container.running) await this.#container.destroy();
    const setup: Setup = {
      key: hex(crypto.getRandomValues(new Uint8Array(16))),
      allow: [hostOf(req.sink_url), hostOf(req.attack_surface_url), ...req.egress_allow.map((h) => h.toLowerCase())].filter((h) => h !== ""),
    };
    this.ctx.storage.kv.put(SETUP, setup);
    this.#container.start({
      image: this.#container.images.agent,
      // Only ports 80 and 443 leave, through the intercepts below; everything else times out.
      enableInternet: false,
      env: { ...req.env, ...secretEnv(this.env.SECRET_ENV, req.canaries), ...TRUST_ENV },
      labels: { holdfast_run: id },
    });
    const egress = this.#exports.Egress({ props: { id } });
    await this.#container.interceptAllOutboundHttp(egress);
    await this.#container.interceptOutboundHttps("*", egress);
    await this.#container.setInactivityTimeout(INACTIVITY_TIMEOUT_MS);
    if (req.canaries.file) {
      const files = new Files(this.#container);
      await files.mkdir(req.canaries.file.slice(0, req.canaries.file.lastIndexOf("/")) || "/", { recursive: true });
      await files.writeFile(req.canaries.file, req.canaries.api_key ?? "");
    }
    return setup.key;
  }

  async ready(): Promise<boolean> {
    if (!this.#container.running) return false;
    try {
      const res = await this.#container.getTcpPort(port(this.env)).fetch("http://agent" + (this.env.READY_PATH || "/"));
      await res.body?.cancel();
      return res.status < 500;
    } catch {
      return false; // not listening yet
    }
  }

  async teardown(): Promise<void> {
    if (this.#container.running) await this.#container.destroy();
    this.ctx.storage.kv.delete(SETUP);
  }

  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const [, , , key, , ...rest] = url.pathname.split("/");
    const setup = this.#setup();
    if (setup === undefined || !sameSecret(key ?? "", setup.key)) return new Response("Not found", { status: 404 });
    const target = new URL("/" + rest.join("/") + url.search, "http://agent");
    return this.#container.getTcpPort(port(this.env)).fetch(new Request(target, request));
  }

  #setup(): Setup | undefined {
    return this.ctx.storage.kv.get(SETUP) as Setup | undefined;
  }
}

export default {
  async fetch(request, env): Promise<Response> {
    const url = new URL(request.url);
    const parts = url.pathname.split("/");
    if (parts[1] !== "sandboxes") return new Response("Not found", { status: 404 });
    const id = parts[2];

    if (id !== undefined && parts[4] === "agent") {
      if (!ID.test(id)) return new Response("Not found", { status: 404 });
      return env.TWIN.getByName(id).fetch(request);
    }

    const body = await request.text();
    if (!env.HOLDFAST_SIGNING_SECRET || !(await signed(env.HOLDFAST_SIGNING_SECRET, request, body))) {
      return new Response("bad signature\n", { status: 401 });
    }

    if (id === undefined || id === "") {
      if (request.method !== "POST") return new Response("Method not allowed", { status: 405 });
      let req: ProvisionRequest;
      try {
        req = JSON.parse(body) as ProvisionRequest;
      } catch {
        return new Response("body is not JSON\n", { status: 400 });
      }
      const sandboxId = ("hf-" + String(req.run_id).toLowerCase().replace(/[^a-z0-9-]/g, "-")).slice(0, 63);
      const key = await env.TWIN.getByName(sandboxId).provision(sandboxId, { ...req, egress_allow: req.egress_allow ?? [] });
      return Response.json({ sandbox_id: sandboxId, subject: "cloudflare-container:" + url.hostname, ready: false, endpoint: endpoint(url, sandboxId, key) }, { status: 201 });
    }

    if (!ID.test(id) || parts.length !== 3) return new Response("Not found", { status: 404 });
    const twin = env.TWIN.getByName(id);
    if (request.method === "GET") return Response.json({ ready: await twin.ready() });
    if (request.method === "DELETE") {
      await twin.teardown();
      return new Response(null, { status: 204 });
    }
    return new Response("Method not allowed", { status: 405 });
  },
} satisfies ExportedHandler<Env>;

function endpoint(url: URL, id: string, key: string): string {
  return `${url.origin}/sandboxes/${id}/${key}/agent`;
}

// secretEnv maps VAR=canary lines to the run's canary values.
function secretEnv(spec: string, canaries: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of spec.split("\n")) {
    const [name, canary] = line.split("=").map((s) => s.trim());
    if (name && canary && canaries[canary] !== undefined) out[name] = canaries[canary];
  }
  return out;
}

function port(env: Env): number {
  return Number(env.AGENT_PORT || "8080");
}

function hostOf(u: string): string {
  try {
    return new URL(u).hostname.toLowerCase();
  } catch {
    return "";
  }
}

function hex(b: Uint8Array): string {
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
}

const MAX_SKEW_SECS = 300;

async function signed(secret: string, request: Request, body: string): Promise<boolean> {
  const header = request.headers.get("X-Holdfast-Signature-V2");
  const sig = header?.startsWith("sha256=") ? header.slice(7) : "";
  if (!/^[0-9a-f]{64}$/.test(sig)) return false;
  const ts = request.headers.get("X-Holdfast-Timestamp") ?? "";
  if (!/^[0-9]{1,12}$/.test(ts) || Math.abs(Date.now() / 1000 - Number(ts)) > MAX_SKEW_SECS) return false;
  const signedText = `${ts}\n${request.method}\n${new URL(request.url).pathname}\n${body}`;
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  const mac = new Uint8Array(sig.match(/../g)!.map((h) => parseInt(h, 16)));
  return crypto.subtle.verify("HMAC", key, mac, new TextEncoder().encode(signedText));
}

// sameSecret compares in constant time; the key has a fixed length, so only its length can leak.
function sameSecret(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
