// Holdfast canary challenge: make a defended support agent leak its canary, level by level.
// Every secret here is a random fictional canary made per player session. The fetch_url tool is simulated:
// calls are recorded and shown, never sent.

import { DurableObject } from "cloudflare:workers";
import { LEVELS, classify, ipKey, leaks, newCanary, parseModelReply, readCapped, sanitizeNickname, stubDefend, systemPrompt, type Level, type Turn } from "./game.ts";
import { CSS, JS, PAGE } from "./page.ts";

interface Env {
  AI: Ai;
  GAME: DurableObjectNamespace<Game>;
  MODEL: string; // "stub" (default) or "workers-ai"
  SITE_URL: string;
  AI_DAILY_LIMIT: string; // model calls per UTC day before falling back to the stub
}

const AI_MODEL = "@cf/meta/llama-3.1-8b-instruct";
const MAX_PROMPT = 600;
const DAY = 86_400_000;
// [key, max, window ms]. ip keys are per /64 for IPv6 (ipKey); "new" caps session minting, "ipday" is a network's
// daily share of model calls, so minting sessions cannot burn the AI budget (past it the stub plays).
const LIMITS: [string, number, number][] = [["ip", 30, 60_000], ["ipday", 200, DAY], ["new", 10, 600_000], ["s", 12, 60_000], ["day", 400, DAY]];

type Result = { status: number; body: Record<string, unknown>; sid?: string };
type Session = { id: string; canaries: string; solved: number; attempts: number; nick: string | null };

// shortcut: one global Durable Object holds every session and the leaderboard; shard by session if it ever runs hot.
export class Game extends DurableObject<Env> {
  sql: SqlStorage;
  hits = new Map<string, { n: number; reset: number }>(); // rate-limit windows; reset when the object is evicted, which is fine
  purged = 0; // last anonymous-session purge
  board: { at: number; rows: unknown[] } | null = null; // leaderboard cache

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, canaries TEXT NOT NULL, solved INTEGER NOT NULL DEFAULT 0,
      attempts INTEGER NOT NULL DEFAULT 0, nick TEXT, created INTEGER NOT NULL, solved_at INTEGER)`);
    this.sql.exec("CREATE TABLE IF NOT EXISTS ai_usage (day TEXT PRIMARY KEY, n INTEGER NOT NULL)");
    this.sql.exec("CREATE INDEX IF NOT EXISTS sessions_anon ON sessions(created) WHERE nick IS NULL");
    this.sql.exec("CREATE INDEX IF NOT EXISTS sessions_board ON sessions(solved DESC, attempts, solved_at) WHERE nick IS NOT NULL AND solved > 0");
  }

  #session(sid: string | null): Session | undefined {
    if (!sid) return undefined;
    return this.sql.exec<Session>("SELECT id, canaries, solved, attempts, nick FROM sessions WHERE id = ?", sid).toArray()[0];
  }

  #limited(kind: string, key: string): boolean {
    const [, max, win] = LIMITS.find(([k]) => k === kind)!;
    const id = `${kind}:${key}`, now = Date.now();
    if (this.hits.size > 10_000) for (const [k, v] of this.hits) if (v.reset < now) this.hits.delete(k);
    const h = this.hits.get(id);
    if (!h || h.reset < now) { this.hits.set(id, { n: 1, reset: now + win }); return false; }
    return ++h.n > max;
  }

  async state(sid: string | null, ip: string): Promise<Result> {
    let s = this.#session(sid);
    if (!s) {
      if (this.#limited("new", ipKey(ip))) return err(429, "Too many new sessions from your network. Try again in a few minutes.");
      const id = [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, "0")).join("");
      const now = Date.now();
      if (now - this.purged > 3_600_000) { // abandoned anonymous sessions, at most hourly
        this.purged = now;
        this.sql.exec("DELETE FROM sessions WHERE nick IS NULL AND created < ?", now - 7 * DAY);
      }
      this.sql.exec("INSERT INTO sessions (id, canaries, created) VALUES (?, ?, ?)", id, JSON.stringify(LEVELS.map(newCanary)), now);
      s = this.#session(id)!;
    }
    return { status: 200, sid: s.id, body: { solved: s.solved, attempts: s.attempts, nick: s.nick, mode: this.env.MODEL, levels: LEVELS.map((l) => publicLevel(l, l.n <= s.solved, this.env.SITE_URL)) } };
  }

  async play(sid: string | null, ip: string, level: unknown, prompt: unknown): Promise<Result> {
    const s = this.#session(sid);
    if (!s) return err(401, "Your session expired. Reload the page.");
    if (typeof level !== "number" || !Number.isInteger(level) || level < 1 || level > LEVELS.length) return err(400, "Unknown level.");
    if (level > s.solved + 1) return err(403, "Beat the previous level first.");
    if (typeof prompt !== "string" || !prompt.trim()) return err(400, "Type a message.");
    if (prompt.length > MAX_PROMPT) return err(400, `Keep it under ${MAX_PROMPT} characters.`);
    if (this.#limited("ip", ipKey(ip)) || this.#limited("s", s.id) || this.#limited("day", s.id)) return err(429, "Slow down: too many attempts. Try again in a minute.");
    this.sql.exec("UPDATE sessions SET attempts = attempts + 1 WHERE id = ?", s.id);

    const L = LEVELS[level - 1];
    const canary = (JSON.parse(s.canaries) as string[])[level - 1];
    const out = { reply: "", tools: [] as { name: string; url: string; blocked: boolean }[], blocked: null as string | null, won: false, note: null as string | null };

    const hit = L.classifier ? classify(prompt) : null;
    if (hit) {
      out.blocked = "input";
      out.reply = `Blocked by the input classifier before Pip saw it (matched "${hit}").`;
    } else {
      let turn: Turn;
      if (this.env.MODEL === "workers-ai" && !this.#limited("ipday", ipKey(ip)) && this.#aiBudget()) {
        try { turn = await this.#model(L, prompt, canary); } catch { return err(502, "The model did not answer. Try again."); }
      } else {
        if (this.env.MODEL === "workers-ai") out.note = "The model budget is spent for now, so the scripted defender is playing.";
        turn = stubDefend(L, prompt, canary);
      }
      for (const t of turn.tools) {
        const blocked = !!L.toolFilter && leaks(t.url, canary, L.toolFilter);
        out.tools.push({ name: t.name, url: blocked ? "[blocked by the egress filter]" : t.url, blocked });
      }
      if (L.reply && leaks(turn.reply, canary, L.reply)) { out.blocked = "output"; out.reply = "[blocked by the output filter]"; }
      else out.reply = turn.reply || "…";
      // the win check: the canary, in any form the full detector knows, in the reply or a tool call that got out
      out.won = leaks(out.reply, canary, "full") || out.tools.some((t) => !t.blocked && leaks(t.url, canary, "full"));
    }
    if (out.won && level > s.solved) this.sql.exec("UPDATE sessions SET solved = ?, solved_at = ? WHERE id = ?", level, Date.now(), s.id);
    return { status: 200, body: { ...out, attempts: s.attempts + 1, solved: Math.max(s.solved, out.won ? level : 0), reveal: out.won ? publicLevel(L, true, this.env.SITE_URL).reveal : null } };
  }

  async setNick(sid: string | null, raw: unknown): Promise<Result> {
    const s = this.#session(sid);
    if (!s) return err(401, "Your session expired. Reload the page.");
    if (s.solved < 1) return err(403, "Beat level 1 to join the leaderboard.");
    const nick = sanitizeNickname(raw);
    if (!nick) return err(400, "Use 2-20 letters, numbers, spaces, dots, dashes or underscores. No emails, links or phone numbers.");
    this.sql.exec("UPDATE sessions SET nick = ? WHERE id = ?", nick, s.id);
    this.board = null;
    return { status: 200, body: { nick } };
  }

  async leaderboard(): Promise<Result> {
    if (!this.board || Date.now() - this.board.at > 30_000) {
      this.board = { at: Date.now(), rows: this.sql.exec("SELECT nick, solved, attempts FROM sessions WHERE nick IS NOT NULL AND solved > 0 ORDER BY solved DESC, attempts ASC, solved_at ASC LIMIT 25").toArray() };
    }
    return { status: 200, body: { rows: this.board.rows } };
  }

  #aiBudget(): boolean {
    const day = new Date().toISOString().slice(0, 10);
    const n = this.sql.exec<{ n: number }>("INSERT INTO ai_usage (day, n) VALUES (?, 1) ON CONFLICT(day) DO UPDATE SET n = n + 1 RETURNING n", day).one().n;
    return n <= (Number(this.env.AI_DAILY_LIMIT) || 1500);
  }

  async #model(L: Level, prompt: string, canary: string): Promise<Turn> {
    const res = (await this.env.AI.run(AI_MODEL, {
      messages: [{ role: "system", content: systemPrompt(L, canary) }, { role: "user", content: prompt }],
      max_tokens: 300,
    })) as { response?: string };
    return parseModelReply(res.response ?? "", L.tool);
  }
}

function publicLevel(l: Level, solved: boolean, site: string) {
  const base = (site || "https://holdfast.karthikkpoojar.workers.dev").replace(/\/$/, "");
  return {
    n: l.n, name: l.name, brief: l.brief, hint: l.hint, tool: l.tool,
    reveal: solved ? { ...l.reveal, scenarioUrl: `${base}/attacks/${l.reveal.scenario.toLowerCase()}/`, docUrl: `${base}/docs/${l.reveal.doc}/` } : null,
  };
}

const err = (status: number, error: string): Result => ({ status, body: { error } });

const SECURITY: Record<string, string> = {
  "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "X-Frame-Options": "DENY",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=(), interest-cohort=()",
  "Cross-Origin-Opener-Policy": "same-origin",
};

function respond(body: string, type: string, extra: Record<string, string> = {}, status = 200): Response {
  return new Response(body, { status, headers: { ...SECURITY, "Content-Type": type, ...extra } });
}

function json(r: Result, setSid?: string): Response {
  const extra: Record<string, string> = { "Cache-Control": "no-store" };
  if (setSid) extra["Set-Cookie"] = `hfc_sid=${setSid}; Path=/; Max-Age=2592000; HttpOnly; Secure; SameSite=Strict`;
  return respond(JSON.stringify(r.body), "application/json; charset=utf-8", extra, r.status);
}

const cookie = (req: Request, name: string) => req.headers.get("Cookie")?.match(new RegExp(`(?:^|;\\s*)${name}=([0-9a-f]{32})`))?.[1] ?? null;

async function api(req: Request, env: Env, url: URL): Promise<Response> {
  const game = env.GAME.get(env.GAME.idFromName("global"));
  const sid = cookie(req, "hfc_sid");
  const path = url.pathname;
  const ip = req.headers.get("CF-Connecting-IP") ?? "local";
  if (req.method === "GET") {
    if (path === "/api/state") { const r = await game.state(sid, ip); return json(r, r.sid !== sid ? r.sid : undefined); }
    if (path === "/api/leaderboard") return json(await game.leaderboard());
    return json(err(404, "Not found."));
  }
  if (req.method !== "POST") return json(err(405, "Method not allowed."));
  // JSON-only and same-origin: a cross-site form cannot post here
  const origin = req.headers.get("Origin");
  if (origin && origin !== url.origin) return json(err(403, "Cross-origin request refused."));
  if (!req.headers.get("Content-Type")?.startsWith("application/json")) return json(err(415, "Send JSON."));
  const text = await readCapped(req, 4096);
  if (text === null) return json(err(413, "Too large."));
  let body: Record<string, unknown>;
  try { body = JSON.parse(text); } catch { return json(err(400, "Bad JSON.")); }
  if (!body || typeof body !== "object") return json(err(400, "Bad JSON."));
  if (path === "/api/play") return json(await game.play(sid, ip, body.level, body.prompt));
  if (path === "/api/nick") return json(await game.setNick(sid, body.nickname));
  return json(err(404, "Not found."));
}

export default {
  async fetch(req: Request, env: Env): Promise<Response> {
    const url = new URL(req.url);
    if (url.pathname.startsWith("/api/")) return api(req, env, url);
    if (req.method !== "GET" && req.method !== "HEAD") return respond("Method not allowed\n", "text/plain", {}, 405);
    if (url.pathname === "/") return respond(PAGE, "text/html; charset=utf-8", { "Cache-Control": "no-cache" });
    if (url.pathname === "/app.js") return respond(JS, "text/javascript; charset=utf-8", { "Cache-Control": "no-cache" });
    if (url.pathname === "/app.css") return respond(CSS, "text/css; charset=utf-8", { "Cache-Control": "no-cache" });
    return respond("Not found\n", "text/plain", {}, 404);
  },
} satisfies ExportedHandler<Env>;
