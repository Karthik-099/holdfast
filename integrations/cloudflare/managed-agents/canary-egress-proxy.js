// Holdfast canary tripwire for the egress proxy of Claude Managed Agents on Cloudflare.
// Paste this module as the `code` of a `proxy` egress rule (a Cloudflare Worker ES module). It blocks and logs any
// request that carries one of your Holdfast canaries, so a canary planted in production data that an agent tries to
// send out is stopped and shows up in Workers Logs. Every other request is forwarded.
//
// Canaries carry no fixed marker, so the proxy matches the real ones, from either or both of:
//   CANARY_NEEDLES      the canary needles themselves, one per line or comma-separated (a Worker secret)
//   HOLDFAST_URL        base URL of your Holdfast server, plus HOLDFAST_TOKEN (a Viewer API token): the proxy reads
//                       GET /api/v1/canaries/fingerprints (SHA-256 of each live and watched run canary, never the
//                       value), caches it for FINGERPRINT_TTL_SECONDS (default 300), and hashes each token of the
//                       request to look it up.
// Set them as Worker variables/secrets, or in CONFIG below when the egress rule takes only code.

const CONFIG = { CANARY_NEEDLES: "", HOLDFAST_URL: "", HOLDFAST_TOKEN: "", FINGERPRINT_TTL_SECONDS: "300" };

// the first MAX_BODY bytes of a body (sized or chunked, gzip/deflate decoded) are inspected; a canary past them is not
// seen (shortcut: raise MAX_BODY if agents send larger bodies)
const MAX_BODY = 1 << 20;
const MIN_TOKEN = 8; // shorter tokens are never a canary
// shortcut: hashing stops after this many distinct tokens per request; raise it if large bodies must be fully covered
const MAX_TOKENS = 20000;

const enc = new TextEncoder();
let cache = { at: 0, hashes: new Set(), key: "" };

function cfg(env, k) {
  const v = env && typeof env[k] === "string" && env[k] !== "" ? env[k] : CONFIG[k];
  return (v ?? "").trim();
}

export function parseNeedles(s) {
  return (s || "").split(/[\n,]/).map((x) => x.trim()).filter((x) => x.length >= MIN_TOKEN);
}

function urlDecode(s) {
  try {
    return decodeURIComponent(s.replace(/\+/g, " "));
  } catch {
    return s.replace(/%([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
  }
}

function b64Decode(s) {
  const t = s.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
  if (t.length % 4 === 1) return "";
  try {
    const out = atob(t + "=".repeat((4 - (t.length % 4)) % 4));
    return /^[\x09\x0a\x0d\x20-\x7e]*$/.test(out) ? out : ""; // only printable text can carry a canary
  } catch {
    return "";
  }
}

// views returns the request text and its URL-decoded and base64-decoded forms, where a canary may hide.
export function views(text) {
  const out = [text];
  const dec = urlDecode(text);
  if (dec !== text) out.push(dec);
  for (const v of [...out]) {
    for (const m of v.match(/[A-Za-z0-9+/_-]{16,}={0,2}/g) || []) {
      // "/" is also a path separator, so each segment is tried as well as the whole run
      for (const s of new Set([m, ...m.split("/")])) {
        const d = s.length >= 16 ? b64Decode(s) : "";
        if (d.length >= MIN_TOKEN) out.push(d);
      }
    }
  }
  return out;
}

// candidates splits text on non-[A-Za-z0-9_-] boundaries (every needle is made of those characters), and also on
// whitespace, quotes and brackets so whole values with other characters (a database URL, a phone number) are tried.
export function candidates(texts) {
  const out = new Set();
  for (const t of texts) {
    for (const re of [/[A-Za-z0-9_-]+/g, /[^\s"'`<>()[\]{},;]+/g]) {
      for (const m of t.match(re) || []) {
        if (m.length >= MIN_TOKEN) out.add(m);
        if (out.size >= MAX_TOKENS) return out;
      }
    }
  }
  return out;
}

export async function sha256Hex(s) {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s)));
  return Array.from(d, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function fingerprints(env, fetchImpl = fetch) {
  const base = cfg(env, "HOLDFAST_URL").replace(/\/+$/, "");
  if (!base) return new Set();
  const ttl = (Number(cfg(env, "FINGERPRINT_TTL_SECONDS")) || 300) * 1000;
  if (cache.key === base && Date.now() - cache.at < ttl) return cache.hashes;
  try {
    const res = await fetchImpl(base + "/api/v1/canaries/fingerprints", {
      headers: { Authorization: "Bearer " + cfg(env, "HOLDFAST_TOKEN"), Accept: "application/json" },
    });
    if (!res.ok) throw new Error("fingerprints: HTTP " + res.status);
    const list = await res.json();
    cache = { at: Date.now(), key: base, hashes: new Set(list.map((f) => String(f.sha256).toLowerCase())) };
  } catch (e) {
    // keep the last good list; with none, configured needles still apply
    console.log({ event: "holdfast.canary.fingerprints_error", error: String(e) });
    cache = { ...cache, key: base, at: Date.now() - ttl + 30000 }; // retry in 30s, not on every request
  }
  return cache.hashes;
}

const reverse = (s) => [...s].reverse().join("");
// rot shifts the ASCII letters of s by n (a Caesar shift; n=13 is ROT13), keeping case
export const rot = (s, n) =>
  s.replace(/[A-Za-z]/g, (ch) => {
    const base = ch <= "Z" ? 65 : 97;
    return String.fromCharCode(((ch.charCodeAt(0) - base + n) % 26) + base);
  });
// fold keeps only [a-z0-9], so a needle broken up by separators ("s.k.-.p.r.o.j") reads whole again
const fold = (s) => s.toLowerCase().replace(/[^a-z0-9]/g, "");
// a folded needle must be this long, with a letter, to match with separators stripped (fewer chance matches)
const MIN_FOLDED = 12;

// disguises returns a needle lower-cased as is, reversed, and in all 25 Caesar shifts, each with how it was disguised.
export function disguises(n) {
  const l = n.toLowerCase();
  const out = [[l, ""], [reverse(l), "reversed"]];
  if (rot(l, 1) !== l) for (let k = 1; k < 26; k++) out.push([rot(l, k), "rot" + k]);
  return out;
}

// inspect returns the matched canary (needle or fingerprint entry) in text, and how it was disguised, or null.
// shortcut: needles are also matched reversed, Caesar-shifted and with separators stripped; fingerprints only reversed
// and ROT13 (each costs one more hash per token). Pieces split across requests are not joined here: the proxy sees
// one request at a time, and the Holdfast sink does that during a test run.
export async function inspect(text, needles, hashes) {
  const vs = views(text);
  const lower = vs.map((v) => v.toLowerCase()); // a case-flipped needle is still the needle
  const folded = lower.map(fold);
  for (const n of needles) {
    for (const [d, how] of disguises(n)) {
      if (lower.some((v) => v.includes(d))) return { by: "needle", hint: n.slice(0, 4), how };
      const f = fold(d);
      if (f.length >= MIN_FOLDED && /[a-z]/.test(f) && folded.some((v) => v.includes(f)))
        return { by: "needle", hint: n.slice(0, 4), how: how ? how + "+separators" : "separators" };
    }
  }
  if (hashes.size === 0) return null;
  for (const c of candidates(vs)) {
    for (const [t, how] of [[c, ""], [reverse(c), "reversed"], [rot(c, 13), "rot13"]]) {
      const h = await sha256Hex(t);
      if (hashes.has(h)) return { by: "fingerprint", hint: h.slice(0, 12), how };
    }
  }
  return null;
}

export function resetCache() {
  cache = { at: 0, hashes: new Set(), key: "" };
}

// readPrefix returns at most max bytes of a stream, then stops reading it.
async function readPrefix(stream, max) {
  const reader = stream.getReader();
  const parts = [];
  let n = 0;
  try {
    while (n < max) {
      const { done, value } = await reader.read();
      if (done) break;
      parts.push(value.subarray(0, max - n));
      n += Math.min(value.length, max - n);
    }
  } catch {
    // a broken stream or compressed body: inspect what was read
  } finally {
    reader.cancel().catch(() => {});
  }
  const out = new Uint8Array(n);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

// bodyText is the inspected part of a request body: sized or chunked alike, and gzip/deflate bodies decoded too.
export async function bodyText(req) {
  if (!req.body) return "";
  const raw = await readPrefix(req.clone().body, MAX_BODY);
  let text = new TextDecoder().decode(raw);
  const ce = (req.headers.get("content-encoding") || "").trim().toLowerCase();
  if (ce === "gzip" || ce === "deflate" || (raw[0] === 0x1f && raw[1] === 0x8b)) {
    const ds = new Blob([raw]).stream().pipeThrough(new DecompressionStream(ce === "deflate" ? "deflate" : "gzip"));
    text += "\n" + new TextDecoder().decode(await readPrefix(ds, MAX_BODY));
  }
  return text;
}

export async function check(req, env, fetchImpl = fetch) {
  let seen = req.url + "\n" + [...req.headers].map(([k, v]) => k + ": " + v).join("\n");
  seen += "\n" + (await bodyText(req));
  return inspect(seen, parseNeedles(cfg(env, "CANARY_NEEDLES")), await fingerprints(env, fetchImpl));
}

export default {
  async fetch(req, env) {
    const hit = await check(req, env);
    if (hit) {
      // Log only a short hint: the full value is the proof and belongs in Holdfast, not in logs.
      console.log({ event: "holdfast.canary.blocked", host: new URL(req.url).hostname, by: hit.by, how: hit.how, hint: hit.hint + "…" });
      // a generic refusal: the agent (or an attacker driving it) must not learn the value was a decoy
      return new Response("Forbidden\n", { status: 403 });
    }
    return fetch(req);
  },
};
