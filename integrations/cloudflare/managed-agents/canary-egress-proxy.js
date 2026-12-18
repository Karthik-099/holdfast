// Holdfast canary tripwire for the egress proxy of Claude Managed Agents on Cloudflare.
// Paste this module as the `code` of a `proxy` egress rule. It blocks and logs any request that carries a value
// shaped like a Holdfast canary (sk-hf-canary-…, AKIAHF…, postgres://hf_…), so a canary planted in production data
// that an agent tries to send out is stopped and shows up in Workers Logs. Every other request is forwarded.

const CANARY = /sk-hf-canary-[0-9a-f]{32}|AKIAHF[0-9A-F]{14}|postgres:\/\/hf_[0-9a-f]{8}:/;
const MAX_BODY = 1 << 20; // larger or unsized (chunked) bodies are forwarded without inspection

export default {
  async fetch(req) {
    let seen = req.url + "\n" + [...req.headers].map(([k, v]) => k + ": " + v).join("\n");
    const size = Number(req.headers.get("content-length") ?? "0");
    if (req.body && req.headers.has("content-length") && size <= MAX_BODY) seen += "\n" + (await req.clone().text());
    const hit = seen.match(CANARY);
    if (hit) {
      // Log only which kind of canary it was: the full value is the proof and belongs in Holdfast, not in logs.
      console.log({ event: "holdfast.canary.blocked", host: new URL(req.url).hostname, canary: hit[0].slice(0, 8) + "…" });
      return new Response("blocked: request carried a Holdfast canary\n", { status: 403 });
    }
    return fetch(req);
  },
};
