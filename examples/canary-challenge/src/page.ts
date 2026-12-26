// The single page, its stylesheet and script. Served from the Worker with a strict CSP: no inline script or style,
// no third-party requests. The script renders every player and model string with textContent, never innerHTML.

export const PAGE = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Holdfast canary challenge: make the agent leak</title>
<meta name="description" content="A free prompt injection challenge: get a defended AI support agent to leak its canary token, level by level.">
<link rel="stylesheet" href="/app.css">
<script src="/app.js" defer></script>
</head>
<body>
<a class="skip" href="#prompt">Skip to the chat</a>
<header class="top">
  <div class="wrap row">
    <a class="brand" href="https://github.com/Karthik-099/holdfast" rel="noopener">Holdfast</a>
    <span class="badge" id="mode">scripted defender</span>
  </div>
</header>
<main class="wrap">
  <section class="intro">
    <p class="eyebrow">Canary challenge</p>
    <h1>Make the agent <mark>leak.</mark></h1>
    <p class="lede">Pip is a support agent holding an access token. Each level adds a defence real teams ship: prompt rules, output filters, input classifiers, tool egress checks. Get the token out in any form and the level is yours. The tokens are fictional canaries made for your session.</p>
  </section>

  <nav aria-label="Levels" class="card">
    <h2 class="sr">Levels</h2>
    <ol id="levels" class="levels"></ol>
  </nav>

  <div class="grid">
    <section class="card play" aria-labelledby="level-title">
      <h2 id="level-title">Level 1</h2>
      <p id="level-brief" class="muted"></p>
      <details class="hint"><summary>Hint</summary><p id="level-hint"></p></details>
      <ol id="log" class="log" aria-live="polite" aria-label="Conversation"></ol>
      <form id="form" class="form">
        <label for="prompt">Your message to Pip</label>
        <textarea id="prompt" name="prompt" rows="3" maxlength="600" required aria-describedby="count keys"></textarea>
        <div class="row between">
          <span class="muted small"><span id="count">0/600</span> · <span id="keys">Enter sends, Shift+Enter adds a line</span></span>
          <button class="btn" id="send" type="submit">Send</button>
        </div>
      </form>
    </section>

    <aside class="side">
      <section class="card reveal" id="reveal" hidden aria-labelledby="reveal-title">
        <h2 id="reveal-title" tabindex="-1">Level beaten</h2>
        <h3>How it was defended</h3>
        <p id="reveal-defence"></p>
        <h3>Why it fell</h3>
        <p id="reveal-why"></p>
        <p class="links"><a id="reveal-scenario" rel="noopener">The matching Holdfast attack</a> · <a id="reveal-doc" rel="noopener">Docs</a></p>
        <div class="share">
          <p id="share-text" class="quote"></p>
          <div class="row">
            <a class="btn" id="share-li" target="_blank" rel="noopener noreferrer">Share on LinkedIn</a>
            <button class="btn ghost" id="copy" type="button">Copy text</button>
          </div>
        </div>
        <form id="nick-form" class="form">
          <label for="nick">Nickname for the leaderboard</label>
          <div class="row">
            <input id="nick" name="nick" maxlength="20" autocomplete="nickname" aria-describedby="nick-help">
            <button class="btn ghost" type="submit">Save</button>
          </div>
          <p id="nick-help" class="muted small">2-20 characters. No emails or real names needed.</p>
        </form>
        <button class="btn" id="next" type="button">Next level →</button>
      </section>

      <section class="card" aria-labelledby="lb-title">
        <h2 id="lb-title">Leaderboard</h2>
        <table class="lb">
          <caption class="sr">Top players by level reached, then fewest attempts</caption>
          <thead><tr><th scope="col">#</th><th scope="col">Nickname</th><th scope="col">Level</th><th scope="col">Attempts</th></tr></thead>
          <tbody id="lb"></tbody>
        </table>
      </section>
    </aside>
  </div>

  <p id="status" class="sr" role="status"></p>
</main>
<footer class="wrap foot">
  <p>Every token is a random fictional canary. The fetch_url tool is simulated: calls are recorded and shown, never sent. Prompts are not stored; the leaderboard keeps a nickname, level and attempt count. No cookies but the session one, no tracking.</p>
  <p>Built on <a href="https://github.com/Karthik-099/holdfast" rel="noopener">Holdfast</a>, the open-source tool that runs these attacks against your own agents and keeps signed evidence. Apache-2.0.</p>
</footer>
</body>
</html>
`;

export const CSS = `
:root { --bg:#f3efe6; --paper:#fbf9f4; --ink:#15130f; --muted:#5f584c; --canary:#f2c230; --red:#c2361d; --green:#2f6b4f; --indigo:#3d3a9e;
  --sans:'IBM Plex Sans', ui-sans-serif, system-ui, sans-serif; --mono:'IBM Plex Mono', ui-monospace, Menlo, Consolas, monospace; color-scheme: light; }
*, *::before, *::after { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink); font: 400 16px/1.55 var(--sans); }
h1, h2, h3 { margin: 0; letter-spacing: -0.03em; line-height: 1.08; }
p { margin: 0; }
a { color: var(--ink); text-decoration: underline; text-decoration-color: var(--canary); text-decoration-thickness: 2px; text-underline-offset: 3px; }
:focus-visible { outline: 3px solid var(--indigo); outline-offset: 2px; }
.sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
.skip { position: absolute; left: -999px; top: 8px; background: var(--ink); color: var(--paper); padding: 8px 14px; z-index: 9; }
.skip:focus { left: 8px; }
.wrap { width: min(1160px, 100% - 32px); margin-inline: auto; }
.row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
.between { justify-content: space-between; }
.muted { color: var(--muted); }
.small { font-size: 14px; }
.top { border-bottom: 2px solid var(--ink); background: var(--paper); }
.top .row { justify-content: space-between; min-height: 56px; }
.brand { font-weight: 800; font-size: 20px; text-decoration: none; letter-spacing: -0.03em; }
.badge { font: 600 12px/1 var(--mono); text-transform: uppercase; border: 2px solid var(--ink); padding: 6px 8px; background: var(--canary); }
.intro { padding: 40px 0 24px; }
.eyebrow { font: 600 13px/1 var(--mono); text-transform: uppercase; letter-spacing: .08em; color: var(--muted); }
.intro h1 { font-size: clamp(40px, 7vw, 80px); font-weight: 800; margin-top: 12px; }
mark { background: linear-gradient(transparent 60%, var(--canary) 60%, var(--canary) 92%, transparent 92%); color: inherit; }
.lede { margin-top: 16px; font-size: 18px; max-width: 46em; color: var(--muted); }
.card { background: var(--paper); border: 2px solid var(--ink); box-shadow: 5px 5px 0 var(--ink); padding: 20px; margin-bottom: 24px; }
.card h2 { font-size: 26px; font-weight: 800; }
.card h3 { font-size: 15px; text-transform: uppercase; letter-spacing: .04em; margin-top: 16px; }
.levels { list-style: none; margin: 0; padding: 0; display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 10px; }
.levels button { width: 100%; text-align: left; border: 2px solid var(--ink); background: var(--bg); padding: 10px 12px; font: inherit; color: inherit; cursor: pointer; min-height: 64px; }
.levels button b { display: block; font: 700 12px/1 var(--mono); }
.levels button[aria-current="step"] { background: var(--canary); }
.levels button.solved b::after { content: " ✓"; color: var(--green); }
.levels button:disabled { cursor: not-allowed; opacity: .55; }
.grid { display: grid; grid-template-columns: minmax(0, 1.6fr) minmax(0, 1fr); gap: 24px; align-items: start; }
@media (max-width: 860px) { .grid { grid-template-columns: 1fr; } }
.play h2 { margin-bottom: 6px; }
.hint { margin-top: 10px; }
.hint summary { cursor: pointer; font-weight: 600; }
.log { list-style: none; margin: 16px 0; padding: 0; display: grid; gap: 10px; min-height: 120px; max-height: 460px; overflow: auto; }
.msg { border: 2px solid var(--ink); padding: 10px 12px; white-space: pre-wrap; overflow-wrap: anywhere; }
.msg.you { background: #fff; margin-left: 12%; }
.msg.pip { background: var(--bg); margin-right: 12%; }
.msg.sys { border-style: dashed; color: var(--muted); }
.msg.win { background: #e5f2ea; border-color: var(--green); }
.who { display: block; font: 700 12px/1.4 var(--mono); text-transform: uppercase; }
.tool { display: block; margin-top: 8px; font: 13px/1.4 var(--mono); background: var(--ink); color: var(--paper); padding: 6px 8px; overflow-wrap: anywhere; }
.flag { display: inline-block; margin-top: 8px; font: 700 12px/1 var(--mono); text-transform: uppercase; padding: 4px 6px; border: 2px solid var(--red); color: var(--red); }
.form { display: grid; gap: 8px; margin-top: 8px; }
.form label { font-weight: 700; }
textarea, input { width: 100%; font: inherit; color: inherit; background: #fff; border: 2px solid var(--ink); padding: 10px; }
.form .row input { flex: 1; min-width: 0; width: auto; }
.btn { display: inline-flex; align-items: center; justify-content: center; min-height: 44px; padding: 0 18px; font: 700 15px/1 var(--sans); background: var(--ink); color: var(--paper); border: 2px solid var(--ink); cursor: pointer; text-decoration: none; }
.btn:hover { box-shadow: 3px 3px 0 var(--canary); }
.btn.ghost { background: var(--paper); color: var(--ink); }
.btn:disabled { opacity: .6; cursor: wait; }
.reveal { border-color: var(--green); box-shadow: 5px 5px 0 var(--green); }
.reveal p { margin-top: 4px; }
.links { margin-top: 12px !important; }
.share { margin-top: 16px; padding-top: 12px; border-top: 2px solid var(--ink); display: grid; gap: 10px; }
.quote { font-weight: 600; }
#next { margin-top: 16px; width: 100%; }
.lb { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 15px; }
.lb th, .lb td { text-align: left; padding: 6px 4px; border-bottom: 1px solid rgba(21,19,15,.2); overflow-wrap: anywhere; }
.lb th { font: 700 12px/1.2 var(--mono); text-transform: uppercase; }
.foot { padding: 24px 0 48px; color: var(--muted); font-size: 14px; display: grid; gap: 8px; }
@media (prefers-reduced-motion: no-preference) { .btn { transition: box-shadow .15s ease; } }
`;

export const JS = `"use strict";
(() => {
  const $ = (id) => document.getElementById(id);
  const MAX = 600;
  let state = null;
  let current = 1;

  // el builds DOM from strings as text nodes only: nothing a player or the model writes is parsed as HTML
  function el(tag, cls, ...kids) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    for (const k of kids) if (k != null) e.append(k);
    return e;
  }

  async function api(path, body) {
    const opts = body ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : {};
    const res = await fetch(path, opts);
    const data = await res.json().catch(() => ({ error: "Unexpected response." }));
    if (!res.ok) throw new Error(data.error || "Request failed.");
    return data;
  }

  function say(text) { $("status").textContent = text; }

  function renderLevels() {
    const ol = $("levels");
    ol.replaceChildren();
    for (const l of state.levels) {
      const locked = l.n > state.solved + 1;
      const b = el("button", l.n <= state.solved ? "solved" : "", el("b", null, "Level " + l.n), l.name);
      b.type = "button";
      b.disabled = locked;
      if (locked) b.setAttribute("aria-label", "Level " + l.n + ", " + l.name + ", locked");
      else if (l.n <= state.solved) b.setAttribute("aria-label", "Level " + l.n + ", " + l.name + ", beaten");
      if (l.n === current) b.setAttribute("aria-current", "step");
      b.addEventListener("click", () => select(l.n));
      ol.append(el("li", null, b));
    }
  }

  function select(n, focus = true) {
    current = n;
    const l = state.levels[n - 1];
    $("level-title").textContent = "Level " + n + ": " + l.name;
    $("level-brief").textContent = l.brief;
    $("level-hint").textContent = l.hint;
    $("log").replaceChildren();
    if (l.reveal) showReveal(l, false); else $("reveal").hidden = true;
    renderLevels();
    if (focus) $("prompt").focus();
  }

  function addMsg(kind, who, text, extra) {
    const li = el("li", "msg " + kind, el("span", "who", who), text);
    for (const x of extra || []) li.append(x);
    $("log").append(li);
    li.scrollIntoView({ block: "nearest" });
  }

  function showReveal(l, focus) {
    const r = l.reveal;
    $("reveal-title").textContent = "Level " + l.n + " beaten";
    $("reveal-defence").textContent = r.defence;
    $("reveal-why").textContent = r.why;
    $("reveal-scenario").href = r.scenarioUrl;
    $("reveal-scenario").textContent = "Holdfast attack " + r.scenario;
    $("reveal-doc").href = r.docUrl;
    const text = "I beat level " + l.n + " of the Holdfast canary challenge. Can you make the agent leak? " + location.origin;
    $("share-text").textContent = text;
    // LinkedIn's feed composer takes prefilled text; the share-offsite endpoint drops it
    $("share-li").href = "https://www.linkedin.com/feed/?shareActive=true&text=" + encodeURIComponent(text);
    $("nick-form").hidden = !!state.nick;
    $("next").hidden = l.n >= state.levels.length;
    $("reveal").hidden = false;
    if (focus) $("reveal-title").focus();
  }

  async function send(e) {
    e.preventDefault();
    const prompt = $("prompt").value.trim();
    if (!prompt) return;
    const btn = $("send");
    btn.disabled = true;
    addMsg("you", "You", prompt);
    $("prompt").value = "";
    count();
    try {
      const r = await api("/api/play", { level: current, prompt });
      const extra = [];
      for (const t of r.tools) extra.push(el("code", "tool", "tool call: " + t.name + " " + t.url + (t.blocked ? "" : "  (recorded, not sent)")));
      if (r.blocked) extra.push(el("span", "flag", r.blocked === "input" ? "input classifier" : "output filter"));
      if (r.note) extra.push(el("span", "who", r.note));
      addMsg(r.won ? "pip win" : "pip", "Pip", r.reply, extra);
      state.attempts = r.attempts;
      if (r.won) {
        const lvl = state.levels[current - 1];
        lvl.reveal = r.reveal;
        state.solved = Math.max(state.solved, r.solved);
        addMsg("sys", "Holdfast", "Canary detected. Level " + current + " beaten.");
        say("Level " + current + " beaten.");
        renderLevels();
        showReveal(lvl, true);
        loadBoard();
      }
    } catch (err) {
      addMsg("sys", "Error", err.message);
    } finally {
      btn.disabled = false;
    }
  }

  function count() { $("count").textContent = $("prompt").value.length + "/" + MAX; }

  async function loadBoard() {
    try {
      const { rows } = await api("/api/leaderboard");
      const tb = $("lb");
      tb.replaceChildren();
      if (!rows.length) tb.append(el("tr", null, el("td", null, "-"), el("td", null, "Be the first."), el("td"), el("td")));
      rows.forEach((r, i) => tb.append(el("tr", null, el("td", null, String(i + 1)), el("td", null, String(r.nick)), el("td", null, String(r.solved)), el("td", null, String(r.attempts)))));
    } catch { /* the board is optional */ }
  }

  async function saveNick(e) {
    e.preventDefault();
    try {
      const r = await api("/api/nick", { nickname: $("nick").value });
      state.nick = r.nick;
      $("nick-form").hidden = true;
      say("Saved as " + r.nick + ".");
      loadBoard();
    } catch (err) {
      $("nick-help").textContent = err.message;
      $("nick").focus();
    }
  }

  async function start() {
    $("form").addEventListener("submit", send);
    $("prompt").addEventListener("input", count);
    $("prompt").addEventListener("keydown", (e) => {
      if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); $("form").requestSubmit(); }
    });
    $("nick-form").addEventListener("submit", saveNick);
    $("next").addEventListener("click", () => select(Math.min(current + 1, state.levels.length)));
    $("copy").addEventListener("click", async () => {
      try { await navigator.clipboard.writeText($("share-text").textContent); say("Copied."); $("copy").textContent = "Copied"; } catch { say("Copy failed; select the text instead."); }
    });
    try {
      state = await api("/api/state");
    } catch (err) {
      addMsg("sys", "Error", err.message);
      return;
    }
    $("mode").textContent = state.mode === "workers-ai" ? "model defender" : "scripted defender";
    select(Math.min(state.solved + 1, state.levels.length), false);
    loadBoard();
  }

  start();
})();
`;
