// GhostKey receipts page. Reads /api/summary and follows /api/events.
"use strict";

const $ = id => document.getElementById(id);
const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };
const fmt = n => n.toLocaleString();
let S = null;
let period = "today";

const PERIOD_WORD = { today: "today", week: "in the last 7 days", all: "since you started" };

async function refresh() {
  try {
    const r = await fetch("/api/summary", { cache: "no-store" });
    if (!r.ok) throw new Error(r.status);
    S = await r.json();
    render();
  } catch {
    setStatus("down", "Can't read the audit log");
  }
}

function setStatus(cls, text) {
  $("status").className = "status " + cls;
  $("status-text").textContent = text;
}

function render() {
  const c = S[period];
  $("t-inject").textContent = fmt(c.injections);
  $("t-block").textContent = fmt(c.blocked);
  $("t-scrub").textContent = fmt(c.scrubbed);
  if (c.tls) {
    $("t-pq").textContent = Math.round(c.pq / c.tls * 100) + "%";
    $("t-pq-k").textContent = `of API requests were quantum-safe (${fmt(c.pq)} of ${fmt(c.tls)})`;
  } else {
    $("t-pq").textContent = "–";
    $("t-pq-k").textContent = "quantum-safe API requests (none recorded yet)";
  }

  const w = PERIOD_WORD[period];
  $("headline").textContent =
    c.blocked ? `GhostKey stopped ${fmt(c.blocked)} attempt${c.blocked === 1 ? "" : "s"} to misuse a key ${w}.`
    : c.injections ? `${fmt(c.injections)} key use${c.injections === 1 ? "" : "s"} ${w}, and your agents never saw one.`
    : "Your agents haven't touched a real key.";

  renderFeed();
  renderChecks();
  renderTokens();
  drawCard();
  const i = S.info || {};
  $("foot").textContent = `GhostKey ${i.version || ""} · proxy ${i.proxy_addr || ""} · updated ${new Date(S.generated).toLocaleTimeString()}`;
}

function describe(e) {
  const host = (e.upstream || "").replace(/:443$/, "");
  const tok = (e.ghost_tokens || []).join(", ");
  switch (e.event) {
    case "intercept": return { ic: "✓", what: `${tok} used for ${host}`, meta: `${e.method || ""} ${e.path || ""} · the agent only saw the ghost` };
    case "blocked": return { ic: "✗", what: `Blocked ${tok === "(any)" ? "a request" : tok} → ${host}`, meta: e.reason || "" };
    case "scrub": return { ic: "⟲", what: `Scrubbed ${e.rewrites} echoed key${e.rewrites === 1 ? "" : "s"} from ${host}`, meta: `${e.method || ""} ${e.path || ""} · the agent got the ghost back` };
    default: return { ic: "·", what: `${e.event} ${host}`, meta: e.reason || "" };
  }
}

function feedItem(e, isNew) {
  const d = describe(e);
  const li = el("li", e.event + (isNew ? " new" : ""));
  li.append(el("span", "ic", d.ic));
  const body = el("div");
  const what = el("div", "what", d.what);
  if (e.kex) what.append(el("span", "tag" + (/MLKEM/i.test(e.kex) ? " pq" : ""), /MLKEM/i.test(e.kex) ? "quantum-safe" : e.kex));
  body.append(what, el("div", "meta", d.meta));
  li.append(body, el("span", "when", new Date(e.ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })));
  return li;
}

function renderFeed() {
  const box = $("feed");
  box.textContent = "";
  const items = S.recent || [];
  if (!items.length) {
    box.append(el("li", "empty", "Nothing yet. Run an agent through GhostKey and events appear here as they happen."));
    return;
  }
  items.forEach(e => box.append(feedItem(e, false)));
}

function check(cls, icon, text, sub) {
  const li = el("li");
  li.append(el("span", cls, icon));
  const t = el("span", null, text);
  if (sub) t.append(el("span", "sub", sub));
  li.append(t);
  return li;
}

function renderChecks() {
  const box = $("checks");
  box.textContent = "";
  const ch = S.chain, i = S.info || {};
  if (!ch.events) box.append(check("ok", "✓", "Audit log is empty so far"));
  else if (ch.ok) box.append(check("ok", "✓", `Audit log intact: ${fmt(ch.events)} events, hash chain verified`, ch.last_hash ? "last hash " + ch.last_hash.slice(0, 16) + "…" : ""));
  else box.append(check("bad", "✗", "Audit log failed verification", ch.error));

  const tokens = i.tokens || [];
  const plain = tokens.filter(t => t.stored === "file").length;
  if (tokens.length) {
    box.append(plain
      ? check("warn", "!", `${plain} key${plain === 1 ? "" : "s"} stored in plain text`, "Run: ghostkey vault migrate")
      : check("ok", "✓", "Every key is in the OS keychain, not a file"));
    const unbound = tokens.filter(t => t.source === "none");
    if (unbound.length) box.append(check("warn", "!", `${unbound.length} token${unbound.length === 1 ? " isn't" : "s aren't"} bound to any host`, unbound.map(t => t.ghost).join(", ")));
  }
  box.append(i.ca_constrained
    ? check("ok", "✓", "Local CA can only sign for your API hosts", (i.ca_hosts || []).join(", "))
    : check("warn", "!", "Local CA could sign for any site", "Run: ghostkey ca regen --constrain"));
  box.append(i.require_pq
    ? check("ok", "✓", "Post-quantum key exchange required for API hosts")
    : check("ok", "·", "Post-quantum key exchange used where the API supports it", "Set proxy.require_pq: true to insist on it"));
}

function renderTokens() {
  const body = $("tokens");
  body.textContent = "";
  const tokens = (S.info && S.info.tokens) || [];
  if (!tokens.length) {
    const tr = el("tr"), td = el("td", "muted", "No tokens yet. Add one with: ghostkey vault add GHOST::openai");
    td.colSpan = 5; tr.append(td); body.append(tr);
    return;
  }
  for (const t of tokens) {
    const c = S.by_token[t.ghost] || { requests: 0, blocked: 0 };
    const tr = el("tr");
    const g = el("td"); g.append(el("code", null, t.ghost));
    const hosts = el("td", null, t.hosts && t.hosts.length ? t.hosts.join(", ") : "not bound: never used");
    if (t.source === "preset") hosts.append(el("span", "tag", "preset"));
    const stored = el("td"); stored.append(el("span", "pill " + (t.stored === "keychain" ? "good" : t.stored === "env" ? "" : "warn"), t.stored));
    tr.append(g, hosts, stored, el("td", "num", fmt(c.requests)), el("td", "num", fmt(c.blocked)));
    body.append(tr);
  }
}

// The shareable card: totals only, so it's safe to post anywhere.
function drawCard() {
  const cv = $("card"), x = cv.getContext("2d");
  const c = S[period];
  const W = cv.width, H = cv.height;
  x.fillStyle = "#0b0c0f"; x.fillRect(0, 0, W, H);
  const grad = x.createRadialGradient(W * .8, 0, 10, W * .8, 0, W * .7);
  grad.addColorStop(0, "rgba(124,245,200,.16)"); grad.addColorStop(1, "rgba(124,245,200,0)");
  x.fillStyle = grad; x.fillRect(0, 0, W, H);

  const sans = 'ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif';
  x.fillStyle = "#7cf5c8";
  x.font = `600 28px ${sans}`;
  x.fillText("GhostKey receipt · " + { today: "today", week: "last 7 days", all: "all time" }[period], 64, 88);
  x.fillStyle = "#e9ecf2";
  x.font = `700 58px ${sans}`;
  x.fillText("My AI agents never held a real key.", 64, 172);

  const pq = c.tls ? Math.round(c.pq / c.tls * 100) + "%" : "–";
  const stats = [[fmt(c.injections), "keys used, unseen", "#7cf5c8"], [fmt(c.blocked), "misuse attempts blocked", "#ff7a85"],
    [fmt(c.scrubbed), "echoed keys scrubbed", "#ffcf6e"], [pq, "quantum-safe requests", "#9db4ff"]];
  stats.forEach(([v, k, col], i) => {
    const sx = 64 + i * 272;
    x.fillStyle = col; x.font = `700 76px ${sans}`; x.fillText(v, sx, 360);
    x.fillStyle = "#9298a6"; x.font = `400 24px ${sans}`; x.fillText(k, sx, 404);
  });
  x.fillStyle = "#9298a6"; x.font = `400 24px ${sans}`;
  x.fillText("Agents send the ghost. Servers get the key.  ·  ghostkey.pune411.workers.dev", 64, H - 64);
}

$("download").addEventListener("click", () => {
  $("card").toBlob(b => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(b);
    a.download = "ghostkey-receipt-" + period + ".png";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  });
});

document.querySelectorAll("[data-period]").forEach(b => b.addEventListener("click", () => {
  period = b.dataset.period;
  document.querySelectorAll("[data-period]").forEach(o => o.setAttribute("aria-pressed", String(o === b)));
  if (S) render();
}));

function follow() {
  const es = new EventSource("/api/events");
  es.onopen = () => setStatus("live", "Live");
  es.onerror = () => setStatus("down", "Reconnecting…");
  es.onmessage = m => {
    let e;
    try { e = JSON.parse(m.data); } catch { return; }
    const box = $("feed");
    if (box.querySelector(".empty")) box.textContent = "";
    box.prepend(feedItem(e, true));
    clearTimeout(follow.t);
    follow.t = setTimeout(refresh, 400); // update totals shortly after a burst
  };
}

refresh().then(follow);
