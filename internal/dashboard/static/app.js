// GhostKey dashboard. Reads /api/summary and /api/scan, and follows /api/events.
"use strict";

const $ = id => document.getElementById(id);
const el = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };
const fmt = n => (n || 0).toLocaleString();
const plural = (n, word) => `${fmt(n)} ${word}${n === 1 ? "" : "s"}`;
let S = null;
let period = "today";
let filter = "all";

const PERIOD_WORD = { today: "today", week: "in the last 7 days", all: "in total" };

function ago(ts) {
  if (!ts) return "";
  const s = Math.max(0, (Date.now() - new Date(ts)) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return Math.round(s / 60) + " min ago";
  if (s < 86400) return Math.round(s / 3600) + " h ago";
  return Math.round(s / 86400) + " d ago";
}

// A status mark: icon + label, never color alone.
function mark(kind, label) {
  const m = el("span", "mark " + kind);
  m.append(el("span", "ic", { good: "✓", warn: "!", bad: "✗", none: "·" }[kind]), label);
  return m;
}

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

function proxyStatus() {
  const i = S.info || {};
  setStatus(i.proxy_up ? "live" : "idle", i.proxy_up ? `Proxy running on ${i.proxy_addr}` : "Proxy not running · ghostkey run starts it");
}

function render() {
  const c = S[period], i = S.info || {}, tokens = i.tokens || [];
  const plain = tokens.filter(t => t.stored === "file").length;
  $("t-keys").textContent = fmt(tokens.length);
  $("t-keys-s").textContent = "";
  $("t-keys-s").append(!tokens.length ? "None yet"
    : plain ? mark("warn", `${fmt(plain)} in plain text`)
    : mark("good", i.store ? `All in the ${i.store}` : "None in plain text"));

  $("t-uses").textContent = fmt(c.injections);
  $("t-uses-s").textContent = c.requests ? `${plural(c.requests, "request")} ${PERIOD_WORD[period]}` : `None ${PERIOD_WORD[period]}`;

  $("t-block").textContent = fmt(c.blocked);
  $("t-block-s").textContent = "";
  $("t-block-s").append(c.blocked ? mark("bad", "Key sent to the wrong host") : mark("good", "Nothing tried to misuse a key"));

  $("t-pq-s").textContent = "";
  if (c.tls) {
    $("t-pq").textContent = Math.round(c.pq / c.tls * 100) + "%";
    $("t-pq-s").append(`of key uses (${fmt(c.pq)} of ${fmt(c.tls)}) over post-quantum TLS`);
  } else {
    $("t-pq").textContent = "–";
    $("t-pq-s").append("No key uses yet");
  }

  proxyStatus();
  renderTokens();
  renderFeed();
  renderChecks();
  $("foot").textContent = `GhostKey ${i.version || ""} · updated ${new Date(S.generated).toLocaleTimeString()}`;
}

function renderTokens() {
  const body = $("tokens");
  body.textContent = "";
  const tokens = (S.info && S.info.tokens) || [];
  if (!tokens.length) {
    const tr = el("tr"), td = el("td", "empty");
    td.colSpan = 7;
    td.append("No keys yet. Start your agent with ", el("code", null, "ghostkey run -- <command>"), " and GhostKey takes the keys from its environment and .env files.");
    tr.append(td); body.append(tr);
    return;
  }
  for (const t of tokens) {
    const c = (S.by_token || {})[t.ghost] || {};
    const tr = el("tr");

    const g = el("td");
    g.append(el("code", "ghost", t.ghost));
    if (t.env && t.env.length) g.append(el("span", "sub", t.env.join(", ")));

    const hosts = el("td");
    if (t.hosts && t.hosts.length) hosts.append(el("span", null, t.hosts.join(", ")));
    else hosts.append(mark("warn", "No host: never sent"));
    if (t.source === "preset") hosts.append(el("span", "sub", "built-in for this provider"));

    const stored = el("td");
    stored.append(t.stored === "keychain" ? mark("good", "Keychain") : t.stored === "env" ? mark("none", "Environment") : mark("warn", "Plain text"));

    const conn = el("td");
    if (!c.tls) conn.append(el("span", "muted", "–"));
    else if (c.pq === c.tls) conn.append(mark("good", "Quantum-safe"));
    else if (!c.pq) conn.append(mark("warn", "Classical TLS"));
    else conn.append(mark("warn", `${Math.round(c.pq / c.tls * 100)}% quantum-safe`));

    const blocked = el("td", "num" + (c.blocked ? " bad-text" : ""), fmt(c.blocked));
    const last = el("td", "muted", c.last_used ? ago(c.last_used) : "never");
    if (c.last_used) last.title = new Date(c.last_used).toLocaleString();

    tr.append(g, hosts, stored, el("td", "num", fmt(c.requests)), blocked, conn, last);
    body.append(tr);
  }
}

function describe(e) {
  const host = (e.upstream || "").replace(/:443$/, "");
  const tok = (e.ghost_tokens || []).join(", ");
  switch (e.event) {
    case "intercept": return { kind: "good", what: `${tok} → ${host}`, meta: `${e.method || ""} ${e.path || ""}` };
    case "blocked": return { kind: "bad", what: `Blocked ${tok === "(any)" ? "a request" : tok} → ${host}`, meta: e.reason || "" };
    case "scrub": return { kind: "warn", what: `${host} echoed a real key; the agent got the ghost back`, meta: `${e.method || ""} ${e.path || ""}` };
    default: return { kind: "none", what: `${e.event} ${host}`, meta: e.reason || "" };
  }
}

function feedItem(e, isNew) {
  const d = describe(e);
  const li = el("li", e.event + (isNew ? " new" : ""));
  li.dataset.event = e.event;
  li.append(el("span", "ic " + d.kind, { good: "✓", warn: "⟲", bad: "✗", none: "·" }[d.kind]));
  const body = el("div");
  const what = el("div", "what", d.what);
  if (e.kex) what.append(el("span", "tag", /MLKEM/i.test(e.kex) ? "quantum-safe" : e.kex));
  body.append(what, el("div", "meta", d.meta));
  const when = el("span", "when", new Date(e.ts).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }));
  when.title = new Date(e.ts).toLocaleString();
  li.append(body, when);
  li.hidden = filter === "blocked" && e.event !== "blocked";
  return li;
}

function renderFeed() {
  const box = $("feed");
  box.textContent = "";
  const items = (S.recent || []).filter(e => filter === "all" || e.event === "blocked");
  if (!items.length) {
    box.append(el("li", "empty", filter === "blocked" ? "Nothing blocked." : "Nothing yet. Requests your agents make with a ghost token show up here as they happen."));
    return;
  }
  items.forEach(e => box.append(feedItem(e, false)));
}

function check(kind, text, sub) {
  const li = el("li");
  li.append(el("span", "ic " + kind, { good: "✓", warn: "!", bad: "✗", none: "·" }[kind]));
  const t = el("span", null, text);
  if (sub) t.append(el("span", "sub", sub));
  li.append(t);
  return li;
}

function renderChecks() {
  const box = $("checks");
  box.textContent = "";
  const ch = S.chain, i = S.info || {}, tokens = i.tokens || [];
  if (!ch.events) box.append(check("good", "Audit log is empty so far"));
  else if (ch.ok) box.append(check("good", `Audit log intact: ${plural(ch.events, "event")}, hash chain verified`, ch.last_hash ? "Last hash " + ch.last_hash.slice(0, 16) + "…" : ""));
  else box.append(check("bad", "Audit log failed verification", ch.error));

  const plain = tokens.filter(t => t.stored === "file").length;
  if (plain) box.append(check("warn", `${plural(plain, "key")} in plain text`, "Run: ghostkey vault migrate"));
  const unbound = tokens.filter(t => t.source === "none");
  if (unbound.length) box.append(check("warn", `${plural(unbound.length, "key")} not bound to any host, so never sent`, unbound.map(t => t.ghost).join(", ")));
  box.append(i.ca_constrained
    ? check("good", "Local CA can only sign for your API hosts", (i.ca_hosts || []).join(", "))
    : check("warn", "Local CA could sign for any site", "Run: ghostkey ca regen --constrain"));
  box.append(i.require_pq
    ? check("good", "Post-quantum key exchange is required for API hosts")
    : check("none", "Post-quantum key exchange is used where the API supports it", "Set proxy.require_pq: true to refuse classical TLS"));
}

// Exposed in files: the latest scan, from `ghostkey run` or `ghostkey scan`.
async function loadScan() {
  try {
    const r = await fetch("/api/scan", { cache: "no-store" });
    if (r.status === 404) return renderScan(null);
    if (!r.ok) throw new Error(r.status);
    renderScan(await r.json());
  } catch {
    $("scan-note").textContent = "Can't read the scan report";
  }
}

function renderScan(r) {
  const box = $("exposed");
  box.textContent = "";
  if (!r) {
    $("scan-note").textContent = "";
    const p = el("p", "empty");
    p.append("Not checked yet. ", el("code", null, "ghostkey run"), " checks the folder it starts in, or run ", el("code", null, "ghostkey scan"), ".");
    box.append(p);
    return;
  }
  const name = (r.root || "").split("/").filter(Boolean).pop() || r.root;
  $("scan-note").textContent = `${name} · ${plural(r.files, "file")} · checked ${ago(r.generated)}`;
  $("scan-note").title = r.root;
  const fs = r.findings || [];
  if (!fs.length) {
    box.append(el("p", "clean", "✓ No real keys an agent could read in " + name + "."));
    return;
  }
  const wrap = el("div", "table-wrap"), table = el("table"), head = el("thead"), body = el("tbody");
  const hr = el("tr");
  ["Where", "What", "Preview", "Fix"].forEach(h => hr.append(el("th", null, h)));
  head.append(hr);
  let fixable = 0;
  for (const f of fs) {
    const tr = el("tr");
    tr.append(el("td", "nowrap"), el("td", null, f.kind), el("td", "nowrap"));
    tr.children[0].append(el("code", null, `${f.file}:${f.line}`));
    tr.children[2].append(el("code", "muted", f.masked));
    const fix = el("td");
    if (f.ghost) { fixable++; fix.append(mark("warn", "Swap for "), el("code", "ghost", f.ghost)); }
    else { fix.append(mark("bad", "Can't be swapped")); fix.append(el("span", "sub", f.advice)); }
    tr.append(fix);
    body.append(tr);
  }
  table.append(head, body); wrap.append(table); box.append(wrap);
  if (fixable) {
    const p = el("p", "hint small");
    p.append("To swap them, run ", el("code", null, "ghostkey scan --fix"), " in that folder, or start your agent there with ", el("code", null, "ghostkey run"), ".");
    box.append(p);
  }
}

document.querySelectorAll("[data-period]").forEach(b => b.addEventListener("click", () => {
  period = b.dataset.period;
  document.querySelectorAll("[data-period]").forEach(o => o.setAttribute("aria-pressed", String(o === b)));
  if (S) render();
}));

document.querySelectorAll("[data-filter]").forEach(b => b.addEventListener("click", () => {
  filter = b.dataset.filter;
  document.querySelectorAll("[data-filter]").forEach(o => o.setAttribute("aria-pressed", String(o === b)));
  if (S) renderFeed();
}));

function follow() {
  const es = new EventSource("/api/events");
  es.onerror = () => setStatus("down", "Reconnecting…");
  es.onopen = () => { if (S) proxyStatus(); };
  es.onmessage = m => {
    let e;
    try { e = JSON.parse(m.data); } catch { return; }
    const box = $("feed");
    if (box.querySelector(".empty") && (filter === "all" || e.event === "blocked")) box.textContent = "";
    box.prepend(feedItem(e, true));
    clearTimeout(follow.t);
    follow.t = setTimeout(refresh, 400); // update totals shortly after a burst
  };
}

refresh().then(follow);
loadScan();
setInterval(() => { refresh(); loadScan(); }, 15000); // proxy up/down, new scans, "last used" times
