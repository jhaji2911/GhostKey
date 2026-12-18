// Service worker: runs the detection engine and keeps the mappings, out of reach of
// the pages the extension works on. The optional name and address model runs in an
// offscreen document, because service workers can't hold a loaded model.
import { loadEngine } from "./engine.js";
import { createCore, SITES } from "./core.js";

const store = {
  async get(area, key) { return (await chrome.storage[area].get(key))[key]; },
  async set(area, key, value) { await chrome.storage[area].set({ [key]: value }); },
};

let corePromise = null;
function core() {
  corePromise ||= fetch(chrome.runtime.getURL("engine.wasm"))
    .then(r => r.arrayBuffer())
    .then(loadEngine)
    .then(engine => createCore(engine, store));
  return corePromise;
}

// ---------- the on-device model ----------
const OFFSCREEN = "offscreen.html";

async function modelStatus() {
  return (await store.get("session", "modelStatus")) || { state: "off" };
}
const setStatus = s => store.set("session", "modelStatus", s);

async function ensureOffscreen() {
  const existing = await chrome.runtime.getContexts({ contextTypes: ["OFFSCREEN_DOCUMENT"], documentUrls: [chrome.runtime.getURL(OFFSCREEN)] });
  if (existing.length) return;
  await chrome.offscreen.createDocument({
    url: OFFSCREEN,
    reasons: ["WORKERS"],
    justification: "Runs an on-device model in a web worker to find names and addresses before they reach an AI chat.",
  }).catch(err => { if (!String(err).includes("single offscreen")) throw err; });
}

function askModel(op, text, timeoutMs) {
  return Promise.race([
    chrome.runtime.sendMessage({ target: "offscreen", op, text }),
    new Promise(resolve => setTimeout(() => resolve({ ok: false, error: "timeout" }), timeoutMs)),
  ]);
}

async function startModel() {
  await setStatus({ state: "loading", loaded: 0, total: 0 });
  await ensureOffscreen();
  const r = await askModel("load", "", 10 * 60 * 1000);
  await setStatus(r && r.ok ? { state: "ready" } : { state: "error", error: (r && r.error) || "could not load" });
}

// Names and addresses in text, or [] when the model is off, still loading, or slow.
async function modelFindings(text) {
  if (!/\p{L}{2}/u.test(text) || !(await (await core()).modelOn())) return [];
  const status = await modelStatus();
  if (status.state === "off" || status.state === "error") { startModel(); return []; } // e.g. after a browser restart
  if (status.state !== "ready") return [];
  await ensureOffscreen();
  const r = await askModel("detect", text, 8000);
  return r && r.ok ? r.found.map(f => ({ kind: f.kind, value: f.value })) : [];
}

// ---------- messages ----------
// Only the extension's own pages and its content scripts on supported sites may ask.
function senderKind(sender) {
  if (sender.id !== chrome.runtime.id) return null;
  if (sender.url === chrome.runtime.getURL(OFFSCREEN)) return "offscreen";
  if (!sender.tab) return "popup";
  try {
    const host = new URL(sender.url || sender.tab.url).hostname;
    return host in SITES ? host : null;
  } catch {
    return null;
  }
}

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (msg.target === "offscreen") return false; // for the offscreen document, not us
  const from = senderKind(sender);
  if (!from) return false;
  (async () => {
    if (from === "offscreen") {
      if (msg.op === "modelEvent" && msg.event.type === "progress") {
        await setStatus({ state: "loading", loaded: msg.event.loaded, total: msg.event.total });
      }
      return null;
    }
    const c = await core();
    if (from === "popup") {
      switch (msg.op) {
        case "modelStatus": return { on: await c.modelOn(), ...(await modelStatus()) };
        case "setModel":
          await c.setModel(!!msg.on);
          if (msg.on) startModel();
          else { await setStatus({ state: "off" }); await chrome.offscreen.closeDocument().catch(() => {}); }
          return true;
      }
    }
    const site = from === "popup" ? msg.site : from;
    if (!(site in SITES)) return null;
    switch (msg.op) {
      case "mask": {
        const text = String(msg.text || "");
        return c.mask(site, text, await modelFindings(text));
      }
      case "check": {
        const text = String(msg.text || "").slice(0, 20000);
        return { sensitive: c.check(text, await modelFindings(text)) };
      }
      case "resolve": return c.resolve(site, (msg.placeholders || []).slice(0, 500));
      case "settings": return { enabled: await c.enabled(site), model: await c.modelOn() };
      case "enabled": return c.enabled(site);
      case "stats": return c.stats(site);
      case "setEnabled": return from === "popup" ? c.setEnabled(site, !!msg.on) : null;
      case "forget": return from === "popup" ? c.forget(site) : null;
      default: return null;
    }
  })().then(reply, err => reply({ error: String(err) }));
  return true; // reply asynchronously
});

chrome.runtime.onStartup.addListener(() => { core(); });
