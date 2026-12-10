// Service worker: runs the detection engine and keeps the mappings, out of reach of
// the pages the extension works on.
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

// Only the extension's own pages and its content scripts on supported sites may ask.
function siteOf(sender) {
  if (sender.id !== chrome.runtime.id) return null;
  if (!sender.tab) return "popup";
  try {
    const host = new URL(sender.url || sender.tab.url).hostname;
    return host in SITES ? host : null;
  } catch {
    return null;
  }
}

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  const from = siteOf(sender);
  if (!from) return false;
  (async () => {
    const c = await core();
    const site = from === "popup" ? msg.site : from;
    if (!(site in SITES)) return null;
    switch (msg.op) {
      case "mask": return c.mask(site, String(msg.text || ""));
      case "resolve": return c.resolve(site, (msg.placeholders || []).slice(0, 500));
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
