// The extension's brain, independent of Chrome APIs so it can be tested: masking,
// restoring, per-site mappings and counts. background.js wires it to chrome.*.
//
// What is stored where:
//   mappings (placeholder → real value): session storage, extension-only, gone when
//     the browser closes. Never sent anywhere.
//   counts and the recent list: local storage. Counts by kind, and partial previews
//     like "AB••••••4F", never full values.

export const SITES = {
  "chatgpt.com": "ChatGPT",
  "chat.openai.com": "ChatGPT",
  "claude.ai": "Claude",
  "gemini.google.com": "Gemini",
};

export function createCore(engine, store) {
  // store: { get(area, key), set(area, key, value) } with areas "session" and "local".
  const vaultKey = site => "vault:" + site;
  const statsKey = site => "stats:" + site;

  async function stats(site) {
    return (await store.get("local", statsKey(site))) || { masked: 0, restored: 0, byKind: {}, recent: [], since: Date.now() };
  }

  async function bump(site, fn) {
    const s = await stats(site);
    fn(s);
    await store.set("local", statsKey(site), s);
    return s;
  }

  return {
    // Masks text bound for an AI chat. Returns the text to insert and what changed.
    // extra: names and addresses from the on-device model, [{kind, value}].
    async mask(site, text, extra = []) {
      const vault = (await store.get("session", vaultKey(site))) || {};
      const res = engine.mask(text, vault, extra);
      if (!res.masked.length) return { text, masked: [] };
      await store.set("session", vaultKey(site), res.vault);
      await bump(site, s => {
        s.masked += res.masked.length;
        for (const m of res.masked) s.byKind[m.kind] = (s.byKind[m.kind] || 0) + 1;
        s.recent = [...res.masked.map(m => ({ kind: m.kind, detail: m.detail, preview: m.preview, at: Date.now() })), ...s.recent].slice(0, 20);
      });
      return { text: res.text, masked: res.masked };
    },

    // Real values for placeholders seen on the page, for this site only.
    async resolve(site, placeholders) {
      const vault = (await store.get("session", vaultKey(site))) || {};
      const values = engine.resolve(placeholders, vault);
      const n = Object.keys(values).length;
      if (n) await bump(site, s => { s.restored += n; });
      return values;
    },

    scan: text => engine.scan(text),

    // Whether text holds anything to mask, without touching the mapping.
    check: (text, extra = []) => engine.scan(text).length + extra.length > 0,
    stats,

    async enabled(site) {
      const off = (await store.get("local", "disabled")) || [];
      return !off.includes(site);
    },

    // Name and address detection is opt-in: it downloads a ~70 MB model once.
    async modelOn() {
      return (await store.get("local", "model")) === true;
    },

    async setModel(on) {
      await store.set("local", "model", !!on);
    },

    async setEnabled(site, on) {
      const off = new Set((await store.get("local", "disabled")) || []);
      on ? off.delete(site) : off.add(site);
      await store.set("local", "disabled", [...off]);
    },

    // Forget the mappings for a site. Placeholders already on the page stay as they are.
    async forget(site) {
      await store.set("session", vaultKey(site), {});
    },

    async totals() {
      const all = { masked: 0, restored: 0 };
      for (const site of Object.keys(SITES)) {
        const s = (await store.get("local", statsKey(site))) || { masked: 0, restored: 0 };
        all.masked += s.masked;
        all.restored += s.restored;
      }
      return all;
    },
  };
}
