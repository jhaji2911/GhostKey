// Runs on ChatGPT, Claude and Gemini. Masks sensitive values before they reach the
// chat, and shows the real values in replies, on your screen only.
//
// Restored values are drawn inside closed shadow roots, so the chat site's own
// scripts can't read them back out of the page. Mappings never live in this script
// beyond what's on screen; they stay in the extension's background worker.
(() => {
  "use strict";
  if (window.__ghostkeyChatGuard) return;
  window.__ghostkeyChatGuard = true;

  const send = msg => new Promise(resolve => {
    try { chrome.runtime.sendMessage(msg, r => resolve(chrome.runtime.lastError ? null : r)); }
    catch { resolve(null); }
  });

  const COMPOSER = [
    "#prompt-textarea",                                 // ChatGPT
    'div.ProseMirror[contenteditable="true"]',          // Claude
    'rich-textarea [contenteditable="true"]',           // Gemini
    '[contenteditable="true"][role="textbox"]',
    "textarea",
  ].join(",");
  const PLACEHOLDER = /\[(?:SECRET|CARD|GSTIN|IBAN|AADHAAR|PAN|IFSC|SSN|UPI|EMAIL|PHONE|NAME|ADDRESS)_\d+\]/g;
  const HAS_PLACEHOLDER = new RegExp(PLACEHOLDER.source); // no g flag: safe for .test()
  // A cheap first pass. Only text that might contain something goes to the engine.
  const MAYBE = /\d[\d -]{8,}\d|@|sk-|AKIA|ASIA|AIza|gh[pousr]_|github_pat_|xox[abposr]-|eyJ|PRIVATE KEY|\b[A-Z]{5}\d{4}[A-Z]\b|\b[A-Z]{4}0[A-Z0-9]{6}\b|\d{3}-\d{2}-\d{4}|\b[A-Z]{2}\d{2}[ A-Z0-9]{11,}/;

  // The engine also runs here, for detection only, so an event is held back only when
  // something really is sensitive. Masking itself (and the mapping) stays in the
  // background worker. If it can't load, fall back to the cheap first pass.
  let scanner = null;
  (async () => {
    try {
      const bytes = await (await fetch(chrome.runtime.getURL("engine.wasm"))).arrayBuffer();
      const { instance } = await WebAssembly.instantiate(bytes, {});
      const { memory, gk_alloc, gk_free, gk_call } = instance.exports;
      const enc = new TextEncoder(), dec = new TextDecoder();
      scanner = text => {
        const b = enc.encode(JSON.stringify({ op: "scan", text }));
        const p = gk_alloc(b.length);
        new Uint8Array(memory.buffer, p, b.length).set(b);
        const packed = gk_call(p, b.length);
        gk_free(p, b.length);
        const op = Number(packed >> 32n), ol = Number(packed & 0xffffffffn);
        const out = dec.decode(new Uint8Array(memory.buffer, op, ol).slice());
        gk_free(op, ol);
        return JSON.parse(out).findings || [];
      };
    } catch { scanner = null; }
  })();
  const sensitive = text => !!text && MAYBE.test(text) && (!scanner || scanner(text).length > 0);
  let cleared = null; // text already checked and found clean: let it through

  // Settings: on/off for this site, and whether the name and address model is on.
  let enabled = true;
  let model = false;
  const loadSettings = () => send({ op: "settings" }).then(s => {
    if (s && !s.error) { enabled = s.enabled !== false; model = !!s.model; }
  });
  loadSettings();
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === "local" && (changes.disabled || changes.model)) loadSettings();
  });

  // With the model on, typed text is checked in the background shortly after you
  // stop typing, so sending is only held when something was actually found.
  let lastCheck = { text: null, sensitive: false };
  let checkTimer;
  document.addEventListener("input", e => {
    if (!enabled || !model) return;
    const composer = composerOf(e.target);
    if (!composer) return;
    clearTimeout(checkTimer);
    checkTimer = setTimeout(async () => {
      const text = composerText(composer);
      if (!/\p{L}{2}/u.test(text)) return;
      const r = await send({ op: "check", text });
      if (r && !r.error) lastCheck = { text, sensitive: !!r.sensitive };
    }, 300);
  }, true);
  const modelFlagged = text => model && lastCheck.text === text && lastCheck.sensitive;

  const composerOf = node => (node && node.nodeType === 1 ? node : node?.parentElement)?.closest(COMPOSER) || null;

  function composerText(el) {
    return el.tagName === "TEXTAREA" ? el.value : el.innerText;
  }

  function insert(text) {
    // insertText keeps the editor (ProseMirror, Quill, React) in sync with the change.
    if (!document.execCommand("insertText", false, text)) {
      const el = composerOf(document.activeElement);
      if (el && el.tagName === "TEXTAREA") {
        el.setRangeText(text, el.selectionStart, el.selectionEnd, "end");
        el.dispatchEvent(new Event("input", { bubbles: true }));
      }
    }
  }

  // ---------- notices, in a closed shadow root so the page can't read them ----------
  const noticeHost = document.createElement("ghostkey-notice");
  const noticeRoot = noticeHost.attachShadow({ mode: "closed" });
  noticeRoot.innerHTML = `<style>
    :host { all: initial; }
    .n { position: fixed; z-index: 2147483647; right: 20px; bottom: 20px; max-width: 360px; font: 13.5px/1.45 ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif;
      background: #0b0c0f; color: #e9ecf2; border: 1px solid #2a2f3a; border-left: 3px solid #7cf5c8; border-radius: 12px; padding: 12px 14px;
      box-shadow: 0 12px 40px rgba(0,0,0,.35); opacity: 0; transform: translateY(8px); transition: opacity .2s, transform .2s; pointer-events: none; }
    .n.show { opacity: 1; transform: none; pointer-events: auto; }
    .n.warn { border-left-color: #ffcf6e; }
    b { color: #7cf5c8; font-weight: 600; } .warn b { color: #ffcf6e; }
    ul { margin: 6px 0 0; padding: 0 0 0 16px; color: #9298a6; } li { margin: 1px 0; }
    code { font: 12px ui-monospace, Menlo, monospace; color: #e9ecf2; }
  </style><div class="n" role="status" aria-live="polite"></div>`;
  const noticeBox = noticeRoot.querySelector(".n");
  let noticeTimer;
  function notice(html, warn) {
    if (!noticeHost.isConnected) document.documentElement.append(noticeHost);
    noticeBox.className = "n show" + (warn ? " warn" : "");
    noticeBox.innerHTML = html;
    clearTimeout(noticeTimer);
    noticeTimer = setTimeout(() => { noticeBox.className = "n" + (warn ? " warn" : ""); }, 7000);
  }
  const esc = s => String(s).replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
  function listMasked(masked) {
    const items = masked.slice(0, 5).map(m => `<li>${esc(m.detail)} <code>${esc(m.preview)}</code> → <code>${esc(m.placeholder)}</code></li>`).join("");
    return `<ul>${items}${masked.length > 5 ? `<li>and ${masked.length - 5} more</li>` : ""}</ul>`;
  }

  // ---------- paste: mask before it lands in the composer ----------
  document.addEventListener("paste", e => {
    if (!enabled || !composerOf(e.target)) return;
    const text = e.clipboardData && e.clipboardData.getData("text/plain");
    // Patterns decide on the spot. With the model on, any paste with words in it is
    // held for a moment while the model looks for names and addresses.
    const hold = sensitive(text) || (model && /\p{L}{2}/u.test(text || ""));
    if (!hold) return; // nothing to hide: let the paste happen normally
    // Hold the paste while the engine looks at it.
    e.preventDefault();
    e.stopImmediatePropagation();
    send({ op: "mask", text }).then(res => {
      if (!res || res.error) {
        insert(text); // never lose the user's paste
        return;
      }
      insert(res.text);
      if (res.masked.length) {
        const secret = res.masked.some(m => m.kind === "SECRET");
        notice(`<b>GhostKey masked ${res.masked.length} item${res.masked.length === 1 ? "" : "s"}</b> before the chat saw ${res.masked.length === 1 ? "it" : "them"}. Replies will show the real values, on your screen only.${listMasked(res.masked)}` +
          (secret ? `<div style="margin-top:6px;color:#ffcf6e">An API key was in that paste. Use <code>GHOST::</code> tokens instead of real keys.</div>` : ""));
      }
    });
  }, true);

  // ---------- typed text: catch it at send time ----------
  async function guardSend(e, composer) {
    const text = composerText(composer);
    if (text === cleared || !(sensitive(text) || modelFlagged(text))) return;
    // Stop this send; mask in place; let the user send the masked text.
    e.preventDefault();
    e.stopImmediatePropagation();
    const res = await send({ op: "mask", text });
    if (!res || res.error || !res.masked.length) {
      cleared = text;
      notice("<b>GhostKey</b> checked your message and found nothing to mask. Send again.");
      return;
    }
    composer.focus();
    if (composer.tagName === "TEXTAREA") composer.select();
    else window.getSelection().selectAllChildren(composer);
    insert(res.text);
    cleared = composerText(composer);
    notice(`<b>GhostKey masked ${res.masked.length} item${res.masked.length === 1 ? "" : "s"}</b> you typed. Check the message and send again.${listMasked(res.masked)}`, true);
  }

  document.addEventListener("keydown", e => {
    if (!enabled || e.key !== "Enter" || e.shiftKey || e.isComposing) return;
    const composer = composerOf(e.target);
    if (composer) guardSend(e, composer);
  }, true);

  document.addEventListener("click", e => {
    if (!enabled) return;
    const btn = e.target.closest?.('[data-testid="send-button"], button[aria-label*="Send" i], button.send-button');
    if (!btn) return;
    const composer = document.querySelector(COMPOSER);
    if (composer) guardSend(e, composer);
  }, true);

  // ---------- replies: show real values in place of placeholders ----------
  // text node → its overlay. The node itself is blanked, so the page's DOM keeps
  // only placeholders; the overlay's closed shadow root holds the real text.
  const overlays = new Map();

  function render(node, values) {
    const source = node.nodeValue;
    let entry = overlays.get(node);
    if (!entry) {
      const host = document.createElement("ghostkey-restored");
      const root = host.attachShadow({ mode: "closed" });
      entry = { host, root };
      overlays.set(node, entry);
    }
    entry.source = source;
    const parts = [];
    let last = 0;
    for (const m of source.matchAll(PLACEHOLDER)) {
      parts.push(esc(source.slice(last, m.index)));
      const real = values[m[0]];
      parts.push(real === undefined ? esc(m[0])
        : `<mark title="Restored by GhostKey on this device. The chat only saw ${esc(m[0])}.">${esc(real)}</mark>`);
      last = m.index + m[0].length;
    }
    parts.push(esc(source.slice(last)));
    entry.root.innerHTML = `<style>:host{all:initial;display:inline;font:inherit;color:inherit;line-height:inherit;letter-spacing:inherit;white-space:inherit;word-break:inherit;overflow-wrap:inherit;text-transform:inherit}mark{background:rgba(124,245,200,.16);color:inherit;border-bottom:1.5px dotted #2fbf8f;border-radius:3px;padding:0 1px}</style>${parts.join("")}`;
    if (entry.host.parentNode !== node.parentNode || entry.host.nextSibling !== node) node.parentNode.insertBefore(entry.host, node);
    node.nodeValue = "";
  }

  let pending = false;
  async function sweep() {
    pending = false;
    if (!enabled) return;
    // Drop overlays whose text node the page removed or rewrote without placeholders.
    for (const [node, entry] of overlays) {
      if (!node.isConnected) { entry.host.remove(); overlays.delete(node); }
      else if (node.nodeValue !== "" && !HAS_PLACEHOLDER.test(node.nodeValue)) { entry.host.remove(); overlays.delete(node); }
    }
    const nodes = [];
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
      acceptNode: n => (n.nodeValue && n.nodeValue.includes("[") && HAS_PLACEHOLDER.test(n.nodeValue) && !composerOf(n)
          && !n.parentElement?.closest("[data-ghostkey-raw]")
        ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_SKIP),
    });
    for (let n = walker.nextNode(); n; n = walker.nextNode()) nodes.push(n);
    if (!nodes.length) return;
    const wanted = new Set();
    for (const n of nodes) for (const m of n.nodeValue.matchAll(PLACEHOLDER)) wanted.add(m[0]);
    const values = await send({ op: "resolve", placeholders: [...wanted] });
    if (!values || values.error || !Object.keys(values).length) return;
    for (const n of nodes) {
      if (!n.isConnected || !n.nodeValue) continue;
      if ([...n.nodeValue.matchAll(PLACEHOLDER)].some(m => m[0] in values)) render(n, values);
    }
  }

  new MutationObserver(() => {
    if (!pending) { pending = true; setTimeout(sweep, 200); }
  }).observe(document.documentElement, { subtree: true, childList: true, characterData: true });
  sweep();
})();
