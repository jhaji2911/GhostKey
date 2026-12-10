// The offscreen document only hosts the model worker: service workers can't keep a
// loaded model in memory, and can't start workers of their own.
const worker = new Worker("ner-worker.js", { type: "module" });
const pending = new Map();
let nextId = 1;

worker.onmessage = e => {
  const m = e.data || {};
  if (m.id && pending.has(m.id)) {
    pending.get(m.id)(m);
    pending.delete(m.id);
    return;
  }
  // Load progress, readiness and errors go to the background worker for the popup.
  if (m.type) chrome.runtime.sendMessage({ op: "modelEvent", event: m }).catch(() => {});
};

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  if (msg.target !== "offscreen" || sender.id !== chrome.runtime.id) return false;
  const id = nextId++;
  pending.set(id, reply);
  worker.postMessage({ id, op: msg.op, text: msg.text });
  return true;
});
