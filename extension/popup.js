import { SITES } from "./core.js";

const $ = id => document.getElementById(id);
const ask = msg => chrome.runtime.sendMessage(msg);

const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
let site = null;
try { site = new URL(tab.url).hostname; } catch {}

if (!site || !(site in SITES)) {
  $("unsupported").hidden = false;
} else {
  $("site").textContent = SITES[site];
  $("main").hidden = false;
  $("enabled").checked = await ask({ op: "enabled", site });
  $("enabled").addEventListener("change", e => ask({ op: "setEnabled", site, on: e.target.checked }));
  $("forget").addEventListener("click", async () => {
    await ask({ op: "forget", site });
    $("forget").textContent = "Forgotten. New placeholders from here on.";
  });

  const s = await ask({ op: "stats", site });
  $("masked").textContent = s.masked.toLocaleString();
  $("restored").textContent = s.restored.toLocaleString();
  if (s.recent.length) {
    const ul = $("recent");
    ul.textContent = "";
    for (const r of s.recent.slice(0, 10)) {
      const li = document.createElement("li");
      const what = document.createElement("span");
      what.textContent = r.detail;
      const code = document.createElement("code");
      code.textContent = r.preview; // a partial preview only; full values are never stored here
      li.append(what, code);
      ul.append(li);
    }
  }
}
