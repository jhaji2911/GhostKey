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
  watchModel();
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

// The optional name and address model: opt-in, downloaded once, runs on this device.
async function watchModel() {
  const box = $("model"), status = $("model-status");
  box.addEventListener("change", async e => {
    await ask({ op: "setModel", on: e.target.checked });
    show();
  });
  async function show() {
    const m = await ask({ op: "modelStatus" });
    box.checked = !!m.on;
    status.textContent = "";
    if (!m.on) {
      status.textContent = "Uses a small AI model that runs on this device. One-time 70 MB download.";
    } else if (m.state === "ready") {
      status.textContent = "On. Names and addresses are found on this device; nothing is sent anywhere.";
    } else if (m.state === "error") {
      status.textContent = "Couldn't load the model: " + m.error + ". Turn it off and on to retry.";
    } else {
      const pct = m.total ? Math.round(m.loaded / m.total * 100) : 0;
      status.append(m.total ? `Downloading the model… ${pct}%` : "Starting the model…");
      const bar = document.createElement("div"); bar.className = "bar";
      const fill = document.createElement("i"); fill.style.width = pct + "%";
      bar.append(fill); status.append(bar);
      setTimeout(show, 500);
    }
  }
  show();
}
