import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { loadEngine } from "../engine.js";
import { createCore } from "../core.js";

const engine = await loadEngine(await readFile(new URL("../engine.wasm", import.meta.url)));
function memoryStore() {
  const areas = { session: new Map(), local: new Map() };
  return {
    areas,
    async get(area, key) { return structuredClone(areas[area].get(key)); },
    async set(area, key, value) { areas[area].set(key, structuredClone(value)); },
  };
}

test("mappings are per site and kept only in session storage", async () => {
  const store = memoryStore();
  const core = createCore(engine, store);
  const a = await core.mask("chatgpt.com", "PAN ABCPE1234F");
  assert.equal(a.text, "PAN [PAN_1]");
  assert.deepEqual(await core.resolve("chatgpt.com", ["[PAN_1]"]), { "[PAN_1]": "ABCPE1234F" });
  assert.deepEqual(await core.resolve("claude.ai", ["[PAN_1]"]), {}, "another site can't resolve it");
  const local = JSON.stringify([...store.areas.local.values()]);
  assert.ok(!local.includes("ABCPE1234F"), "local storage must never hold a full value");
  assert.ok(local.includes("AB••••••4F"), "only the partial preview is kept for the popup");
});

test("counts, toggles and forgetting", async () => {
  const core = createCore(engine, memoryStore());
  await core.mask("claude.ai", "mail a@example.com, card 4111 1111 1111 1111");
  await core.resolve("claude.ai", ["[EMAIL_1]", "[CARD_1]"]);
  const s = await core.stats("claude.ai");
  assert.equal(s.masked, 2);
  assert.equal(s.restored, 2);
  assert.deepEqual(s.byKind, { EMAIL: 1, CARD: 1 });
  assert.equal(await core.enabled("claude.ai"), true);
  await core.setEnabled("claude.ai", false);
  assert.equal(await core.enabled("claude.ai"), false);
  await core.forget("claude.ai");
  assert.deepEqual(await core.resolve("claude.ai", ["[EMAIL_1]"]), {});
});

test("text with nothing sensitive passes through untouched", async () => {
  const core = createCore(engine, memoryStore());
  const r = await core.mask("gemini.google.com", "Summarise this RFC for me, ticket #4821 due 2026-12-10");
  assert.equal(r.text, "Summarise this RFC for me, ticket #4821 due 2026-12-10");
  assert.equal(r.masked.length, 0);
});

test("model findings become stable NAME and ADDRESS placeholders", async () => {
  const core = createCore(engine, memoryStore());
  const extra = [{ kind: "NAME", value: "Priya Sharma" }, { kind: "ADDRESS", value: "42, 3rd Cross, Bengaluru 560038" }];
  const r = await core.mask("claude.ai", "Priya Sharma, 42, 3rd Cross, Bengaluru 560038, PAN ABCPE1234F", extra);
  assert.equal(r.text, "[NAME_1], [ADDRESS_1], PAN [PAN_1]");
  assert.deepEqual(await core.resolve("claude.ai", ["[NAME_1]"]), { "[NAME_1]": "Priya Sharma" });
  assert.equal(core.check("hello there", []), false);
  assert.equal(core.check("hello there", [{ kind: "NAME", value: "x" }]), true);
  assert.equal(await core.modelOn(), false, "off until the user turns it on");
});
