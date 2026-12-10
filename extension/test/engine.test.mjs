// node --test extension/test
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { loadEngine } from "../engine.js";

const engine = await loadEngine(await readFile(new URL("../engine.wasm", import.meta.url)));

test("masks a realistic support message and restores the reply", () => {
  const msg = "Customer Priya Sharma, priya.sharma@example.com, +91 98765 43210, PAN ABCPE1234F, card 4111 1111 1111 1111, refund to priya.s@okaxis.";
  const { text, vault, masked } = engine.mask(msg);
  assert.equal(text, "Customer Priya Sharma, [EMAIL_1], [PHONE_1], PAN [PAN_1], card [CARD_1], refund to [UPI_1].");
  assert.deepEqual(masked.map(m => m.kind), ["EMAIL", "PHONE", "PAN", "CARD", "UPI"]);
  for (const m of masked) assert.ok(!msg.includes(m.preview), "previews must hide part of the value");
  const reply = "I've drafted the refund to [UPI_1] and emailed [EMAIL_1].";
  assert.equal(engine.unmask(reply, vault), "I've drafted the refund to priya.s@okaxis and emailed priya.sharma@example.com.");
});

test("keeps placeholders stable across messages", () => {
  const first = engine.mask("PAN ABCPE1234F");
  const second = engine.mask("again abcpe1234f? no: ABCPE1234F and AAACB1234C", first.vault);
  assert.equal(second.text, "again abcpe1234f? no: [PAN_1] and [PAN_2]");
});

test("resolve returns only known placeholders", () => {
  const { vault } = engine.mask("mail a@example.com");
  assert.deepEqual(engine.resolve(["[EMAIL_1]", "[EMAIL_2]"], vault), { "[EMAIL_1]": "a@example.com" });
});

test("flags API keys as secrets", () => {
  const f = engine.scan("export OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz012345");
  assert.equal(f.length, 1);
  assert.equal(f[0].detail, "OpenAI API key");
});

test("handles large and unicode input", () => {
  const big = "नमस्ते ₹ ".repeat(20000) + "PAN ABCPE1234F";
  assert.ok(engine.mask(big).text.endsWith("PAN [PAN_1]"));
});
