// Loads the Rust detection engine (engine.wasm) and wraps its JSON interface.
// Used by the extension's background worker and by the Node tests.

export async function loadEngine(wasmBytes) {
  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  const { memory, gk_alloc, gk_free, gk_call } = instance.exports;
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  function call(request) {
    const bytes = enc.encode(JSON.stringify(request));
    const ptr = gk_alloc(bytes.length);
    new Uint8Array(memory.buffer, ptr, bytes.length).set(bytes);
    const packed = gk_call(ptr, bytes.length);
    gk_free(ptr, bytes.length);
    const outPtr = Number(packed >> 32n);
    const outLen = Number(packed & 0xffffffffn);
    // Copy before freeing: the memory may be reused or grow.
    const out = dec.decode(new Uint8Array(memory.buffer, outPtr, outLen).slice());
    gk_free(outPtr, outLen);
    const res = JSON.parse(out);
    if (res.error) throw new Error(res.error);
    return res;
  }

  return {
    scan: text => call({ op: "scan", text }).findings,
    mask: (text, vault, extra) => call({ op: "mask", text, vault: vault || {}, extra: extra || [] }),
    unmask: (text, vault) => call({ op: "unmask", text, vault: vault || {} }).text,
    resolve: (placeholders, vault) => call({ op: "resolve", placeholders, vault: vault || {} }).values,
    placeholders: text => call({ op: "placeholders", text }).placeholders,
  };
}
