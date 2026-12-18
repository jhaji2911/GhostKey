// Runs the on-device name and address model. Started by offscreen.js (or the test
// harness) as a module worker. Everything runs locally; the only network request
// is the one-time model download from huggingface.co, which the browser caches.
import { pipeline, env } from "./vendor/transformers.min.js";
import { detect, MODEL_ID, MODEL_OPTIONS } from "./ner.js";

env.allowLocalModels = false;
env.useBrowserCache = true;
env.backends.onnx.wasm.wasmPaths = {
  mjs: new URL("./vendor/ort-wasm-simd-threaded.asyncify.mjs", self.location.href).href,
  wasm: new URL("./vendor/ort-wasm-simd-threaded.asyncify.wasm", self.location.href).href,
};
env.backends.onnx.wasm.numThreads = 1; // extension pages aren't cross-origin isolated

let loading = null;
function load() {
  loading ||= pipeline("token-classification", MODEL_ID, {
    ...MODEL_OPTIONS,
    progress_callback: p => {
      if (p.status === "progress" && p.total) postMessage({ type: "progress", file: p.file, loaded: p.loaded, total: p.total });
    },
  }).then(
    ner => { postMessage({ type: "ready" }); return ner; },
    err => { loading = null; postMessage({ type: "error", error: String(err && err.message || err) }); throw err; },
  );
  return loading;
}

self.onmessage = async e => {
  const { id, op, text } = e.data || {};
  try {
    if (op === "load") {
      await load();
      postMessage({ id, ok: true });
    } else if (op === "detect") {
      const ner = await load();
      postMessage({ id, ok: true, found: await detect(ner, String(text || "")) });
    }
  } catch (err) {
    postMessage({ id, ok: false, error: String(err && err.message || err) });
  }
};
