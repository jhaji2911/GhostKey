# Vendored runtime for the on-device model

Bundled so the extension never loads code from the network (Chrome Web Store policy).

| File | From | License |
|---|---|---|
| transformers.min.js | @huggingface/transformers 4.3.2, dist/transformers.min.js | Apache-2.0 (LICENSE-transformers.js) |
| ort-wasm-simd-threaded.asyncify.mjs, .wasm | onnxruntime-web 1.31.0-dev.20260914-8d85527a0 (dependency of the above) | MIT, Copyright (c) Microsoft Corporation |

SHA-256:

```
8b5a3171f8876bab2b1820a7d65eb87628e3d30bb5ea85b9dd398e76eb34decb  transformers.min.js
0966b6105cd936744498aa60df7a22cbd47af3374dbc64a9ab561c08a71e3611  ort-wasm-simd-threaded.asyncify.mjs
49871f5a4409519797e127440868a6d1923339d9185907f301a5b2a1d90af082  ort-wasm-simd-threaded.asyncify.wasm
```

The model itself (OpenMed/OpenMed-PII-ClinicalE5-Small-33M-v1-onnx-android, Apache-2.0, ~70 MB)
is data, not code. It is downloaded once from huggingface.co when the user turns on name and
address detection, and cached by the browser.

To update: `npm install @huggingface/transformers@<version>` in a scratch folder and copy the
files above from `dist/` and `node_modules/onnxruntime-web/dist/`.
