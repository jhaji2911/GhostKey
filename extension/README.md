# GhostKey for AI chats

A Chrome extension that keeps personal data and API keys out of ChatGPT, Claude and Gemini, without getting in your way.

When you paste or type something sensitive, it's swapped for a placeholder before the chat sees it. When the reply quotes the placeholder, you see the real value again, on your screen only:

```
You paste:   Refund priya.sharma@example.com, PAN ABCPE1234F, card 4111 1111 1111 1111
Chat gets:   Refund [EMAIL_1], PAN [PAN_1], card [CARD_1]
Reply says:  I'll draft the refund for [EMAIL_1] and confirm PAN [PAN_1].
You see:     I'll draft the refund for priya.sharma@example.com and confirm PAN ABCPE1234F.
```

Nothing is blocked, so you keep working. The AI provider only ever receives placeholders.

## Install (developer mode, until it's in the Chrome Web Store)

1. Download `ghostkey-chat-extension.zip` from the [latest release](https://github.com/jhaji2911/GhostKey/releases) and unzip it, or use this `extension/` folder.
2. Open `chrome://extensions`, turn on **Developer mode**, click **Load unpacked**, and pick the folder.
3. Open ChatGPT, Claude or Gemini. The GhostKey icon shows what it has masked on that site.

Works in Chrome, Edge, Brave and other Chromium browsers (version 120+).

## What it detects

| Placeholder | What | How it's checked |
|---|---|---|
| `[AADHAAR_n]` | Aadhaar number | Verhoeff checksum |
| `[PAN_n]` | PAN | format, including the holder-type letter |
| `[GSTIN_n]` | GSTIN | check character |
| `[IFSC_n]` | IFSC branch code | format |
| `[UPI_n]` | UPI ID | known UPI handles (`@okaxis`, `@ybl`, `@paytm`, …) |
| `[CARD_n]` | payment card | Luhn check |
| `[IBAN_n]` | IBAN | mod-97 |
| `[SSN_n]` | US Social Security number | area, group and serial rules |
| `[EMAIL_n]` | email address | format |
| `[PHONE_n]` | phone number | Indian mobile or international format |
| `[SECRET_n]` | OpenAI, Anthropic, GitHub, AWS, Google, Stripe and Slack keys, JWTs, private keys | known prefixes |
| `[NAME_n]` | people's names | on-device model (opt-in) |
| `[ADDRESS_n]` | street addresses with a street or PIN/postcode | on-device model (opt-in) |

### Names and addresses: an on-device model

Names and addresses don't have checksums, so they need a model. Turn on **Also detect names and addresses** in the popup and GhostKey downloads a small model once (70 MB, [OpenMed PII ClinicalE5 Small](https://huggingface.co/OpenMed/OpenMed-PII-ClinicalE5-Small-33M-v1-onnx-android), 33M parameters, Apache-2.0) and runs it in the browser with ONNX Runtime. It finds Indian and international names and full addresses, and leaves a bare city or ordinary technical text alone. It takes about 0.1–0.3 s per message on a laptop.

- The model runs in an offscreen document's worker, inside the extension. Text never leaves the device; the only network request is the one-time download from huggingface.co, which the browser caches.
- Pastes are held for that fraction of a second while the model looks. Typed text is checked in the background as you pause, so a message is only held at send time when something was actually found.
- Validated detectors win over the model where they overlap.

The same value always gets the same placeholder, so a conversation stays coherent.

## How it protects you

- **Detection runs on your device.** The engine is Rust compiled to WebAssembly ([`../detect`](../detect)), and runs inside the extension. Nothing is sent anywhere to be checked.
- **The mapping stays in the extension.** Placeholder-to-value mappings live in the extension's session storage, which the chat site can't read and which is cleared when the browser closes. The popup only stores counts and partial previews like `AB••••••4F`.
- **Restored values are hidden from the chat site's scripts.** They're drawn inside closed shadow roots, and the page's own text keeps only the placeholder. The site's JavaScript can't read the real value back out of the page.
- **Paste is masked before it lands.** Typed text is checked when you press Enter or click Send. If something's found, it's masked in place and you send again.
- **Clean text is never touched.** An event is only held back when the engine actually finds something.

## Limits

- **Names and addresses need the optional model.** Without it, only the validated detectors run. The model can miss unusual names or addresses, and it can't see text typed and sent within about 0.3 s.
- **Copy buttons copy placeholders.** The chat site's own "copy" button copies what the AI wrote, which is the placeholders.
- **Restored values last for the browser session.** After a restart, older chats show placeholders.
- **File uploads and images aren't scanned.**
- **Chat sites change their pages often.** If a site redesigns its editor, masking on that site may stop until the extension is updated. The popup shows whether it's active.
- **The AI sees that something was there.** It knows `[EMAIL_1]` is an email, just not which one.

## Development

```bash
make engine            # rebuild engine.wasm from ../detect (needs rustup and the wasm32 target)
make extension-test    # Rust tests + Node tests of the engine and core
make extension         # dist/ghostkey-chat-extension.zip
```

`test/harness.html` is a fake chat page for testing `content.js` in a normal browser tab: serve this folder (`python3 -m http.server`) and open `/test/harness.html`.
