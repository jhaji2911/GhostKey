# Chrome Web Store submission: GhostKey for AI chats

Everything to paste into the [Developer Dashboard](https://chrome.google.com/webstore/devconsole), field by field.

**Package:** `dist/ghostkey-chat-extension.zip` (build with `make extension`).

---

## Store listing tab

**Name** (from the manifest): GhostKey for AI chats

**Summary** (132 characters max; from the manifest description):

> Masks personal data and API keys before ChatGPT, Claude or Gemini see them, and shows you the real values in replies on your device.

**Description:**

```
Paste a customer ticket, a KYC record or a config file into ChatGPT, Claude or Gemini without handing over the personal data in it.

GhostKey swaps sensitive values for placeholders before the chat receives them:

  You paste:   Refund Priya Sharma, PAN ABCPE1234F, card 4111 1111 1111 1111
  Chat gets:   Refund [NAME_1], PAN [PAN_1], card [CARD_1]
  You see:     the reply, with the real values shown back to you

Nothing is blocked, so you keep working. The AI only ever receives placeholders.

WHAT IT CATCHES
• Aadhaar (Verhoeff checksum), PAN, GSTIN (check character), IFSC, UPI IDs
• Payment cards (Luhn), IBAN (mod-97), US Social Security numbers
• Email addresses and phone numbers (Indian and international)
• API keys and secrets: OpenAI, Anthropic, GitHub, AWS, Google, Stripe, Slack, JWTs, private keys
• Names and street addresses, with an optional AI model that runs in your browser

Every number is validated before it's masked, so order IDs, prices and dates are left alone.

PRIVATE BY DESIGN
• Detection runs on your device, in the extension. Nothing is sent anywhere to be checked.
• The link between placeholders and real values stays in the extension and is cleared when you close the browser.
• Real values shown in replies are drawn where the chat site's own scripts can't read them.
• No account, no analytics, no telemetry. Open source.

The optional name and address model (70 MB, Apache-2.0) is downloaded once from Hugging Face when you turn it on, then runs locally.

Works on chatgpt.com, claude.ai and gemini.google.com.

GhostKey also has a command-line tool that keeps real API keys away from AI agents: https://ghostkey.pune411.workers.dev
```

**Category:** Productivity (alternative: Privacy & Security, if offered)

**Language:** English

**Graphics:**

| Field | File |
|---|---|
| Store icon (128×128) | `store/icon-128.png` |
| Screenshots (1280×800) | `store/screenshot-1.png`, `store/screenshot-2.png`, `store/screenshot-3.png` |
| Small promo tile (440×280) | `store/promo-tile-440x280.png` |

**Official URL / homepage:** https://ghostkey.pune411.workers.dev
**Support URL:** https://github.com/jhaji2911/GhostKey/issues

---

## Privacy practices tab

**Single purpose:**

> Protects personal data and secrets in AI chat sites: masks them with placeholders before ChatGPT, Claude or Gemini receive the user's message, and shows the real values back to the user in replies.

**Permission justifications:**

| Permission | Justification |
|---|---|
| `storage` | Keeps the placeholder-to-value mappings for the browser session (session storage), the user's on/off settings, and counts of masked values for the popup. All on the device. |
| `offscreen` | Runs the optional on-device model for names and addresses in a web worker. Service workers can't keep a loaded model in memory. |
| Host access: chatgpt.com, chat.openai.com, claude.ai, gemini.google.com (content scripts) | The extension masks what the user pastes or types into these chat sites, and shows the real values in their replies. It runs on no other sites. |
| `web_accessible_resources: engine.wasm` | The detection engine (WebAssembly, bundled) is loaded by the content script to decide instantly whether a paste contains anything to mask. Uses a dynamic URL. |

**Are you using remote code?** No. All JavaScript and WebAssembly is in the package. The optional model is a data file (ONNX weights) downloaded from huggingface.co and run by the bundled runtime; it contains no code.

**Data usage** (what the form calls "collect" includes handling). Tick:

- Personally identifiable information (names, addresses, email, phone, ID numbers)
- Financial and payment information (card numbers, bank details, UPI IDs)
- Authentication information (API keys and tokens the user pastes)
- Website content (text typed or pasted into the chat sites, and their replies)

and add, where the form allows a note: *Processed only on the user's device to mask it. Never transmitted to the developer or any third party, never stored beyond the browser session (except partial previews like "AB••••••4F" and counts).*

**Certify all three:**

- I do not sell or transfer user data to third parties, outside of the approved use cases.
- I do not use or transfer user data for purposes that are unrelated to my item's single purpose.
- I do not use or transfer user data to determine creditworthiness or for lending purposes.

**Privacy policy URL:** https://ghostkey.pune411.workers.dev/privacy

---

## Distribution tab

- Visibility: Public (or Unlisted first, to test the store build on real ChatGPT, Claude and Gemini)
- Regions: All

---

## Before submitting

1. Load `dist/ghostkey-chat-extension.zip` unpacked and try it on chatgpt.com, claude.ai and gemini.google.com: paste a PAN and an email, send, and check the reply shows the real values.
2. Turn on name and address detection in the popup, wait for the download, and paste a name.
3. Your publisher account needs 2-Step Verification on.
