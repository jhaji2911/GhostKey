// Turns the on-device model's word-piece labels into names and addresses in the
// original text. Used by the extension's model worker and by the Node tests.
//
// The model (OpenMed PII ClinicalE5 Small, 33M parameters, Apache-2.0) is uncased
// and its pipeline output has no character offsets, so each word piece is aligned
// back onto the lowercased text to recover the exact original span.

export const MODEL_ID = "OpenMed/OpenMed-PII-ClinicalE5-Small-33M-v1-onnx-android";
export const MODEL_OPTIONS = { dtype: "int8", subfolder: "" };

const NAME = new Set(["first_name", "last_name"]);
const ADDRESS = new Set(["street_address", "city", "state", "county", "postcode"]);
const ADDRESS_ANCHOR = new Set(["street_address", "postcode"]); // a bare city isn't masked
const MIN_SCORE = 0.6;
const CHUNK = 1200; // characters per model call, split on sentence or line ends

const fold = s => s.normalize("NFD").replace(/[̀-ͯ]/g, "").toLowerCase();

// Character spans [start, end) of each word piece, by walking the folded text.
function align(text, pieces) {
  const lower = fold(text);
  const spans = [];
  let pos = 0;
  for (const p of pieces) {
    if (p.startsWith("[") && p.endsWith("]")) { spans.push(null); continue; } // [CLS], [SEP], [UNK]
    const piece = p.startsWith("##") ? p.slice(2) : p;
    const at = lower.indexOf(piece, pos);
    if (at < 0 || at - pos > 64) { spans.push(null); continue; }
    spans.push([at, at + piece.length]);
    pos = at + piece.length;
  }
  return spans;
}

function chunks(text) {
  const out = [];
  let start = 0;
  while (start < text.length) {
    let end = Math.min(text.length, start + CHUNK);
    if (end < text.length) {
      const cut = Math.max(text.lastIndexOf("\n", end), text.lastIndexOf(". ", end));
      if (cut > start + CHUNK / 2) end = cut + 1;
    }
    out.push([start, text.slice(start, end)]);
    start = end;
  }
  return out;
}

// Finds names and addresses. Returns [{kind: "NAME"|"ADDRESS", value, start, end, score}].
export async function detect(ner, text) {
  const found = [];
  for (const [offset, part] of chunks(text)) {
    const labels = await ner(part);
    if (!labels.length) continue;
    // The pipeline's index counts [CLS] as 0, so add the markers back around the pieces.
    const pieces = ["[CLS]", ...ner.tokenizer.tokenize(part), "[SEP]"];
    const spans = align(part, pieces);

    // Group consecutive labeled pieces of the same family. Word pieces of one word
    // and short gaps (commas, spaces) stay in the same group.
    const byIndex = new Map(labels.map(l => [l.index, l]));
    let group = null;
    const close = () => {
      if (!group) return;
      const score = group.scores.reduce((a, b) => a + b, 0) / group.scores.length;
      const keep = score >= MIN_SCORE && (group.kind === "NAME" || [...group.types].some(t => ADDRESS_ANCHOR.has(t)));
      if (keep) {
        // House numbers ("42,", "12B", "#4/1", "Flat 7") often go unlabeled; pull one in.
        if (group.kind === "ADDRESS") {
          const before = part.slice(Math.max(0, group.start - 24), group.start);
          const m = before.match(/(?:\b(?:flat|house|plot|door|no\.?)\s*)?#?\b\d+[A-Za-z]?(?:\/\d+)?[\s,]*$/i);
          if (m) group.start -= m[0].length;
        }
        const value = part.slice(group.start, group.end).replace(/[\s,.;:]+$/, "");
        if (value.length >= 2) found.push({ kind: group.kind, value, start: offset + group.start, end: offset + group.start + value.length, score });
      }
      group = null;
    };
    for (let i = 0; i < pieces.length; i++) {
      const l = byIndex.get(i);
      const span = spans[i];
      const type = l && l.score >= 0.4 ? l.entity.replace(/^[BI]-/, "") : null;
      const kind = type && NAME.has(type) ? "NAME" : type && ADDRESS.has(type) ? "ADDRESS" : null;
      // An unlabeled continuation piece (like "##rli" in "Worli") belongs to the word it continues.
      if (!kind && group && span && pieces[i].startsWith("##") && span[0] === group.end) { group.end = span[1]; continue; }
      if (!kind || !span) {
        // A gap of punctuation inside an address doesn't end it.
        if (group && span && group.kind === "ADDRESS" && /^[\s,.\-/#]*$/.test(part.slice(group.end, span[1]))) continue;
        close();
        continue;
      }
      const joins = group && group.kind === kind && /^[\s,.\-/#]*$/.test(part.slice(group.end, span[0])) && span[0] - group.end <= 3;
      if (!joins) { close(); group = { kind, start: span[0], end: span[1], scores: [], types: new Set() }; }
      group.end = span[1];
      group.scores.push(l.score);
      group.types.add(type);
    }
    close();
  }
  return found;
}
