//! Finds secrets and personal data in text and swaps them for placeholders like
//! `[PAN_1]`, so a chat model never sees the real values. The mapping stays on the
//! device and turns placeholders back into real values in the model's reply.
//!
//! Every detector checks more than the shape of a match: Aadhaar numbers must pass
//! the Verhoeff checksum, cards the Luhn check, GSTINs their check character, IBANs
//! mod-97. That keeps ordinary numbers out of the way.
//!
//! The same code builds as a native library and as WebAssembly for the browser
//! extension (see `wasm.rs`).

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::OnceLock;

pub mod wasm;

/// A detected value.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Finding {
    /// Placeholder label, e.g. "PAN".
    pub kind: &'static str,
    /// Human description, e.g. "PAN (Indian tax ID)".
    pub detail: &'static str,
    pub start: usize,
    pub end: usize,
    pub value: String,
}

struct Detector {
    kind: &'static str,
    detail: &'static str,
    /// Higher wins when two findings overlap.
    priority: u8,
    re: Regex,
    check: fn(&str) -> bool,
}

fn always(_: &str) -> bool {
    true
}

fn digits(s: &str) -> Vec<u8> {
    s.bytes().filter(u8::is_ascii_digit).map(|b| b - b'0').collect()
}

/// Luhn check for payment cards.
pub fn luhn(s: &str) -> bool {
    let d = digits(s);
    if d.len() < 13 || d.len() > 19 || d.iter().all(|&x| x == d[0]) {
        return false;
    }
    let mut sum = 0u32;
    for (i, &x) in d.iter().rev().enumerate() {
        let mut v = x as u32;
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum % 10 == 0
}

/// Verhoeff check for Aadhaar numbers.
pub fn verhoeff(s: &str) -> bool {
    const D: [[u8; 10]; 10] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
        [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
        [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
        [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
        [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
        [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
        [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
        [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
        [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
    ];
    const P: [[u8; 10]; 8] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
        [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
        [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
        [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
        [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
        [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
        [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
    ];
    let d = digits(s);
    if d.len() != 12 {
        return false;
    }
    let mut c = 0u8;
    for (i, &x) in d.iter().rev().enumerate() {
        c = D[c as usize][P[i % 8][x as usize] as usize];
    }
    c == 0
}

/// GSTIN check character (mod 36 over the first 14 characters).
pub fn gstin_ok(s: &str) -> bool {
    const CHARS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let b = s.as_bytes();
    if b.len() != 15 {
        return false;
    }
    let mut sum = 0u32;
    for (i, ch) in b[..14].iter().enumerate() {
        let Some(v) = CHARS.iter().position(|c| c == ch) else { return false };
        let p = v as u32 * if i % 2 == 1 { 2 } else { 1 };
        sum += p / 36 + p % 36;
    }
    let check = (36 - sum % 36) % 36;
    CHARS[check as usize] == b[14]
}

/// IBAN mod-97 check.
pub fn iban_ok(s: &str) -> bool {
    let c: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if c.len() < 15 || c.len() > 34 {
        return false;
    }
    let rearranged = format!("{}{}", &c[4..], &c[..4]);
    let mut rem = 0u32;
    for ch in rearranged.chars() {
        let v = match ch {
            '0'..='9' => ch as u32 - '0' as u32,
            'A'..='Z' => ch as u32 - 'A' as u32 + 10,
            _ => return false,
        };
        rem = if v >= 10 { (rem * 100 + v) % 97 } else { (rem * 10 + v) % 97 };
    }
    rem == 1
}

/// US SSN area, group and serial rules (the regex crate has no lookahead).
fn ssn_ok(s: &str) -> bool {
    let (a, g, n) = (&s[0..3], &s[4..6], &s[7..11]);
    a != "000" && a != "666" && !a.starts_with('9') && g != "00" && n != "0000"
}

/// A phone number needs 10 to 15 digits, and an Indian mobile must start 6-9.
fn phone_ok(s: &str) -> bool {
    let d = digits(s);
    (10..=15).contains(&d.len()) && !d.iter().all(|&x| x == d[0])
}

fn detectors() -> &'static [Detector] {
    static DETECTORS: OnceLock<Vec<Detector>> = OnceLock::new();
    DETECTORS.get_or_init(|| {
        let d = |kind, detail, priority, re: &str, check| Detector { kind, detail, priority, re: Regex::new(re).expect(re), check };
        vec![
            // Secrets first: an API key must never be read as anything else.
            d("SECRET", "private key", 100, r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----", always),
            d("SECRET", "Anthropic API key", 95, r"\bsk-ant-[A-Za-z0-9_-]{20,}", always),
            d("SECRET", "OpenAI API key", 94, r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}", always),
            d("SECRET", "GitHub token", 94, r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})", always),
            d("SECRET", "AWS access key", 94, r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", always),
            d("SECRET", "Google API key", 94, r"\bAIza[0-9A-Za-z_-]{35}\b", always),
            d("SECRET", "Stripe key", 94, r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}", always),
            d("SECRET", "Slack token", 94, r"\bxox[abposr]-[0-9A-Za-z-]{10,}", always),
            d("SECRET", "JSON Web Token", 90, r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", always),
            // Identifiers with check digits.
            d("CARD", "payment card number", 80, r"\b\d(?:[ -]?\d){12,18}\b", luhn),
            d("GSTIN", "GSTIN (Indian GST number)", 78, r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b", gstin_ok),
            d("IBAN", "IBAN (bank account)", 76, r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}\b", iban_ok),
            d("AADHAAR", "Aadhaar number", 75, r"\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b", verhoeff),
            d("PAN", "PAN (Indian tax ID)", 70, r"\b[A-Z]{3}[ABCFGHLJPT][A-Z]\d{4}[A-Z]\b", always),
            d("IFSC", "IFSC (bank branch code)", 60, r"\b[A-Z]{4}0[A-Z0-9]{6}\b", always),
            d("SSN", "US Social Security number", 60, r"\b\d{3}-\d{2}-\d{4}\b", ssn_ok),
            d("UPI", "UPI ID", 55, r"\b[A-Za-z0-9._-]{2,64}@(?:okaxis|okhdfcbank|okicici|oksbi|ybl|ibl|axl|paytm|upi|apl|yapl|ptyes|ptaxis|pthdfc|ptsbi|kotak|icici|sbi|hdfcbank|axisbank|freecharge|jupiteraxis|slc|naviaxis|superyes|waicici|wahdfcbank|abfspay)\b", always),
            d("EMAIL", "email address", 50, r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b", always),
            d("PHONE", "phone number", 40, r"(?:\+\d{1,3}[ -]?)?\b[6-9]\d{4}[ -]?\d{5}\b|\+\d{1,3}[ -]?\(?\d{1,4}\)?[ -]?\d{3,4}[ -]?\d{3,4}\b", phone_ok),
        ]
    })
}

/// A value found by something other than the built-in detectors, such as the
/// on-device model in the extension, which finds names and street addresses.
#[derive(Debug, Clone, Deserialize)]
pub struct Extra {
    pub kind: String,
    pub value: String,
}

/// Kinds an `Extra` may have, with their descriptions.
fn extra_kind(kind: &str) -> Option<(&'static str, &'static str)> {
    match kind {
        "NAME" => Some(("NAME", "person's name")),
        "ADDRESS" => Some(("ADDRESS", "street address")),
        _ => None,
    }
}

/// Everything sensitive in `text`, in order, without overlaps.
pub fn scan(text: &str) -> Vec<Finding> {
    scan_with(text, &[])
}

/// Like `scan`, plus every occurrence of the `extra` values. Built-in detectors win
/// where they overlap, because their matches are validated.
pub fn scan_with(text: &str, extra: &[Extra]) -> Vec<Finding> {
    let mut all: Vec<(u8, Finding)> = Vec::new();
    for e in extra {
        let Some((kind, detail)) = extra_kind(&e.kind) else { continue };
        let value = e.value.trim();
        if value.chars().count() < 2 {
            continue;
        }
        for (start, m) in text.match_indices(value) {
            all.push((30, Finding { kind, detail, start, end: start + m.len(), value: m.to_string() }));
        }
    }
    for det in detectors() {
        for m in det.re.find_iter(text) {
            if (det.check)(m.as_str()) {
                all.push((det.priority, Finding { kind: det.kind, detail: det.detail, start: m.start(), end: m.end(), value: m.as_str().to_string() }));
            }
        }
    }
    // Keep the highest-priority, then longest, finding wherever two overlap.
    all.sort_by(|a, b| b.0.cmp(&a.0).then((b.1.end - b.1.start).cmp(&(a.1.end - a.1.start))));
    let mut kept: Vec<Finding> = Vec::new();
    for (_, f) in all {
        if kept.iter().all(|k| f.end <= k.start || f.start >= k.end) {
            kept.push(f);
        }
    }
    kept.sort_by_key(|f| f.start);
    kept
}

/// The local mapping between placeholders and real values. Same value, same
/// placeholder, for as long as the vault lives.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct Vault {
    /// placeholder ("[PAN_1]") → real value
    #[serde(default)]
    pub values: BTreeMap<String, String>,
    /// next number per kind
    #[serde(default)]
    pub counters: BTreeMap<String, u32>,
}

/// One value replaced by `mask`.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Masked {
    pub kind: &'static str,
    pub detail: &'static str,
    pub placeholder: String,
    /// A partly hidden version for the user, e.g. "ABC••••34F".
    pub preview: String,
}

fn normalize(kind: &str, v: &str) -> String {
    match kind {
        "CARD" | "AADHAAR" | "PHONE" | "IBAN" => v.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '+').collect(),
        "EMAIL" | "UPI" | "NAME" => v.to_lowercase(),
        "ADDRESS" => v.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase(),
        _ => v.to_string(),
    }
}

/// Shows the first and last few characters of a value, hiding the middle.
pub fn preview(v: &str) -> String {
    let c: Vec<char> = v.chars().filter(|c| !c.is_whitespace()).collect();
    let n = c.len();
    let show = if n <= 6 { 1 } else if n <= 12 { 2 } else { 4 };
    if n <= 2 {
        return "•".repeat(n);
    }
    let head: String = c[..show].iter().collect();
    let tail: String = c[n - show..].iter().collect();
    format!("{head}{}{tail}", "•".repeat((n - 2 * show).min(8)))
}

fn placeholder_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\[(?:SECRET|CARD|GSTIN|IBAN|AADHAAR|PAN|IFSC|SSN|UPI|EMAIL|PHONE|NAME|ADDRESS)_\d+\]").unwrap())
}

impl Vault {
    fn placeholder_for(&mut self, kind: &str, value: &str) -> String {
        let key = normalize(kind, value);
        if let Some((ph, _)) = self.values.iter().find(|(ph, v)| ph.starts_with(&format!("[{kind}_")) && normalize(kind, v) == key) {
            return ph.clone();
        }
        let n = self.counters.entry(kind.to_string()).or_insert(0);
        *n += 1;
        let ph = format!("[{kind}_{n}]");
        self.values.insert(ph.clone(), value.to_string());
        ph
    }

    /// Replaces every sensitive value in `text` with its placeholder.
    pub fn mask(&mut self, text: &str) -> (String, Vec<Masked>) {
        self.mask_with(text, &[])
    }

    /// Like `mask`, also masking the given `extra` values wherever they appear.
    pub fn mask_with(&mut self, text: &str, extra: &[Extra]) -> (String, Vec<Masked>) {
        let findings = scan_with(text, extra);
        let mut out = String::with_capacity(text.len());
        let mut masked = Vec::new();
        let mut last = 0;
        for f in findings {
            out.push_str(&text[last..f.start]);
            let ph = self.placeholder_for(f.kind, &f.value);
            out.push_str(&ph);
            masked.push(Masked { kind: f.kind, detail: f.detail, placeholder: ph, preview: preview(&f.value) });
            last = f.end;
        }
        out.push_str(&text[last..]);
        (out, masked)
    }

    /// Turns placeholders this vault created back into real values. Unknown
    /// placeholders are left as they are.
    pub fn unmask(&self, text: &str) -> String {
        placeholder_re()
            .replace_all(text, |c: &regex::Captures| self.values.get(&c[0]).cloned().unwrap_or_else(|| c[0].to_string()))
            .into_owned()
    }

    /// The real values for the given placeholders, for those this vault knows.
    pub fn resolve<'a>(&self, placeholders: impl IntoIterator<Item = &'a str>) -> BTreeMap<String, String> {
        placeholders.into_iter().filter_map(|p| self.values.get(p).map(|v| (p.to_string(), v.clone()))).collect()
    }
}

/// Every placeholder-shaped token in `text`.
pub fn placeholders(text: &str) -> Vec<String> {
    placeholder_re().find_iter(text).map(|m| m.as_str().to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(text: &str) -> Vec<&'static str> {
        scan(text).into_iter().map(|f| f.kind).collect()
    }

    #[test]
    fn finds_indian_identifiers_with_valid_checksums() {
        // Valid test Aadhaar (Verhoeff), PAN, GSTIN, IFSC, UPI.
        assert_eq!(kinds("Aadhaar 2345 6789 0124 on file"), vec!["AADHAAR"]);
        assert_eq!(kinds("PAN ABCPE1234F please"), vec!["PAN"]);
        assert_eq!(kinds("GSTIN 27AAPFU0939F1ZV"), vec!["GSTIN"]);
        assert_eq!(kinds("IFSC HDFC0001234"), vec!["IFSC"]);
        assert_eq!(kinds("pay priya.s@okaxis now"), vec!["UPI"]);
    }

    #[test]
    fn rejects_numbers_that_fail_their_checks() {
        assert!(kinds("Aadhaar 2345 6789 0123").is_empty(), "bad Verhoeff digit");
        assert!(kinds("order 4111 1111 1111 1112").is_empty(), "bad Luhn");
        assert!(kinds("GSTIN 27AAPFU0939F1ZA").is_empty(), "bad check character");
        assert!(kinds("SSN 000-12-3456").is_empty());
        assert!(kinds("invoice 1234567890123456789").iter().all(|k| *k != "CARD"));
    }

    #[test]
    fn finds_global_data_and_secrets() {
        assert_eq!(kinds("card 4111 1111 1111 1111"), vec!["CARD"]);
        assert_eq!(kinds("mail a.b+x@example.co.in"), vec!["EMAIL"]);
        assert_eq!(kinds("call +91 98765 43210"), vec!["PHONE"]);
        assert_eq!(kinds("SSN 123-45-6789"), vec!["SSN"]);
        assert_eq!(kinds("IBAN GB82 WEST 1234 5698 7654 32"), vec!["IBAN"]);
        assert_eq!(kinds("key sk-proj-abcdefghijklmnopqrstuvwxyz012345"), vec!["SECRET"]);
        assert_eq!(kinds("key sk-ant-api03-abcdefghijklmnopqrstuvwxyz"), vec!["SECRET"]);
        assert_eq!(kinds("AKIAIOSFODNN7EXAMPLE"), vec!["SECRET"]);
        assert_eq!(scan("x sk-ant-api03-abcdefghijklmnopqrstuvwxyz")[0].detail, "Anthropic API key");
    }

    #[test]
    fn leaves_ordinary_text_alone() {
        let text = "Ship 3 units by 2026-12-10 for ₹12,500. Ticket #4821, call me at 5 pm. GHOST::openai-prod is fine.";
        assert!(scan(text).is_empty(), "{:?}", scan(text));
    }

    #[test]
    fn mask_then_unmask_round_trips_and_reuses_placeholders() {
        let mut v = Vault::default();
        let input = "Refund Priya (priya@example.com, PAN ABCPE1234F). Email priya@example.com again.";
        let (masked, found) = v.mask(input);
        assert_eq!(masked, "Refund Priya ([EMAIL_1], PAN [PAN_1]). Email [EMAIL_1] again.");
        assert_eq!(found.len(), 3);
        assert_eq!(found[1].preview, "AB••••••4F");
        let reply = "Drafted a refund note for [EMAIL_1] (PAN [PAN_1]). Unknown [EMAIL_9] stays.";
        assert_eq!(v.unmask(reply), "Drafted a refund note for priya@example.com (PAN ABCPE1234F). Unknown [EMAIL_9] stays.");
        // A later message gets the same placeholder for the same value, in another format.
        let (second, _) = v.mask("PRIYA@EXAMPLE.COM");
        assert_eq!(second, "[EMAIL_1]");
    }

    #[test]
    fn extra_values_from_the_model_are_masked_everywhere() {
        let mut v = Vault::default();
        let extra = vec![
            Extra { kind: "NAME".into(), value: "Priya Sharma".into() },
            Extra { kind: "ADDRESS".into(), value: "42, 3rd Cross, Indiranagar, Bengaluru 560038".into() },
            Extra { kind: "PASSWORD".into(), value: "ignored".into() },
        ];
        let text = "Priya Sharma (priya@example.com) lives at 42, 3rd Cross, Indiranagar, Bengaluru 560038. Ask Priya Sharma.";
        let (masked, found) = v.mask_with(text, &extra);
        assert_eq!(masked, "[NAME_1] ([EMAIL_1]) lives at [ADDRESS_1]. Ask [NAME_1].");
        assert_eq!(found.len(), 4);
        assert_eq!(v.unmask("Dear [NAME_1]"), "Dear Priya Sharma");
        // A validated detector wins over a model value that overlaps it.
        let (m2, _) = Vault::default().mask_with("PAN ABCPE1234F", &[Extra { kind: "NAME".into(), value: "PAN ABCPE".into() }]);
        assert_eq!(m2, "PAN [PAN_1]");
    }

    #[test]
    fn vault_survives_a_json_round_trip() {
        let mut v = Vault::default();
        v.mask("4111 1111 1111 1111 and 2345 6789 0124");
        let back: Vault = serde_json::from_str(&serde_json::to_string(&v).unwrap()).unwrap();
        assert_eq!(back, v);
        assert_eq!(back.resolve(["[CARD_1]", "[AADHAAR_1]", "[PAN_7]"]).len(), 2);
    }
}
