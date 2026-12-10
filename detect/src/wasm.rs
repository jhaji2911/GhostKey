//! A tiny WebAssembly interface with no bindings generator: the host copies a JSON
//! request into memory from `gk_alloc`, calls `gk_call`, and reads a JSON response.
//!
//! Requests:
//!
//! ```text
//! {"op":"scan",    "text": "..."}
//! {"op":"mask",    "text": "...", "vault": {...}, "extra": [{"kind","value"}]}  → {"text","vault","masked":[...]}
//! {"op":"unmask",  "text": "...", "vault": {...}}  → {"text"}
//! {"op":"resolve", "placeholders": [...], "vault": {...}} → {"values": {...}}
//! {"op":"placeholders", "text": "..."} → {"placeholders": [...]}
//! ```

use crate::{placeholders, scan, Extra, Vault};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
struct Request {
    op: String,
    #[serde(default)]
    text: String,
    #[serde(default)]
    vault: Vault,
    #[serde(default)]
    placeholders: Vec<String>,
    /// Values found by the on-device model: [{"kind": "NAME"|"ADDRESS", "value": "..."}]
    #[serde(default)]
    extra: Vec<Extra>,
}

/// Handles one JSON request. Also usable natively, e.g. from tests.
pub fn handle(req: &str) -> String {
    let r: Request = match serde_json::from_str(req) {
        Ok(r) => r,
        Err(e) => return json!({ "error": format!("bad request: {e}") }).to_string(),
    };
    let out: Value = match r.op.as_str() {
        "scan" => json!({ "findings": scan(&r.text) }),
        "mask" => {
            let mut v = r.vault;
            let (text, masked) = v.mask_with(&r.text, &r.extra);
            json!({ "text": text, "vault": v, "masked": masked })
        }
        "unmask" => json!({ "text": r.vault.unmask(&r.text) }),
        "resolve" => json!({ "values": r.vault.resolve(r.placeholders.iter().map(String::as_str)) }),
        "placeholders" => json!({ "placeholders": placeholders(&r.text) }),
        other => json!({ "error": format!("unknown op {other}") }),
    };
    out.to_string()
}

/// Reserves `len` bytes for the host to write a request into.
#[no_mangle]
pub extern "C" fn gk_alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

/// Frees memory returned by `gk_alloc` or `gk_call`.
///
/// # Safety
/// `ptr` and `len` must come from `gk_alloc` or a `gk_call` result.
#[no_mangle]
pub unsafe extern "C" fn gk_free(ptr: *mut u8, len: usize) {
    drop(Vec::from_raw_parts(ptr, 0, len));
}

/// Runs a request. Returns `(ptr << 32) | len` of the UTF-8 JSON response, which the
/// host frees with `gk_free(ptr, len)`.
///
/// # Safety
/// `ptr` must point to `len` bytes written by the host into memory from `gk_alloc`.
#[no_mangle]
pub unsafe extern "C" fn gk_call(ptr: *const u8, len: usize) -> u64 {
    let req = std::slice::from_raw_parts(ptr, len);
    let resp = handle(&String::from_utf8_lossy(req)).into_bytes().into_boxed_slice();
    let out_len = resp.len();
    let out_ptr = Box::into_raw(resp) as *mut u8;
    ((out_ptr as u64) << 32) | out_len as u64
}

#[cfg(test)]
mod tests {
    #[test]
    fn json_interface() {
        let r: serde_json::Value = serde_json::from_str(&super::handle(r#"{"op":"mask","text":"PAN ABCPE1234F"}"#)).unwrap();
        assert_eq!(r["text"], "PAN [PAN_1]");
        assert_eq!(r["vault"]["values"]["[PAN_1]"], "ABCPE1234F");
        let r: serde_json::Value = serde_json::from_str(&super::handle(r#"{"op":"nope"}"#)).unwrap();
        assert!(r["error"].is_string());
    }
}
