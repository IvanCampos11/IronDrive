//! The test vectors in the browser (feature `selftest`, test builds only).

use wasm_bindgen::prelude::*;

/// Run every vector of the crate (the same function the native tests run).
/// Returns `{"sections": [[name, checks], …], "total": n}` as JSON, or throws
/// with the first failure.
#[wasm_bindgen(js_name = runVectors)]
pub fn run_vectors() -> Result<String, JsError> {
    let report =
        irondrive_crypto::conformance::run_all().map_err(|f| JsError::new(&f.to_string()))?;
    let sections: Vec<serde_json::Value> = report
        .sections
        .iter()
        .map(|(name, n)| serde_json::json!([name, n]))
        .collect();
    Ok(serde_json::json!({ "sections": sections, "total": report.total() }).to_string())
}
