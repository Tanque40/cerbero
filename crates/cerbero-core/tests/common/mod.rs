// SPDX-License-Identifier: AGPL-3.0-only
//! Loads the committed test vectors. Shared by the integration tests and the
//! unit tests of the crate.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helper: each test binary uses a part, and a bad vector must fail the test"
)]

use serde_json::Value;

/// Loads `tests/vectors/<name>`.
pub fn load(name: &str) -> Value {
    let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    let json = std::fs::read_to_string(&path).expect(&path);
    serde_json::from_str(&json).expect(&path)
}

/// Decodes a hexadecimal string.
pub fn hex(value: &Value) -> Vec<u8> {
    let digits = text(value);
    assert!(digits.len().is_multiple_of(2) && digits.is_ascii());
    (0..digits.len())
        .step_by(2)
        .map(|start| u8::from_str_radix(&digits[start..start + 2], 16).unwrap())
        .collect()
}

pub fn text(value: &Value) -> &str {
    value.as_str().expect("the vector should have this string")
}

pub fn number(value: &Value) -> u64 {
    value.as_u64().expect("the vector should have this number")
}
