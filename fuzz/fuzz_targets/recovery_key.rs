// SPDX-License-Identifier: AGPL-3.0-only
//! The recovery key decoder, on arbitrary text.
#![no_main]

use cerbero_core::{ExposeSecret, RecoveryKey};

libfuzzer_sys::fuzz_target!(|text: &str| {
    // Whatever is accepted must survive being written down and typed again.
    if let Ok(key) = RecoveryKey::from_text(text) {
        let written = key.to_text();
        let again = RecoveryKey::from_text(written.expose_secret())
            .expect("a key that Cerbero wrote must be readable");
        assert_eq!(again.to_text().expose_secret(), written.expose_secret());
    }
});
