// SPDX-License-Identifier: AGPL-3.0-only
//! The payload parser, on an arbitrary plaintext.
#![no_main]

libfuzzer_sys::fuzz_target!(|plaintext: &[u8]| cerbero_core::fuzzing::payload(plaintext));
