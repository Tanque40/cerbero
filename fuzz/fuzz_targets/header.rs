// SPDX-License-Identifier: AGPL-3.0-only
//! The header parser, on an arbitrary file.
#![no_main]

libfuzzer_sys::fuzz_target!(|file: &[u8]| cerbero_core::fuzzing::header(file));
