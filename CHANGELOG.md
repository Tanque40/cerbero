# Changelog

All notable changes to this project are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html) once it publishes a release.

## [Unreleased]

### Added

- `cerbero passwd` changes the master password, and `cerbero recover` sets a new one with the recovery key (decision record 0008). Both raise Argon2id parameters that are below the default.
- `cerbero edit` changes the host, user name or password of a credential, and `cerbero remove` deletes an entry after asking.
- `cerbero init` creates a vault and shows its recovery key once. `cerbero add`, `cerbero show` and `cerbero list` store and read login, RDP and hypervisor console credentials (decision record 0007).
- `Vault::check_file` in `cerbero-core` tells whether a file can be read before asking for a password.
- `cerbero-core` creates, opens and saves vaults in format version 1, changes the master password and rotates the recovery key. The format is stable, so `FORMAT_VERSION` is 1.
- Test vectors for format version 1, produced by an independent Python implementation, and fuzz targets for the header, the payload and the recovery key.
- Default Argon2id memory of 512 MiB for new vaults (decision record 0006).
- Initial project structure generated from AI Project Starter, licensed AGPL-3.0-only.
- Cargo workspace with `cerbero-core` and `cerbero-cli`, pinned toolchain and workspace lints.
- `make check` runs rustfmt, clippy, tests and cargo-deny; CI runs it on Linux and tests on macOS.
- Decision records 0001-0004 and Rust rules for handling secrets.
- Threat model, architecture overview, code and commit conventions.
- `make lint` with typos, zizmor and cargo-machete, run in CI.
- `scripts/github-settings.sh` to apply repository settings and the `main` ruleset.
- Draft specification of vault format version 1 (`docs/format/vault-v1.md`) and decision record 0005.
- Test layout (`docs/testing.md`): integration tests for the core, end-to-end tests for the CLI, and folders for test vectors and fuzzing.
