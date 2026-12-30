# Cerbero

Cerbero is a password and secrets vault for infrastructure administrators. It starts as a personal command-line tool for passwords, SSH keys and server credentials, and will grow into an end-to-end encrypted team vault. The server never sees plaintext.

> **Status: early development.** The command-line tool can create a vault, add, show, list, change and remove credentials, change the master password and recover access with the recovery key. Nothing has been released. Do not store real secrets in it.

## Design at a glance

- Written in Rust, with `unsafe` code forbidden ([ADR 0001](docs/decisions/0001-use-rust.md)).
- Own versioned vault format with explicit algorithm identifiers ([ADR 0002](docs/decisions/0002-own-versioned-vault-format.md)).
- Argon2id for the master password, XChaCha20-Poly1305 for encryption ([ADR 0003](docs/decisions/0003-argon2id-and-xchacha20-poly1305.md)).
- Recovery key from the first version ([ADR 0004](docs/decisions/0004-recovery-key.md)).

## Use

```sh
cargo install --locked --path crates/cerbero-cli   # puts `cerbero` in ~/.cargo/bin

cerbero init                          # create the vault and show its recovery key once
cerbero add console vcenter-prod      # kinds: login, rdp, console
cerbero list
cerbero show vcenter-prod             # hides the password
cerbero show vcenter-prod --reveal    # prints it
cerbero edit vcenter-prod             # asks field by field, Enter keeps the current value
cerbero remove vcenter-prod           # asks for confirmation
cerbero passwd                        # change the master password
cerbero recover                       # forgot it? choose a new one with the recovery key
```

Every command except `init` and `recover` asks for the master password, and nothing stays unlocked between commands. Secrets are never arguments: Cerbero asks for them in the terminal without showing them.

The vault is `$XDG_DATA_HOME/cerbero/vault.cerbero`, or `~/.local/share/cerbero/vault.cerbero` if that variable is not set, on both Linux and macOS. Choose another file with `--vault` or the `CERBERO_VAULT` variable. The file is encrypted, so it is safe to copy it as a backup. Keep the recovery key somewhere else. Changing or removing a credential does not touch older copies, which still hold the old value, nor the password on the server itself.

Changing the master password does not change the recovery key, and older copies of the vault still open with the old password. If someone may have both an old copy and its password, changing it is not enough: they can also decrypt later versions of that vault. Create a new vault and change the stored credentials on their servers ([ADR 0008](docs/decisions/0008-recover-and-change-master-password.md)).

## Build and check

You need [rustup](https://rustup.rs/); it installs the toolchain pinned in `rust-toolchain.toml` on first use. Install cargo-deny once:

```sh
cargo install --locked cargo-deny
```

Then, from the repository root:

```sh
make check                              # fmt, clippy, tests and cargo-deny
make lint                               # typos, zizmor, cargo-machete (optional locally, required in CI)
cargo run -p cerbero-cli -- --version   # run the CLI
```

| Path | Contents |
| ---- | -------- |
| `crates/cerbero-core` | Vault format and cryptography. No I/O. |
| `crates/cerbero-cli` | The `cerbero` command. |
| `docs/decisions` | Decision records. |
| `docs/languages/rust.md` | Coding and secret-handling rules. |
| `docs/architecture.md` | Crates, key hierarchy and data flow. |
| `docs/threat-model.md` | What Cerbero protects, from whom, and what is out of scope. |
| `docs/testing.md` | Where tests go and what must be covered. |
| `scripts/github-settings.sh` | Repository settings applied with `gh`. |
| `fuzz/` | Fuzz targets (nightly, outside the workspace). |

## Working together

See the [contribution guide](CONTRIBUTING.md), [Contributor License Agreement](CLA.md), [code of conduct](CODE_OF_CONDUCT.md), [security reporting policy](SECURITY.md), [decision records](docs/decisions/README.md) and [instructions for AI assistants](AGENTS.md). `CLAUDE.md` imports the same instructions.

## License

Cerbero is licensed under the [GNU Affero General Public License v3.0 only](LICENSE). Files inherited from the AI Project Starter template keep the MIT notice in [`LICENSES/template-MIT.txt`](LICENSES/template-MIT.txt).
