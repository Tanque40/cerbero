# 0008. Recover access by choosing a new master password

- Status: Proposed
- Date: 2026-12-30
- Deciders: @Tanque40

## Context

`cerbero-core` can open a vault with the recovery key and change the master password, but no command used either. The commands decide how the most powerful secret of a vault is typed, and what users believe a password change protects them from.

## Options considered

**What the recovery key gives access to**

1. **Only choosing a new master password (chosen).** After that, every other command works as usual. The recovery key is typed once and goes back to its safe place.
2. **A `--recovery-key` option on every command.** Would make it easy to use the recovery key daily, and so to keep it near the computer.

**How the recovery key is typed**

1. **Hidden, with up to three attempts (chosen).** The key opens the vault on its own, so it follows the same rule as a password. Its check symbol reveals a typing mistake without trying the vault. It does not say where the mistake is.
2. **Visible.** Easier to type 53 characters, but the key would stay in the history of the terminal window.

**Which Argon2id parameters the new password gets**

1. **The current default, or the vault's own value where it is higher (chosen).** Old vaults get stronger without another question, and nobody loses protection they chose.
2. **The same as before.** A vault would keep the parameters of the year it was created.

## Decision

- `cerbero passwd` asks for the current master password, then for the new one twice.
- `cerbero recover` asks for the recovery key, then for the new master password twice.
- Neither changes the recovery key. Both hold the lock and replace the file atomically, as in [ADR 0007](0007-command-line-interface.md).
- A mismatch, or a short password that the user decides not to keep, asks again up to three times. This also applies to `init`.
- After the change, the command warns that older copies still open with the old password.

## Consequences

- **A password change is not enough after a leak.** The data key stays the same for the life of a vault ([format, section 8.5](../format/vault-v1.md#85-saving-changes-to-entries)). Someone with an old copy of the file and the old password can get the data key from it, and that key also decrypts later versions of the vault. The answer to a leak is a new vault, with the stored credentials changed on their servers. Cerbero has no command that moves entries to a new vault yet.
- A vault below the default needs more memory to open after the change: 512 MiB with today's default.
- Replacing a recovery key that was lost or seen by someone needs its own command. `cerbero-core` already supports it.

## Verification

`crates/cerbero-cli/tests/vault.rs` changes the password with each command in a pseudo-terminal and checks that the old password stops working, the entries and the recovery key survive, nothing typed is shown, and failed attempts leave the file unchanged. A unit test covers the choice of parameters.
