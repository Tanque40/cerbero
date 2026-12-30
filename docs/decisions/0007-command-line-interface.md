# 0007. Ask for secrets in the terminal and replace the vault file atomically

- Status: Accepted
- Date: 2026-12-29
- Deciders: @Tanque40

## Context

The first commands (`init`, `add`, `show`, `list`) fix things that are expensive to change once people use them: command names, where the vault is, and how it is written. The [threat model](../threat-model.md) left locking and atomic writes as an open question.

## Options considered

**Where prompts go**

1. **The terminal device (chosen).** `cerbero show x --reveal > file` captures the entry and never a prompt. The recovery key cannot end up in a redirected file.
2. **stdin and stderr.** Allows scripts to send the password through a pipe, which invites keeping it in a script.

**How to read a hidden secret**

1. **`rpassword` (chosen).** Widely used, works on Linux, macOS and Windows, and restores the terminal after Ctrl-C. Its buffer grows as the user types, so it leaves pieces of the secret in freed memory.
2. **Our own reader.** Could reserve the buffer up front, but we would maintain raw terminal handling and line editing for each operating system.

**Two commands at once**

1. **An advisory lock on `<vault>.lock` (chosen).** The operating system releases it when the process ends, even after a crash. The vault itself cannot hold the lock because every save replaces it.
2. **No lock.** Two `add` commands would both read revision 5 and both write revision 6, and one credential would vanish without an error.

## Decision

- Commands are `cerbero init`, `add <kind> <name>`, `show <name> [--reveal]` and `list`. `add` accepts `login`, `rdp` and `console`; each asks for `host`, `username` and `password`, and asks for the password twice, because a mistake in hidden text would only be noticed when the password does not work. SSH keys get their own command later.
- The CLI refuses to add a name that exists, although the format allows it. `show` prints every match.
- The default vault is `cerbero/vault.cerbero` in `$XDG_DATA_HOME` or `~/.local/share`, also on macOS, and in `%LOCALAPPDATA%` on Windows. `--vault` and `CERBERO_VAULT` override it.
- A save writes a temporary file in the same directory with permissions `0600`, flushes it to disk, renames it over the vault and flushes the directory. A crash leaves the old file or the new one, never a mix.
- `init` writes the temporary file first, shows the recovery key, and gives the file its name only after the user types the key's last group. No vault can exist without its owner having seen the recovery key.
- `init` warns about master passwords under 15 characters, the minimum in NIST SP 800-63B-4 for a password used alone. It does not estimate strength: `zxcvbn` copies the password into memory that is not wiped.
- Stored control characters are escaped before printing, so that an entry cannot send commands to the terminal.

New dependencies: `clap` (arguments and help), `rpassword` (hidden input), `tempfile` (temporary file and rename), and `rexpect` for tests only. `subtle`, `thiserror` and `zeroize` were already in use.

## Consequences

- Scripts cannot use Cerbero without a terminal. That needs its own decision.
- An empty `vault.cerbero.lock` stays next to the vault. Deleting it after each command would let two processes lock different files.
- The lock works between processes on one machine. Synchronizing the file between machines, or a network file system without locks, is not covered.
- Killing `init` while it shows the recovery key leaves an encrypted `.cerbero-*` file that can be deleted.
- Pieces of a typed secret stay in the memory of the process until it ends, usually about a second later. Malware that can read that memory is out of scope; crash dumps are the remaining exposure. Revisit this if Cerbero gets a mode that stays unlocked.

## Verification

`crates/cerbero-cli/tests/vault.rs` runs the binary in a pseudo-terminal and checks hidden input, redirection, permissions, the lock, symbolic links, escaping, and that failed commands leave the vault unchanged. Surviving a power failure is not tested.
