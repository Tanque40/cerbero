# 0006. Raise the default Argon2id memory to 512 MiB

- Status: Accepted
- Date: 2026-12-29
- Deciders: @Tanque40

## Context

[ADR 0005](0005-vault-format-v1.md) chose 256 MiB, t=3, p=4 from measurements in the cloud development container, and asked to measure on the maintainers' machines, with a target of 0.5 to 1 second per unlock. On the maintainer's Mac that default takes 0.275 to 0.315 seconds over five runs, below the target.

## Options considered

1. **512 MiB, t=3, p=4 (chosen).** About 0.57 seconds on the Mac, estimated from the measurement because the time grows in proportion to the memory. Each guess holds twice the memory for twice the time. In the container it takes 1.24 to 1.28 seconds.
2. **Keep 256 MiB, t=3, p=4.** Faster, but gives up protection that the target considers affordable.
3. **256 MiB, t=6, p=4.** About the same time as option 1 and suits machines with little memory, but only doubles the attacker's time. Memory is what limits guessing in parallel on graphics cards.

## Decision

New vaults use 512 MiB, 3 iterations and 4 lanes. The writer minimum stays at 64 MiB and the reader bounds do not change.

## Consequences

- Opening a vault needs 512 MiB of free memory for a moment, and takes longer than the target on slower machines, such as small servers. A caller can choose lower parameters, down to the writer minimum.
- The file format does not change: every vault stores its own parameters, so existing vaults and test vectors stay valid, and the default can be raised again.

## Verification

A unit test in `crates/cerbero-core/src/kdf.rs` fixes the default. The time is measured by hand, and must be confirmed on the Mac before `FORMAT_VERSION` becomes 1:

```sh
cargo test --release -p cerbero-core --lib -- --ignored --nocapture default_parameters
```
