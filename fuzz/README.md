# Fuzzing

[cargo-fuzz](https://rust-fuzz.github.io/book/cargo-fuzz.html) targets for every parser that reads untrusted bytes. A target passes when no input makes it panic, hang or allocate without bound.

| Target | Reads | Also checks |
| ------ | ----- | ----------- |
| `header` | A vault file, up to the point where a key is needed. | An accepted header encodes back to the same bytes. |
| `payload` | A decrypted payload. | An accepted payload encodes back to the same bytes. |
| `recovery_key` | A recovery key typed by the user. | An accepted key can be written down and read again. |

cargo-fuzz needs a nightly toolchain, so this folder is a workspace of its own, outside `make check`. To run a target for one minute:

```sh
cargo install --locked cargo-fuzz
cd fuzz
mkdir -p corpus/header
cargo +nightly fuzz run header corpus/header seeds/header -- -max_total_time=60
```

`seeds/` holds the starting inputs, taken from the synthetic test vectors. The generated `corpus/` and `artifacts/` are ignored by Git: do not commit crash artifacts that contain real data. When a crash is found, add its input to a regular test.
