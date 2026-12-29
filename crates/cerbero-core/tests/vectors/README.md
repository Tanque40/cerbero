# Test vectors

Fixed inputs and expected outputs that must never change once committed. They prove that a vault written by one version of Cerbero still opens in every later version.

- `argon2id-*.json`: known-answer tests from RFC 9106.
- `xchacha20poly1305-*.json`: known-answer tests from the XChaCha20 draft and RustCrypto.
- `recovery-key-encoding.json`: recovery keys with their written form, plus texts that must be accepted or rejected.
- `vault-v<N>-*.json`: one or more vaults per published format version, with the synthetic password and recovery key that open them.

Rules:

- Never edit or delete a committed vector. A format change adds new files.
- Every secret in this folder is synthetic and documented as such in the file.
- `tests/vectors.rs` opens every vault through the public API. The unit tests in `src/` check the cipher vector and that the writer produces the same bytes.

`generate.py` produced the version 1 files. It is a second implementation of [the specification](../../../../docs/format/vault-v1.md) that shares no code with `cerbero-core`, so a mistake would have to be made twice, in the same way, to go unnoticed. To check that the committed files still match it:

```sh
pip install pynacl argon2-cffi
python3 crates/cerbero-core/tests/vectors/generate.py --check
```
