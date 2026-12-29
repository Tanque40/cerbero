#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Generates the test vectors of vault format version 1.

This is a second, independent implementation of the writer described in
docs/format/vault-v1.md. It shares no code with cerbero-core: the primitives
come from libsodium (PyNaCl) and the reference C implementation of Argon2
(argon2-cffi). When the Rust writer produces the same bytes, both agree on how
to read the specification.

The committed vectors must never change. Run this to check them:

    pip install pynacl argon2-cffi
    python3 generate.py --check

Every secret here is synthetic.
"""

import json
import struct
import sys
import unicodedata
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt as aead

HERE = Path(__file__).parent
SYNTHETIC = "Synthetic test data. None of these secrets protects anything."

CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ*~$=U"
KINDS = {"login": 1, "ssh_key": 2, "rdp": 3, "hypervisor_console": 4, "secure_note": 5}


def pattern(start, length):
    """Bytes start, start + 1, ... so that a misplaced field is easy to see."""
    return bytes((start + i) % 256 for i in range(length))


def encode_recovery_key(key):
    number = int.from_bytes(key, "big")
    padded = number << 4
    symbols = [CROCKFORD[(padded >> (5 * i)) & 31] for i in reversed(range(52))]
    groups = ["".join(symbols[i : i + 4]) for i in range(0, 52, 4)]
    return "-".join(groups) + CROCKFORD[number % 37]


def slot(slot_type, params, nonce, kek, data_key, prefix):
    body_length = len(params) + 24 + 48
    head = struct.pack("<BH", slot_type, body_length)
    wrapped = aead(data_key, prefix + head + params, nonce, kek)
    return head + params + nonce + wrapped


def plaintext(revision, entries):
    out = struct.pack("<QI", revision, len(entries))
    for entry in entries:
        name = entry["name"].encode()
        out += bytes.fromhex(entry["id"])
        out += struct.pack("<Hqq", KINDS[entry["kind"]], entry["created"], entry["modified"])
        out += struct.pack("<H", len(name)) + name
        out += struct.pack("<H", len(entry["fields"]))
        for field in entry["fields"]:
            name, value = field["name"].encode(), bytes.fromhex(field["value"])
            out += struct.pack("<B", len(name)) + name
            out += struct.pack("<BI", int(field["secret"]), len(value)) + value
    return out + bytes(-len(out) % 4096)


def vault(v, revision, entries):
    """Returns the plaintext and the file for the inputs in `v`."""
    raw = {k: bytes.fromhex(v[k]) for k in (
        "vault_id", "data_key", "salt", "password_wrap_nonce",
        "recovery_key_bytes", "recovery_wrap_nonce", "payload_nonce")}
    costs = (v["m_cost"], v["t_cost"], v["p_cost"])
    password = unicodedata.normalize("NFC", v["password"]).encode()
    password_kek = hash_secret_raw(
        password, raw["salt"], memory_cost=costs[0], time_cost=costs[1],
        parallelism=costs[2], hash_len=32, type=Type.ID, version=0x13)

    prefix = b"CERBERO\0" + struct.pack("<HH", 1, 0) + raw["vault_id"] + struct.pack("<H", 1)
    params = struct.pack("<HIII", 1, *costs) + raw["salt"]
    content = plaintext(revision, entries)
    header = prefix + bytes([2])
    header += slot(1, params, raw["password_wrap_nonce"], password_kek, raw["data_key"], prefix)
    header += slot(2, b"", raw["recovery_wrap_nonce"], raw["recovery_key_bytes"], raw["data_key"], prefix)
    header += raw["payload_nonce"] + struct.pack("<I", len(content) + 16)
    assert len(header) == 255
    return content, header + aead(content, header, raw["payload_nonce"], raw["data_key"])


def rfc_vectors():
    text = (b"Ladies and Gentlemen of the class of '99: If I could offer you "
            b"only one tip for the future, sunscreen would be it.")
    key, nonce = pattern(0x80, 32), pattern(0x40, 24)
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    sealed = aead(text, aad, nonce, key)
    # The tag printed in the draft: proves that libsodium agrees with it.
    assert sealed[-16:].hex() == "c0875924c1c7987947deafd8780acf49"
    yield "xchacha20poly1305-draft03.json", {
        "source": "draft-irtf-cfrg-xchacha-03, appendix A.3.1",
        "key": key.hex(), "nonce": nonce.hex(), "aad": aad.hex(),
        "plaintext": text.hex(), "ciphertext": sealed[:-16].hex(), "tag": sealed[-16:].hex(),
    }
    # argon2-cffi does not expose the secret value and associated data that this
    # test needs, so the expected tag is copied from the RFC.
    yield "argon2id-rfc9106.json", {
        "source": "RFC 9106, section 5.3",
        "m_cost": 32, "t_cost": 3, "p_cost": 4,
        "password": "01" * 32, "salt": "02" * 16, "secret": "03" * 8, "associated_data": "04" * 12,
        "tag": "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659",
    }


def recovery_vectors():
    # 37 consecutive integers cover every check symbol once.
    base = int.from_bytes(pattern(0x11, 32), "big")
    by_check = {CROCKFORD[(base + i) % 37]: base + i for i in range(37)}
    keys = [bytes(32), b"\xff" * 32, pattern(0, 32)]
    keys += [by_check[check].to_bytes(32, "big") for check in "*~$=U"]
    valid = [{"key": key.hex(), "encoded": encode_recovery_key(key)} for key in keys]

    canonical = encode_recovery_key(pattern(0, 32))
    zeros = encode_recovery_key(bytes(32))
    with_u = encode_recovery_key(keys[-1])
    accepted = [
        {"why": "lower case", "text": canonical.lower(), "key": keys[2].hex()},
        {"why": "no hyphens", "text": canonical.replace("-", ""), "key": keys[2].hex()},
        {"why": "spaces", "text": " " + canonical.replace("-", " ") + " ", "key": keys[2].hex()},
        {"why": "O read as 0", "text": canonical.replace("0", "O"), "key": keys[2].hex()},
        {"why": "I read as 1", "text": canonical.replace("1", "I"), "key": keys[2].hex()},
        {"why": "l read as 1", "text": canonical.replace("1", "l"), "key": keys[2].hex()},
        {"why": "u as check symbol", "text": with_u.lower(), "key": keys[-1].hex()},
    ]
    assert "0" in canonical and "1" in canonical
    rejected = [
        {"why": "wrong check symbol", "text": zeros[:-1] + "1", "error": "check"},
        {"why": "non-zero padding bits", "text": zeros[:-2] + "10", "error": "check"},
        {"why": "one symbol short", "text": zeros[1:], "error": "length"},
        {"why": "one symbol long", "text": "0" + zeros, "error": "length"},
        {"why": "empty", "text": "", "error": "length"},
        {"why": "U outside the check symbol", "text": "U" + zeros[1:], "error": "character"},
        {"why": "check-only symbol as data", "text": "*" + zeros[1:], "error": "character"},
        {"why": "unknown character", "text": "!" + zeros[1:], "error": "character"},
        {"why": "line break", "text": zeros + "\n", "error": "character"},
    ]
    yield "recovery-key-encoding.json", {
        "comment": SYNTHETIC, "valid": valid, "accepted": accepted, "rejected": rejected}


def field(name, value, secret=False):
    value = value.encode() if isinstance(value, str) else value
    return {"name": name, "secret": secret, "value": value.hex()}


def vault_vectors():
    recovery_key = pattern(0xA0, 32)
    empty = {
        "comment": SYNTHETIC,
        "password": "contraseña sintética 1",
        "recovery_key": encode_recovery_key(recovery_key),
        "recovery_key_bytes": recovery_key.hex(),
        "m_cost": 32, "t_cost": 1, "p_cost": 4,
        "vault_id": pattern(0x10, 16).hex(),
        "data_key": pattern(0xC0, 32).hex(),
        "salt": pattern(0x20, 32).hex(),
        "password_wrap_nonce": pattern(0x40, 24).hex(),
        "recovery_wrap_nonce": pattern(0x60, 24).hex(),
        "payload_nonce": pattern(0x80, 24).hex(),
        "revision": 1, "entries": [],
    }

    entries = [
        {"kind": "login", "name": "Correo de prueba ñ ✓", "created": 1700000000, "modified": 1700000100,
         "fields": [field("username", "synthetic-user"),
                    field("password", "not-a-real-password", True),
                    field("notes", "")]},
        {"kind": "ssh_key", "name": "web01.example.test", "created": 1700000000, "modified": 1700000000,
         "fields": [field("private_key", pattern(0xF0, 48), True),
                    field("host", "web01.example.test"), field("port", "22")]},
        {"kind": "rdp", "name": "win2012.example.test", "created": -1, "modified": 0,
         "fields": [field("username", "EXAMPLE\\synthetic"), field("password", "also-fake", True)]},
        {"kind": "hypervisor_console", "name": "vcenter.example.test", "created": 1700000000, "modified": 1700000000,
         "fields": [field("url", "https://vcenter.example.test"), field("password", "fake", True)]},
        {"kind": "secure_note", "name": "Nota", "created": 1700000000, "modified": 1700000000, "fields": []},
    ]
    for index, entry in enumerate(entries):
        entry["id"] = pattern(0x30 * index + 1, 16).hex()

    changed = {
        **empty,
        "password": "otra contraseña sintética 2",
        "m_cost": 64, "t_cost": 2, "p_cost": 1,
        "salt": pattern(0x21, 32).hex(),
        "password_wrap_nonce": pattern(0x41, 24).hex(),
        "payload_nonce": pattern(0x81, 24).hex(),
        "revision": 2,
    }
    for name, inputs in [
        ("vault-v1-empty.json", empty),
        ("vault-v1-entries.json", {**empty, "entries": entries}),
        ("vault-v1-password-changed.json", changed),
    ]:
        content, file = vault(inputs, inputs["revision"], inputs["entries"])
        yield name, {**inputs, "plaintext": content.hex(), "file": file.hex()}


def main():
    check = sys.argv[1:] == ["--check"]
    failed = False
    for generator in (rfc_vectors, recovery_vectors, vault_vectors):
        for name, vector in generator():
            path = HERE / name
            encoded = json.dumps(vector, indent=2, ensure_ascii=False) + "\n"
            if path.exists():
                same = path.read_text(encoding="utf-8") == encoded
                failed |= not same
                print(f"{name}: {'ok' if same else 'DIFFERENT'}")
            elif check:
                failed = True
                print(f"{name}: missing")
            else:
                path.write_text(encoded, encoding="utf-8")
                print(f"{name}: written")
    sys.exit(failed)


if __name__ == "__main__":
    main()
