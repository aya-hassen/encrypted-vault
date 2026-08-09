# Encrypted File Vault

A command-line tool for encrypting and decrypting files using a password,
built on industry-standard cryptographic primitives — **AES-256-GCM** for
authenticated encryption and **PBKDF2-HMAC-SHA256** for password-based key
derivation.

## Why this project

Symmetric file encryption sounds simple, but most amateur implementations
get one of several things wrong: reusing nonces, using unauthenticated
encryption (so tampering goes undetected), deriving keys directly from
passwords without a proper KDF, or reusing the same salt across files. This
project was built specifically to implement each of these correctly, and to
document *why* each choice matters.

## Security design

| Component | Choice | Why |
|---|---|---|
| Cipher | AES-256-GCM | Authenticated encryption — detects tampering instead of silently decrypting corrupted/malicious ciphertext. |
| Key derivation | PBKDF2-HMAC-SHA256, 600,000 iterations | Slows down brute-force password guessing. Iteration count follows OWASP's 2023 minimum recommendation. |
| Salt | 16 random bytes, unique per file | Prevents rainbow-table attacks and ensures identical passwords never produce identical keys across files. |
| Nonce (IV) | 12 random bytes, unique per encryption | Required for GCM's security guarantees — a nonce must never be reused with the same key. |

### File format

```
[4 bytes: "AVLT" magic]  [1 byte: version]  [16 bytes: salt]  [12 bytes: nonce]  [ciphertext + 16-byte auth tag]
```

The salt and nonce are stored unencrypted alongside the ciphertext (this is
standard practice — they are not secret, only the password is). The GCM
authentication tag is appended automatically by the encryption call and
verified automatically on decryption; if the file was modified in any way,
or the password is wrong, decryption fails safely with an error instead of
producing corrupted output.

## Installation

```bash
git clone https://github.com/aya-hassen/encrypted-vault.git
cd encrypted-vault
pip install -r requirements.txt
```

## Usage

**Encrypt a file:**
```bash
python3 vault.py encrypt myfile.txt
# Creates myfile.txt.vault
```

**Decrypt a file:**
```bash
python3 vault.py decrypt myfile.txt.vault
# Restores myfile.txt
```

**Custom output paths:**
```bash
python3 vault.py encrypt myfile.txt -o secret.vault
python3 vault.py decrypt secret.vault -o restored.txt
```

Password input is always hidden (not echoed to the terminal), and encryption
requires confirming the password twice to avoid accidental typos locking you
out of your own file.

## What happens with a wrong password

Because GCM is an *authenticated* cipher, a wrong password (or a tampered
file) is detected immediately and decryption is aborted — no output file is
written. This is a deliberate design choice: silently producing corrupted
output is a worse failure mode than a clear error.

```
$ python3 vault.py decrypt myfile.txt.vault
Enter password:
Error: decryption failed. Wrong password, or the file has been corrupted/tampered with.
```

## Project structure

```
encrypted-vault/
├── vault.py            # main CLI tool
├── requirements.txt
└── README.md
```

## Limitations / possible extensions

- Currently loads the entire file into memory — fine for typical documents,
  but not suitable for very large files (multi-GB) without streaming
  encryption, which would be a natural next step.
- Could add a `--batch` mode to encrypt/decrypt an entire directory.
- Could integrate with OS keychains (e.g. via `keyring`) to avoid retyping
  passwords for frequently-accessed vaults.

## Author

Aya Hassen — Computer Science undergraduate, Constructor University Bremen.
Built as part of ongoing work exploring practical cybersecurity tooling.
