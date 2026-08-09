#!/usr/bin/env python3
"""
Encrypted File Vault
=====================

A command-line tool that encrypts and decrypts files using a password, built
on industry-standard primitives:

- **AES-256-GCM** for authenticated encryption (confidentiality + integrity —
  tampered ciphertext is detected and rejected, not silently decrypted wrong).
- **PBKDF2-HMAC-SHA256** (600,000 iterations) to derive the encryption key
  from the user's password, with a random salt per file to defeat rainbow
  table attacks and ensure two files encrypted with the same password never
  produce the same key.
- A random 96-bit nonce (IV) per encryption, as required for GCM's security
  guarantees — nonces are never reused with the same key.

Usage:
    python3 vault.py encrypt <file>              # creates <file>.vault
    python3 vault.py decrypt <file>.vault         # restores the original file
    python3 vault.py encrypt <file> -o custom.vault
    python3 vault.py decrypt custom.vault -o restored_file.txt

Author: Aya Hassen
"""

import argparse
import getpass
import os
import struct
import sys

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

MAGIC = b"AVLT"          # 4-byte file signature identifying our vault format
VERSION = 1               # format version, so future changes stay compatible
SALT_SIZE = 16             # bytes (128-bit salt for PBKDF2)
NONCE_SIZE = 12            # bytes (96-bit nonce, the standard/recommended size for AES-GCM)
KEY_SIZE = 32              # bytes (256-bit key for AES-256)
PBKDF2_ITERATIONS = 600_000  # OWASP-recommended minimum as of 2023 for PBKDF2-HMAC-SHA256


# ---------------------------------------------------------------------------
# Key derivation
# ---------------------------------------------------------------------------

def derive_key(password: str, salt: bytes) -> bytes:
    """Derives a 256-bit AES key from a password and salt using PBKDF2-HMAC-SHA256."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


# ---------------------------------------------------------------------------
# File format
# ---------------------------------------------------------------------------
#
# [4 bytes: MAGIC] [1 byte: VERSION] [16 bytes: salt] [12 bytes: nonce] [ciphertext + 16-byte GCM tag]
#
# The GCM authentication tag is appended automatically by AESGCM.encrypt()
# and verified automatically by AESGCM.decrypt() — if the file was tampered
# with (even one bit), decryption raises InvalidTag and we abort safely
# rather than producing corrupted output silently.

def encrypt_file(input_path: str, output_path: str, password: str) -> None:
    with open(input_path, "rb") as f:
        plaintext = f.read()

    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt)

    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data=None)

    with open(output_path, "wb") as f:
        f.write(MAGIC)
        f.write(struct.pack("B", VERSION))
        f.write(salt)
        f.write(nonce)
        f.write(ciphertext)

    print(f"Encrypted '{input_path}' -> '{output_path}' ({len(plaintext)} bytes -> {len(ciphertext)} bytes)")


def decrypt_file(input_path: str, output_path: str, password: str) -> None:
    with open(input_path, "rb") as f:
        data = f.read()

    if data[:4] != MAGIC:
        print("Error: not a valid vault file (bad magic bytes).", file=sys.stderr)
        sys.exit(1)

    version = data[4]
    if version != VERSION:
        print(f"Error: unsupported vault format version {version}.", file=sys.stderr)
        sys.exit(1)

    offset = 5
    salt = data[offset:offset + SALT_SIZE]
    offset += SALT_SIZE
    nonce = data[offset:offset + NONCE_SIZE]
    offset += NONCE_SIZE
    ciphertext = data[offset:]

    key = derive_key(password, salt)
    aesgcm = AESGCM(key)

    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, associated_data=None)
    except Exception:
        print("Error: decryption failed. Wrong password, or the file has been corrupted/tampered with.", file=sys.stderr)
        sys.exit(1)

    with open(output_path, "wb") as f:
        f.write(plaintext)

    print(f"Decrypted '{input_path}' -> '{output_path}' ({len(plaintext)} bytes)")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(description="Encrypt or decrypt a file using a password (AES-256-GCM).")
    subparsers = parser.add_subparsers(dest="command", required=True)

    enc = subparsers.add_parser("encrypt", help="Encrypt a file.")
    enc.add_argument("input", help="Path to the file to encrypt.")
    enc.add_argument("-o", "--output", help="Output path (default: <input>.vault)")

    dec = subparsers.add_parser("decrypt", help="Decrypt a .vault file.")
    dec.add_argument("input", help="Path to the .vault file to decrypt.")
    dec.add_argument("-o", "--output", help="Output path (default: strips .vault, or appends .decrypted)")

    args = parser.parse_args()

    if not os.path.isfile(args.input):
        print(f"Error: '{args.input}' does not exist or is not a file.", file=sys.stderr)
        sys.exit(1)

    password = getpass.getpass("Enter password: ")
    if not password:
        print("Error: password cannot be empty.", file=sys.stderr)
        sys.exit(1)

    if args.command == "encrypt":
        confirm = getpass.getpass("Confirm password: ")
        if password != confirm:
            print("Error: passwords do not match.", file=sys.stderr)
            sys.exit(1)
        output = args.output or (args.input + ".vault")
        encrypt_file(args.input, output, password)

    elif args.command == "decrypt":
        if args.output:
            output = args.output
        elif args.input.endswith(".vault"):
            output = args.input[: -len(".vault")]
        else:
            output = args.input + ".decrypted"
        decrypt_file(args.input, output, password)


if __name__ == "__main__":
    main()
