#!/usr/bin/env python3
"""
Encryption Engine - a small CLI tool for encrypting and decrypting files.

Design summary (details are in README.md):
  * Cipher : AES-256-GCM (authenticated encryption) from the `cryptography` library.
  * Key    : derived from a password you type, using scrypt (a slow, memory-hard KDF).
             The key is never stored, never hardcoded, and never printed.
  * Output : <name>_encrypted<ext> / <name>_decrypted<ext> next to the input file.
             The input file is only ever read, never modified.

The core functions (encrypt_file, decrypt_file, get_output_path) raise EngineError
on failure, so a larger framework can import and reuse them without the CLI.
"""

import os
import sys
from getpass import getpass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

# Encrypted file layout:
#   MAGIC (6) | VERSION (1) | SALT (16) | NONCE (12) | CIPHERTEXT + GCM TAG (16)
# The MAGIC bytes let us recognise files produced by this tool.
MAGIC = b"SECENG"
FORMAT_VERSION = 1
SALT_SIZE = 16    # random per file, so the same password gives a different key each time
NONCE_SIZE = 12   # 96-bit nonce is the standard size for AES-GCM
KEY_SIZE = 32     # 32 bytes = 256-bit AES key
TAG_SIZE = 16     # authentication tag appended to the ciphertext by AES-GCM
HEADER_SIZE = len(MAGIC) + 1 + SALT_SIZE + NONCE_SIZE

# scrypt cost parameters. Higher N = slower for attackers guessing passwords
# (and slightly slower for you). N=2**17 uses ~128 MB of RAM and takes well
# under a second on a normal PC.
SCRYPT_N = 2**17
SCRYPT_R = 8
SCRYPT_P = 1

MIN_PASSWORD_LENGTH = 8


class EngineError(Exception):
    """Any expected, user-facing failure (bad path, wrong password, ...)."""


# --------------------------------------------------------------------------
# Path helpers
# --------------------------------------------------------------------------

def validate_input_path(raw_path: str) -> Path:
    """Turn the text typed by the user into a Path to an existing, regular file."""
    # Windows "Copy as path" and drag-and-drop wrap paths in quotes.
    cleaned = raw_path.strip().strip('"').strip("'").strip()

    if not cleaned or "\x00" in cleaned:
        raise EngineError("Invalid file path.")

    try:
        path = Path(os.path.expanduser(cleaned)).absolute()
        if not path.exists():
            raise EngineError("File not found.")
        if path.is_dir():
            raise EngineError("The path points to a folder, not a file.")
        if not path.is_file():
            raise EngineError("Invalid file path (not a regular file).")
    except PermissionError:
        raise EngineError("Permission denied while accessing this path.") from None
    except (OSError, ValueError):
        raise EngineError("Invalid file path.") from None

    return path


def get_output_path(input_path: Path, mode: str) -> Path:
    """
    Build the output path in the SAME directory as the input file.

    encrypt: secret.pdf            -> secret_encrypted.pdf
    decrypt: secret_encrypted.pdf  -> secret_decrypted.pdf
    """
    if mode not in ("encrypt", "decrypt"):
        raise ValueError("mode must be 'encrypt' or 'decrypt'")

    stem, extension = input_path.stem, input_path.suffix

    if mode == "encrypt":
        return input_path.with_name(f"{stem}_encrypted{extension}")

    # For decryption, swap a trailing "_encrypted" for "_decrypted".
    if stem.endswith("_encrypted"):
        stem = stem[: -len("_encrypted")]
    return input_path.with_name(f"{stem}_decrypted{extension}")


# --------------------------------------------------------------------------
# File I/O helpers
# --------------------------------------------------------------------------

def read_file_bytes(path: Path) -> bytes:
    """Read a file in binary mode so any file type (pdf, jpg, zip, ...) works."""
    try:
        with open(path, "rb") as f:
            return f.read()
    except PermissionError:
        raise EngineError("Permission denied. Cannot read this file.") from None
    except OSError as exc:
        raise EngineError(f"Could not read the file ({exc.strerror}).") from None


def write_new_file(path: Path, data: bytes) -> None:
    """
    Write data to a NEW file. Mode "xb" fails if the file already exists,
    so we can never silently overwrite someone's data.
    """
    try:
        with open(path, "xb") as f:
            f.write(data)
    except FileExistsError:
        raise EngineError(f"Output file already exists: {path}") from None
    except PermissionError:
        raise EngineError("Permission denied. Cannot write to this folder.") from None
    except OSError as exc:
        # Don't leave a half-written file behind (e.g. disk full).
        try:
            path.unlink()
        except OSError:
            pass
        raise EngineError(f"Could not write the output file ({exc.strerror}).") from None


# --------------------------------------------------------------------------
# Cryptography
# --------------------------------------------------------------------------

def derive_key(password: str, salt: bytes) -> bytes:
    """
    Turn a human password into a 256-bit AES key using scrypt.

    Why not use the password directly? Passwords are short and guessable; scrypt
    is deliberately slow and memory-hungry, which makes brute-force guessing
    expensive. The random salt ensures every file gets a unique key.
    """
    kdf = Scrypt(salt=salt, length=KEY_SIZE, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    return kdf.derive(password.encode("utf-8"))


def encrypt_file(input_path: Path, password: str) -> Path:
    """Encrypt input_path and return the path of the new encrypted file."""
    output_path = get_output_path(input_path, "encrypt")
    if output_path.exists():
        raise EngineError(f"Output file already exists: {output_path}")

    print("[+] Reading file...")
    plaintext = read_file_bytes(input_path)

    print("[+] Encrypting...")
    # Fresh random salt and nonce for every encryption. A nonce must NEVER be
    # reused with the same key in AES-GCM; os.urandom gives cryptographically
    # secure randomness from the operating system.
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt)

    header = MAGIC + bytes([FORMAT_VERSION]) + salt + nonce

    # The header is passed as "associated data": it is not encrypted, but it is
    # authenticated, so any tampering with it makes decryption fail.
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, header)

    print("[+] Writing encrypted file...")
    write_new_file(output_path, header + ciphertext)
    return output_path


def decrypt_file(input_path: Path, password: str) -> Path:
    """Decrypt a file made by encrypt_file() and return the path of the result."""
    output_path = get_output_path(input_path, "decrypt")
    if output_path.exists():
        raise EngineError(f"Output file already exists: {output_path}")

    print("[+] Reading file...")
    data = read_file_bytes(input_path)

    # Reject anything that does not look like our format before doing any work.
    if len(data) < HEADER_SIZE + TAG_SIZE or not data.startswith(MAGIC):
        raise EngineError("This file was not encrypted by this tool.")
    if data[len(MAGIC)] != FORMAT_VERSION:
        raise EngineError("Unsupported encrypted file version.")

    # Split the file back into its parts.
    offset = len(MAGIC) + 1
    salt = data[offset:offset + SALT_SIZE]
    nonce = data[offset + SALT_SIZE:HEADER_SIZE]
    header = data[:HEADER_SIZE]
    ciphertext = data[HEADER_SIZE:]

    print("[+] Decrypting...")
    key = derive_key(password, salt)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, header)
    except InvalidTag:
        # GCM checks integrity. Failure means a wrong password OR a file that was
        # modified/corrupted. Cryptographically the two cases look identical.
        raise EngineError(
            "Invalid key/password, or the file is corrupted or has been modified."
        ) from None

    print("[+] Writing decrypted file...")
    write_new_file(output_path, plaintext)
    return output_path


# --------------------------------------------------------------------------
# User interface
# --------------------------------------------------------------------------

def print_menu() -> None:
    print("=" * 36)
    print("        ENCRYPTION ENGINE")
    print("=" * 36)
    print("[1] Encryption")
    print("[2] Decryption")
    print()


def prompt_password(confirm: bool) -> str:
    """
    Ask for the password without echoing it to the screen (getpass).
    When encrypting, ask twice: a typo here would make the file unrecoverable.
    """
    password = getpass("Enter password (input hidden): ")
    if not password:
        raise EngineError("The password cannot be empty.")

    if confirm:
        if len(password) < MIN_PASSWORD_LENGTH:
            raise EngineError(
                f"Password too short. Use at least {MIN_PASSWORD_LENGTH} characters."
            )
        if getpass("Confirm password: ") != password:
            raise EngineError("Passwords do not match.")

    return password


def main() -> int:
    """Run the CLI. Returns 0 on success and 1 on failure (useful for scripting)."""
    print_menu()
    choice = input("Choose an operation (1 or 2): ").strip()

    if choice not in ("1", "2"):
        print("[!] Error: Invalid choice. Please enter 1 or 2.")
        return 1

    try:
        if choice == "1":
            path = validate_input_path(input("Enter the full path of the file to encrypt: "))
            password = prompt_password(confirm=True)
            output = encrypt_file(path, password)
            print("[+] Encryption completed successfully.")
        else:
            path = validate_input_path(input("Enter the full path of the encrypted file: "))
            password = prompt_password(confirm=False)
            output = decrypt_file(path, password)
            print("[+] Decryption completed successfully.")

        print(f"[+] Saved to: {output}")
        return 0

    except EngineError as exc:
        print(f"[!] Error: {exc}")
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\n[!] Operation cancelled.")
        return 1


if __name__ == "__main__":
    sys.exit(main())
