# Encryption Engine

A small, standalone Python CLI tool that encrypts and decrypts any file (`.txt`, `.pdf`, `.jpg`, `.zip`, ...) using AES-256-GCM from the [`cryptography`](https://cryptography.io) library. It contains no custom crypto and is designed to be reused later as the "Encryption Engine" inside a larger security framework.

## Files

| File | Purpose |
|---|---|
| `encryption_engine.py` | The tool (CLI + reusable functions) |
| `requirements.txt` | Python dependency list |
| `README.md` | This document |

## Installation

Requires **Python 3.8+**.

1. Put the three files in one folder, e.g. `C:\Tools\EncryptionEngine`.
2. Open a terminal in that folder.
3. *(Recommended)* Create a virtual environment:
   - Windows: `python -m venv venv`
   - Linux/macOS: `python3 -m venv venv`
4. Activate it:
   - Windows (cmd): `venv\Scripts\activate`
   - Windows (PowerShell): `venv\Scripts\Activate.ps1`
   - Linux/macOS: `source venv/bin/activate`
5. Install the dependency: `pip install -r requirements.txt`

## Usage

1. Run the tool:
   - Windows: `python encryption_engine.py`
   - Linux/macOS: `python3 encryption_engine.py`
2. Choose `1` (Encryption) or `2` (Decryption).
3. Enter the full path of the file. Quotes around the path are fine.
4. Type the password. It is hidden while you type.
   - When encrypting you are asked to type it twice.
5. The result is saved **next to the original file**.

| Operation | Input | Output |
|---|---|---|
| Encrypt | `C:\Users\Mahmoud\Desktop\secret.pdf` | `C:\Users\Mahmoud\Desktop\secret_encrypted.pdf` |
| Decrypt | `C:\Users\Mahmoud\Desktop\secret_encrypted.pdf` | `C:\Users\Mahmoud\Desktop\secret_decrypted.pdf` |

Example session:

```
[1] Encryption
[2] Decryption

Choose an operation (1 or 2): 1
Enter the full path of the file to encrypt: C:\Users\Mahmoud\Desktop\secret.pdf
Enter password (input hidden):
Confirm password:
[+] Reading file...
[+] Encrypting...
[+] Writing encrypted file...
[+] Encryption completed successfully.
[+] Saved to: C:\Users\Mahmoud\Desktop\secret_encrypted.pdf
```

The tool never modifies the input file and never overwrites an existing output file (it stops with an error instead).

## How the encryption key works

**Generated:** you never handle a raw key. You choose a password (minimum 8 characters). The tool turns it into a 256-bit AES key using **scrypt**, a deliberately slow, memory-hard key derivation function that makes password guessing expensive. A fresh random 16-byte **salt** is created for every file, so the same password produces a different key each time.

**Stored:** the key is **not stored anywhere**, not in the code, not on disk, and it is never printed. Only non-secret values are saved inside the encrypted file: a format marker, the salt, and the nonce.

**Used for decryption:** when you decrypt, you type the same password. The tool reads the salt from the file, re-derives the same key, and AES-GCM decrypts the data. If the password is wrong (or the file was altered), GCM's built-in integrity check fails and nothing is written.

**Consequence:** if you forget the password, the file **cannot be recovered**. There is no backdoor and no reset.

### Encrypted file layout

```
MAGIC "SECENG" (6) | version (1) | salt (16) | nonce (12) | ciphertext + auth tag
```

The header is authenticated as AES-GCM "associated data", so tampering with it is detected too.

## Error handling

The tool reports a clear `[!] Error: ...` message for: invalid menu choice, invalid or empty path, file not found, path is a folder, permission denied (read or write), wrong password or corrupted file, a file not encrypted by this tool, mismatched or too-short passwords, and an output file that already exists.

Exit code is `0` on success and `1` on failure, so it works in scripts.

## Using it inside a larger framework

The core functions do not depend on the menu and raise `EngineError` on failure:

```python
from pathlib import Path
from encryption_engine import encrypt_file, decrypt_file, EngineError

try:
    out = encrypt_file(Path("report.pdf"), password)   # -> report_encrypted.pdf
    back = decrypt_file(out, password)                 # -> report_decrypted.pdf
except EngineError as e:
    print(e)
```

## Limitations and security notes

- **Whole file in memory:** files are read fully into RAM, so very large files (multi-GB) are not suitable. A chunked/streaming format would be the next upgrade.
- **Originals are not wiped:** the tool does not delete or securely erase the source file. Delete it yourself if needed.
- **Decrypted output is plaintext:** delete `*_decrypted.*` files when you are done with them.
- **Password strength matters:** the encryption is only as strong as your password. Use a long passphrase.
- **Wrong password vs. tampering:** these produce the same error by design; cryptographically they cannot be told apart.
- **Python memory:** Python cannot reliably wipe secrets from memory after use.
