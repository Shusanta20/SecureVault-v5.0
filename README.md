# SecureVault v5.0
**Password-protected, authenticated file storage | Python • AES-256-GCM • Scrypt**

SecureVault is a desktop cybersecurity portfolio project for encrypting, decrypting and authenticating files locally. It upgrades Enterprise Secure File Storage System v4.1 with safer key management, authenticated output handling, batch operations, a responsive Tkinter interface and searchable audit records.

## Features

- AES-256-GCM authenticated streaming encryption and decryption
- Per-file 256-bit keys derived from a password using Scrypt
- Independent random 128-bit salts and 96-bit nonces
- Versioned, authenticated encrypted-file header and full 128-bit authentication tag
- Multiple-file selection and recursive folder batches
- Integrity verification without saving decrypted data
- SHA-256 encrypted-container fingerprints
- Dark desktop interface, file progress, approximate speed and ETA
- Background worker with main-thread GUI updates and cooperative cancellation
- Conflict-safe output names; original inputs are never automatically deleted
- Searchable SQLite activity history and CSV export
- Explicit v4.1 legacy decryption and verification
- Automated regression tests

## Architecture

```mermaid
flowchart TD
    A[File or folder selection] --> B[Background batch worker]
    B --> C[Password and random salt]
    C --> D[Scrypt key derivation]
    D --> E[AES-256-GCM]
    B --> E
    E --> F[Private staging file]
    F --> G[Finalize / authenticate]
    G --> H[Publish without overwrite]
    B --> I[SQLite audit]
    B --> J[Thread-safe event queue]
    J --> K[Tkinter main thread]
```

## Usage

1. Launch the desktop application by running the Python source.
2. Select **Encrypt**, **Decrypt**, **Verify**, **Legacy decrypt** or **Legacy verify**.
3. Choose one or more files, or a folder. Folder operations recursively collect matching ordinary files; symbolic links are skipped.
4. For encryption/decryption, choose a destination folder. Verify does not create an output.
5. Enter the password (and confirm it for encryption), or select the original legacy key.
6. Start the operation. Review the result, fingerprint and path in the activity list.
7. Open **Audit log** to search records or export the displayed results.

Encryption adds the extension `.svault`. Decryption removes it. Outputs from a folder batch are flattened into the chosen destination directory, with numbered suffixes to avoid conflicts; the directory structure is not archived. Folder encryption skips existing `.svault` and `.enc` files, `master.key`, and staging files. A selected individual file may still be encrypted explicitly.

A batch uses the same entered password for its files but each new file gets a distinct salt and nonce. Use a strong, unique, randomly generated password or passphrase; 12 characters is the minimum, not a guarantee of strength.

## Encrypted format

The v5 profile 1 container has the following binary layout:

| Field | Size |
| --- | ---: |
| Magic/version/profile: `53 56 4c 54 05 00 00 01` | 8 bytes |
| Scrypt salt | 16 bytes |
| GCM nonce | 12 bytes |
| Ciphertext | Original file length |
| GCM authentication tag | 16 bytes |

The 36-byte header is authenticated as additional authenticated data (AAD), not encrypted. Scrypt uses fixed parameters N = 131072, r = 8, p = 1 and produces a 32-byte key, using about 128 MiB of working memory per derivation. The format does not trust attacker-controlled KDF cost parameters. The GCM tag authenticates the header and ciphertext. SHA-256 fingerprints identify encrypted containers; they are not a substitute for authentication.

Files are processed in 1 MiB chunks and are limited to 2^36 − 32 bytes of plaintext (just under 64 GiB), the single-message GCM limit.

## Legacy v4.1 compatibility and migration

The original source stored encrypted files as:

```text
12-byte nonce | ciphertext | 16-byte GCM tag
```

Use **Legacy decrypt** or **Legacy verify** and select the exact original 32-byte `master.key`. The old SQLite database is not needed for authentication. Invalid keys are rejected, never regenerated or modified. The original v4.1 program cannot decrypt v5 containers.

To migrate a legacy file, decrypt it with the original key, verify the recovered plaintext, encrypt that plaintext as a new v5 container, and verify the v5 container before retiring legacy copies. Keep a protected backup of the original key for any remaining legacy files. The new application does not import or overwrite the old `storage_metadata.db`; it uses its own database.

## Password backup and recovery

New files are independently password-protected. There is no stored master key, password reset, escrow key, or recovery backdoor. Keep encrypted-file backups and a secure, separately stored password-manager backup. Losing the password or the original legacy key can make files permanently inaccessible. Do not share credentials or commit keys, audit logs, or personal encrypted files to GitHub.

## Safety and limitations

- Authentication is checked before a decrypted result is published. Failed or cancelled operations normally remove their private staging file. A forced termination, crash, or filesystem error may leave a hidden `.securevault-*.part` file containing partial plaintext or ciphertext. Use trusted private destinations; filesystem encryption provides additional protection.
- Publication requires a filesystem supporting hard links (for example NTFS or standard Linux filesystems). Unsupported filesystems fail safely rather than falling back to an overwrite-prone operation. A published result is complete; a power loss may still affect durability depending on the filesystem.
- Originals remain on disk. Secure erasure and full-disk encryption are outside the project scope. Avoid modifying input files during processing.
- The audit database is local, unencrypted and not tamper-evident. It contains filenames, action outcomes, timestamps, sizes and encrypted-container fingerprints, never passwords or keys. It is stored under `~/.securevault/audit_v5.sqlite3`; protect it accordingly. Old audit records remain separate.
- Filenames, original file sizes and directory layouts are not hidden by this format. Passwords and key material exist in process memory; Python does not guarantee memory zeroization.
- GUI speed and ETA are estimates for the current file. Cancellation is cooperative and may wait for key derivation or disk operations. Completed files remain after cancelling a batch.
- Folder mode does not preserve metadata such as timestamps, permissions or directory structure. Drag-and-drop and automatic password recovery are not included.
- This is a local educational/portfolio tool, not independently audited enterprise security software.

## Tests

The included `test_securevault.py` exercises the actual production encryption/decryption routines.

```bash
python -m unittest -v test_securevault
```

Tests cover multi-chunk and empty files, independent AESGCM interoperability, random headers, incorrect passwords, header/ciphertext/tag changes, truncation and appending, v4.1 interoperability, invalid legacy keys, output conflicts, cancellation cleanup, folder filtering, SQLite search and CSV export.

## Project files

| File | Description |
| --- | --- |
| `securevault.py` | Complete GUI, cryptographic engine and audit logic |
| `requirements.txt` | Third-party Python dependency |
| `test_securevault.py` | Regression tests |

Python 3.10+ and a Tk-enabled Python distribution are expected. Cryptography is the only third-party Python package.

## Technical references

- [Cryptography: symmetric encryption and GCM](https://cryptography.io/en/latest/hazmat/primitives/symmetric-encryption/)
- [OWASP Password Storage Cheat Sheet — Scrypt](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html)

## Author

**Shusanta Bargayary**

Cybersecurity portfolio project.
