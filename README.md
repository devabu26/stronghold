# Stronghold

Offline encrypted personal file vault.

## Current implementation status

The project is under active development. The current backend includes:

- libsodium-based Argon2id password derivation and XChaCha20-Poly1305 key wrapping.
- Independent password and recovery-key wrapping of each vault master key.
- Authenticated one-shot record encryption.
- Authenticated, bounded-memory SHS2 file encryption with independently authenticated 1 MiB chunks and random-access decryption.
- A file-backed storage engine with opaque file identifiers, an authenticated encrypted metadata index, atomic file publication, verified temporary exports, process-level operation locking, private directory/file permissions, and startup cleanup of unreferenced encrypted files.
- Category-aware nested folders, folder moves, bulk file/folder selection, and ZIP folder imports that stream each archive member directly into encrypted storage without extracting plaintext files.

The storage engine is an early implementation, not a completed or independently audited vault. Startup recovery currently handles orphaned encrypted payloads left by interrupted import/deletion ordering; it does not provide a general transaction journal or backup/restore. ZIP folder import currently enforces archive, entry-count, and expanded-size limits and rejects unsafe paths, links, special files, and encrypted members. The storage API also provides a full integrity-verification pass: it authenticates every payload stream, checks each decrypted byte count against encrypted metadata, and discards plaintext through a bounded-memory sink rather than exporting it. Verification counters are published only if the complete vault passes. Do not store irreplaceable data in this development version.

## Build and test

The optional standalone tests can be enabled with:

```sh
cmake -S . -B build-tests -DSTRONGHOLD_BUILD_TESTS=ON
cmake --build build-tests -j2
ctest --test-dir build-tests --output-on-failure
```

## Security notes

The vault master key is supplied by the caller after successful unlock. The storage layer does not persist plaintext filenames as disk paths. The encrypted index authenticates file names and metadata; encrypted file contents are authenticated chunk by chunk.

Decryption writes to a temporary destination and publishes it only after the complete stream has authenticated. Applications must still protect the unlocked process, clear sensitive data when locking, and use a private application-data directory.

Encryption at rest does not protect data while the vault is unlocked or against a compromised operating system. This implementation has not undergone an independent security audit or fuzz testing.

## License

Copyright (C) 2026 madabu

This program is free software: you can redistribute it and/or modify it under
the terms of the GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with
this program. If not, see <https://www.gnu.org/licenses/>.
