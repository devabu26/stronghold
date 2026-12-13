# Stronghold

**Stronghold** is an offline-first, encrypted personal file vault for Ubuntu Touch. It keeps imported files inside independently managed vaults and provides an on-device library for browsing and viewing them.

> **Development status:** Stronghold is actively developed. The storage format and application have not undergone an independent security audit. Some workflows, including Content Hub export to third-party destination apps, are still being validated. Do not rely on this development version as the only copy of important data; keep separate, tested backups of your original files and recovery key.

## Features

### Vault management

- Create and manage multiple independent vaults.
- Unlock a vault with its password or its separately generated recovery key.
- Display names and header colours help distinguish locked vaults without opening them.
- Lock a vault to close its active storage and clear the in-memory master key.
- Delete a locked vault only after confirming its one-time deletion PIN.
- Choose a mounted removable SD card as the storage location for newly created vaults.

Each vault has its own master key. The password and recovery key independently protect that key; they are not stored as plaintext credentials.

### File library

- Browse a combined library or separate Photos, Videos, and Files views.
- Organise content in category-aware folders and subfolders.
- Create folders, rename files, move files and folders, and delete selected content.
- Select multiple files or folders for bulk actions.
- Import individual files through Ubuntu Touch Content Hub.
- Import ZIP archives as folder trees. Archive members are streamed into encrypted storage rather than extracted as plaintext files.
- Export selected files as ordinary decrypted copies through a Content Hub destination. Export copies are staged temporarily in the app's private cache and are removed when the transfer completes or is cancelled. Compatibility with individual destination providers is still being tested.

Stronghold does not delete the original source files when importing them. Exported copies are plaintext and are no longer protected by the vault once saved outside Stronghold.

### Media and document viewing

- View photos in an in-app image viewer.
- Play stored videos through the in-app video viewer.
- Read PDFs in the built-in PDF viewer, with page navigation, zoom, and pan. PDF pages are rendered at higher resolution as the zoom level increases.
- Read supported text and HTML documents in the built-in document viewer.
- Generate previews and thumbnails for supported photos, documents, and videos.

### Removable storage

Stronghold can use a mounted SD card for newly created vaults. The selected location is under the card's `Documents/Stronghold` directory. Settings include volume discovery and a read/write access test.

**Before removing an SD card:** lock Stronghold and wait for the vault to close, then safely eject the card. Automatic removal detection is a fallback and is not a replacement for locking before removal.

## Security design

Stronghold uses established cryptographic primitives through **libsodium**:

- **Argon2id** for password-based key derivation.
- **XChaCha20-Poly1305** for authenticated encryption.
- Independent password and recovery-key wrapping of each vault master key.
- Authenticated encrypted metadata, including file names and folder information.
- The SHS2 streaming file format, with independently authenticated 1 MiB chunks to support bounded-memory processing and random-access reads.
- Opaque file identifiers rather than plaintext file names as storage paths.
- Atomic publication of completed encrypted files and authenticated decryption before a temporary export is published.
- Private application storage permissions, operation locking, and cleanup of unreferenced encrypted payloads during startup.
- Best-effort protection for sensitive key material in memory.

The application keeps the vault master key in its C++ backend rather than exposing it to QML. Video playback uses a private loopback source to stream decrypted data to Qt Multimedia; it is not a cloud streaming service.

### Important limitations

- Encryption at rest does not protect files while the vault is unlocked, the device is compromised, or an attacker has control of the running operating system.
- Memory protections are defence in depth. They cannot prevent every copy of a password, recovery key, decrypted file, or other sensitive value from existing in process memory.
- Startup recovery handles certain orphaned encrypted files after interrupted operations; it is not a general transaction journal or a backup/restore system.
- Stronghold does not currently provide built-in cloud synchronisation or a vault backup/restore workflow.
- ZIP import applies archive, entry-count, and expanded-size limits and rejects unsafe paths, links, special files, and encrypted archive members.
- Content Hub export creates temporary plaintext copies. Destination applications and the destination storage location are outside Stronghold's control.
- The cryptographic implementation and application have not been independently audited. Unit tests and fuzzing support development but do not constitute a security audit.

For more detail, see [Memory security notes](tests/MEMORY_SECURITY.md) and [Fuzzing guidance](tests/FUZZING.md).

## Build

Stronghold targets **Ubuntu Touch 24.04 (24.04-2.x)** and is built with Clickable. The project uses Qt 5 / Qt Quick, Lomiri Components, libsodium, libarchive, and Poppler Qt5.

Build an ARM64 package:

```sh
clickable build --arch arm64
```

On Clickable versions that report the Ubuntu Touch `document_files` policy group as unsupported during the review step, the package build can be run with:

```sh
clickable build --skip-review --arch arm64
```

The `document_files` permission is required for the app's document and removable-storage workflows; do not remove it just to silence that review compatibility error. Skipping the review is not a security approval.

Install the package on a connected Ubuntu Touch device:

```sh
clickable install --arch arm64
```

The Clickable manifest lists the target build dependencies and bundled runtime libraries.

## Tests

The optional standalone Qt test suite covers the cryptographic manager, encrypted storage, and vault manager. Enable it in a separate build directory:

```sh
cmake -S . -B build-tests -DSTRONGHOLD_BUILD_TESTS=ON
cmake --build build-tests -j2
ctest --test-dir build-tests --output-on-failure
```

Optional libFuzzer targets are available for the vault envelope, encrypted records, and encrypted streams. They require Clang and can be enabled with `-DSTRONGHOLD_BUILD_FUZZERS=ON`. See [tests/FUZZING.md](tests/FUZZING.md) for the fuzzing setup and corpus information.

Passing automated tests does not prove the absence of security defects. Device testing is also required for Ubuntu Touch integration, media playback, removable storage, and Content Hub provider compatibility.

## AI-assisted development disclosure

**Generative AI tools, including ChatGPT, have been used during Stronghold's development.** AI assistance has contributed to development activities such as code drafting and modification, debugging, technical investigation, test development, and documentation.

The project is directed and maintained by its human maintainer, who decides which changes are accepted. AI-generated suggestions and code can be incomplete or incorrect and must not be treated as authoritative security analysis. In particular, AI assistance is not a substitute for cryptographic review, independent security auditing, or testing on real devices.

**AI is used as a development aid, not as an application feature.** Stronghold does not include an AI assistant, does not call generative-AI model APIs at runtime, and does not send vault contents to an AI service as part of normal app operation.

## Dependencies and third-party notices

Stronghold relies on Qt 5, Lomiri Components, libsodium, libarchive, and Poppler Qt5, along with their required runtime dependencies. Their licence information and applicable notices are recorded in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Consult that file and the upstream projects for the licences and terms that apply to each dependency.

## Licence

Copyright (C) 2026 madabu

Stronghold is free software: you can redistribute it and/or modify it under the terms of the **GNU General Public License, version 3 or (at your option) any later version**. See [LICENSE](LICENSE).

Stronghold is distributed in the hope that it will be useful, but **without any warranty**, including the implied warranties of merchantability or fitness for a particular purpose.
