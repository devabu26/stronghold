# Third-party notices

Stronghold is licensed under **GPL-3.0-or-later**. Third-party components retain
their own licences and copyright notices.

## libsodium

- Component: libsodium
- Upstream: https://github.com/jedisct1/libsodium
- Licence: ISC
- Use: Argon2id password derivation, secure random generation, key derivation,
  memory clearing, and XChaCha20-Poly1305 authenticated encryption.
- Distribution: the Ubuntu Touch Click package links and ships the target
  architecture shared library. Preserve the upstream ISC copyright and
  permission notice with the distributed library.

## libarchive

- Component: libarchive
- Upstream: https://github.com/libarchive/libarchive
- Licence: BSD 2-Clause
- Use: Read ZIP archives and stream their entries directly into encrypted vault storage.
- Distribution: the Click package includes the target architecture shared library. Preserve the upstream copyright and licence notice with the distributed library.

## Qt

- Components currently used: Qt Core, Gui, Qml, Quick, Quick Controls 2.
- Upstream: https://www.qt.io/
- Licence: verify the exact Qt release and modules used by each build. Qt
  modules are generally available under LGPLv3/GPLv3/commercial terms depending
  on module and distribution. Confirm the applicable terms for the Ubuntu Touch
  SDK/runtime before distributing binaries.

This file is a dependency register, not a substitute for the full licence
texts or the notices shipped with third-party binaries.
