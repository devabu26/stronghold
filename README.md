# Stronghold

Offline encrypted personal file vault

## Cryptography

The cryptographic backend uses libsodium for Argon2id password derivation,
XChaCha20-Poly1305 authenticated encryption, secure random generation, and
key derivation. The initial implementation is a foundation: it does not yet
provide streaming encryption for large media files, vault storage, password
rotation, or backup/restore. Do not treat this stage as a complete vault.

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
