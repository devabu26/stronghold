# Security fuzzing

Stronghold has optional Clang/libFuzzer targets for the vault envelope,
authenticated record parser, and encrypted streaming parser. They are not built as part of the normal app or
unit-test configuration.

## Requirements

- Clang with libFuzzer, AddressSanitizer and UndefinedBehaviorSanitizer support
- Qt 5 Core development files
- libsodium development files

## Configure and build

Run from the repository root:

```sh
CC=clang CXX=clang++ cmake -S . -B build-fuzz \
  -DSTRONGHOLD_BUILD_FUZZERS=ON \
  -DSTRONGHOLD_BUILD_TESTS=OFF

cmake --build build-fuzz --target \\
  fuzz_vault_envelope fuzz_encrypted_record fuzz_encrypted_stream -j2
```

## Run the fuzzers

Use temporary working corpora so libFuzzer does not add generated inputs to
the checked-in seed corpus:

```sh
mkdir -p /tmp/stronghold-fuzz-envelope /tmp/stronghold-fuzz-record /tmp/stronghold-fuzz-stream
cp -a tests/corpus/vault-envelope/. /tmp/stronghold-fuzz-envelope/
cp -a tests/corpus/encrypted-record/. /tmp/stronghold-fuzz-record/
cp -a tests/corpus/encrypted-stream/. /tmp/stronghold-fuzz-stream/

./build-fuzz/fuzz_vault_envelope \
  -max_len=1048576 -timeout=5 -max_total_time=60 \
  -artifact_prefix=/tmp/stronghold-fuzz-envelope/ \
  /tmp/stronghold-fuzz-envelope

./build-fuzz/fuzz_encrypted_record \
  -max_len=1048576 -timeout=5 -max_total_time=60 \
  -artifact_prefix=/tmp/stronghold-fuzz-record/ \
  /tmp/stronghold-fuzz-record
```

./build-fuzz/fuzz_encrypted_stream \\
  -max_len=1048576 -timeout=5 -max_total_time=60 \\
  /tmp/stronghold-fuzz-stream

Increase `-max_total_time` for longer runs. A crash artifact can be replayed by
passing its path directly to the corresponding fuzz executable.

## Scope and limitations

- The envelope target parses attacker-controlled JSON and exercises envelope
  field validation and recovery-key wrapped-master-key authentication. It uses
  a process-local disposable vault and avoids running Argon2 for every input.
- The record target feeds attacker-controlled nonce/ciphertext bytes through
  the SHR1 record decryption path using a process-local disposable key.
- The stream target feeds arbitrary bytes through the SHS1 parser and wipes
  partial QBuffer plaintext after a failed decrypt.
- These targets do not fuzz the encrypted index JSON parser, filesystem
  operations, or the QML layer yet.
- Never place a real vault, password, recovery key, or personal data in a fuzz
  corpus. Fuzzing is a robustness aid, not a substitute for independent review.
