# Security fuzzing

Stronghold has optional Clang/libFuzzer targets for the vault envelope, authenticated record parser, and encrypted streaming parser. These targets are excluded from normal app and unit-test builds.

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

cmake --build build-fuzz --target \
  fuzz_vault_envelope fuzz_encrypted_record fuzz_encrypted_stream -j2
```

## Run the fuzzers

Use temporary working corpora so libFuzzer does not add generated inputs to the checked-in seed corpus:

```sh
mkdir -p /tmp/stronghold-fuzz-envelope /tmp/stronghold-fuzz-record /tmp/stronghold-fuzz-stream
cp -a tests/corpus/vault-envelope/. /tmp/stronghold-fuzz-envelope/
cp -a tests/corpus/encrypted-record/. /tmp/stronghold-fuzz-record/
cp -a tests/corpus/encrypted-stream/. /tmp/stronghold-fuzz-stream/

./build-fuzz/fuzz_vault_envelope -max_len=1048576 -timeout=5 -max_total_time=60 /tmp/stronghold-fuzz-envelope
./build-fuzz/fuzz_encrypted_record -max_len=1048576 -timeout=5 -max_total_time=60 /tmp/stronghold-fuzz-record
./build-fuzz/fuzz_encrypted_stream -max_len=1048576 -timeout=5 -max_total_time=60 /tmp/stronghold-fuzz-stream
```

Increase max_total_time for longer runs. A crash artifact can be replayed by passing its path directly to the corresponding executable.

## Scope and limitations

- The envelope target starts from a valid process-local envelope, exercises the valid recovery path, mutates that envelope, and also parses arbitrary JSON inputs. It avoids repeated Argon2 work.
- The record target exercises arbitrary SHR1 byte strings and mutations of a valid process-local authenticated record.
- The stream target exercises arbitrary SHS1 byte strings and mutations of a valid process-local two-chunk stream. It wipes partial QBuffer plaintext after failed decrypts.
- The encrypted index JSON parser, filesystem operations, and QML layer are not covered yet.
- Never place a real vault, password, recovery key, or personal data in a fuzz corpus. Fuzzing is a robustness aid, not a substitute for independent review.
