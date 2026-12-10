/*
 * Stronghold encrypted-record fuzz target.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "../backend/CryptoManager.h"
#include <sodium.h>
#include <cstddef>
#include <cstdint>
using namespace Stronghold;
namespace {
const QByteArray RecordContext("STRHMETA", 8);
const QByteArray RecordAad("Stronghold/fuzz-record");
struct FuzzState {
    SecureKey key;
    QByteArray validRecord;
    bool ready = false;
    FuzzState() {
        QJsonObject envelope;
        QString recoveryKey, error;
        ready = CryptoManager::createVault(
            QStringLiteral("Stronghold-record-fuzz-seed"),
            &envelope, &recoveryKey, &error, &key);
        recoveryKey.detach();
        if (!recoveryKey.isEmpty())
            sodium_memzero(recoveryKey.data(),
                           static_cast<std::size_t>(recoveryKey.size() * sizeof(QChar)));
        recoveryKey.clear();
        if (ready)
            ready = CryptoManager::encryptRecord(key, RecordContext, RecordAad,
                QByteArray("valid-record-fuzz-seed"), &validRecord, &error);
    }
};
FuzzState &state() {
    static FuzzState *instance = new FuzzState;
    return *instance;
}
void tryRecord(FuzzState &fuzz, const QByteArray &sealed) {
    QByteArray plaintext;
    CryptoManager::decryptRecord(fuzz.key, RecordContext, RecordAad,
                                 sealed, &plaintext, nullptr);
    if (!plaintext.isEmpty())
        sodium_memzero(plaintext.data(), static_cast<std::size_t>(plaintext.size()));
    plaintext.clear();
}
}
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size) {
    static const std::size_t MaximumInputBytes = 1024 * 1024;
    if (!data || size > MaximumInputBytes)
        return 0;
    FuzzState &fuzz = state();
    if (!fuzz.ready)
        return 0;
    // Prefix arbitrary input with the SHR1 magic, and separately mutate a
    // known-valid record so the fuzzer reaches authenticated success paths.
    QByteArray raw("SHR1", 4);
    if (size)
        raw.append(reinterpret_cast<const char *>(data), static_cast<int>(size));
    tryRecord(fuzz, raw);
    QByteArray mutated = fuzz.validRecord;
    const std::size_t mutations = size < 4096 ? size : 4096;
    for (std::size_t i = 0; i < mutations && !mutated.isEmpty(); ++i) {
        const std::size_t offset = (static_cast<std::size_t>(data[i]) + i * 131u) %
                                   static_cast<std::size_t>(mutated.size());
        mutated[static_cast<int>(offset)] = static_cast<char>(
            static_cast<unsigned char>(mutated.at(static_cast<int>(offset))) ^ data[i]);
    }
    tryRecord(fuzz, mutated);
    return 0;
}
