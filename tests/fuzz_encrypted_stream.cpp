/*
 * Stronghold encrypted-stream parser fuzz target.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "../backend/CryptoManager.h"
#include <QBuffer>
#include <sodium.h>
#include <cstddef>
#include <cstdint>
using namespace Stronghold;
namespace {
struct FuzzState {
    SecureKey key;
    QByteArray validStream;
    bool ready = false;
    FuzzState() {
        QJsonObject envelope;
        QString recoveryKey, error;
        ready = CryptoManager::createVault(
            QStringLiteral("Stronghold-stream-fuzz-seed"),
            &envelope, &recoveryKey, &error, &key);
        recoveryKey.detach();
        if (!recoveryKey.isEmpty())
            sodium_memzero(recoveryKey.data(),
                           static_cast<std::size_t>(recoveryKey.size() * sizeof(QChar)));
        recoveryKey.clear();
        if (ready) {
            QByteArray sourceBytes(2 * 1024 * 1024 + 17, 'F');
            QBuffer source(&sourceBytes);
            QBuffer encrypted;
            ready = source.open(QIODevice::ReadOnly) &&
                    encrypted.open(QIODevice::ReadWrite) &&
                    CryptoManager::encryptStream(key, QByteArray("STRHFILE", 8),
                        QByteArray("Stronghold/fuzz-stream"), &source, &encrypted, &error);
            if (ready)
                validStream = encrypted.data();
        }
    }
};
FuzzState &state() {
    static FuzzState *instance = new FuzzState;
    return *instance;
}
void tryStream(FuzzState &fuzz, const QByteArray &bytes) {
    QBuffer input;
    input.setData(bytes);
    QBuffer output;
    if (!input.open(QIODevice::ReadOnly) || !output.open(QIODevice::ReadWrite))
        return;
    CryptoManager::decryptStream(fuzz.key, QByteArray("STRHFILE", 8),
        QByteArray("Stronghold/fuzz-stream"), &input, &output, nullptr);
    QByteArray &plaintext = output.buffer();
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
    if (size) {
        const QByteArray raw(reinterpret_cast<const char *>(data), static_cast<int>(size));
        tryStream(fuzz, raw);
    }
    // Mutate a process-local valid multi-chunk stream to exercise authenticated
    // chunk processing, truncation, final-tag handling and trailing-data paths.
    QByteArray mutated = fuzz.validStream;
    const std::size_t mutations = size < 4096 ? size : 4096;
    for (std::size_t i = 0; i < mutations && !mutated.isEmpty(); ++i) {
        const std::size_t offset = (static_cast<std::size_t>(data[i]) + i * 131u) %
                                   static_cast<std::size_t>(mutated.size());
        mutated[static_cast<int>(offset)] = static_cast<char>(
            static_cast<unsigned char>(mutated.at(static_cast<int>(offset))) ^ data[i]);
    }
    tryStream(fuzz, mutated);
    return 0;
}
