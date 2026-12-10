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
    bool ready = false;
    FuzzState() {
        QJsonObject envelope;
        QString recoveryKey;
        QString error;
        ready = CryptoManager::createVault(
            QStringLiteral("Stronghold-stream-fuzz-seed"),
            &envelope, &recoveryKey, &error, &key);
        recoveryKey.detach();
        if (!recoveryKey.isEmpty())
            sodium_memzero(recoveryKey.data(),
                           static_cast<std::size_t>(recoveryKey.size() * sizeof(QChar)));
        recoveryKey.clear();
    }
};
FuzzState &state() {
    static FuzzState *instance = new FuzzState;
    return *instance;
}
}
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size) {
    static const std::size_t MaximumInputBytes = 1024 * 1024;
    if (!data || size == 0 || size > MaximumInputBytes)
        return 0;
    FuzzState &fuzz = state();
    if (!fuzz.ready)
        return 0;
    QByteArray inputBytes(reinterpret_cast<const char *>(data), static_cast<int>(size));
    QBuffer input(&inputBytes);
    if (!input.open(QIODevice::ReadOnly))
        return 0;
    QBuffer output;
    if (!output.open(QIODevice::ReadWrite))
        return 0;
    CryptoManager::decryptStream(fuzz.key, QByteArray("STRHFILE", 8),
        QByteArray("Stronghold/fuzz-stream"), &input, &output, nullptr);
    QByteArray &plaintext = output.buffer();
    if (!plaintext.isEmpty())
        sodium_memzero(plaintext.data(), static_cast<std::size_t>(plaintext.size()));
    plaintext.clear();
    return 0;
}
