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

// Keep a single valid key for the process lifetime. Every fuzz input is
// interpreted as nonce || ciphertext/tag after a synthetic SHR1 header.
struct FuzzState
{
    SecureKey key;
    bool ready = false;

    FuzzState()
    {
        QJsonObject envelope;
        QString recoveryKey;
        QString error;
        ready = CryptoManager::createVault(
            QStringLiteral("Stronghold-record-fuzz-seed"),
            &envelope, &recoveryKey, &error, &key);
        sodium_memzero(recoveryKey.data(),
                       static_cast<std::size_t>(recoveryKey.size() * sizeof(QChar)));
        recoveryKey.clear();
    }
};

FuzzState &state()
{
    static FuzzState *instance = new FuzzState;
    return *instance;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size)
{
    // 24-byte nonce plus 16-byte authentication tag are the smallest valid
    // payload after the four-byte record magic. Keep each fuzz case bounded.
    static const std::size_t MaximumPayloadBytes = 1024 * 1024;
    if (!data || size < 40 || size > MaximumPayloadBytes)
        return 0;

    FuzzState &fuzz = state();
    if (!fuzz.ready)
        return 0;

    QByteArray sealed("SHR1", 4);
    sealed.append(reinterpret_cast<const char *>(data),
                  static_cast<int>(size));

    QByteArray plaintext;
    CryptoManager::decryptRecord(
        fuzz.key, QByteArray("STRHMETA", 8),
        QByteArray("Stronghold/fuzz-record"), sealed,
        &plaintext, nullptr);

    if (!plaintext.isEmpty())
        sodium_memzero(plaintext.data(),
                       static_cast<std::size_t>(plaintext.size()));
    plaintext.clear();
    return 0;
}
