/*
 * Stronghold vault-envelope fuzz target.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "../backend/CryptoManager.h"

#include <QJsonDocument>
#include <QJsonParseError>
#include <sodium.h>

#include <cstddef>
#include <cstdint>

using namespace Stronghold;

namespace {

// One process-local vault supplies a valid key and recovery credential. The
// fuzz input controls the envelope; recovery unlock avoids expensive Argon2
// work while still exercising envelope parsing and authenticated key opening.
struct FuzzState
{
    SecureKey key;
    QString recoveryKey;
    bool ready = false;

    FuzzState()
    {
        QJsonObject seedEnvelope;
        QString error;
        ready = CryptoManager::createVault(
            QStringLiteral("Stronghold-envelope-fuzz-seed"),
            &seedEnvelope, &recoveryKey, &error, &key);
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
    // Bound JSON parser work and memory use for each individual input.
    static const std::size_t MaximumInputBytes = 1024 * 1024;
    if (!data || size == 0 || size > MaximumInputBytes)
        return 0;

    FuzzState &fuzz = state();
    if (!fuzz.ready)
        return 0;

    const QByteArray input(reinterpret_cast<const char *>(data),
                           static_cast<int>(size));
    QJsonParseError parseError;
    const QJsonDocument document = QJsonDocument::fromJson(input, &parseError);
    if (parseError.error != QJsonParseError::NoError || !document.isObject())
        return 0;

    // The recovery path validates the envelope's format, version, salt,
    // vault ID and KDF metadata before attempting wrapped-key authentication.
    CryptoManager::unlockWithRecoveryKey(
        fuzz.recoveryKey, document.object(), &fuzz.key, nullptr);
    fuzz.key.clear();
    return 0;
}
