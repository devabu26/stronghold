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
struct FuzzState {
    SecureKey key;
    QString recoveryKey;
    QJsonObject validEnvelope;
    bool ready = false;
    FuzzState() {
        QString error;
        ready = CryptoManager::createVault(
            QStringLiteral("Stronghold-envelope-fuzz-seed"),
            &validEnvelope, &recoveryKey, &error, &key);
    }
};
FuzzState &state() {
    static FuzzState *instance = new FuzzState;
    return *instance;
}
void tryEnvelope(FuzzState &fuzz, const QByteArray &bytes) {
    QJsonParseError parseError;
    const QJsonDocument doc = QJsonDocument::fromJson(bytes, &parseError);
    if (parseError.error == QJsonParseError::NoError && doc.isObject()) {
        CryptoManager::unlockWithRecoveryKey(
            fuzz.recoveryKey, doc.object(), &fuzz.key, nullptr);
        fuzz.key.clear();
    }
}
}
extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size) {
    static const std::size_t MaximumInputBytes = 1024 * 1024;
    if (!data || size > MaximumInputBytes)
        return 0;
    FuzzState &fuzz = state();
    if (!fuzz.ready)
        return 0;
    // Exercise a valid versioned envelope on every iteration, then mutate
    // that same valid JSON using the fuzz bytes to reach deeper parser paths.
    QByteArray seed = QJsonDocument(fuzz.validEnvelope).toJson(QJsonDocument::Compact);
    tryEnvelope(fuzz, seed);
    const std::size_t mutations = size < 4096 ? size : 4096;
    for (std::size_t i = 0; i < mutations && !seed.isEmpty(); ++i) {
        const std::size_t offset = (static_cast<std::size_t>(data[i]) + i * 131u) %
                                   static_cast<std::size_t>(seed.size());
        seed[static_cast<int>(offset)] = static_cast<char>(
            static_cast<unsigned char>(seed.at(static_cast<int>(offset))) ^ data[i]);
    }
    tryEnvelope(fuzz, seed);
    if (size > 0) {
        const QByteArray raw(reinterpret_cast<const char *>(data), static_cast<int>(size));
        tryEnvelope(fuzz, raw);
    }
    return 0;
}
