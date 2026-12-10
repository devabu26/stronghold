/*
 * Stronghold cryptographic foundation.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include <QByteArray>
#include <QString>
#include <QJsonObject>

namespace Stronghold {

class SecureKey final
{
public:
    SecureKey();
    ~SecureKey();
    SecureKey(const SecureKey &) = delete;
    SecureKey &operator=(const SecureKey &) = delete;
    SecureKey(SecureKey &&other) noexcept;
    SecureKey &operator=(SecureKey &&other) noexcept;

    bool isValid() const;
    void clear();

private:
    friend class CryptoManager;
    unsigned char m_bytes[32];
    bool m_valid;
};

class CryptoManager final
{
public:
    // Creates a random 256-bit vault master key, independently wrapped by
    // the password and by a newly generated 256-bit recovery key.
    static bool createVault(const QString &password,
                            QJsonObject *envelope,
                            QString *recoveryKeyHex,
                            QString *error = nullptr);

    static bool unlockWithPassword(const QString &password,
                                   const QJsonObject &envelope,
                                   SecureKey *masterKey,
                                   QString *error = nullptr);

    static bool unlockWithRecoveryKey(const QString &recoveryKeyHex,
                                      const QJsonObject &envelope,
                                      SecureKey *masterKey,
                                      QString *error = nullptr);

    // context must be exactly 8 bytes (for example "STRHFILE"
    // or "STRHMETA"). Output format is versioned and includes its nonce.
    static bool encryptRecord(const SecureKey &masterKey,
                              const QByteArray &context,
                              const QByteArray &associatedData,
                              const QByteArray &plaintext,
                              QByteArray *sealed,
                              QString *error = nullptr);

    static bool decryptRecord(const SecureKey &masterKey,
                              const QByteArray &context,
                              const QByteArray &associatedData,
                              const QByteArray &sealed,
                              QByteArray *plaintext,
                              QString *error = nullptr);
};

} // namespace Stronghold
