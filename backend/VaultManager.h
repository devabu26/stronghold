/*
 * Stronghold vault lifecycle controller.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include "CryptoManager.h"

#include <QObject>
#include <QString>
#include <memory>

namespace Stronghold {

class VaultStorage;

/**
 * Creates a new independent vault and retains its master key only while the
 * vault is unlocked. Passwords are used transiently and never persisted.
 *
 * The public envelope contains only wrapped key material and KDF metadata.
 * The vault display name is stored inside the encrypted storage index.
 */
class VaultManager final : public QObject
{
    Q_OBJECT
    Q_PROPERTY(bool unlocked READ isUnlocked NOTIFY unlockedChanged)
    Q_PROPERTY(QString activeVaultId READ activeVaultId NOTIFY activeVaultChanged)
    Q_PROPERTY(QString activeVaultName READ activeVaultName NOTIFY activeVaultChanged)
    Q_PROPERTY(QString recoveryKey READ recoveryKey NOTIFY recoveryKeyChanged)
    Q_PROPERTY(QString lastError READ lastError NOTIFY lastErrorChanged)

public:
    explicit VaultManager(const QString &dataDirectory = QString(),
                          QObject *parent = nullptr);
    ~VaultManager() override;

    bool isUnlocked() const;
    QString activeVaultId() const;
    QString activeVaultName() const;
    QString recoveryKey() const;
    QString lastError() const;

    /** Create a vault, initialize encrypted storage, and unlock it immediately. */
    Q_INVOKABLE bool createVault(const QString &name,
                                 const QString &password,
                                 const QString &passwordConfirmation);

    /** Clear the one-time recovery-key display after the user has saved it. */
    Q_INVOKABLE void clearRecoveryKey();

    /** Wipe the in-memory master key and close the active vault. */
    Q_INVOKABLE void lockVault();

signals:
    void unlockedChanged();
    void activeVaultChanged();
    void recoveryKeyChanged();
    void lastErrorChanged();
    void vaultCreated();

private:
    void setError(const QString &message);
    void clearError();

    QString m_dataDirectory;
    QString m_activeVaultId;
    QString m_activeVaultName;
    QString m_recoveryKey;
    QString m_lastError;
    SecureKey m_masterKey;
    std::unique_ptr<VaultStorage> m_activeStorage;
};

} // namespace Stronghold
