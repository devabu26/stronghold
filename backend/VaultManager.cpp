/*
 * Stronghold vault lifecycle controller.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "VaultManager.h"

#include "VaultStorage.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QIODevice>
#include <QSaveFile>
#include <QStandardPaths>
#include <QUuid>

#include <utility>

namespace Stronghold {
namespace {

const QFile::Permissions PrivateDirectoryPermissions =
    QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner;
const QFile::Permissions PrivateFilePermissions =
    QFile::ReadOwner | QFile::WriteOwner;

void assignError(QString *error, const QString &message)
{
    if (error)
        *error = message;
}

bool makePrivateDirectory(const QString &path, QString *error)
{
    if (QFileInfo(path).isSymLink()) {
        assignError(error, QStringLiteral("The vault storage path must not be a symbolic link."));
        return false;
    }
    if (!QDir().mkpath(path)) {
        assignError(error, QStringLiteral("Could not create the vault storage directory."));
        return false;
    }
    if (QFileInfo(path).isSymLink() ||
        !QFile::setPermissions(path, PrivateDirectoryPermissions)) {
        assignError(error, QStringLiteral("Could not secure the vault storage directory permissions."));
        return false;
    }
    return true;
}

bool writeEnvelope(const QString &path, const QJsonObject &envelope, QString *error)
{
    const QByteArray data = QJsonDocument(envelope).toJson(QJsonDocument::Compact);
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly)) {
        assignError(error, QStringLiteral("Could not create the vault key envelope."));
        return false;
    }
    if (!file.setPermissions(PrivateFilePermissions) ||
        file.write(data) != data.size() || !file.commit()) {
        file.cancelWriting();
        assignError(error, QStringLiteral("Could not securely save the vault key envelope."));
        return false;
    }
    return true;
}

} // namespace

VaultManager::VaultManager(const QString &dataDirectory, QObject *parent)
    : QObject(parent),
      m_dataDirectory(dataDirectory.isEmpty()
          ? QStandardPaths::writableLocation(QStandardPaths::AppDataLocation)
          : QDir::cleanPath(QFileInfo(dataDirectory).absoluteFilePath()))
{
}

VaultManager::~VaultManager()
{
    lockVault();
}

bool VaultManager::isUnlocked() const
{
    return m_masterKey.isValid() && static_cast<bool>(m_activeStorage);
}

QString VaultManager::activeVaultId() const { return m_activeVaultId; }
QString VaultManager::activeVaultName() const { return m_activeVaultName; }
QString VaultManager::recoveryKey() const { return m_recoveryKey; }
QString VaultManager::lastError() const { return m_lastError; }

void VaultManager::setError(const QString &message)
{
    if (m_lastError == message)
        return;
    m_lastError = message;
    emit lastErrorChanged();
}

void VaultManager::clearError()
{
    setError(QString());
}

bool VaultManager::createVault(const QString &name,
                               const QString &password,
                               const QString &passwordConfirmation)
{
    clearError();

    const QString cleanName = name.trimmed();
    if (cleanName.isEmpty() || cleanName.size() > 80) {
        setError(QStringLiteral("Choose a vault name between 1 and 80 characters."));
        return false;
    }
    if (password.isEmpty() || password.size() > 1024) {
        setError(QStringLiteral("Enter a valid vault password."));
        return false;
    }
    if (password != passwordConfirmation) {
        setError(QStringLiteral("The password confirmation does not match."));
        return false;
    }
    if (isUnlocked()) {
        setError(QStringLiteral("Lock the current vault before creating another."));
        return false;
    }
    if (m_dataDirectory.isEmpty()) {
        setError(QStringLiteral("The application data directory is unavailable."));
        return false;
    }

    const QString vaultsPath = QDir(m_dataDirectory).filePath(QStringLiteral("vaults"));
    QString error;
    if (!makePrivateDirectory(vaultsPath, &error)) {
        setError(error);
        return false;
    }

    QJsonObject envelope;
    QString recovery;
    SecureKey newMasterKey;
    if (!CryptoManager::createVault(password, &envelope, &recovery,
                                     &error, &newMasterKey)) {
        setError(error);
        return false;
    }

    // Derive the on-disk directory name from the random vault ID, not from
    // the user-visible name. The display name remains encrypted in the index.
    const auto wipeRecovery = [&recovery]() {
        recovery.fill(QChar(0));
        recovery.clear();
    };
    const QByteArray vaultIdBytes = QByteArray::fromBase64(
        envelope.value(QStringLiteral("vault_id")).toString().toLatin1());
    if (vaultIdBytes.size() != 16) {
        wipeRecovery();
        newMasterKey.clear();
        setError(QStringLiteral("The generated vault identifier is invalid."));
        return false;
    }
    const QString vaultId = QString::fromLatin1(vaultIdBytes.toHex());
    const QString finalPath = QDir(vaultsPath).filePath(vaultId);
    if (QFileInfo::exists(finalPath)) {
        wipeRecovery();
        newMasterKey.clear();
        setError(QStringLiteral("A vault with this identifier already exists. Please try again."));
        return false;
    }

    const QString stagingName = QStringLiteral(".creating-") +
        QUuid::createUuid().toString(QUuid::WithoutBraces);
    const QString stagingPath = QDir(vaultsPath).filePath(stagingName);
    if (!makePrivateDirectory(stagingPath, &error)) {
        wipeRecovery();
        newMasterKey.clear();
        setError(error);
        return false;
    }

    VaultStorage stagingStorage(stagingPath);
    if (!stagingStorage.createNew(newMasterKey, cleanName, &error) ||
        !writeEnvelope(QDir(stagingPath).filePath(QStringLiteral("vault.envelope")),
                       envelope, &error)) {
        QDir(stagingPath).removeRecursively();
        QFile::remove(stagingPath + QStringLiteral(".lock"));
        wipeRecovery();
        newMasterKey.clear();
        setError(error);
        return false;
    }

    // Both paths are under the same private directory, so this publishes the
    // fully initialized vault atomically instead of exposing a partial vault.
    if (!QDir(vaultsPath).rename(stagingName, vaultId)) {
        QDir(stagingPath).removeRecursively();
        QFile::remove(stagingPath + QStringLiteral(".lock"));
        wipeRecovery();
        newMasterKey.clear();
        setError(QStringLiteral("Could not finalize the new vault directory."));
        return false;
    }

    m_masterKey = std::move(newMasterKey);
    m_activeStorage.reset(new VaultStorage(finalPath));
    m_activeVaultId = vaultId;
    m_activeVaultName = cleanName;
    m_recoveryKey = recovery;
    wipeRecovery();

    emit unlockedChanged();
    emit activeVaultChanged();
    emit recoveryKeyChanged();
    emit vaultCreated();
    return true;
}

void VaultManager::clearRecoveryKey()
{
    if (m_recoveryKey.isEmpty())
        return;
    m_recoveryKey.fill(QChar(0));
    m_recoveryKey.clear();
    emit recoveryKeyChanged();
}

void VaultManager::lockVault()
{
    const bool wasUnlocked = isUnlocked();
    m_masterKey.clear();
    m_activeStorage.reset();
    m_activeVaultId.clear();
    m_activeVaultName.clear();
    clearRecoveryKey();

    if (wasUnlocked) {
        emit unlockedChanged();
        emit activeVaultChanged();
    }
}

} // namespace Stronghold
