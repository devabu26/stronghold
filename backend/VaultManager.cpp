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

#include <algorithm>
#include <utility>

namespace Stronghold {
namespace {

const QFile::Permissions PrivateDirectoryPermissions =
    QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner;
const QFile::Permissions PrivateFilePermissions =
    QFile::ReadOwner | QFile::WriteOwner;
const qint64 MaximumEnvelopeBytes = 64 * 1024;

void assignError(QString *error, const QString &message)
{
    if (error)
        *error = message;
}

/** Validate the random 128-bit lowercase hexadecimal directory identifier. */
bool isValidVaultId(const QString &vaultId)
{
    if (vaultId.size() != 32)
        return false;
    const QByteArray encoded = vaultId.toLatin1();
    const QByteArray decoded = QByteArray::fromHex(encoded);
    return decoded.size() == 16 && decoded.toHex() == encoded;
}

/** Create or secure a directory so only its owner can access it. */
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

/** Atomically save the public key envelope with owner-only file permissions. */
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

/**
 * Read a bounded, regular envelope file. Symlinks and unexpectedly large
 * files are rejected before parsing to avoid following paths or loading
 * unbounded attacker-controlled data into memory.
 */
bool readEnvelope(const QString &path, QJsonObject *envelope, QString *error)
{
    const QFileInfo info(path);
    if (!envelope || info.isSymLink() || !info.isFile() ||
        info.size() <= 0 || info.size() > MaximumEnvelopeBytes) {
        assignError(error, QStringLiteral("The vault key envelope is missing or invalid."));
        return false;
    }

    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        assignError(error, QStringLiteral("Could not read the vault key envelope."));
        return false;
    }
    const QByteArray bytes = file.readAll();
    if (bytes.size() != info.size()) {
        assignError(error, QStringLiteral("The vault key envelope could not be read completely."));
        return false;
    }

    QJsonParseError parseError;
    const QJsonDocument document = QJsonDocument::fromJson(bytes, &parseError);
    if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
        assignError(error, QStringLiteral("The vault key envelope is malformed."));
        return false;
    }
    *envelope = document.object();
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
QStringList VaultManager::availableVaultIds() const { return m_availableVaultIds; }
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

bool VaultManager::refreshVaults()
{
    clearError();
    if (m_dataDirectory.isEmpty()) {
        setError(QStringLiteral("The application data directory is unavailable."));
        return false;
    }

    const QString vaultsPath = QDir(m_dataDirectory).filePath(QStringLiteral("vaults"));
    const QFileInfo rootInfo(vaultsPath);
    QStringList discovered;

    // A missing vault directory is a normal first-run state, not an error.
    if (rootInfo.exists()) {
        if (rootInfo.isSymLink() || !rootInfo.isDir()) {
            setError(QStringLiteral("The vault storage directory is invalid."));
            return false;
        }

        const QDir directory(vaultsPath);
        const QStringList names = directory.entryList(
            QDir::Dirs | QDir::NoDotAndDotDot | QDir::Hidden | QDir::NoSymLinks,
            QDir::Name);
        for (const QString &name : names) {
            if (!isValidVaultId(name))
                continue;

            const QFileInfo vaultInfo(directory.filePath(name));
            if (vaultInfo.isSymLink() || !vaultInfo.isDir())
                continue;

            // Discovery checks only the envelope's presence and file type.
            // Authentication and index validation happen when the user unlocks.
            const QFileInfo envelopeInfo(directory.filePath(
                name + QStringLiteral("/vault.envelope")));
            if (envelopeInfo.isSymLink() || !envelopeInfo.isFile() ||
                envelopeInfo.size() <= 0 || envelopeInfo.size() > MaximumEnvelopeBytes)
                continue;

            discovered.append(name);
        }
    }

    std::sort(discovered.begin(), discovered.end());
    if (m_availableVaultIds != discovered) {
        m_availableVaultIds = discovered;
        emit vaultListChanged();
    }
    return true;
}

bool VaultManager::unlockVaultWithPassword(const QString &vaultId,
                                           const QString &password)
{
    return unlockVault(vaultId, password, false);
}

bool VaultManager::unlockVaultWithRecoveryKey(const QString &vaultId,
                                              const QString &recoveryKey)
{
    return unlockVault(vaultId, recoveryKey, true);
}

/**
 * Unlock only after validating the selected ID, envelope, wrapped master key,
 * and authenticated encrypted index. No partially opened vault is published.
 */
bool VaultManager::unlockVault(const QString &vaultId, const QString &credential,
                               bool useRecoveryKey)
{
    clearError();
    if (isUnlocked()) {
        setError(QStringLiteral("Lock the current vault before opening another."));
        return false;
    }
    if (!isValidVaultId(vaultId) || credential.isEmpty()) {
        setError(QStringLiteral("Select a valid vault and enter its credential."));
        return false;
    }

    const QString vaultsPath = QDir(m_dataDirectory).filePath(QStringLiteral("vaults"));
    const QString vaultPath = QDir(vaultsPath).filePath(vaultId);
    const QFileInfo vaultInfo(vaultPath);
    if (QFileInfo(vaultsPath).isSymLink() ||
        vaultInfo.isSymLink() || !vaultInfo.isDir()) {
        setError(QStringLiteral("The selected vault could not be found."));
        return false;
    }

    QJsonObject envelope;
    QString error;
    if (!readEnvelope(QDir(vaultPath).filePath(QStringLiteral("vault.envelope")),
                      &envelope, &error)) {
        setError(error);
        return false;
    }

    // The envelope's authenticated vault ID must match its directory name.
    const QByteArray envelopeId = QByteArray::fromBase64(
        envelope.value(QStringLiteral("vault_id")).toString().toLatin1());
    if (envelopeId.size() != 16 ||
        QString::fromLatin1(envelopeId.toHex()) != vaultId) {
        setError(QStringLiteral("The vault identifier does not match its key envelope."));
        return false;
    }

    SecureKey unlockedKey;
    const bool keyOpened = useRecoveryKey
        ? CryptoManager::unlockWithRecoveryKey(credential, envelope, &unlockedKey, &error)
        : CryptoManager::unlockWithPassword(credential, envelope, &unlockedKey, &error);
    if (!keyOpened) {
        setError(error.isEmpty()
            ? QStringLiteral("The vault could not be unlocked.")
            : error);
        return false;
    }

    std::unique_ptr<VaultStorage> storage(new VaultStorage(vaultPath));
    QString vaultName;
    if (!storage->openExisting(unlockedKey, &error) ||
        !storage->readVaultName(unlockedKey, &vaultName, &error)) {
        unlockedKey.clear();
        setError(error.isEmpty()
            ? QStringLiteral("The encrypted vault index could not be opened.")
            : error);
        return false;
    }

    // Commit the unlocked state only after the key and encrypted index verify.
    m_masterKey = std::move(unlockedKey);
    m_activeStorage = std::move(storage);
    m_activeVaultId = vaultId;
    m_activeVaultName = vaultName;
    emit unlockedChanged();
    emit activeVaultChanged();
    return true;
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

    // Keep the locked-vault picker synchronized with newly created vaults.
    refreshVaults();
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
