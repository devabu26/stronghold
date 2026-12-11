/*
 * Stronghold vault lifecycle controller.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "VaultManager.h"

#include "VaultStorage.h"

#include <QDir>
#include <QBuffer>
#include <QMediaContent>
#include <QMediaPlayer>
#include <QVideoFrame>
#include <QVideoProbe>
#include <QTimer>
#include <QImage>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLockFile>
#include <QIODevice>
#include <QSaveFile>
#include <QStandardPaths>
#include <QVariantMap>
#include <QUrl>
#include <QUuid>

#include <sodium.h>

#include <algorithm>
#include <utility>

namespace Stronghold {
namespace {

const QFile::Permissions PrivateDirectoryPermissions =
    QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner;
const QFile::Permissions PrivateFilePermissions =
    QFile::ReadOwner | QFile::WriteOwner;
const qint64 MaximumEnvelopeBytes = 64 * 1024;
const qint64 MaximumVaultInfoBytes = 4096;
// Avoid loading arbitrarily large media files into RAM just to make a poster.
const qint64 MaximumVideoPreviewBytes = 64 * 1024 * 1024;
const QString VaultInfoFileName = QStringLiteral("vault.info");

/** Best-effort wipe of this object's private QString storage. */
void wipeQString(QString *value)
{
    if (!value || value->isEmpty())
        return;
    value->detach();
    value->fill(QChar(0));
    value->clear();
}

class ScopedQStringWiper final
{
public:
    explicit ScopedQStringWiper(QString *value) : m_value(value) {}
    ~ScopedQStringWiper() { wipeQString(m_value); }
    ScopedQStringWiper(const ScopedQStringWiper &) = delete;
    ScopedQStringWiper &operator=(const ScopedQStringWiper &) = delete;
private:
    QString *m_value;
};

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

/** Atomically save the public, non-secret display name with private permissions. */
bool writeVaultInfo(const QString &path, const QString &name, QString *error)
{
    QJsonObject info;
    info.insert(QStringLiteral("format"), 1);
    info.insert(QStringLiteral("name"), name);
    const QByteArray data = QJsonDocument(info).toJson(QJsonDocument::Compact);

    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly)) {
        assignError(error, QStringLiteral("Could not create the vault display information."));
        return false;
    }
    if (!file.setPermissions(PrivateFilePermissions) ||
        file.write(data) != data.size() || !file.commit()) {
        file.cancelWriting();
        assignError(error, QStringLiteral("Could not securely save the vault display information."));
        return false;
    }
    return true;
}

/**
 * Read the non-secret display name for the locked picker. This value is
 * cosmetic only: it is never used to authenticate, unlock, or select a path.
 */
bool readVaultInfo(const QString &path, QString *name)
{
    const QFileInfo info(path);
    if (!name || info.isSymLink() || !info.isFile() ||
        info.size() <= 0 || info.size() > MaximumVaultInfoBytes)
        return false;

    QFile file(path);
    if (!file.open(QIODevice::ReadOnly))
        return false;
    const QByteArray bytes = file.readAll();
    if (bytes.size() != info.size())
        return false;

    QJsonParseError parseError;
    const QJsonDocument document = QJsonDocument::fromJson(bytes, &parseError);
    if (parseError.error != QJsonParseError::NoError || !document.isObject())
        return false;

    const QJsonObject object = document.object();
    const QString value = object.value(QStringLiteral("name")).toString().trimmed();
    if (object.value(QStringLiteral("format")).toInt() != 1 ||
        value.isEmpty() || value.size() > 80)
        return false;

    *name = value;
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
    // A single muted decoder processes queued video previews one at a time.
    // Its input remains a QBuffer backed by memory owned by this manager.
    m_videoPlayer = new QMediaPlayer(this);
    m_videoProbe = new QVideoProbe(this);
    m_videoBuffer = new QBuffer(this);
    m_videoPreviewTimeout = new QTimer(this);
    m_videoPreviewTimeout->setSingleShot(true);
    m_videoPreviewTimeout->setInterval(8000);
    m_videoPlayer->setMuted(true);
    m_videoPlayer->setVolume(0);
    m_videoProbe->setSource(m_videoPlayer);

    connect(m_videoProbe, &QVideoProbe::videoFrameProbed,
            this, [this](const QVideoFrame &frame) {
        if (m_activeVideoPreviewId.isEmpty())
            return;

        // Qt 5.12 does not expose QVideoFrame::image(). Map compatible
        // RGB frames and copy their pixels before releasing decoder memory.
        QVideoFrame mappedFrame(frame);
        QImage decoded;
        if (mappedFrame.map(QAbstractVideoBuffer::ReadOnly)) {
            const QImage::Format imageFormat =
                QVideoFrame::imageFormatFromPixelFormat(mappedFrame.pixelFormat());
            if (imageFormat != QImage::Format_Invalid) {
                const QImage frameView(mappedFrame.bits(),
                                       mappedFrame.width(),
                                       mappedFrame.height(),
                                       mappedFrame.bytesPerLine(),
                                       imageFormat);
                decoded = frameView.copy();
            }
            mappedFrame.unmap();
        }
        if (decoded.isNull())
            return;

        const QImage thumbnail = decoded.scaled(
            320, 320, Qt::KeepAspectRatio, Qt::SmoothTransformation);
        QByteArray jpeg;
        QBuffer output(&jpeg);
        QString dataUrl;
        if (output.open(QIODevice::WriteOnly) && thumbnail.save(&output, "JPG", 78))
            dataUrl = QStringLiteral("data:image/jpeg;base64,")
                + QString::fromLatin1(jpeg.toBase64());
        if (!jpeg.isEmpty())
            sodium_memzero(jpeg.data(), static_cast<size_t>(jpeg.size()));
        finishVideoPreview(dataUrl);
    });

    connect(m_videoPreviewTimeout, &QTimer::timeout,
            this, [this]() { finishVideoPreview(); });
    connect(m_videoPlayer, &QMediaPlayer::mediaStatusChanged,
            this, [this](QMediaPlayer::MediaStatus status) {
        if (status == QMediaPlayer::InvalidMedia)
            finishVideoPreview();
    });
}

VaultManager::~VaultManager()
{
    lockVault();
}

bool VaultManager::externalTransferActive() const { return m_externalTransferActive; }

bool VaultManager::isUnlocked() const
{
    return m_masterKey.isValid() && static_cast<bool>(m_activeStorage);
}

QString VaultManager::activeVaultId() const { return m_activeVaultId; }
QString VaultManager::activeVaultName() const { return m_activeVaultName; }
QStringList VaultManager::availableVaultIds() const { return m_availableVaultIds; }
QStringList VaultManager::availableVaultNames() const { return m_availableVaultNames; }
QString VaultManager::recoveryKey() const { return m_recoveryKey; }
QString VaultManager::deletionPin() const { return m_deletionPin; }
QVariantList VaultManager::files() const { return m_files; }
QVariantList VaultManager::folders() const { return m_folders; }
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
    QStringList discoveredNames;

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

            // Discovery checks the envelope and public display metadata only.
            // Authentication and encrypted-index validation happen on unlock.
            const QFileInfo envelopeInfo(directory.filePath(
                name + QStringLiteral("/vault.envelope")));
            if (envelopeInfo.isSymLink() || !envelopeInfo.isFile() ||
                envelopeInfo.size() <= 0 || envelopeInfo.size() > MaximumEnvelopeBytes)
                continue;

            QString displayName;
            if (!readVaultInfo(directory.filePath(
                    name + QLatin1Char('/') + VaultInfoFileName), &displayName))
                displayName = QStringLiteral("Unnamed vault");

            discovered.append(name);
            discoveredNames.append(displayName);
        }
    }

    if (m_availableVaultIds != discovered ||
        m_availableVaultNames != discoveredNames) {
        m_availableVaultIds = discovered;
        m_availableVaultNames = discoveredNames;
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
bool VaultManager::unlockVault(const QString &vaultId, QString credential,
                               bool useRecoveryKey)
{
    const ScopedQStringWiper wipeCredential(&credential);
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

    // Older vaults created before vault.info existed are upgraded lazily.
    // The encrypted index is authoritative; this merely refreshes its public
    // display-name copy for the locked vault picker on the next launch.
    const QString publicInfoPath = QDir(vaultPath).filePath(VaultInfoFileName);
    if (!QFileInfo::exists(publicInfoPath)) {
        QString metadataError;
        writeVaultInfo(publicInfoPath, vaultName, &metadataError);
    }

    // Commit the unlocked state only after the key and encrypted index verify.
    // The encrypted index remains authoritative for the actual vault name.
    m_masterKey = std::move(unlockedKey);
    m_activeStorage = std::move(storage);
    m_activeVaultId = vaultId;
    m_activeVaultName = vaultName;
    emit unlockedChanged();
    emit activeVaultChanged();
    refreshFiles();
    return true;
}

bool VaultManager::createVault(const QString &name,
                               const QString &password,
                               const QString &passwordConfirmation)
{
    clearError();

    // Keep private working copies so they can be overwritten on every return
    // path. The original QML-owned values may still have independent copies.
    QString passwordCopy = password;
    QString confirmationCopy = passwordConfirmation;
    const ScopedQStringWiper wipePassword(&passwordCopy);
    const ScopedQStringWiper wipeConfirmation(&confirmationCopy);

    const QString cleanName = name.trimmed();
    if (cleanName.isEmpty() || cleanName.size() > 80) {
        setError(QStringLiteral("Choose a vault name between 1 and 80 characters."));
        return false;
    }
    // This policy applies only to new passwords. Existing vaults remain
    // unlockable with their original credentials.
    if (passwordCopy.size() < 12 || passwordCopy.size() > 1024) {
        setError(QStringLiteral("Choose a vault password with at least 12 characters."));
        return false;
    }
    if (passwordCopy != confirmationCopy) {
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
    if (!CryptoManager::createVault(passwordCopy, &envelope, &recovery,
                                     &error, &newMasterKey)) {
        setError(error);
        return false;
    }

    // Derive the on-disk directory name from the random vault ID, not from
    // the user-visible name. The name is duplicated in vault.info for display
    // while locked; the encrypted index remains authoritative after unlock.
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
                       envelope, &error) ||
        !writeVaultInfo(QDir(stagingPath).filePath(VaultInfoFileName),
                        cleanName, &error)) {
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
    refreshFiles();
    emit vaultCreated();
    return true;
}


/**
 * Refresh the QML-facing list of decrypted file metadata. The storage layer
 * authenticates the encrypted index before returning any names or metadata.
 */
QString VaultManager::previewImage(const QString &fileId)
{
    if (!isUnlocked() || !m_activeStorage || fileId.isEmpty())
        return QString();

    // Only photo entries are decoded as images. Video data is never passed to
    // an image decoder and remains encrypted until a dedicated video-frame
    // preview path is available.
    bool isPhoto = false;
    for (const QVariant &value : m_files) {
        const QVariantMap item = value.toMap();
        if (item.value(QStringLiteral("id")).toString() == fileId) {
            isPhoto = item.value(QStringLiteral("category")).toString()
                .compare(QStringLiteral("Photos"), Qt::CaseInsensitive) == 0;
            break;
        }
    }
    if (!isPhoto)
        return QString();

    QByteArray plaintext;
    QString error;
    if (!m_activeStorage->readFileToMemory(m_masterKey, fileId, &plaintext, &error)) {
        setError(error);
        return QString();
    }

    QImage image = QImage::fromData(plaintext);
    if (!plaintext.isEmpty())
        sodium_memzero(plaintext.data(), static_cast<size_t>(plaintext.size()));
    plaintext.clear();

    if (image.isNull())
        return QString();

    // Bound memory use and avoid retaining a full-resolution decoded source.
    const QImage thumbnail = image.scaled(320, 320, Qt::KeepAspectRatio,
                                          Qt::SmoothTransformation);
    image = QImage();
    QByteArray encoded;
    QBuffer buffer(&encoded);
    if (!buffer.open(QIODevice::WriteOnly) ||
        !thumbnail.save(&buffer, "JPG", 78))
        return QString();

    const QString dataUrl = QStringLiteral("data:image/jpeg;base64,")
        + QString::fromLatin1(encoded.toBase64());
    if (!encoded.isEmpty())
        sodium_memzero(encoded.data(), static_cast<size_t>(encoded.size()));
    encoded.clear();
    return dataUrl;
}

void VaultManager::requestVideoPreview(const QString &fileId)
{
    if (!isUnlocked() || !m_activeStorage || fileId.isEmpty() ||
        m_videoPreviewQueued.contains(fileId))
        return;

    bool isVideo = false;
    for (const QVariant &value : m_files) {
        const QVariantMap item = value.toMap();
        if (item.value(QStringLiteral("id")).toString() == fileId) {
            isVideo = item.value(QStringLiteral("category")).toString()
                .compare(QStringLiteral("Videos"), Qt::CaseInsensitive) == 0;
            break;
        }
    }
    if (!isVideo)
        return;

    m_videoPreviewQueued.insert(fileId);
    m_pendingVideoPreviewIds.enqueue(fileId);
    startNextVideoPreview();
}

void VaultManager::startNextVideoPreview()
{
    if (!m_activeVideoPreviewId.isEmpty() || !isUnlocked() ||
        !m_activeStorage || m_pendingVideoPreviewIds.isEmpty())
        return;

    const QString fileId = m_pendingVideoPreviewIds.dequeue();
    m_activeVideoPreviewId = fileId;

    // Poster extraction currently requires a seekable in-memory source because
    // common container formats place their indexes near the end of the file.
    // Keep this temporary allocation bounded on mobile devices.
    qint64 sourceSize = -1;
    for (const QVariant &value : m_files) {
        const QVariantMap item = value.toMap();
        if (item.value(QStringLiteral("id")).toString() == fileId) {
            sourceSize = item.value(QStringLiteral("size")).toLongLong();
            break;
        }
    }
    if (sourceSize < 0 || sourceSize > MaximumVideoPreviewBytes) {
        m_videoPreviewQueued.remove(fileId);
        m_activeVideoPreviewId.clear();
        emit videoPreviewReady(fileId, QString());
        QTimer::singleShot(0, this, [this]() { startNextVideoPreview(); });
        return;
    }

    QString error;
    if (!m_activeStorage->readFileToMemory(m_masterKey, fileId,
                                           &m_videoPlaintext, &error)) {
        m_videoPreviewQueued.remove(fileId);
        m_activeVideoPreviewId.clear();
        emit videoPreviewReady(fileId, QString());
        QTimer::singleShot(0, this, [this]() { startNextVideoPreview(); });
        return;
    }

    m_videoBuffer->setBuffer(&m_videoPlaintext);
    if (!m_videoBuffer->open(QIODevice::ReadOnly)) {
        finishVideoPreview();
        return;
    }

    // Imported audio is never played while generating a poster frame.
    m_videoPlayer->setMuted(true);
    m_videoPlayer->setVolume(0);
    m_videoPlayer->setMedia(QMediaContent(), m_videoBuffer);
    m_videoPreviewTimeout->start();
    m_videoPlayer->play();
}

void VaultManager::finishVideoPreview(const QString &dataUrl)
{
    if (m_activeVideoPreviewId.isEmpty())
        return;

    const QString fileId = m_activeVideoPreviewId;
    m_videoPreviewTimeout->stop();
    m_videoPlayer->stop();
    m_videoPlayer->setMedia(QMediaContent());
    m_videoBuffer->close();

    if (!m_videoPlaintext.isEmpty())
        sodium_memzero(m_videoPlaintext.data(),
                       static_cast<size_t>(m_videoPlaintext.size()));
    m_videoPlaintext.clear();

    m_activeVideoPreviewId.clear();
    m_videoPreviewQueued.remove(fileId);
    emit videoPreviewReady(fileId, dataUrl);
    QTimer::singleShot(0, this, [this]() { startNextVideoPreview(); });
}

void VaultManager::cancelVideoPreviews()
{
    m_videoPreviewTimeout->stop();
    m_videoPlayer->stop();
    m_videoPlayer->setMedia(QMediaContent());
    m_videoBuffer->close();

    if (!m_videoPlaintext.isEmpty())
        sodium_memzero(m_videoPlaintext.data(),
                       static_cast<size_t>(m_videoPlaintext.size()));
    m_videoPlaintext.clear();

    if (!m_activeVideoPreviewId.isEmpty())
        emit videoPreviewReady(m_activeVideoPreviewId, QString());
    m_activeVideoPreviewId.clear();
    m_pendingVideoPreviewIds.clear();
    m_videoPreviewQueued.clear();
}

bool VaultManager::refreshFiles()
{
    if (!isUnlocked() || !m_activeStorage) {
        if (!m_files.isEmpty()) {
            m_files.clear();
            emit filesChanged();
        }
        return false;
    }

    QList<VaultFileEntry> entries;
    QString error;
    if (!m_activeStorage->listFiles(m_masterKey, &entries, &error)) {
        setError(error);
        return false;
    }

    QVariantList updated;
    updated.reserve(entries.size());
    for (const VaultFileEntry &entry : entries) {
        QVariantMap item;
        item.insert(QStringLiteral("id"), entry.id);
        item.insert(QStringLiteral("name"), entry.name);
        item.insert(QStringLiteral("mimeType"), entry.mimeType);
        item.insert(QStringLiteral("category"), entry.category);
        item.insert(QStringLiteral("folderId"), entry.folderId);
        item.insert(QStringLiteral("size"), entry.size);
        item.insert(QStringLiteral("createdUtc"), entry.createdUtc);
        updated.append(item);
    }

    if (m_files != updated) {
        m_files = updated;
        emit filesChanged();
    }
    QList<VaultFolderEntry> folderEntries;
    if (!m_activeStorage->listFolders(m_masterKey, &folderEntries, &error)) {
        setError(error);
        return false;
    }
    QVariantList updatedFolders;
    updatedFolders.reserve(folderEntries.size());
    for (const VaultFolderEntry &folder : folderEntries) {
        QVariantMap item;
        item.insert(QStringLiteral("id"), folder.id);
        item.insert(QStringLiteral("name"), folder.name);
        item.insert(QStringLiteral("parentId"), folder.parentId);
        item.insert(QStringLiteral("createdUtc"), folder.createdUtc);
        updatedFolders.append(item);
    }
    if (m_folders != updatedFolders) {
        m_folders = updatedFolders;
        emit foldersChanged();
    }
    return true;
}

/** Create a private folder or nested subfolder in the active vault. */
bool VaultManager::createFolder(const QString &name, const QString &parentId)
{
    clearError();
    if (!isUnlocked() || !m_activeStorage) { setError(QStringLiteral("Unlock a vault before creating folders.")); return false; }
    QString folderId, error;
    if (!m_activeStorage->createFolder(m_masterKey, name, parentId, &folderId, &error)) { setError(error); return false; }
    return refreshFiles();
}

/** Move an encrypted item by changing only its authenticated folder metadata. */
bool VaultManager::moveFileToFolder(const QString &fileId, const QString &folderId)
{
    clearError();
    if (!isUnlocked() || !m_activeStorage) { setError(QStringLiteral("Unlock a vault before organising files.")); return false; }
    QString error;
    if (!m_activeStorage->moveFileToFolder(m_masterKey, fileId, folderId, &error)) { setError(error); return false; }
    return refreshFiles();
}

/** Remove only an empty folder; contents must be moved or deleted first. */
bool VaultManager::removeFolder(const QString &folderId)
{
    clearError();
    if (!isUnlocked() || !m_activeStorage) { setError(QStringLiteral("Unlock a vault before deleting folders.")); return false; }
    QString error;
    if (!m_activeStorage->removeFolder(m_masterKey, folderId, &error)) { setError(error); return false; }
    return refreshFiles();
}

/**
 * Import one regular local file. The encrypted payload and authenticated
 * metadata are committed by VaultStorage; then the complete vault is verified
 * before this method reports success. The source is deliberately preserved.
 */
bool VaultManager::importFile(const QString &sourcePath,
                              const QString &displayName,
                              const QString &mimeType,
                              const QString &category,
                              const QString &folderId)
{
    clearError();
    if (!isUnlocked() || !m_activeStorage) {
        setError(QStringLiteral("Unlock a vault before importing files."));
        return false;
    }

    // Content Hub supplies file URLs, while tests and internal callers may
    // supply ordinary paths. Normalize both forms before checking the source.
    const QUrl sourceUrl = QUrl::fromUserInput(sourcePath);
    const QString localSourcePath = sourceUrl.isLocalFile()
        ? sourceUrl.toLocalFile() : sourcePath;
    const QFileInfo sourceInfo(localSourcePath);
    if (localSourcePath.isEmpty() || sourceInfo.isSymLink() ||
        !sourceInfo.isFile() || !sourceInfo.isReadable() ||
        sourceInfo.canonicalFilePath().isEmpty()) {
        setError(QStringLiteral("Choose a readable, regular file. Symbolic links are not accepted."));
        return false;
    }
    if (displayName.trimmed().isEmpty() || displayName.size() > 255 ||
        mimeType.size() > 255 || category.size() > 80 || folderId.size() > 128) {
        setError(QStringLiteral("The file name or metadata is invalid."));
        return false;
    }

    const QString canonicalSource = sourceInfo.canonicalFilePath();
    QString fileId;
    QString error;
    if (!m_activeStorage->importFile(m_masterKey, canonicalSource,
                                     displayName.trimmed(), mimeType,
                                     category, folderId, &fileId, &error)) {
        setError(error);
        return false;
    }

    // Do not tell the UI that an import is complete until every encrypted
    // payload authenticates and the decrypted byte counts match the index.
    qint64 verifiedFiles = 0;
    qint64 verifiedBytes = 0;
    if (!m_activeStorage->verifyIntegrity(m_masterKey,
                                          &verifiedFiles, &verifiedBytes, &error)) {
        QString rollbackError;
        if (!m_activeStorage->removeFile(m_masterKey, fileId, &rollbackError)) {
            setError(QStringLiteral("Import verification failed (%1). The encrypted copy remains stored as an unverified item (%2).")
                         .arg(error, fileId));
        } else {
            setError(QStringLiteral("Import verification failed; the incomplete import was removed. %1")
                         .arg(error));
        }
        return false;
    }

    if (!refreshFiles()) {
        // The import itself is verified. Keep it stored if only the UI refresh
        // failed; a later refresh can recover the visible list.
        return true;
    }
    return true;
}

/**
 * Remove a single encrypted item from the active vault. The storage layer
 * updates the authenticated encrypted index before removing its payload;
 * refresh the visible metadata only after the operation succeeds.
 */
bool VaultManager::removeImportedFile(const QString &fileId)
{
    clearError();
    if (!isUnlocked() || !m_activeStorage) {
        setError(QStringLiteral("Unlock a vault before deleting files."));
        return false;
    }

    const QString cleanId = fileId.trimmed();
    if (cleanId.isEmpty() || cleanId.size() > 128) {
        setError(QStringLiteral("The selected file identifier is invalid."));
        return false;
    }

    QString error;
    if (!m_activeStorage->removeFile(m_masterKey, cleanId, &error)) {
        setError(error.isEmpty()
            ? QStringLiteral("The encrypted file could not be removed.")
            : error);
        return false;
    }

    return refreshFiles();
}

/**
 * Begin deletion only from the locked vault picker. The confirmation code is
 * generated by libsodium's CSPRNG, held only in memory, and never written to disk.
 */
bool VaultManager::beginVaultDeletion(const QString &vaultId)
{
    clearError();
    cancelVaultDeletion();

    if (isUnlocked()) {
        setError(QStringLiteral("Lock the active vault before removing any vault."));
        return false;
    }
    if (!isValidVaultId(vaultId) || !m_availableVaultIds.contains(vaultId)) {
        setError(QStringLiteral("Select a valid vault to remove."));
        return false;
    }

    const QString vaultsPath = QDir(m_dataDirectory).filePath(QStringLiteral("vaults"));
    const QString vaultPath = QDir(vaultsPath).filePath(vaultId);
    const QFileInfo rootInfo(vaultsPath);
    const QFileInfo vaultInfo(vaultPath);
    if (rootInfo.isSymLink() || !rootInfo.isDir() ||
        vaultInfo.isSymLink() || !vaultInfo.isDir()) {
        setError(QStringLiteral("The selected vault storage path is invalid."));
        return false;
    }
    if (sodium_init() < 0) {
        setError(QStringLiteral("Secure random number generation is unavailable."));
        return false;
    }

    // Uniform sampling avoids modulo bias; leading zeroes are retained.
    const quint32 value = randombytes_uniform(1000000);
    m_deletionPin = QString::number(value).rightJustified(6, QLatin1Char('0'));
    m_pendingDeletionVaultId = vaultId;
    m_deletionPinAttempts = 0;
    emit deletionPinChanged();
    return true;
}

/** Invalidate the one-time PIN whenever the confirmation flow is abandoned. */
void VaultManager::cancelVaultDeletion()
{
    const bool hadConfirmation = !m_deletionPin.isEmpty() ||
                                 !m_pendingDeletionVaultId.isEmpty();
    m_deletionPin.fill(QChar(0));
    m_deletionPin.clear();
    m_pendingDeletionVaultId.clear();
    m_deletionPinAttempts = 0;
    if (hadConfirmation)
        emit deletionPinChanged();
}

/**
 * Confirm and remove a locked vault. The directory is first atomically moved
 * to a hidden tombstone while holding the same lock used by VaultStorage.
 * This prevents discovery or new opens during recursive removal.
 */
bool VaultManager::confirmVaultDeletion(const QString &vaultId, const QString &pin)
{
    clearError();
    if (isUnlocked()) {
        cancelVaultDeletion();
        setError(QStringLiteral("Lock the active vault before removing any vault."));
        return false;
    }
    if (m_pendingDeletionVaultId.isEmpty() ||
        vaultId != m_pendingDeletionVaultId || m_deletionPin.isEmpty()) {
        cancelVaultDeletion();
        setError(QStringLiteral("The deletion confirmation has expired. Start again."));
        return false;
    }

    if (pin.size() != 6 || pin != m_deletionPin) {
        ++m_deletionPinAttempts;
        if (m_deletionPinAttempts >= 3) {
            cancelVaultDeletion();
            setError(QStringLiteral("Too many incorrect PIN attempts. Start the removal process again."));
        } else {
            setError(QStringLiteral("The confirmation PIN is incorrect."));
        }
        return false;
    }

    // A correct code is single-use, even if the filesystem operation fails.
    cancelVaultDeletion();

    if (!isValidVaultId(vaultId)) {
        setError(QStringLiteral("The selected vault identifier is invalid."));
        return false;
    }

    const QString vaultsPath = QDir(m_dataDirectory).filePath(QStringLiteral("vaults"));
    const QString vaultPath = QDir(vaultsPath).filePath(vaultId);
    const QFileInfo rootInfo(vaultsPath);
    const QFileInfo vaultInfo(vaultPath);
    if (rootInfo.isSymLink() || !rootInfo.isDir() ||
        vaultInfo.isSymLink() || !vaultInfo.isDir()) {
        setError(QStringLiteral("The selected vault storage path is invalid."));
        return false;
    }

    // Match VaultStorage's lock path so an in-progress import/export cannot
    // race with deletion. A busy lock leaves the original vault untouched.
    QLockFile vaultLock(vaultPath + QStringLiteral(".lock"));
    vaultLock.setStaleLockTime(30000);
    if (!vaultLock.tryLock(5000)) {
        setError(QStringLiteral("The vault is busy. Wait for its operation to finish and try again."));
        return false;
    }

    const QString tombstoneName = QStringLiteral(".deleting-") +
        QUuid::createUuid().toString(QUuid::WithoutBraces);
    const QString tombstonePath = QDir(vaultsPath).filePath(tombstoneName);
    if (!QDir(vaultsPath).rename(vaultId, tombstoneName)) {
        setError(QStringLiteral("Could not safely detach the vault for deletion."));
        return false;
    }

    // Unlock removes the sibling lock file before the detached directory is
    // recursively deleted. If cleanup fails, the hidden tombstone is not
    // discoverable as a vault and cannot be opened through the normal UI.
    vaultLock.unlock();
    if (!QDir(tombstonePath).removeRecursively()) {
        refreshVaults();
        setError(QStringLiteral("The vault was detached, but some encrypted files could not be removed. Restart and check device storage."));
        return false;
    }

    refreshVaults();
    return true;
}

void VaultManager::clearRecoveryKey()
{
    if (m_recoveryKey.isEmpty())
        return;
    wipeQString(&m_recoveryKey);
    emit recoveryKeyChanged();
}

void VaultManager::setExternalTransferActive(bool active)
{
    if (m_externalTransferActive == active)
        return;
    m_externalTransferActive = active;
    emit externalTransferActiveChanged();
}

void VaultManager::lockVault()
{
    cancelVideoPreviews();
    if (m_externalTransferActive) {
        m_externalTransferActive = false;
        emit externalTransferActiveChanged();
    }
    const bool wasUnlocked = isUnlocked();
    m_masterKey.clear();
    m_activeStorage.reset();
    wipeQString(&m_activeVaultId);
    wipeQString(&m_activeVaultName);
    if (!m_folders.isEmpty()) {
        for (QVariant &value : m_folders) {
            QVariantMap item = value.toMap();
            const QStringList sensitiveFields = {
                QStringLiteral("id"), QStringLiteral("name"),
                QStringLiteral("parentId"), QStringLiteral("createdUtc")
            };
            for (const QString &field : sensitiveFields) {
                QString fieldValue = item.value(field).toString();
                wipeQString(&fieldValue);
                item.insert(field, fieldValue);
            }
            value = item;
        }
        m_folders.clear();
        emit foldersChanged();
    }
    if (!m_files.isEmpty()) {
        // Clear the QML-facing metadata values before releasing this list.
        // Copies already handed to QML cannot be reliably revoked here.
        for (QVariant &value : m_files) {
            QVariantMap item = value.toMap();
            const QStringList sensitiveFields = {
                QStringLiteral("id"), QStringLiteral("name"),
                QStringLiteral("mimeType"), QStringLiteral("category"),
                QStringLiteral("folderId"), QStringLiteral("createdUtc")
            };
            for (const QString &field : sensitiveFields) {
                QString fieldValue = item.value(field).toString();
                wipeQString(&fieldValue);
                item.insert(field, fieldValue);
            }
            value = item;
        }
        m_files.clear();
        emit filesChanged();
    }
    clearRecoveryKey();

    if (wasUnlocked) {
        emit unlockedChanged();
        emit activeVaultChanged();
    }
}

} // namespace Stronghold

{
    if (!isUnlocked() || !m_activeStorage) {
        if (!m_files.isEmpty()) {
            m_files.clear();
            emit filesChanged();
        }
        return false;
    }

    QList<VaultFileEntry> entries;
    QString error;
    if (!m_activeStorage->listFiles(m_masterKey, &entries, &error)) {
        setError(error);
        return false;
    }

    QVariantList updated;
    updated.reserve(entries.size());
    for (const VaultFileEntry &entry : entries) {
        QVariantMap item;
        item.insert(QStringLiteral("id"), entry.id);
        item.insert(QStringLiteral("name"), entry.name);
        item.insert(QStringLiteral("mimeType"), entry.mimeType);
        item.insert(QStringLiteral("category"), entry.category);
        item.insert(QStringLiteral("folderId"), entry.folderId);
        item.insert(QStringLiteral("size"), entry.size);
        item.insert(QStringLiteral("createdUtc"), entry.createdUtc);
        updated.append(item);
    }

    if (m_files != updated) {
        m_files = updated;
        emit filesChanged();
    }
    return true;
}

/**
 * Import one regular local file. The encrypted payload and authenticated
 * metadata are committed by VaultStorage; then the complete vault is verified
 * before this method reports success. The source is deliberately preserved.
 */
bool VaultManager::importFile(const QString &sourcePath,
                              const QString &displayName,
                              const QString &mimeType,
                              const QString &category,
                              const QString &folderId)
{
    clearError();
    if (!isUnlocked() || !m_activeStorage) {
        setError(QStringLiteral("Unlock a vault before importing files."));
        return false;
    }

    // Content Hub supplies file URLs, while tests and internal callers may
    // supply ordinary paths. Normalize both forms before checking the source.
    const QUrl sourceUrl = QUrl::fromUserInput(sourcePath);
    const QString localSourcePath = sourceUrl.isLocalFile()
        ? sourceUrl.toLocalFile() : sourcePath;
    const QFileInfo sourceInfo(localSourcePath);
    if (localSourcePath.isEmpty() || sourceInfo.isSymLink() ||
        !sourceInfo.isFile() || !sourceInfo.isReadable() ||
        sourceInfo.canonicalFilePath().isEmpty()) {
        setError(QStringLiteral("Choose a readable, regular file. Symbolic links are not accepted."));
        return false;
    }
    if (displayName.trimmed().isEmpty() || displayName.size() > 255 ||
        mimeType.size() > 255 || category.size() > 80 || folderId.size() > 128) {
        setError(QStringLiteral("The file name or metadata is invalid."));
        return false;
    }

    const QString canonicalSource = sourceInfo.canonicalFilePath();
    QString fileId;
    QString error;
    if (!m_activeStorage->importFile(m_masterKey, canonicalSource,
                                     displayName.trimmed(), mimeType,
                                     category, folderId, &fileId, &error)) {
        setError(error);
        return false;
    }

    // Do not tell the UI that an import is complete until every encrypted
    // payload authenticates and the decrypted byte counts match the index.
    qint64 verifiedFiles = 0;
    qint64 verifiedBytes = 0;
    if (!m_activeStorage->verifyIntegrity(m_masterKey,
                                          &verifiedFiles, &verifiedBytes, &error)) {
        QString rollbackError;
        if (!m_activeStorage->removeFile(m_masterKey, fileId, &rollbackError)) {
            setError(QStringLiteral("Import verification failed (%1). The encrypted copy remains stored as an unverified item (%2).")
                         .arg(error, fileId));
        } else {
            setError(QStringLiteral("Import verification failed; the incomplete import was removed. %1")
                         .arg(error));
        }
        return false;
    }

    if (!refreshFiles()) {
        // The import itself is verified. Keep it stored if only the UI refresh
        // failed; a later refresh can recover the visible list.
        return true;
    }
    return true;
}

/**
 * Remove a single encrypted item from the active vault. The storage layer
 * updates the authenticated encrypted index before removing its payload;
 * refresh the visible metadata only after the operation succeeds.
 */
bool VaultManager::removeImportedFile(const QString &fileId)
{
    clearError();
    if (!isUnlocked() || !m_activeStorage) {
        setError(QStringLiteral("Unlock a vault before deleting files."));
        return false;
    }

    const QString cleanId = fileId.trimmed();
    if (cleanId.isEmpty() || cleanId.size() > 128) {
        setError(QStringLiteral("The selected file identifier is invalid."));
        return false;
    }

    QString error;
    if (!m_activeStorage->removeFile(m_masterKey, cleanId, &error)) {
        setError(error.isEmpty()
            ? QStringLiteral("The encrypted file could not be removed.")
            : error);
        return false;
    }

    return refreshFiles();
}

/**
 * Begin deletion only from the locked vault picker. The confirmation code is
 * generated by libsodium's CSPRNG, held only in memory, and never written to disk.
 */
bool VaultManager::beginVaultDeletion(const QString &vaultId)
{
    clearError();
    cancelVaultDeletion();

    if (isUnlocked()) {
        setError(QStringLiteral("Lock the active vault before removing any vault."));
        return false;
    }
    if (!isValidVaultId(vaultId) || !m_availableVaultIds.contains(vaultId)) {
        setError(QStringLiteral("Select a valid vault to remove."));
        return false;
    }

    const QString vaultsPath = QDir(m_dataDirectory).filePath(QStringLiteral("vaults"));
    const QString vaultPath = QDir(vaultsPath).filePath(vaultId);
    const QFileInfo rootInfo(vaultsPath);
    const QFileInfo vaultInfo(vaultPath);
    if (rootInfo.isSymLink() || !rootInfo.isDir() ||
        vaultInfo.isSymLink() || !vaultInfo.isDir()) {
        setError(QStringLiteral("The selected vault storage path is invalid."));
        return false;
    }
    if (sodium_init() < 0) {
        setError(QStringLiteral("Secure random number generation is unavailable."));
        return false;
    }

    // Uniform sampling avoids modulo bias; leading zeroes are retained.
    const quint32 value = randombytes_uniform(1000000);
    m_deletionPin = QString::number(value).rightJustified(6, QLatin1Char('0'));
    m_pendingDeletionVaultId = vaultId;
    m_deletionPinAttempts = 0;
    emit deletionPinChanged();
    return true;
}

/** Invalidate the one-time PIN whenever the confirmation flow is abandoned. */
void VaultManager::cancelVaultDeletion()
{
    const bool hadConfirmation = !m_deletionPin.isEmpty() ||
                                 !m_pendingDeletionVaultId.isEmpty();
    m_deletionPin.fill(QChar(0));
    m_deletionPin.clear();
    m_pendingDeletionVaultId.clear();
    m_deletionPinAttempts = 0;
    if (hadConfirmation)
        emit deletionPinChanged();
}

/**
 * Confirm and remove a locked vault. The directory is first atomically moved
 * to a hidden tombstone while holding the same lock used by VaultStorage.
 * This prevents discovery or new opens during recursive removal.
 */
bool VaultManager::confirmVaultDeletion(const QString &vaultId, const QString &pin)
{
    clearError();
    if (isUnlocked()) {
        cancelVaultDeletion();
        setError(QStringLiteral("Lock the active vault before removing any vault."));
        return false;
    }
    if (m_pendingDeletionVaultId.isEmpty() ||
        vaultId != m_pendingDeletionVaultId || m_deletionPin.isEmpty()) {
        cancelVaultDeletion();
        setError(QStringLiteral("The deletion confirmation has expired. Start again."));
        return false;
    }

    if (pin.size() != 6 || pin != m_deletionPin) {
        ++m_deletionPinAttempts;
        if (m_deletionPinAttempts >= 3) {
            cancelVaultDeletion();
            setError(QStringLiteral("Too many incorrect PIN attempts. Start the removal process again."));
        } else {
            setError(QStringLiteral("The confirmation PIN is incorrect."));
        }
        return false;
    }

    // A correct code is single-use, even if the filesystem operation fails.
    cancelVaultDeletion();

    if (!isValidVaultId(vaultId)) {
        setError(QStringLiteral("The selected vault identifier is invalid."));
        return false;
    }

    const QString vaultsPath = QDir(m_dataDirectory).filePath(QStringLiteral("vaults"));
    const QString vaultPath = QDir(vaultsPath).filePath(vaultId);
    const QFileInfo rootInfo(vaultsPath);
    const QFileInfo vaultInfo(vaultPath);
    if (rootInfo.isSymLink() || !rootInfo.isDir() ||
        vaultInfo.isSymLink() || !vaultInfo.isDir()) {
        setError(QStringLiteral("The selected vault storage path is invalid."));
        return false;
    }

    // Match VaultStorage's lock path so an in-progress import/export cannot
    // race with deletion. A busy lock leaves the original vault untouched.
    QLockFile vaultLock(vaultPath + QStringLiteral(".lock"));
    vaultLock.setStaleLockTime(30000);
    if (!vaultLock.tryLock(5000)) {
        setError(QStringLiteral("The vault is busy. Wait for its operation to finish and try again."));
        return false;
    }

    const QString tombstoneName = QStringLiteral(".deleting-") +
        QUuid::createUuid().toString(QUuid::WithoutBraces);
    const QString tombstonePath = QDir(vaultsPath).filePath(tombstoneName);
    if (!QDir(vaultsPath).rename(vaultId, tombstoneName)) {
        setError(QStringLiteral("Could not safely detach the vault for deletion."));
        return false;
    }

    // Unlock removes the sibling lock file before the detached directory is
    // recursively deleted. If cleanup fails, the hidden tombstone is not
    // discoverable as a vault and cannot be opened through the normal UI.
    vaultLock.unlock();
    if (!QDir(tombstonePath).removeRecursively()) {
        refreshVaults();
        setError(QStringLiteral("The vault was detached, but some encrypted files could not be removed. Restart and check device storage."));
        return false;
    }

    refreshVaults();
    return true;
}

void VaultManager::clearRecoveryKey()
{
    if (m_recoveryKey.isEmpty())
        return;
    wipeQString(&m_recoveryKey);
    emit recoveryKeyChanged();
}

void VaultManager::setExternalTransferActive(bool active)
{
    if (m_externalTransferActive == active)
        return;
    m_externalTransferActive = active;
    emit externalTransferActiveChanged();
}

void VaultManager::lockVault()
{
    if (m_externalTransferActive) {
        m_externalTransferActive = false;
        emit externalTransferActiveChanged();
    }
    const bool wasUnlocked = isUnlocked();
    m_masterKey.clear();
    m_activeStorage.reset();
    wipeQString(&m_activeVaultId);
    wipeQString(&m_activeVaultName);
    if (!m_files.isEmpty()) {
        // Clear the QML-facing metadata values before releasing this list.
        // Copies already handed to QML cannot be reliably revoked here.
        for (QVariant &value : m_files) {
            QVariantMap item = value.toMap();
            const QStringList sensitiveFields = {
                QStringLiteral("id"), QStringLiteral("name"),
                QStringLiteral("mimeType"), QStringLiteral("category"),
                QStringLiteral("folderId"), QStringLiteral("createdUtc")
            };
            for (const QString &field : sensitiveFields) {
                QString fieldValue = item.value(field).toString();
                wipeQString(&fieldValue);
                item.insert(field, fieldValue);
            }
            value = item;
        }
        m_files.clear();
        emit filesChanged();
    }
    clearRecoveryKey();

    if (wasUnlocked) {
        emit unlockedChanged();
        emit activeVaultChanged();
    }
}

} // namespace Stronghold
