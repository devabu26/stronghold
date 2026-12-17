/*
 * Stronghold encrypted vault storage.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include "CryptoManager.h"

#include <QByteArray>
#include <QList>
#include <QMutex>
#include <QString>
#include <functional>
#include <memory>

namespace Stronghold {

/**
 * Decrypted metadata for one stored file. These values exist in memory only
 * while the vault is unlocked; the on-disk index is authenticated ciphertext.
 */
struct VaultFolderEntry
{
    QString id;
    QString name;
    QString parentId;
    QString category;
    QString color;
    QString createdUtc;
};

struct VaultFileEntry
{
    QString id;
    QString name;
    QString mimeType;
    QString category;
    QString folderId;
    qint64 size = 0;
    QString createdUtc;
};

/**
 * File-backed encrypted vault storage.
 *
 * The caller chooses a private application-data directory and supplies the
 * unlocked vault master key for every operation. File contents use the
 * CryptoManager streaming format; the complete index is an authenticated
 * encrypted record. Original filenames are never used as disk paths.
 *
 * createNew() and openExisting() are intentionally separate: a missing or
 * unauthenticatable index must never be interpreted as an empty existing vault.
 */
class VaultStorage final
{
public:
    explicit VaultStorage(const QString &vaultDirectory);

    bool createNew(const SecureKey &masterKey, QString *error = nullptr);
    bool createNew(const SecureKey &masterKey, const QString &vaultName,
                   QString *error = nullptr);
    bool readVaultName(const SecureKey &masterKey, QString *vaultName,
                       QString *error = nullptr) const;
    bool openExisting(const SecureKey &masterKey, QString *error = nullptr);

    bool importFile(const SecureKey &masterKey,
                    const QString &sourcePath,
                    const QString &displayName,
                    const QString &mimeType,
                    const QString &category,
                    const QString &folderId,
                    QString *fileId,
                    QString *error = nullptr,
                    const std::function<void(qint64)> &progress = {});

    /** Encrypt a sequential input stream directly into the vault without plaintext staging files. */
    bool importFileFromDevice(const SecureKey &masterKey,
                              QIODevice *source,
                              qint64 sourceSize,
                              const QString &displayName,
                              const QString &mimeType,
                              const QString &category,
                              const QString &folderId,
                              QString *fileId,
                              QString *error = nullptr,
                              const std::function<void(qint64)> &progress = {});

    /** Decrypt an authenticated range directly from an encrypted payload. */
    bool readFileRange(const SecureKey &masterKey, const QString &fileId,
                       qint64 offset, qint64 length, QByteArray *plaintext,
                       QString *error = nullptr) const;

    /**
     * Playback fast path. The caller supplies the plaintext size from the
     * authenticated in-memory vault index, avoiding a full index reload and
     * whole-vault file scan for every media chunk.
     */
    bool readFileRangeKnownSize(const SecureKey &masterKey, const QString &fileId,
                                qint64 plaintextSize, qint64 offset, qint64 length,
                                QByteArray *plaintext,
                                QString *error = nullptr) const;

    /** A session-scoped read-only handle to one authenticated encrypted media payload. */
    class PlaybackFile final
    {
    public:
        ~PlaybackFile();
        bool readRange(qint64 offset, qint64 length,
                       QByteArray *plaintext, QString *error = nullptr);
        qint64 plaintextSize() const { return m_plaintextSize; }

    private:
        friend class VaultStorage;
        PlaybackFile(int fileDescriptor, qint64 encryptedSize,
                     const QString &fileId, qint64 plaintextSize);
        int m_fileDescriptor = -1;
        qint64 m_encryptedSize = 0;
        QString m_fileId;
        qint64 m_plaintextSize = 0;
        std::shared_ptr<const StreamRangeSession> m_rangeSession;
    };

    std::unique_ptr<PlaybackFile> openPlaybackFile(
        const SecureKey &masterKey, const QString &fileId, qint64 plaintextSize,
        QString *error = nullptr) const;

    /** Store a small JPEG thumbnail as an independently authenticated encrypted sidecar. */
    bool writeFileThumbnail(const SecureKey &masterKey, const QString &fileId,
                            const QByteArray &jpegData, QString *error = nullptr);
    /** Read and authenticate a previously stored encrypted thumbnail. */
    bool readFileThumbnail(const SecureKey &masterKey, const QString &fileId,
                           QByteArray *jpegData, QString *error = nullptr) const;

    /** Decrypt one payload into a caller-owned memory buffer for transient preview decoding. */
    bool readFileToMemory(const SecureKey &masterKey, const QString &fileId,
                          QByteArray *plaintext, QString *error = nullptr) const;

    bool exportFile(const SecureKey &masterKey,
                    const QString &fileId,
                    const QString &destinationPath,
                    QString *error = nullptr);

    bool listFiles(const SecureKey &masterKey,
                   QList<VaultFileEntry> *entries,
                   QString *error = nullptr) const;

    bool listFolders(const SecureKey &masterKey, QList<VaultFolderEntry> *folders,
                     QString *error = nullptr) const;
    bool createFolder(const SecureKey &masterKey, const QString &name,
                      const QString &parentId, const QString &category,
                      QString *folderId, QString *error = nullptr);
    bool setFolderColor(const SecureKey &masterKey, const QString &folderId,
                        const QString &color, QString *error = nullptr);
    bool moveFileToFolder(const SecureKey &masterKey, const QString &fileId,
                          const QString &folderId, QString *error = nullptr);
    /** Rename a file by updating its authenticated encrypted-index metadata. */
    bool renameFile(const SecureKey &masterKey, const QString &fileId,
                    const QString &newName, QString *error = nullptr);
    /** Rename a folder by updating its authenticated encrypted-index metadata. */
    bool renameFolder(const SecureKey &masterKey, const QString &folderId,
                      const QString &newName, QString *error = nullptr);
    /** Move a folder and its entire subtree without changing file payloads. */
    bool moveFolderToFolder(const SecureKey &masterKey, const QString &folderId,
                            const QString &parentId, QString *error = nullptr);
    bool removeFolder(const SecureKey &masterKey, const QString &folderId,
                      QString *error = nullptr);

    bool removeFile(const SecureKey &masterKey,
                    const QString &fileId,
                    QString *error = nullptr);

    /**
     * Authenticate every encrypted payload without exporting plaintext.
     * The optional counters are written only after the entire vault verifies.
     */
    /** Authenticate one encrypted payload without scanning other vault files. */
    bool verifyFileIntegrity(const SecureKey &masterKey, const QString &fileId,
                             qint64 expectedPlaintextSize,
                             QString *error = nullptr) const;

    bool verifyIntegrity(const SecureKey &masterKey,
                         qint64 *verifiedFiles = nullptr,
                         qint64 *verifiedBytes = nullptr,
                         QString *error = nullptr,
                         const std::function<void(qint64, qint64)> &progress = {}) const;


private:
    bool loadIndex(const SecureKey &masterKey,
                  QList<VaultFileEntry> *entries,
                  QString *error) const;
    bool saveIndex(const SecureKey &masterKey,
                   const QList<VaultFileEntry> &entries,
                   QString *error) const;
    bool validateIndexedFiles(const QList<VaultFileEntry> &entries,
                              QString *error) const;
    bool recoverOrphanedFiles(const QList<VaultFileEntry> &entries,
                              QString *error) const;
    QString indexPath() const;
    QString dataPath(const QString &fileId) const;
    static bool validFileId(const QString &fileId);

    QString m_vaultDirectory;
    // Loaded from and saved only inside the authenticated encrypted index.
    mutable QString m_vaultName;
    mutable QList<VaultFolderEntry> m_folders;
};

} // namespace Stronghold
