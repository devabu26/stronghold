/*
 * Stronghold encrypted vault storage.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "VaultStorage.h"

#include <QBuffer>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QHash>
#include <QIODevice>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLockFile>
#include <QSaveFile>
#include <QSet>
#include <limits>

#include <fcntl.h>
#include <cerrno>
#include <sys/stat.h>
#include <unistd.h>

#include <sodium.h>
#include <QUuid>

namespace Stronghold {
namespace {

const char IndexContext[] = "STRHMETA";
const char FileContext[] = "STRHFILE";
const char ThumbnailContext[] = "STRHTHMB";
const qint64 MaximumThumbnailBytes = 512 * 1024;
const char IndexAssociatedData[] = "Stronghold/v1/encrypted-index";
const char IndexFileName[] = ".stronghold-index";
const int LockTimeoutMs = 5000;
// Bound attacker-controlled index input before allocating or parsing JSON.
const qint64 MaximumIndexBytes = 64 * 1024 * 1024;
const int MaximumIndexEntries = 100000;
const int MaximumFileNameChars = 255;
const int MaximumMimeTypeChars = 255;
const int MaximumCategoryChars = 80;
const int MaximumFolderIdChars = 128;
const int MaximumFolderNameChars = 255;

void setError(QString *error, const QString &message)
{
    if (error)
        *error = message;
}

/**
 * Seekable QIODevice adapter backed by positional reads. Each instance has
 * its own logical cursor while pread() leaves the retained file descriptor's
 * shared kernel offset untouched, allowing playback workers to read in
 * parallel without serialising on a QFile seek/read mutex.
 */
class PositionalReadDevice final : public QIODevice
{
public:
    PositionalReadDevice(int fileDescriptor, qint64 fileSize)
        : m_fileDescriptor(fileDescriptor), m_fileSize(fileSize)
    {
        open(QIODevice::ReadOnly | QIODevice::Unbuffered);
    }

    bool isSequential() const override { return false; }
    qint64 size() const override { return m_fileSize; }

protected:
    qint64 readData(char *data, qint64 maximumSize) override
    {
        if (!data || maximumSize <= 0 || m_fileDescriptor < 0)
            return 0;
        const qint64 offset = pos();
        if (offset < 0 || offset >= m_fileSize)
            return 0;
        const qint64 bounded = qMin(maximumSize, m_fileSize - offset);
        const size_t request = static_cast<size_t>(qMin<qint64>(bounded,
            static_cast<qint64>(std::numeric_limits<ssize_t>::max())));
        ssize_t count;
        do {
            count = ::pread(m_fileDescriptor, data, request,
                            static_cast<off_t>(offset));
        } while (count < 0 && errno == EINTR);
        return count < 0 ? -1 : static_cast<qint64>(count);
    }

    qint64 writeData(const char *, qint64) override { return -1; }

private:
    int m_fileDescriptor = -1;
    qint64 m_fileSize = 0;
};

bool restrictDirectoryPermissions(const QString &path, QString *error)
{
    if (QFileInfo(path).isSymLink()) {
        setError(error, QStringLiteral("The vault directory must not be a symbolic link."));
        return false;
    }
    const QFile::Permissions permissions = QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner;
    if (!QFile::setPermissions(path, permissions)) {
        setError(error, QStringLiteral("Could not restrict vault directory permissions."));
        return false;
    }
    return true;
}

QJsonObject folderToJson(const VaultFolderEntry &folder)
{
    QJsonObject object;
    object.insert(QStringLiteral("id"), folder.id);
    object.insert(QStringLiteral("name"), folder.name);
    object.insert(QStringLiteral("parent_id"), folder.parentId);
    object.insert(QStringLiteral("category"), folder.category);
    if (!folder.color.isEmpty())
        object.insert(QStringLiteral("color"), folder.color);
    object.insert(QStringLiteral("created_utc"), folder.createdUtc);
    return object;
}

bool folderFromJson(const QJsonValue &value, VaultFolderEntry *folder)
{
    if (!value.isObject() || !folder)
        return false;
    const QJsonObject object = value.toObject();
    const QString id = object.value(QStringLiteral("id")).toString();
    const QString name = object.value(QStringLiteral("name")).toString();
    const QString parentId = object.value(QStringLiteral("parent_id")).toString();
    const QString category = object.value(QStringLiteral("category")).toString();
    const QString color = object.value(QStringLiteral("color")).toString();
    const QString createdUtc = object.value(QStringLiteral("created_utc")).toString();
    if (!object.value(QStringLiteral("id")).isString() ||
        !object.value(QStringLiteral("name")).isString() ||
        !object.value(QStringLiteral("parent_id")).isString() ||
        (object.contains(QStringLiteral("category")) &&
         !object.value(QStringLiteral("category")).isString()) ||
        (object.contains(QStringLiteral("color")) &&
         (!object.value(QStringLiteral("color")).isString() ||
          (color.size() != 0 && color.size() != 7))) ||
        !object.value(QStringLiteral("created_utc")).isString() ||
        QUuid(id).isNull() || QUuid(id).toString(QUuid::WithoutBraces) != id ||
        name.trimmed().isEmpty() || name.size() > MaximumFolderNameChars ||
        (!parentId.isEmpty() && (QUuid(parentId).isNull() ||
         QUuid(parentId).toString(QUuid::WithoutBraces) != parentId)) ||
        createdUtc.size() > 64)
        return false;
    folder->id = id;
    folder->name = name;
    folder->parentId = parentId;
    if (!color.isEmpty()) {
        if (color.at(0) != QLatin1Char('#'))
            return false;
        for (int i = 1; i < color.size(); ++i) {
            const QChar ch = color.at(i);
            if (!((ch >= QLatin1Char('0') && ch <= QLatin1Char('9')) ||
                  (ch >= QLatin1Char('a') && ch <= QLatin1Char('f')) ||
                  (ch >= QLatin1Char('A') && ch <= QLatin1Char('F'))))
                return false;
        }
    }
    folder->category = category;
    folder->color = color;
    folder->createdUtc = createdUtc;
    return true;
}

QJsonObject entryToJson(const VaultFileEntry &entry)
{
    QJsonObject object;
    object.insert(QStringLiteral("id"), entry.id);
    object.insert(QStringLiteral("name"), entry.name);
    object.insert(QStringLiteral("mime_type"), entry.mimeType);
    object.insert(QStringLiteral("category"), entry.category);
    object.insert(QStringLiteral("folder_id"), entry.folderId);
    object.insert(QStringLiteral("size"), QString::number(entry.size));
    object.insert(QStringLiteral("created_utc"), entry.createdUtc);
    return object;
}

bool entryFromJson(const QJsonValue &value, VaultFileEntry *entry)
{
    if (!value.isObject() || !entry)
        return false;

    const QJsonObject object = value.toObject();
    const QString id = object.value(QStringLiteral("id")).toString();
    const QString name = object.value(QStringLiteral("name")).toString();
    bool sizeOk = false;
    const qint64 size = object.value(QStringLiteral("size")).toString().toLongLong(&sizeOk);

    if (QUuid(id).isNull() || QUuid(id).toString(QUuid::WithoutBraces) != id ||
        name.isEmpty() || name.size() > MaximumFileNameChars ||
        !sizeOk || size < 0 ||
        !object.value(QStringLiteral("mime_type")).isString() ||
        object.value(QStringLiteral("mime_type")).toString().size() > MaximumMimeTypeChars ||
        !object.value(QStringLiteral("category")).isString() ||
        object.value(QStringLiteral("category")).toString().size() > MaximumCategoryChars ||
        !object.value(QStringLiteral("folder_id")).isString() ||
        object.value(QStringLiteral("folder_id")).toString().size() > MaximumFolderIdChars ||
        !object.value(QStringLiteral("created_utc")).isString() ||
        object.value(QStringLiteral("created_utc")).toString().size() > 64)
        return false;

    entry->id = id;
    entry->name = name;
    entry->mimeType = object.value(QStringLiteral("mime_type")).toString();
    entry->category = object.value(QStringLiteral("category")).toString();
    entry->folderId = object.value(QStringLiteral("folder_id")).toString();
    entry->size = size;
    entry->createdUtc = object.value(QStringLiteral("created_utc")).toString();
    return true;
}

/**
 * Write-only sink used by integrity verification. Authenticated plaintext is
 * counted and immediately discarded; it is never buffered or written to disk.
 */
class CountingSink final : public QIODevice
{
public:
    CountingSink() { open(QIODevice::WriteOnly | QIODevice::Unbuffered); }

    qint64 bytesWritten() const { return m_bytesWritten; }

protected:
    qint64 readData(char *, qint64) override { return -1; }

    qint64 writeData(const char *, qint64 length) override
    {
        if (length < 0 || length > std::numeric_limits<qint64>::max() - m_bytesWritten)
            return -1;
        m_bytesWritten += length;
        return length;
    }

private:
    qint64 m_bytesWritten = 0;
};

} // namespace

VaultStorage::VaultStorage(const QString &vaultDirectory)
    : m_vaultDirectory(QDir::cleanPath(QFileInfo(vaultDirectory).absoluteFilePath()))
{
}

QString VaultStorage::indexPath() const
{
    return QDir(m_vaultDirectory).filePath(QLatin1String(IndexFileName));
}

QString VaultStorage::dataPath(const QString &fileId) const
{
    return QDir(m_vaultDirectory).filePath(fileId + QStringLiteral(".shs"));
}

bool VaultStorage::validFileId(const QString &fileId)
{
    return !QUuid(fileId).isNull() &&
           QUuid(fileId).toString(QUuid::WithoutBraces) == fileId;
}

bool VaultStorage::createNew(const SecureKey &masterKey, QString *error)
{
    return createNew(masterKey, QString(), error);
}

bool VaultStorage::createNew(const SecureKey &masterKey, const QString &vaultName,
                             QString *error)
{
    if (!masterKey.isValid()) {
        setError(error, QStringLiteral("The vault key is not valid."));
        return false;
    }

    if (QFileInfo(m_vaultDirectory).isSymLink()) {
        setError(error, QStringLiteral("The vault directory must not be a symbolic link."));
        return false;
    }
    QDir directory(m_vaultDirectory);
    if (!directory.exists() && !QDir().mkpath(m_vaultDirectory)) {
        setError(error, QStringLiteral("Could not create the vault directory."));
        return false;
    }
    QLockFile lock(m_vaultDirectory + QStringLiteral(".lock"));
    lock.setStaleLockTime(30000);
    if (!lock.tryLock(LockTimeoutMs)) {
        setError(error, QStringLiteral("The vault is busy or its storage lock is unavailable."));
        return false;
    }
    if (!restrictDirectoryPermissions(m_vaultDirectory, error))
        return false;
    if (vaultName.size() > 80) {
        setError(error, QStringLiteral("The vault name must not exceed 80 characters."));
        return false;
    }
    if (!directory.entryList(QDir::AllEntries | QDir::NoDotAndDotDot).isEmpty()) {
        setError(error, QStringLiteral("The vault directory is not empty."));
        return false;
    }
    // Refuse to overwrite any existing index, even if it is damaged.
    if (QFile::exists(indexPath())) {
        setError(error, QStringLiteral("A vault index already exists."));
        return false;
    }

    m_vaultName = vaultName.trimmed();
    m_folders.clear();
    if (!saveIndex(masterKey, QList<VaultFileEntry>(), error)) {
        m_vaultName.clear();
        return false;
    }
    return true;
}

bool VaultStorage::readVaultName(const SecureKey &masterKey, QString *vaultName,
                                 QString *error) const
{
    if (!vaultName) {
        setError(error, QStringLiteral("A vault-name output value is required."));
        return false;
    }
    QLockFile lock(m_vaultDirectory + QStringLiteral(".lock"));
    lock.setStaleLockTime(30000);
    if (!lock.tryLock(LockTimeoutMs)) {
        setError(error, QStringLiteral("The vault is busy or its storage lock is unavailable."));
        return false;
    }
    QList<VaultFileEntry> entries;
    if (!loadIndex(masterKey, &entries, error))
        return false;
    *vaultName = m_vaultName;
    return true;
}

bool VaultStorage::openExisting(const SecureKey &masterKey, QString *error)
{
    if (!masterKey.isValid()) {
        setError(error, QStringLiteral("The vault key is not valid."));
        return false;
    }
    if (!QFileInfo(indexPath()).isFile() || QFileInfo(indexPath()).isSymLink()) {
        setError(error, QStringLiteral("The vault index is missing."));
        return false;
    }

    QLockFile lock(m_vaultDirectory + QStringLiteral(".lock"));
    lock.setStaleLockTime(30000);
    if (!lock.tryLock(LockTimeoutMs)) {
        setError(error, QStringLiteral("The vault is busy or its storage lock is unavailable."));
        return false;
    }
    if (!restrictDirectoryPermissions(m_vaultDirectory, error))
        return false;

    QList<VaultFileEntry> entries;
    if (!loadIndex(masterKey, &entries, error) ||
        !validateIndexedFiles(entries, error))
        return false;
    return recoverOrphanedFiles(entries, error);
}

bool VaultStorage::loadIndex(const SecureKey &masterKey,
                             QList<VaultFileEntry> *entries,
                             QString *error) const
{
    if (!entries || !masterKey.isValid()) {
        setError(error, QStringLiteral("Invalid vault key or output list."));
        return false;
    }

    const QFileInfo indexInfo(indexPath());
    if (indexInfo.isSymLink() || !indexInfo.isFile() ||
        indexInfo.size() <= 0 || indexInfo.size() > MaximumIndexBytes) {
        setError(error, QStringLiteral("The vault index is missing, invalid, or too large."));
        return false;
    }

    QFile file(indexPath());
    if (!file.open(QIODevice::ReadOnly)) {
        setError(error, QStringLiteral("Could not read the vault index."));
        return false;
    }
    // Read at most the limit plus one byte in case the file grows after stat.
    const QByteArray sealed = file.read(MaximumIndexBytes + 1);
    file.close();
    if (sealed.isEmpty() || sealed.size() > MaximumIndexBytes) {
        setError(error, QStringLiteral("The vault index exceeds the permitted size."));
        return false;
    }

    QByteArray plaintext;
    if (!CryptoManager::decryptRecord(masterKey, QByteArray(IndexContext, 8),
                                      QByteArray(IndexAssociatedData), sealed,
                                      &plaintext, error))
        return false;

    QJsonParseError parseError;
    const QJsonDocument document = QJsonDocument::fromJson(plaintext, &parseError);
    sodium_memzero(plaintext.data(), static_cast<size_t>(plaintext.size()));
    if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
        setError(error, QStringLiteral("The decrypted vault index is malformed."));
        return false;
    }

    const QJsonObject root = document.object();
    const int indexVersion = root.value(QStringLiteral("version")).toInt(-1);
    if (root.value(QStringLiteral("format")).toString() != QStringLiteral("stronghold-index") ||
        (indexVersion != 1 && indexVersion != 2 && indexVersion != 3) ||
        !root.value(QStringLiteral("entries")).isArray() ||
        (indexVersion >= 2 && !root.value(QStringLiteral("folders")).isArray()) ||
        (root.contains(QStringLiteral("vault_name")) &&
         !root.value(QStringLiteral("vault_name")).isString())) {
        setError(error, QStringLiteral("Unsupported or invalid vault index."));
        return false;
    }

    QList<VaultFileEntry> parsed;
    QSet<QString> seenIds;
    const QJsonArray array = root.value(QStringLiteral("entries")).toArray();
    if (array.size() > MaximumIndexEntries) {
        setError(error, QStringLiteral("The vault contains too many indexed files."));
        return false;
    }
    for (const QJsonValue &value : array) {
        VaultFileEntry entry;
        if (!entryFromJson(value, &entry) || seenIds.contains(entry.id)) {
            setError(error, QStringLiteral("The vault index contains an invalid entry."));
            return false;
        }
        seenIds.insert(entry.id);
        parsed.append(entry);
    }

    // Version-1 indexes had a folder_id field but no authenticated folder
    // table. Treat any legacy values as root-level placement during migration.
    if (indexVersion == 1) {
        for (VaultFileEntry &entry : parsed)
            entry.folderId.clear();
    }

    QList<VaultFolderEntry> parsedFolders;
    QSet<QString> seenFolderIds;
    const QJsonArray folderArray = indexVersion >= 2
        ? root.value(QStringLiteral("folders")).toArray() : QJsonArray();
    if (folderArray.size() > MaximumIndexEntries) {
        setError(error, QStringLiteral("The vault contains too many folders."));
        return false;
    }
    for (const QJsonValue &value : folderArray) {
        VaultFolderEntry folder;
        if (!folderFromJson(value, &folder) || seenFolderIds.contains(folder.id) ||
            (indexVersion >= 3 &&
             folder.category != QStringLiteral("Photos") &&
             folder.category != QStringLiteral("Videos") &&
             folder.category != QStringLiteral("Documents") &&
             folder.category != QStringLiteral("All"))) {
            setError(error, QStringLiteral("The vault index contains an invalid folder."));
            return false;
        }
        seenFolderIds.insert(folder.id);
        parsedFolders.append(folder);
    }
    QHash<QString, QString> parentById;
    for (const VaultFolderEntry &folder : parsedFolders) {
        if (!folder.parentId.isEmpty() && !seenFolderIds.contains(folder.parentId)) {
            setError(error, QStringLiteral("A folder references a missing parent."));
            return false;
        }
        parentById.insert(folder.id, folder.parentId);
    }
    QSet<QString> validatedFolderIds;
    for (const VaultFolderEntry &folder : parsedFolders) {
        if (validatedFolderIds.contains(folder.id))
            continue;
        QSet<QString> ancestry;
        QString current = folder.id;
        while (!current.isEmpty() && !validatedFolderIds.contains(current)) {
            if (ancestry.contains(current)) {
                setError(error, QStringLiteral("The folder hierarchy contains a cycle."));
                return false;
            }
            ancestry.insert(current);
            current = parentById.value(current);
        }
        validatedFolderIds.unite(ancestry);
    }
    QHash<QString, QString> categoryByFolder;
    for (const VaultFolderEntry &folder : parsedFolders)
        categoryByFolder.insert(folder.id, folder.category);
    for (const VaultFolderEntry &folder : parsedFolders) {
        if (folder.parentId.isEmpty())
            continue;
        const QString parentCategory = categoryByFolder.value(folder.parentId);
        if (indexVersion >= 3 && folder.category != QStringLiteral("All") &&
            parentCategory != QStringLiteral("All") &&
            folder.category != parentCategory) {
            setError(error, QStringLiteral("A nested folder has a category different from its parent."));
            return false;
        }
    }
    for (const VaultFileEntry &entry : parsed) {
        if (!entry.folderId.isEmpty() && !seenFolderIds.contains(entry.folderId)) {
            setError(error, QStringLiteral("A file references a missing folder."));
            return false;
        }
        if (indexVersion >= 3 && !entry.folderId.isEmpty()) {
            const QString folderCategory = categoryByFolder.value(entry.folderId);
            if (folderCategory != QStringLiteral("All") &&
                folderCategory != entry.category) {
                setError(error, QStringLiteral("A file is stored in a folder from another category."));
                return false;
            }
        }
    }

    // Version-2 folders had no category. Infer a category from every file
    // below each folder; mixed or empty legacy folders remain visible as "All".
    if (indexVersion < 3) {
        QHash<QString, QSet<QString>> categoriesByFolder;
        QHash<QString, QString> parentByIdForMigration;
        for (const VaultFolderEntry &folder : parsedFolders)
            parentByIdForMigration.insert(folder.id, folder.parentId);
        for (const VaultFileEntry &entry : parsed) {
            QString current = entry.folderId;
            const QString inferredCategory =
                (entry.category == QStringLiteral("Photos") ||
                 entry.category == QStringLiteral("Videos") ||
                 entry.category == QStringLiteral("Documents"))
                    ? entry.category : QStringLiteral("All");
            while (!current.isEmpty()) {
                categoriesByFolder[current].insert(inferredCategory);
                current = parentByIdForMigration.value(current);
            }
        }
        for (VaultFolderEntry &folder : parsedFolders) {
            const QSet<QString> categories = categoriesByFolder.value(folder.id);
            folder.category = categories.size() == 1
                    ? *categories.constBegin() : QStringLiteral("All");
        }
    }
    m_folders = parsedFolders;
    m_vaultName = root.value(QStringLiteral("vault_name")).toString();
    *entries = parsed;
    return true;
}

bool VaultStorage::saveIndex(const SecureKey &masterKey,
                             const QList<VaultFileEntry> &entries,
                             QString *error) const
{
    QJsonArray array;
    for (const VaultFileEntry &entry : entries)
        array.append(entryToJson(entry));

    QJsonArray folderArray;
    for (const VaultFolderEntry &folder : m_folders)
        folderArray.append(folderToJson(folder));

    QJsonObject root;
    root.insert(QStringLiteral("format"), QStringLiteral("stronghold-index"));
    root.insert(QStringLiteral("version"), 3);
    root.insert(QStringLiteral("vault_name"), m_vaultName);
    root.insert(QStringLiteral("entries"), array);
    root.insert(QStringLiteral("folders"), folderArray);

    QByteArray plaintext = QJsonDocument(root).toJson(QJsonDocument::Compact);
    QByteArray sealed;
    const bool encrypted = CryptoManager::encryptRecord(
        masterKey, QByteArray(IndexContext, 8), QByteArray(IndexAssociatedData),
        plaintext, &sealed, error);
    sodium_memzero(plaintext.data(), static_cast<size_t>(plaintext.size()));
    if (!encrypted)
        return false;

    QSaveFile file(indexPath());
    if (!file.open(QIODevice::WriteOnly)) {
        sodium_memzero(sealed.data(), static_cast<size_t>(sealed.size()));
        setError(error, QStringLiteral("Could not create the encrypted vault index."));
        return false;
    }
    const bool permissionsSet = file.setPermissions(QFile::ReadOwner | QFile::WriteOwner);
    const bool written = permissionsSet && file.write(sealed) == sealed.size();
    sodium_memzero(sealed.data(), static_cast<size_t>(sealed.size()));
    if (!written || !file.commit()) {
        file.cancelWriting();
        setError(error, QStringLiteral("Could not commit the encrypted vault index."));
        return false;
    }
    return true;
}

bool VaultStorage::validateIndexedFiles(const QList<VaultFileEntry> &entries,
                                         QString *error) const
{
    for (const VaultFileEntry &entry : entries) {
        const QFileInfo info(dataPath(entry.id));
        if (!info.isFile() || info.isSymLink()) {
            setError(error, QStringLiteral("An indexed encrypted file is missing or invalid."));
            return false;
        }
    }
    return true;
}

bool VaultStorage::recoverOrphanedFiles(const QList<VaultFileEntry> &entries,
                                        QString *error) const
{
    // Imports publish encrypted data before the index. Deletions publish the
    // index before removing data. A crash in either gap leaves a safe orphan.
    QSet<QString> referenced;
    for (const VaultFileEntry &entry : entries)
        referenced.insert(entry.id);

    // Thumbnail sidecars follow the same UUID ownership as their originals.
    // Remove abandoned sidecars after a crash between thumbnail creation and
    // index publication, while preserving unrelated files in the vault folder.
    const QStringList patterns = {
        QStringLiteral("*.shs"), QStringLiteral("*.sht")
    };
    for (const QString &pattern : patterns) {
        const QString suffix = pattern == QStringLiteral("*.shs")
            ? QStringLiteral(".shs") : QStringLiteral(".sht");
        const QStringList files = QDir(m_vaultDirectory).entryList(
            QStringList() << pattern, QDir::Files | QDir::NoSymLinks);
        for (const QString &fileName : files) {
            const QString id = fileName.left(fileName.size() - suffix.size());
            if (!validFileId(id) || referenced.contains(id))
                continue; // Preserve files with names outside our strict UUID format.
            if (!QFile::remove(QDir(m_vaultDirectory).filePath(fileName))) {
                setError(error, QStringLiteral("Could not remove an orphaned encrypted file."));
                return false;
            }
        }
    }
    return true;
}

bool VaultStorage::importFile(const SecureKey &masterKey,
                              const QString &sourcePath,
                              const QString &displayName,
                              const QString &mimeType,
                              const QString &category,
                              const QString &folderId,
                              QString *fileId,
                              QString *error,
                              const std::function<void(qint64)> &progress)
{
    QLockFile lock(m_vaultDirectory + QStringLiteral(".lock"));
    lock.setStaleLockTime(30000);
    if (!lock.tryLock(LockTimeoutMs)) {
        setError(error, QStringLiteral("The vault is busy or its storage lock is unavailable."));
        return false;
    }

    if (!masterKey.isValid() || !fileId || displayName.isEmpty() ||
        displayName.size() > MaximumFileNameChars ||
        mimeType.size() > MaximumMimeTypeChars ||
        category.size() > MaximumCategoryChars ||
        folderId.size() > MaximumFolderIdChars) {
        setError(error, QStringLiteral("Invalid key, output identifier, or filename."));
        return false;
    }

    QList<VaultFileEntry> entries;
    if (!loadIndex(masterKey, &entries, error) ||
        !validateIndexedFiles(entries, error))
        return false;

    if (!folderId.isEmpty()) {
        const VaultFolderEntry *destinationFolder = nullptr;
        for (const VaultFolderEntry &folder : m_folders) {
            if (folder.id == folderId) {
                destinationFolder = &folder;
                break;
            }
        }
        if (!destinationFolder) {
            setError(error, QStringLiteral("The destination folder does not exist."));
            return false;
        }
        if (destinationFolder->category != QStringLiteral("All") &&
            destinationFolder->category != category) {
            setError(error, QStringLiteral("The imported item does not match the destination folder's category."));
            return false;
        }
    }

    // Open the source without following symbolic links. The earlier QFileInfo
    // check alone was vulnerable to a path swap between validation and open.
    // Validate the object reached by this descriptor, then stream from that
    // same descriptor so a later path replacement cannot redirect the import.
    const QByteArray encodedSourcePath = QFile::encodeName(sourcePath);
    const int sourceFd = ::open(encodedSourcePath.constData(),
                                O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (sourceFd < 0) {
        setError(error, QStringLiteral("Could not safely open the source file."));
        return false;
    }

    struct stat sourceStat {};
    if (::fstat(sourceFd, &sourceStat) != 0 || !S_ISREG(sourceStat.st_mode)) {
        ::close(sourceFd);
        setError(error, QStringLiteral("The source must be a regular file, not a symbolic link or special file."));
        return false;
    }

    QFile source;
    if (!source.open(sourceFd, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle)) {
        ::close(sourceFd);
        setError(error, QStringLiteral("Could not read the opened source file."));
        return false;
    }

    const QString id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    QSaveFile encryptedFile(dataPath(id));
    if (!encryptedFile.open(QIODevice::WriteOnly)) {
        setError(error, QStringLiteral("Could not create encrypted file storage."));
        return false;
    }

    if (!encryptedFile.setPermissions(QFile::ReadOwner | QFile::WriteOwner)) {
        encryptedFile.cancelWriting();
        setError(error, QStringLiteral("Could not restrict encrypted file permissions."));
        return false;
    }

    const qint64 expectedSourceSize = source.size();
    qint64 encryptedPlaintextBytes = 0;
    const auto reportProgress = [&](qint64 bytes) {
        encryptedPlaintextBytes = bytes;
        if (progress)
            progress(bytes);
    };
    if (!CryptoManager::encryptStream(masterKey, QByteArray(FileContext, 8),
                                      id.toUtf8(), &source, &encryptedFile, error,
                                      reportProgress)) {
        encryptedFile.cancelWriting();
        return false;
    }
    if (encryptedPlaintextBytes != expectedSourceSize) {
        encryptedFile.cancelWriting();
        setError(error, QStringLiteral("The source file changed while it was being encrypted."));
        return false;
    }
    if (!encryptedFile.commit()) {
        setError(error, QStringLiteral("Could not commit encrypted file storage."));
        return false;
    }

    VaultFileEntry entry;
    entry.id = id;
    entry.name = displayName;
    entry.mimeType = mimeType;
    entry.category = category;
    entry.folderId = folderId;
    entry.size = expectedSourceSize;
    entry.createdUtc = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    entries.append(entry);

    if (!saveIndex(masterKey, entries, error)) {
        // The encrypted file is an unreachable orphan; never expose it as an entry.
        QFile::remove(dataPath(id));
        return false;
    }

    *fileId = id;
    return true;
}

/**
 * Encrypt a sequential stream (such as one ZIP member) without ever writing
 * its plaintext to a temporary file. The caller owns and positions the device.
 */
bool VaultStorage::importFileFromDevice(const SecureKey &masterKey,
                                        QIODevice *source,
                                        qint64 sourceSize,
                                        const QString &displayName,
                                        const QString &mimeType,
                                        const QString &category,
                                        const QString &folderId,
                                        QString *fileId,
                                        QString *error,
                                        const std::function<void(qint64)> &progress)
{
    QLockFile lock(m_vaultDirectory + QStringLiteral(".lock"));
    lock.setStaleLockTime(30000);
    if (!lock.tryLock(LockTimeoutMs)) {
        setError(error, QStringLiteral("The vault is busy or its storage lock is unavailable."));
        return false;
    }

    // Validate untrusted archive sizes without imposing an arbitrary ceiling.
    if (!masterKey.isValid() || !source || !source->isOpen() ||
        !source->isReadable() || sourceSize < 0 || !fileId ||
        displayName.trimmed().isEmpty() ||
        displayName.size() > MaximumFileNameChars ||
        mimeType.size() > MaximumMimeTypeChars ||
        category.size() > MaximumCategoryChars ||
        folderId.size() > MaximumFolderIdChars) {
        setError(error, QStringLiteral("The archive entry or its metadata is invalid."));
        return false;
    }

    QList<VaultFileEntry> entries;
    if (!loadIndex(masterKey, &entries, error) ||
        !validateIndexedFiles(entries, error))
        return false;

    if (!folderId.isEmpty()) {
        const VaultFolderEntry *destinationFolder = nullptr;
        for (const VaultFolderEntry &folder : m_folders) {
            if (folder.id == folderId) {
                destinationFolder = &folder;
                break;
            }
        }
        if (!destinationFolder) {
            setError(error, QStringLiteral("The destination folder does not exist."));
            return false;
        }
        if (destinationFolder->category != QStringLiteral("All") &&
            destinationFolder->category != category) {
            setError(error, QStringLiteral("The imported item does not match the destination folder's category."));
            return false;
        }
    }

    const QString id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    QSaveFile encryptedFile(dataPath(id));
    if (!encryptedFile.open(QIODevice::WriteOnly)) {
        setError(error, QStringLiteral("Could not create encrypted file storage."));
        return false;
    }
    if (!encryptedFile.setPermissions(QFile::ReadOwner | QFile::WriteOwner)) {
        encryptedFile.cancelWriting();
        setError(error, QStringLiteral("Could not restrict encrypted file permissions."));
        return false;
    }

    qint64 encryptedPlaintextBytes = 0;
    const auto reportProgress = [&](qint64 bytes) {
        encryptedPlaintextBytes = bytes;
        if (progress)
            progress(bytes);
    };
    if (!CryptoManager::encryptStream(masterKey, QByteArray(FileContext, 8),
                                      id.toUtf8(), source, &encryptedFile, error,
                                      reportProgress)) {
        encryptedFile.cancelWriting();
        return false;
    }
    if (encryptedPlaintextBytes != sourceSize) {
        encryptedFile.cancelWriting();
        setError(error, QStringLiteral("The imported stream size does not match its declared size."));
        return false;
    }
    if (!encryptedFile.commit()) {
        setError(error, QStringLiteral("Could not commit encrypted file storage."));
        return false;
    }

    VaultFileEntry entry;
    entry.id = id;
    entry.name = displayName.trimmed();
    entry.mimeType = mimeType;
    entry.category = category;
    entry.folderId = folderId;
    entry.size = sourceSize;
    entry.createdUtc = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    entries.append(entry);

    if (!saveIndex(masterKey, entries, error)) {
        QFile::remove(dataPath(id));
        return false;
    }

    *fileId = id;
    return true;
}

bool VaultStorage::readFileRange(const SecureKey &masterKey,
                                 const QString &fileId,
                                 qint64 offset, qint64 length,
                                 QByteArray *plaintext,
                                 QString *error) const
{
    if (plaintext) {
        if (!plaintext->isEmpty())
            sodium_memzero(plaintext->data(), static_cast<size_t>(plaintext->size()));
        plaintext->clear();
    }
    if (!plaintext || !masterKey.isValid() || !validFileId(fileId) ||
        offset < 0 || length < 0) {
        setError(error, QStringLiteral("Invalid key, file identifier, or playback range."));
        return false;
    }
    QLockFile lock(m_vaultDirectory + QStringLiteral(".lock"));
    lock.setStaleLockTime(30000);
    if (!lock.tryLock(LockTimeoutMs)) {
        setError(error, QStringLiteral("The vault is busy or its storage lock is unavailable."));
        return false;
    }
    QList<VaultFileEntry> entries;
    if (!loadIndex(masterKey, &entries, error) || !validateIndexedFiles(entries, error))
        return false;
    qint64 fileSize = -1;
    for (const VaultFileEntry &entry : entries)
        if (entry.id == fileId) { fileSize = entry.size; break; }
    if (fileSize < 0 || offset > fileSize || length > fileSize - offset) {
        setError(error, QStringLiteral("The requested range is outside the stored file."));
        return false;
    }
    QFile encryptedFile(dataPath(fileId));
    if (!encryptedFile.open(QIODevice::ReadOnly)) {
        setError(error, QStringLiteral("The encrypted file is missing or unreadable."));
        return false;
    }
    return CryptoManager::decryptStreamRange(masterKey, QByteArray(FileContext, 8),
        fileId.toUtf8(), &encryptedFile, fileSize, offset, length, plaintext, error);
}

bool VaultStorage::readFileRangeKnownSize(const SecureKey &masterKey,
                                          const QString &fileId,
                                          qint64 plaintextSize,
                                          qint64 offset, qint64 length,
                                          QByteArray *plaintext,
                                          QString *error) const
{
    // Wipe any previous result before handling a new request.
    if (plaintext) {
        if (!plaintext->isEmpty())
            sodium_memzero(plaintext->data(), static_cast<size_t>(plaintext->size()));
        plaintext->clear();
    }
    if (!plaintext || !masterKey.isValid() || !validFileId(fileId) ||
        plaintextSize < 0 || offset < 0 || length < 0 ||
        offset > plaintextSize || length > plaintextSize - offset) {
        setError(error, QStringLiteral("Invalid key, file identifier, or playback range."));
        return false;
    }

    // The caller's size comes from the already-authenticated, unlocked index.
    // Retain the storage lock and reject symlinks, but do not decrypt the index
    // or stat every other vault file for each 1 MiB media read.
    QLockFile lock(m_vaultDirectory + QStringLiteral(".lock"));
    lock.setStaleLockTime(30000);
    if (!lock.tryLock(LockTimeoutMs)) {
        setError(error, QStringLiteral("The vault is busy or its storage lock is unavailable."));
        return false;
    }

    const QString path = dataPath(fileId);
    const QFileInfo info(path);
    if (!info.isFile() || info.isSymLink()) {
        setError(error, QStringLiteral("The encrypted file is missing or invalid."));
        return false;
    }
    QFile encryptedFile(path);
    if (!encryptedFile.open(QIODevice::ReadOnly)) {
        setError(error, QStringLiteral("The encrypted file is missing or unreadable."));
        return false;
    }

    // SHS2 authenticates the supplied size in its header and checks the exact
    // encrypted length before returning any plaintext.
    return CryptoManager::decryptStreamRange(masterKey, QByteArray(FileContext, 8),
        fileId.toUtf8(), &encryptedFile, plaintextSize, offset, length, plaintext, error);
}

VaultStorage::PlaybackFile::PlaybackFile(int fileDescriptor,
                                                   qint64 encryptedSize,
                                                   const QString &fileId,
                                                   qint64 plaintextSize)
    : m_fileDescriptor(fileDescriptor), m_encryptedSize(encryptedSize),
      m_fileId(fileId), m_plaintextSize(plaintextSize)
{
}

VaultStorage::PlaybackFile::~PlaybackFile()
{
    if (m_fileDescriptor >= 0)
        ::close(m_fileDescriptor);
}

bool VaultStorage::PlaybackFile::readRange(
                                           qint64 offset, qint64 length,
                                           QByteArray *plaintext,
                                           QString *error)
{
    if (plaintext) {
        if (!plaintext->isEmpty())
            sodium_memzero(plaintext->data(), static_cast<size_t>(plaintext->size()));
        plaintext->clear();
    }
    if (!plaintext || !m_rangeSession || offset < 0 || length < 0 ||
        offset > m_plaintextSize || length > m_plaintextSize - offset) {
        setError(error, QStringLiteral("Invalid key, output buffer, or playback range."));
        return false;
    }

    if (m_fileDescriptor < 0) {
        setError(error, QStringLiteral("The encrypted playback file is no longer open."));
        return false;
    }
    // Every range gets an independent logical cursor. pread() reads from the
    // retained descriptor without changing a shared file offset, so workers
    // can authenticate/decrypt separate records concurrently.
    PositionalReadDevice input(m_fileDescriptor, m_encryptedSize);
    return input.isOpen() &&
        CryptoManager::decryptStreamRange(*m_rangeSession, &input, offset, length, plaintext, error);
}

std::unique_ptr<VaultStorage::PlaybackFile> VaultStorage::openPlaybackFile(
    const SecureKey &masterKey, const QString &fileId, qint64 plaintextSize,
    QString *error) const
{
    if (!masterKey.isValid() || !validFileId(fileId) || plaintextSize < 0) {
        setError(error, QStringLiteral("Invalid key, file identifier, or playback size."));
        return {};
    }

    // Serialize the initial path validation/open with vault mutations. Once
    // opened, the read-only descriptor remains attached to this file object;
    // unlinking/replacing its pathname cannot redirect an active session.
    QLockFile lock(m_vaultDirectory + QStringLiteral(".lock"));
    lock.setStaleLockTime(30000);
    if (!lock.tryLock(LockTimeoutMs)) {
        setError(error, QStringLiteral("The vault is busy or its storage lock is unavailable."));
        return {};
    }

    const QString path = dataPath(fileId);
    const QFileInfo info(path);
    if (!info.isFile() || info.isSymLink()) {
        setError(error, QStringLiteral("The encrypted file is missing or invalid."));
        return {};
    }

    // O_NOFOLLOW closes the validation/open race: the descriptor cannot
    // be redirected to a symlink between QFileInfo validation and open().
    const QByteArray encodedPath = QFile::encodeName(path);
    const int fileDescriptor = ::open(encodedPath.constData(),
        O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fileDescriptor < 0) {
        setError(error, QStringLiteral("The encrypted file is missing or unreadable."));
        return {};
    }
    struct stat fileStatus {};
    if (::fstat(fileDescriptor, &fileStatus) != 0 ||
        !S_ISREG(fileStatus.st_mode) || fileStatus.st_size < 0) {
        ::close(fileDescriptor);
        setError(error, QStringLiteral("The encrypted playback file is not a regular file."));
        return {};
    }

    std::unique_ptr<PlaybackFile> playbackFile(new PlaybackFile(
        fileDescriptor, static_cast<qint64>(fileStatus.st_size),
        fileId, plaintextSize));
    PositionalReadDevice input(fileDescriptor, static_cast<qint64>(fileStatus.st_size));
    playbackFile->m_rangeSession = CryptoManager::createStreamRangeSession(
        masterKey, QByteArray(FileContext, 8), fileId.toUtf8(), &input, plaintextSize, error);
    if (!playbackFile->m_rangeSession)
        return {};
    return playbackFile;
}

bool VaultStorage::readFileToMemory(const SecureKey &masterKey,
                                       const QString &fileId,
                                       QByteArray *plaintext,
                                       QString *error) const
{
    if (!plaintext || !masterKey.isValid() || !validFileId(fileId)) {
        setError(error, QStringLiteral("Invalid key, output buffer, or file identifier."));
        return false;
    }

    plaintext->clear();
    QLockFile lock(m_vaultDirectory + QStringLiteral(".lock"));
    lock.setStaleLockTime(30000);
    if (!lock.tryLock(LockTimeoutMs)) {
        setError(error, QStringLiteral("The vault is busy or its storage lock is unavailable."));
        return false;
    }

    QList<VaultFileEntry> entries;
    if (!loadIndex(masterKey, &entries, error) ||
        !validateIndexedFiles(entries, error))
        return false;

    bool found = false;
    for (const VaultFileEntry &entry : entries) {
        if (entry.id == fileId) {
            found = true;
            break;
        }
    }
    if (!found) {
        setError(error, QStringLiteral("The requested file is not in this vault."));
        return false;
    }

    QFile encryptedFile(dataPath(fileId));
    if (!encryptedFile.open(QIODevice::ReadOnly)) {
        setError(error, QStringLiteral("The encrypted file is missing or unreadable."));
        return false;
    }

    QBuffer output(plaintext);
    if (!output.open(QIODevice::WriteOnly)) {
        setError(error, QStringLiteral("Could not create the in-memory preview buffer."));
        return false;
    }

    if (!CryptoManager::decryptStream(masterKey, QByteArray(FileContext, 8),
                                      fileId.toUtf8(), &encryptedFile,
                                      &output, error)) {
        if (!plaintext->isEmpty())
            sodium_memzero(plaintext->data(), static_cast<size_t>(plaintext->size()));
        plaintext->clear();
        return false;
    }
    return true;
}

/**
 * Persist a compact JPEG preview separately from the original encrypted
 * payload. A distinct AEAD context and file-ID associated data prevent a
 * thumbnail record from being substituted for another vault object.
 */
bool VaultStorage::writeFileThumbnail(const SecureKey &masterKey,
                                      const QString &fileId,
                                      const QByteArray &jpegData,
                                      QString *error)
{
    if (!masterKey.isValid() || !validFileId(fileId) ||
        jpegData.isEmpty() || jpegData.size() > MaximumThumbnailBytes) {
        setError(error, QStringLiteral("The thumbnail data or file identifier is invalid."));
        return false;
    }

    QLockFile lock(m_vaultDirectory + QStringLiteral(".lock"));
    lock.setStaleLockTime(30000);
    if (!lock.tryLock(LockTimeoutMs)) {
        setError(error, QStringLiteral("The vault is busy or its storage lock is unavailable."));
        return false;
    }

    const QFileInfo originalInfo(dataPath(fileId));
    if (!originalInfo.isFile() || originalInfo.isSymLink()) {
        setError(error, QStringLiteral("The original encrypted file is missing or invalid."));
        return false;
    }

    QByteArray sealed;
    const QByteArray associatedData =
        QByteArray("Stronghold/v1/thumbnail/") + fileId.toUtf8();
    if (!CryptoManager::encryptRecord(masterKey, QByteArray(ThumbnailContext, 8),
                                      associatedData, jpegData, &sealed, error))
        return false;

    const QString path = QDir(m_vaultDirectory).filePath(
        fileId + QStringLiteral(".sht"));
    if (QFileInfo(path).isSymLink()) {
        sodium_memzero(sealed.data(), static_cast<size_t>(sealed.size()));
        setError(error, QStringLiteral("The thumbnail path must not be a symbolic link."));
        return false;
    }

    QSaveFile output(path);
    if (!output.open(QIODevice::WriteOnly) ||
        !output.setPermissions(QFile::ReadOwner | QFile::WriteOwner) ||
        output.write(sealed) != sealed.size() || !output.commit()) {
        output.cancelWriting();
        sodium_memzero(sealed.data(), static_cast<size_t>(sealed.size()));
        setError(error, QStringLiteral("Could not safely save the encrypted thumbnail."));
        return false;
    }
    sodium_memzero(sealed.data(), static_cast<size_t>(sealed.size()));
    return true;
}

/** Read and authenticate a compact thumbnail without touching the original payload. */
bool VaultStorage::readFileThumbnail(const SecureKey &masterKey,
                                     const QString &fileId,
                                     QByteArray *jpegData,
                                     QString *error) const
{
    if (jpegData) {
        if (!jpegData->isEmpty())
            sodium_memzero(jpegData->data(), static_cast<size_t>(jpegData->size()));
        jpegData->clear();
    }
    if (!jpegData || !masterKey.isValid() || !validFileId(fileId)) {
        setError(error, QStringLiteral("Invalid key, output buffer, or file identifier."));
        return false;
    }

    QLockFile lock(m_vaultDirectory + QStringLiteral(".lock"));
    lock.setStaleLockTime(30000);
    if (!lock.tryLock(LockTimeoutMs)) {
        setError(error, QStringLiteral("The vault is busy or its storage lock is unavailable."));
        return false;
    }

    const QString path = QDir(m_vaultDirectory).filePath(
        fileId + QStringLiteral(".sht"));
    const QFileInfo info(path);
    if (info.isSymLink() || !info.isFile() || info.size() <= 0 ||
        info.size() > MaximumThumbnailBytes + 128) {
        setError(error, QStringLiteral("The encrypted thumbnail is missing or invalid."));
        return false;
    }

    QFile input(path);
    if (!input.open(QIODevice::ReadOnly)) {
        setError(error, QStringLiteral("Could not read the encrypted thumbnail."));
        return false;
    }
    const QByteArray sealed = input.read(MaximumThumbnailBytes + 129);
    if (sealed.isEmpty() || sealed.size() > MaximumThumbnailBytes + 128) {
        setError(error, QStringLiteral("The encrypted thumbnail exceeds the permitted size."));
        return false;
    }

    const QByteArray associatedData =
        QByteArray("Stronghold/v1/thumbnail/") + fileId.toUtf8();
    if (!CryptoManager::decryptRecord(masterKey, QByteArray(ThumbnailContext, 8),
                                      associatedData, sealed, jpegData, error))
        return false;
    if (jpegData->isEmpty() || jpegData->size() > MaximumThumbnailBytes) {
        sodium_memzero(jpegData->data(), static_cast<size_t>(jpegData->size()));
        jpegData->clear();
        setError(error, QStringLiteral("The decrypted thumbnail is invalid."));
        return false;
    }
    return true;
}

bool VaultStorage::exportFile(const SecureKey &masterKey,
                              const QString &fileId,
                              const QString &destinationPath,
                              QString *error)
{
    QLockFile lock(m_vaultDirectory + QStringLiteral(".lock"));
    lock.setStaleLockTime(30000);
    if (!lock.tryLock(LockTimeoutMs)) {
        setError(error, QStringLiteral("The vault is busy or its storage lock is unavailable."));
        return false;
    }

    if (!validFileId(fileId) || !masterKey.isValid()) {
        setError(error, QStringLiteral("Invalid vault key or file identifier."));
        return false;
    }

    QList<VaultFileEntry> entries;
    if (!loadIndex(masterKey, &entries, error) ||
        !validateIndexedFiles(entries, error))
        return false;
    bool found = false;
    for (const VaultFileEntry &entry : entries) {
        if (entry.id == fileId) {
            found = true;
            break;
        }
    }
    if (!found) {
        setError(error, QStringLiteral("The requested file is not in this vault."));
        return false;
    }

    QFile encryptedFile(dataPath(fileId));
    if (!encryptedFile.open(QIODevice::ReadOnly)) {
        setError(error, QStringLiteral("The encrypted file is missing or unreadable."));
        return false;
    }

    QSaveFile destination(destinationPath);
    if (!destination.open(QIODevice::WriteOnly)) {
        setError(error, QStringLiteral("Could not create the export destination."));
        return false;
    }

    if (!CryptoManager::decryptStream(masterKey, QByteArray(FileContext, 8),
                                      fileId.toUtf8(), &encryptedFile,
                                      &destination, error)) {
        destination.cancelWriting();
        return false;
    }
    if (!destination.commit()) {
        setError(error, QStringLiteral("Could not commit the verified export."));
        return false;
    }
    return true;
}

bool VaultStorage::listFiles(const SecureKey &masterKey,
                             QList<VaultFileEntry> *entries,
                             QString *error) const
{
    QLockFile lock(m_vaultDirectory + QStringLiteral(".lock"));
    lock.setStaleLockTime(30000);
    if (!lock.tryLock(LockTimeoutMs)) {
        setError(error, QStringLiteral("The vault is busy or its storage lock is unavailable."));
        return false;
    }
    if (!loadIndex(masterKey, entries, error))
        return false;
    return validateIndexedFiles(*entries, error);
}

bool VaultStorage::listFolders(const SecureKey &masterKey,
                               QList<VaultFolderEntry> *folders,
                               QString *error) const
{
    if (!folders) {
        setError(error, QStringLiteral("A folder output list is required."));
        return false;
    }
    QLockFile lock(m_vaultDirectory + QStringLiteral(".lock"));
    lock.setStaleLockTime(30000);
    if (!lock.tryLock(LockTimeoutMs)) {
        setError(error, QStringLiteral("The vault is busy or its storage lock is unavailable."));
        return false;
    }
    QList<VaultFileEntry> entries;
    if (!loadIndex(masterKey, &entries, error))
        return false;
    *folders = m_folders;
    return true;
}

bool VaultStorage::createFolder(const SecureKey &masterKey, const QString &name,
                                const QString &parentId, const QString &category,
                                QString *folderId, QString *error)
{
    QLockFile lock(m_vaultDirectory + QStringLiteral(".lock"));
    lock.setStaleLockTime(30000);
    if (!lock.tryLock(LockTimeoutMs)) {
        setError(error, QStringLiteral("The vault is busy or its storage lock is unavailable."));
        return false;
    }
    if (!masterKey.isValid() || !folderId || name.trimmed().isEmpty() ||
        name.size() > MaximumFolderNameChars ||
        (category != QStringLiteral("Photos") &&
         category != QStringLiteral("Videos") &&
         category != QStringLiteral("Documents") &&
         category != QStringLiteral("All"))) {
        setError(error, QStringLiteral("Enter a folder name of no more than 255 characters."));
        return false;
    }
    QList<VaultFileEntry> entries;
    if (!loadIndex(masterKey, &entries, error))
        return false;
    QString folderCategory = category;
    if (!parentId.isEmpty()) {
        bool found = false;
        for (const VaultFolderEntry &folder : m_folders) {
            if (folder.id == parentId) {
                found = true;
                folderCategory = folder.category;
                break;
            }
        }
        if (!found) {
            setError(error, QStringLiteral("The selected parent folder does not exist."));
            return false;
        }
        if (folderCategory != category && folderCategory != QStringLiteral("All")) {
            setError(error, QStringLiteral("A nested folder must remain in its parent folder's category."));
            return false;
        }
    }
    for (const VaultFolderEntry &folder : m_folders) {
        if (folder.parentId == parentId &&
            folder.name.compare(name.trimmed(), Qt::CaseInsensitive) == 0) {
            setError(error, QStringLiteral("A folder with that name already exists here."));
            return false;
        }
    }
    if (m_folders.size() >= MaximumIndexEntries) {
        setError(error, QStringLiteral("The vault has reached its folder limit."));
        return false;
    }
    VaultFolderEntry folder;
    folder.id = QUuid::createUuid().toString(QUuid::WithoutBraces);
    folder.name = name.trimmed();
    folder.parentId = parentId;
    folder.category = folderCategory;
    folder.createdUtc = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    m_folders.append(folder);
    if (!saveIndex(masterKey, entries, error)) {
        m_folders.removeLast();
        return false;
    }
    *folderId = folder.id;
    return true;
}

bool VaultStorage::setFolderColor(const SecureKey &masterKey,
                                  const QString &folderId,
                                  const QString &color,
                                  QString *error)
{
    QLockFile lock(m_vaultDirectory + QStringLiteral(".lock"));
    lock.setStaleLockTime(30000);
    if (!lock.tryLock(LockTimeoutMs)) {
        setError(error, QStringLiteral("The vault is busy or its storage lock is unavailable."));
        return false;
    }
    if (!masterKey.isValid() || !validFileId(folderId) ||
        (color.size() != 0 && color.size() != 7)) {
        setError(error, QStringLiteral("The selected folder colour is invalid."));
        return false;
    }
    if (!color.isEmpty()) {
        if (color.at(0) != QLatin1Char('#')) {
            setError(error, QStringLiteral("The selected folder colour is invalid."));
            return false;
        }
        for (int i = 1; i < color.size(); ++i) {
            const QChar ch = color.at(i);
            if (!((ch >= QLatin1Char('0') && ch <= QLatin1Char('9')) ||
                  (ch >= QLatin1Char('a') && ch <= QLatin1Char('f')) ||
                  (ch >= QLatin1Char('A') && ch <= QLatin1Char('F')))) {
                setError(error, QStringLiteral("The selected folder colour is invalid."));
                return false;
            }
        }
    }

    QList<VaultFileEntry> entries;
    if (!loadIndex(masterKey, &entries, error))
        return false;
    for (VaultFolderEntry &folder : m_folders) {
        if (folder.id != folderId)
            continue;
        const QString previousColor = folder.color;
        folder.color = color.toUpper();
        if (!saveIndex(masterKey, entries, error)) {
            folder.color = previousColor;
            return false;
        }
        return true;
    }
    setError(error, QStringLiteral("The selected folder no longer exists."));
    return false;
}

/**
 * Rename a stored file without touching its encrypted payload. The display
 * name lives in the authenticated index, so saving the index preserves the
 * vault's normal integrity guarantees.
 */
bool VaultStorage::renameFile(const SecureKey &masterKey,
                              const QString &fileId,
                              const QString &newName,
                              QString *error)
{
    QLockFile lock(m_vaultDirectory + QStringLiteral(".lock"));
    lock.setStaleLockTime(30000);
    if (!lock.tryLock(LockTimeoutMs)) {
        setError(error, QStringLiteral("The vault is busy or its storage lock is unavailable."));
        return false;
    }
    const QString cleanName = newName.trimmed();
    if (!masterKey.isValid() || !validFileId(fileId) ||
        cleanName.isEmpty() || cleanName.size() > MaximumFileNameChars ||
        cleanName.contains(QLatin1Char('/')) ||
        cleanName.contains(QLatin1Char('\\')) ||
        cleanName.contains(QChar::Null)) {
        setError(error, QStringLiteral("The new filename is invalid."));
        return false;
    }

    QList<VaultFileEntry> entries;
    if (!loadIndex(masterKey, &entries, error))
        return false;
    for (int i = 0; i < entries.size(); ++i) {
        if (entries[i].id != fileId)
            continue;
        for (const VaultFileEntry &other : entries) {
            if (other.id != fileId && other.folderId == entries[i].folderId &&
                other.name.compare(cleanName, Qt::CaseInsensitive) == 0) {
                setError(error, QStringLiteral("A file with that name already exists in this folder."));
                return false;
            }
        }
        const QString previousName = entries[i].name;
        entries[i].name = cleanName;
        if (!saveIndex(masterKey, entries, error)) {
            entries[i].name = previousName;
            return false;
        }
        return true;
    }
    setError(error, QStringLiteral("The requested file is not in this vault."));
    return false;
}

bool VaultStorage::moveFileToFolder(const SecureKey &masterKey,
                                    const QString &fileId,
                                    const QString &folderId,
                                    QString *error)
{
    QLockFile lock(m_vaultDirectory + QStringLiteral(".lock"));
    lock.setStaleLockTime(30000);
    if (!lock.tryLock(LockTimeoutMs)) {
        setError(error, QStringLiteral("The vault is busy or its storage lock is unavailable."));
        return false;
    }
    if (!masterKey.isValid() || !validFileId(fileId)) {
        setError(error, QStringLiteral("The selected file identifier is invalid."));
        return false;
    }
    QList<VaultFileEntry> entries;
    if (!loadIndex(masterKey, &entries, error))
        return false;
    const VaultFolderEntry *destinationFolder = nullptr;
    if (!folderId.isEmpty()) {
        for (const VaultFolderEntry &folder : m_folders) {
            if (folder.id == folderId) {
                destinationFolder = &folder;
                break;
            }
        }
        if (!destinationFolder) {
            setError(error, QStringLiteral("The destination folder does not exist."));
            return false;
        }
    }
    for (int i = 0; i < entries.size(); ++i) {
        if (entries[i].id == fileId) {
            if (destinationFolder &&
                destinationFolder->category != QStringLiteral("All") &&
                destinationFolder->category != entries[i].category) {
                setError(error, QStringLiteral("This file cannot be moved into a folder from another category."));
                return false;
            }
            const QString previous = entries[i].folderId;
            entries[i].folderId = folderId;
            if (!saveIndex(masterKey, entries, error)) {
                entries[i].folderId = previous;
                return false;
            }
            return true;
        }
    }
    setError(error, QStringLiteral("The requested file is not in this vault."));
    return false;
}

bool VaultStorage::renameFolder(const SecureKey &masterKey,
                                  const QString &folderId,
                                  const QString &newName,
                                  QString *error)
{
    QLockFile lock(m_vaultDirectory + QStringLiteral(".lock"));
    lock.setStaleLockTime(30000);
    if (!lock.tryLock(LockTimeoutMs)) {
        setError(error, QStringLiteral("The vault is busy or its storage lock is unavailable."));
        return false;
    }
    const QString cleanName = newName.trimmed();
    if (!masterKey.isValid() || !validFileId(folderId) ||
        cleanName.isEmpty() || cleanName.size() > MaximumFolderNameChars ||
        cleanName.contains(QLatin1Char('/')) ||
        cleanName.contains(QLatin1Char('\\')) ||
        cleanName.contains(QChar::Null)) {
        setError(error, QStringLiteral("The new folder name is invalid."));
        return false;
    }

    QList<VaultFileEntry> entries;
    if (!loadIndex(masterKey, &entries, error))
        return false;

    for (int i = 0; i < m_folders.size(); ++i) {
        if (m_folders[i].id != folderId)
            continue;
        for (const VaultFolderEntry &other : m_folders) {
            if (other.id != folderId &&
                other.parentId == m_folders[i].parentId &&
                other.name.compare(cleanName, Qt::CaseInsensitive) == 0) {
                setError(error, QStringLiteral("A folder with that name already exists in this location."));
                return false;
            }
        }
        const QString previousName = m_folders[i].name;
        m_folders[i].name = cleanName;
        if (!saveIndex(masterKey, entries, error)) {
            m_folders[i].name = previousName;
            return false;
        }
        return true;
    }
    setError(error, QStringLiteral("The requested folder is not in this vault."));
    return false;
}

bool VaultStorage::moveFolderToFolder(const SecureKey &masterKey,
                                          const QString &folderId,
                                          const QString &parentId,
                                          QString *error)
{
    QLockFile lock(m_vaultDirectory + QStringLiteral(".lock"));
    lock.setStaleLockTime(30000);
    if (!lock.tryLock(LockTimeoutMs)) {
        setError(error, QStringLiteral("The vault is busy or its storage lock is unavailable."));
        return false;
    }
    if (!masterKey.isValid() || !validFileId(folderId) ||
        (!parentId.isEmpty() && !validFileId(parentId))) {
        setError(error, QStringLiteral("The selected folder or destination is invalid."));
        return false;
    }

    QList<VaultFileEntry> entries;
    if (!loadIndex(masterKey, &entries, error))
        return false;

    int movingIndex = -1;
    int destinationIndex = -1;
    for (int i = 0; i < m_folders.size(); ++i) {
        if (m_folders[i].id == folderId)
            movingIndex = i;
        if (!parentId.isEmpty() && m_folders[i].id == parentId)
            destinationIndex = i;
    }
    if (movingIndex < 0) {
        setError(error, QStringLiteral("The requested folder is not in this vault."));
        return false;
    }
    if (!parentId.isEmpty() && destinationIndex < 0) {
        setError(error, QStringLiteral("The destination folder does not exist."));
        return false;
    }
    if (folderId == parentId) {
        setError(error, QStringLiteral("A folder cannot be moved inside itself."));
        return false;
    }

    // Walk upward from the proposed parent. Encountering the moving folder
    // would make it an ancestor of itself and create a hierarchy cycle.
    QString ancestorId = parentId;
    while (!ancestorId.isEmpty()) {
        if (ancestorId == folderId) {
            setError(error, QStringLiteral("A folder cannot be moved into one of its own subfolders."));
            return false;
        }
        QString nextParent;
        for (const VaultFolderEntry &folder : m_folders) {
            if (folder.id == ancestorId) {
                nextParent = folder.parentId;
                break;
            }
        }
        ancestorId = nextParent;
    }

    // Moving an All folder into a category-specific folder is supported,
    // but only when every file in its complete subtree belongs to that
    // destination category. This prevents mixed content from becoming hidden.
    const QString movingCategory = m_folders[movingIndex].category;
    QString destinationCategory = QStringLiteral("All");
    if (destinationIndex >= 0)
        destinationCategory = m_folders[destinationIndex].category;

    QSet<QString> movingSubtree;
    movingSubtree.insert(folderId);
    bool addedDescendant = true;
    while (addedDescendant) {
        addedDescendant = false;
        for (const VaultFolderEntry &folder : m_folders) {
            if (!movingSubtree.contains(folder.id) &&
                movingSubtree.contains(folder.parentId)) {
                movingSubtree.insert(folder.id);
                addedDescendant = true;
            }
        }
    }

    if (destinationCategory != QStringLiteral("All")) {
        for (const VaultFolderEntry &folder : m_folders) {
            if (movingSubtree.contains(folder.id) &&
                folder.category != QStringLiteral("All") &&
                folder.category != destinationCategory) {
                setError(error, QStringLiteral("This folder contains a subfolder from another library category."));
                return false;
            }
        }
        for (const VaultFileEntry &entry : entries) {
            if (movingSubtree.contains(entry.folderId) &&
                entry.category != destinationCategory) {
                setError(error, QStringLiteral("This folder contains files from another library category. Move or remove those files before changing the folder's category."));
                return false;
            }
        }
        if (movingCategory != QStringLiteral("All") &&
            movingCategory != destinationCategory) {
            setError(error, QStringLiteral("A category-specific folder cannot be moved into a different library category."));
            return false;
        }
    }
    const QString folderName = m_folders[movingIndex].name;
    for (const VaultFolderEntry &folder : m_folders) {
        if (folder.id != folderId && folder.parentId == parentId &&
            folder.name.compare(folderName, Qt::CaseInsensitive) == 0) {
            setError(error, QStringLiteral("A folder with that name already exists in the destination."));
            return false;
        }
    }

    const QString previousParent = m_folders[movingIndex].parentId;
    if (previousParent == parentId &&
        (destinationCategory == QStringLiteral("All") ||
         movingCategory == destinationCategory))
        return true;

    // An All subtree adopts its new category when placed inside a
    // category-specific folder. Keep the operation atomic in the index.
    QList<QString> previousCategories;
    previousCategories.reserve(m_folders.size());
    for (VaultFolderEntry &folder : m_folders) {
        previousCategories.append(folder.category);
        if (destinationCategory != QStringLiteral("All") &&
            movingSubtree.contains(folder.id) &&
            folder.category == QStringLiteral("All"))
            folder.category = destinationCategory;
    }

    m_folders[movingIndex].parentId = parentId;
    if (!saveIndex(masterKey, entries, error)) {
        m_folders[movingIndex].parentId = previousParent;
        for (int i = 0; i < m_folders.size(); ++i)
            m_folders[i].category = previousCategories.at(i);
        return false;
    }
    return true;
}

bool VaultStorage::removeFolder(const SecureKey &masterKey,
                                const QString &folderId, QString *error)
{
    QLockFile lock(m_vaultDirectory + QStringLiteral(".lock"));
    lock.setStaleLockTime(30000);
    if (!lock.tryLock(LockTimeoutMs)) {
        setError(error, QStringLiteral("The vault is busy or its storage lock is unavailable."));
        return false;
    }
    if (!masterKey.isValid() || !validFileId(folderId)) {
        setError(error, QStringLiteral("The selected folder identifier is invalid."));
        return false;
    }
    QList<VaultFileEntry> entries;
    if (!loadIndex(masterKey, &entries, error))
        return false;
    for (const VaultFileEntry &entry : entries) {
        if (entry.folderId == folderId) {
            setError(error, QStringLiteral("Move or remove the files in this folder before deleting it."));
            return false;
        }
    }
    for (const VaultFolderEntry &folder : m_folders) {
        if (folder.parentId == folderId) {
            setError(error, QStringLiteral("Delete or move the subfolders before deleting this folder."));
            return false;
        }
    }
    for (int i = 0; i < m_folders.size(); ++i) {
        if (m_folders[i].id == folderId) {
            const VaultFolderEntry removed = m_folders.takeAt(i);
            if (!saveIndex(masterKey, entries, error)) {
                m_folders.insert(i, removed);
                return false;
            }
            return true;
        }
    }
    setError(error, QStringLiteral("The requested folder is not in this vault."));
    return false;
}

/**
 * Authenticate exactly one payload after import. The encrypted index was
 * already authenticated and updated by the import transaction; this focused
 * check avoids decrypting every unrelated file in the vault.
 */
bool VaultStorage::verifyFileIntegrity(const SecureKey &masterKey,
                                       const QString &fileId,
                                       qint64 expectedPlaintextSize,
                                       QString *error) const
{
    if (!masterKey.isValid() || !validFileId(fileId) ||
        expectedPlaintextSize < 0) {
        setError(error, QStringLiteral("Invalid key, file identifier, or expected file size."));
        return false;
    }

    // Serialize with imports/deletions and reject symlinks before opening the
    // exact payload being checked.
    QLockFile lock(m_vaultDirectory + QStringLiteral(".lock"));
    lock.setStaleLockTime(30000);
    if (!lock.tryLock(LockTimeoutMs)) {
        setError(error, QStringLiteral("The vault is busy or its storage lock is unavailable."));
        return false;
    }

    const QString path = dataPath(fileId);
    const QFileInfo info(path);
    if (!info.isFile() || info.isSymLink()) {
        setError(error, QStringLiteral("The imported encrypted file is missing or invalid."));
        return false;
    }

    QFile encryptedFile(path);
    if (!encryptedFile.open(QIODevice::ReadOnly)) {
        setError(error, QStringLiteral("Could not read the imported encrypted file."));
        return false;
    }

    CountingSink sink;
    if (!CryptoManager::decryptStream(masterKey, QByteArray(FileContext, 8),
                                      fileId.toUtf8(), &encryptedFile,
                                      &sink, error)) {
        if (error && !error->isEmpty())
            *error = QStringLiteral("Integrity verification failed for imported file %1: %2")
                         .arg(fileId, *error);
        return false;
    }

    if (sink.bytesWritten() != expectedPlaintextSize) {
        setError(error, QStringLiteral("Integrity verification found a size mismatch for imported file %1.")
                            .arg(fileId));
        return false;
    }
    return true;
}

bool VaultStorage::verifyIntegrity(const SecureKey &masterKey,
                                  qint64 *verifiedFiles,
                                  qint64 *verifiedBytes,
                                  QString *error,
                                  const std::function<void(qint64, qint64)> &progress) const
{
    if (!masterKey.isValid()) {
        setError(error, QStringLiteral("The vault key is not valid."));
        return false;
    }

    // Hold the same process-wide lock as imports/deletions so the index and
    // payload set cannot change while the verification pass is in progress.
    QLockFile lock(m_vaultDirectory + QStringLiteral(".lock"));
    lock.setStaleLockTime(30000);
    if (!lock.tryLock(LockTimeoutMs)) {
        setError(error, QStringLiteral("The vault is busy or its storage lock is unavailable."));
        return false;
    }

    const QFileInfo indexInfo(indexPath());
    if (!indexInfo.isFile() || indexInfo.isSymLink()) {
        setError(error, QStringLiteral("The vault index is missing or invalid."));
        return false;
    }

    QList<VaultFileEntry> entries;
    if (!loadIndex(masterKey, &entries, error) ||
        !validateIndexedFiles(entries, error))
        return false;

    // A complete check also rejects unexpected payload files, rather than
    // silently overlooking data that is not represented by the authenticated index.
    QSet<QString> referencedIds;
    for (const VaultFileEntry &entry : entries)
        referencedIds.insert(entry.id);
    const QStringList payloadNames = QDir(m_vaultDirectory).entryList(
        QStringList() << QStringLiteral("*.shs"), QDir::Files);
    for (const QString &payloadName : payloadNames) {
        const QFileInfo payloadInfo(QDir(m_vaultDirectory).filePath(payloadName));
        const QString id = payloadName.left(payloadName.size() - 4);
        if (payloadInfo.isSymLink() || !payloadInfo.isFile() ||
            !validFileId(id) || !referencedIds.contains(id)) {
            setError(error, QStringLiteral("The vault contains an unexpected encrypted payload."));
            return false;
        }
    }

    qint64 totalBytes = 0;
    qint64 totalFiles = 0;
    const qint64 expectedFiles = entries.size();
    for (const VaultFileEntry &entry : entries) {
        QFile encryptedFile(dataPath(entry.id));
        if (!encryptedFile.open(QIODevice::ReadOnly)) {
            setError(error, QStringLiteral("Could not read an encrypted vault file."));
            return false;
        }

        CountingSink sink;
        if (!CryptoManager::decryptStream(masterKey, QByteArray(FileContext, 8),
                                          entry.id.toUtf8(), &encryptedFile,
                                          &sink, error)) {
            if (error && !error->isEmpty())
                *error = QStringLiteral("Integrity verification failed for file %1: %2")
                             .arg(entry.id, *error);
            return false;
        }

        if (sink.bytesWritten() != entry.size) {
            setError(error, QStringLiteral("Integrity verification found a size mismatch for file %1.")
                                .arg(entry.id));
            return false;
        }
        if (sink.bytesWritten() > std::numeric_limits<qint64>::max() - totalBytes) {
            setError(error, QStringLiteral("The verified vault size exceeds the supported limit."));
            return false;
        }

        totalBytes += sink.bytesWritten();
        ++totalFiles;
        // Report each authenticated payload so long verification passes
        // remain visibly active, even for archives with many small files.
        if (progress)
            progress(totalFiles, expectedFiles);
    }

    // Do not publish partial counters if any file fails authentication.
    if (verifiedFiles)
        *verifiedFiles = totalFiles;
    if (verifiedBytes)
        *verifiedBytes = totalBytes;
    return true;
}

bool VaultStorage::removeFile(const SecureKey &masterKey,
                              const QString &fileId,
                              QString *error)
{
    QLockFile lock(m_vaultDirectory + QStringLiteral(".lock"));
    lock.setStaleLockTime(30000);
    if (!lock.tryLock(LockTimeoutMs)) {
        setError(error, QStringLiteral("The vault is busy or its storage lock is unavailable."));
        return false;
    }

    if (!validFileId(fileId) || !masterKey.isValid()) {
        setError(error, QStringLiteral("Invalid vault key or file identifier."));
        return false;
    }

    QList<VaultFileEntry> entries;
    if (!loadIndex(masterKey, &entries, error) ||
        !validateIndexedFiles(entries, error))
        return false;

    bool found = false;
    for (int i = 0; i < entries.size(); ++i) {
        if (entries.at(i).id == fileId) {
            entries.removeAt(i);
            found = true;
            break;
        }
    }
    if (!found) {
        setError(error, QStringLiteral("The requested file is not in this vault."));
        return false;
    }

    // Remove the index reference first. A failed data deletion leaves only an
    // encrypted orphan, rather than a visible entry pointing to missing data.
    if (!saveIndex(masterKey, entries, error))
        return false;
    if (QFile::exists(dataPath(fileId)) && !QFile::remove(dataPath(fileId))) {
        setError(error, QStringLiteral("The entry was removed, but encrypted data cleanup failed."));
        return false;
    }
    const QString thumbnailPath = QDir(m_vaultDirectory).filePath(
        fileId + QStringLiteral(".sht"));
    if (QFile::exists(thumbnailPath) && !QFile::remove(thumbnailPath)) {
        setError(error, QStringLiteral("The entry was removed, but encrypted thumbnail cleanup failed."));
        return false;
    }
    return true;
}

} // namespace Stronghold
