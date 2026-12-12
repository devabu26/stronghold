/*
 * Stronghold vault lifecycle tests.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "../backend/VaultManager.h"
#include "../backend/VaultStorage.h"

#include <QtTest>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QImage>
#include <QJsonDocument>
#include <QTemporaryDir>
#include <QVariantMap>

#include <archive.h>
#include <archive_entry.h>

using namespace Stronghold;

class VaultManagerTests final : public QObject
{
    Q_OBJECT

private slots:
    void createsPrivateVaultWithEncryptedName();
    void discoversAndUnlocksExistingVault();
    void supportsRecoveryKeyUnlock();
    void rejectsInvalidCreationRequests();
    void recoveryKeyCanBeClearedAndVaultLocked();
    void removesVaultOnlyAfterPinConfirmation();
    void importsFileAndPreservesOriginal();
    void deletesImportedFileOnlyAfterExplicitRequest();
    void createsNestedFoldersAndOrganisesImportedFiles();
    void foldersRemainInTheirLibraryCategory();
    void allFoldersCanContainMixedCategories();
    void opensPhotoAsTransientDataUrl();
    void rejectsPlaybackForPhoto();
    void importsZipFolderTreeDirectlyIntoVault();
    void rejectsUnsafeZipPathsWithoutCreatingVaultEntries();
};

void VaultManagerTests::importsZipFolderTreeDirectlyIntoVault()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());

    const QString zipPath = temporary.filePath(QStringLiteral("Imported.zip"));
    const QByteArray encodedZipPath = QFile::encodeName(zipPath);
    struct archive *writer = archive_write_new();
    QVERIFY(writer != nullptr);
    QVERIFY(archive_write_set_format_zip(writer) == ARCHIVE_OK);
    QVERIFY(archive_write_open_filename(writer, encodedZipPath.constData()) == ARCHIVE_OK);

    auto addDirectory = [writer](const char *path) {
        struct archive_entry *entry = archive_entry_new();
        archive_entry_set_pathname(entry, path);
        archive_entry_set_filetype(entry, AE_IFDIR);
        archive_entry_set_perm(entry, 0700);
        archive_entry_set_size(entry, 0);
        const int status = archive_write_header(writer, entry);
        archive_entry_free(entry);
        return status == ARCHIVE_OK;
    };
    QVERIFY(addDirectory("Imported/"));
    QVERIFY(addDirectory("Imported/Nested/"));

    const QByteArray contents("folder import test");
    struct archive_entry *fileEntry = archive_entry_new();
    archive_entry_set_pathname(fileEntry, "Imported/Nested/hello.txt");
    archive_entry_set_filetype(fileEntry, AE_IFREG);
    archive_entry_set_perm(fileEntry, 0600);
    archive_entry_set_size(fileEntry, contents.size());
    QVERIFY(archive_write_header(writer, fileEntry) == ARCHIVE_OK);
    QCOMPARE(archive_write_data(writer, contents.constData(),
                                static_cast<size_t>(contents.size())),
             static_cast<la_ssize_t>(contents.size()));
    archive_entry_free(fileEntry);
    QVERIFY(archive_write_close(writer) == ARCHIVE_OK);
    QVERIFY(archive_write_free(writer) == ARCHIVE_OK);

    VaultManager manager(temporary.path());
    QVERIFY2(manager.createVault(QStringLiteral("ZIP test vault"),
                                 QStringLiteral("zip-test-password"),
                                 QStringLiteral("zip-test-password")),
             qPrintable(manager.lastError()));
    QVERIFY2(manager.createFolder(QStringLiteral("Destination"), QString(),
                                   QStringLiteral("Documents")),
             qPrintable(manager.lastError()));
    QString destinationId;
    for (const QVariant &folderValue : manager.folders()) {
        const QVariantMap folder = folderValue.toMap();
        if (folder.value(QStringLiteral("name")).toString() == QStringLiteral("Destination"))
            destinationId = folder.value(QStringLiteral("id")).toString();
    }
    QVERIFY(!destinationId.isEmpty());

    QVERIFY2(manager.importZipArchive(zipPath, QStringLiteral("Documents"),
                                      destinationId),
             qPrintable(manager.lastError()));

    const QVariantList folders = manager.folders();
    QCOMPARE(folders.size(), 3);
    bool foundRoot = false;
    bool foundNested = false;
    QString rootId;
    for (const QVariant &folderValue : folders) {
        const QVariantMap folder = folderValue.toMap();
        if (folder.value(QStringLiteral("name")).toString() == QStringLiteral("Imported")) {
            foundRoot = true;
            rootId = folder.value(QStringLiteral("id")).toString();
            QCOMPARE(folder.value(QStringLiteral("parentId")).toString(), destinationId);
        }
        if (folder.value(QStringLiteral("name")).toString() == QStringLiteral("Nested") &&
            !folder.value(QStringLiteral("parentId")).toString().isEmpty())
            foundNested = true;
    }
    QVERIFY(foundRoot);
    QVERIFY(foundNested);
    QVERIFY(!rootId.isEmpty());

    const QVariantList files = manager.files();
    QCOMPARE(files.size(), 1);
    const QVariantMap importedFile = files.first().toMap();
    QCOMPARE(importedFile.value(QStringLiteral("name")).toString(),
             QStringLiteral("hello.txt"));
    QCOMPARE(importedFile.value(QStringLiteral("category")).toString(),
             QStringLiteral("Documents"));
    QVERIFY(QFileInfo::exists(zipPath));
}

void VaultManagerTests::rejectsUnsafeZipPathsWithoutCreatingVaultEntries()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());

    const QString zipPath = temporary.filePath(QStringLiteral("unsafe.zip"));
    const QByteArray encodedZipPath = QFile::encodeName(zipPath);
    struct archive *writer = archive_write_new();
    QVERIFY(writer != nullptr);
    QVERIFY(archive_write_set_format_zip(writer) == ARCHIVE_OK);
    QVERIFY(archive_write_open_filename(writer, encodedZipPath.constData()) == ARCHIVE_OK);

    const QByteArray contents("must not be imported");
    struct archive_entry *entry = archive_entry_new();
    archive_entry_set_pathname(entry, "../outside.txt");
    archive_entry_set_filetype(entry, AE_IFREG);
    archive_entry_set_perm(entry, 0600);
    archive_entry_set_size(entry, contents.size());
    QVERIFY(archive_write_header(writer, entry) == ARCHIVE_OK);
    QCOMPARE(archive_write_data(writer, contents.constData(),
                                static_cast<size_t>(contents.size())),
             static_cast<la_ssize_t>(contents.size()));
    archive_entry_free(entry);
    QVERIFY(archive_write_close(writer) == ARCHIVE_OK);
    QVERIFY(archive_write_free(writer) == ARCHIVE_OK);

    VaultManager manager(temporary.path());
    QVERIFY2(manager.createVault(QStringLiteral("Unsafe ZIP test"),
                                 QStringLiteral("zip-test-password"),
                                 QStringLiteral("zip-test-password")),
             qPrintable(manager.lastError()));
    QVERIFY(!manager.importZipArchive(zipPath, QStringLiteral("Documents")));
    QVERIFY(!manager.lastError().isEmpty());
    QVERIFY(manager.folders().isEmpty());
    QVERIFY(manager.files().isEmpty());
    QVERIFY(!QFileInfo::exists(temporary.filePath(QStringLiteral("outside.txt"))));
}

void VaultManagerTests::createsPrivateVaultWithEncryptedName()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());

    VaultManager manager(temporary.path());
    QVERIFY2(manager.createVault(QStringLiteral("Personal Documents"),
                                 QStringLiteral("correct horse battery staple"),
                                 QStringLiteral("correct horse battery staple")),
             qPrintable(manager.lastError()));

    QVERIFY(manager.isUnlocked());
    QCOMPARE(manager.activeVaultName(), QStringLiteral("Personal Documents"));
    QVERIFY(!manager.activeVaultId().isEmpty());
    QCOMPARE(manager.recoveryKey().size(), 64);

    const QString vaultPath = QDir(temporary.path()).filePath(
        QStringLiteral("vaults/") + manager.activeVaultId());
    QVERIFY(QFileInfo(vaultPath).isDir());

    QFile envelopeFile(QDir(vaultPath).filePath(QStringLiteral("vault.envelope")));
    QVERIFY(envelopeFile.open(QIODevice::ReadOnly));
    const QByteArray envelopeBytes = envelopeFile.readAll();
    const QJsonDocument envelopeDocument = QJsonDocument::fromJson(envelopeBytes);
    QVERIFY(envelopeDocument.isObject());
    QVERIFY(!envelopeBytes.contains("correct horse battery staple"));
    QVERIFY(!envelopeBytes.contains("Personal Documents"));

    // The intentionally public vault.info file contains only the display name.
    QFile infoFile(QDir(vaultPath).filePath(QStringLiteral("vault.info")));
    QVERIFY(infoFile.open(QIODevice::ReadOnly));
    const QByteArray infoBytes = infoFile.readAll();
    QVERIFY(infoBytes.contains("Personal Documents"));

    QFile indexFile(QDir(vaultPath).filePath(QStringLiteral(".stronghold-index")));
    QVERIFY(indexFile.open(QIODevice::ReadOnly));
    const QByteArray encryptedIndex = indexFile.readAll();
    QVERIFY(!encryptedIndex.contains("Personal Documents"));

    SecureKey unlockedKey;
    QString error;
    QVERIFY2(CryptoManager::unlockWithPassword(
                 QStringLiteral("correct horse battery staple"),
                 envelopeDocument.object(), &unlockedKey, &error),
             qPrintable(error));

    VaultStorage storage(vaultPath);
    QVERIFY2(storage.openExisting(unlockedKey, &error), qPrintable(error));
    QString recoveredName;
    QVERIFY2(storage.readVaultName(unlockedKey, &recoveredName, &error), qPrintable(error));
    QCOMPARE(recoveredName, QStringLiteral("Personal Documents"));
}

void VaultManagerTests::discoversAndUnlocksExistingVault()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());

    QString vaultId;
    {
        VaultManager creator(temporary.path());
        QVERIFY2(creator.createVault(QStringLiteral("Family Archive"),
                                     QStringLiteral("archive password"),
                                     QStringLiteral("archive password")),
                 qPrintable(creator.lastError()));
        vaultId = creator.activeVaultId();
        creator.clearRecoveryKey();
        creator.lockVault();
    }

    VaultManager manager(temporary.path());
    QVERIFY2(manager.refreshVaults(), qPrintable(manager.lastError()));
    QCOMPARE(manager.availableVaultIds(), QStringList() << vaultId);
    QCOMPARE(manager.availableVaultNames(), QStringList() << QStringLiteral("Family Archive"));
    QVERIFY(!manager.isUnlocked());
    QVERIFY(manager.activeVaultName().isEmpty());

    QVERIFY(!manager.unlockVaultWithPassword(vaultId, QStringLiteral("wrong password")));
    QVERIFY(!manager.isUnlocked());
    QVERIFY(!manager.lastError().isEmpty());

    QVERIFY2(manager.unlockVaultWithPassword(vaultId, QStringLiteral("archive password")),
             qPrintable(manager.lastError()));
    QVERIFY(manager.isUnlocked());
    QCOMPARE(manager.activeVaultId(), vaultId);
    QCOMPARE(manager.activeVaultName(), QStringLiteral("Family Archive"));
}

void VaultManagerTests::supportsRecoveryKeyUnlock()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());

    QString vaultId;
    QString recoveryKey;
    {
        VaultManager creator(temporary.path());
        QVERIFY2(creator.createVault(QStringLiteral("Recovery Test"),
                                     QStringLiteral("recovery password"),
                                     QStringLiteral("recovery password")),
                 qPrintable(creator.lastError()));
        vaultId = creator.activeVaultId();
        recoveryKey = creator.recoveryKey();
        creator.clearRecoveryKey();
        creator.lockVault();
    }

    VaultManager manager(temporary.path());
    QVERIFY2(manager.refreshVaults(), qPrintable(manager.lastError()));
    QVERIFY2(manager.unlockVaultWithRecoveryKey(vaultId, recoveryKey),
             qPrintable(manager.lastError()));
    QVERIFY(manager.isUnlocked());
    QCOMPARE(manager.activeVaultName(), QStringLiteral("Recovery Test"));
}

void VaultManagerTests::rejectsInvalidCreationRequests()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());

    VaultManager manager(temporary.path());
    QVERIFY(!manager.createVault(QString(), QStringLiteral("password"),
                                 QStringLiteral("password")));
    QVERIFY(!manager.lastError().isEmpty());
    QVERIFY(!manager.isUnlocked());

    QVERIFY(!manager.createVault(QStringLiteral("Personal"), QStringLiteral("one"),
                                 QStringLiteral("two")));
    QVERIFY(!manager.isUnlocked());

    QVERIFY(!manager.createVault(QStringLiteral("Personal"), QString(), QString()));
    QVERIFY(!manager.isUnlocked());

    // New vaults require a meaningful minimum length; legacy vault unlocks
    // are unaffected because this check is creation-only.
    QVERIFY(!manager.createVault(QStringLiteral("Personal"),
                                 QStringLiteral("short"),
                                 QStringLiteral("short")));
    QVERIFY(!manager.isUnlocked());
}

void VaultManagerTests::recoveryKeyCanBeClearedAndVaultLocked()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());

    VaultManager manager(temporary.path());
    QVERIFY2(manager.createVault(QStringLiteral("Private"),
                                 QStringLiteral("another strong password"),
                                 QStringLiteral("another strong password")),
             qPrintable(manager.lastError()));
    QVERIFY(manager.isUnlocked());
    QCOMPARE(manager.recoveryKey().size(), 64);

    manager.clearRecoveryKey();
    QVERIFY(manager.recoveryKey().isEmpty());
    QVERIFY(manager.isUnlocked());

    manager.lockVault();
    QVERIFY(!manager.isUnlocked());
    QVERIFY(manager.activeVaultId().isEmpty());
    QVERIFY(manager.activeVaultName().isEmpty());
}


void VaultManagerTests::deletesImportedFileOnlyAfterExplicitRequest()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());

    VaultManager manager(temporary.path());
    QVERIFY2(manager.createVault(QStringLiteral("Delete Test"),
                                 QStringLiteral("delete test password"),
                                 QStringLiteral("delete test password")),
             qPrintable(manager.lastError()));

    const QString sourcePath = temporary.filePath(QStringLiteral("delete-me.txt"));
    QFile source(sourcePath);
    QVERIFY(source.open(QIODevice::WriteOnly));
    const QByteArray contents("encrypted file deletion test");
    QCOMPARE(source.write(contents), qint64(contents.size()));
    source.close();

    QVERIFY2(manager.importFile(sourcePath, QStringLiteral("delete-me.txt"),
                                QStringLiteral("text/plain"),
                                QStringLiteral("Documents")),
             qPrintable(manager.lastError()));
    QTRY_VERIFY(!manager.importInProgress());
    QCOMPARE(manager.files().size(), 1);
    const QString fileId = manager.files().first().toMap()
                               .value(QStringLiteral("id")).toString();
    QVERIFY(!fileId.isEmpty());

    // The manager does not remove anything until the UI explicitly invokes
    // the confirmed deletion action; the original source is never touched.
    QVERIFY(QFileInfo::exists(sourcePath));
    QVERIFY2(manager.removeImportedFile(fileId), qPrintable(manager.lastError()));
    QVERIFY(manager.files().isEmpty());
    QVERIFY(QFileInfo::exists(sourcePath));
    QFile preserved(sourcePath);
    QVERIFY(preserved.open(QIODevice::ReadOnly));
    QCOMPARE(preserved.readAll(), contents);
}


void VaultManagerTests::importsFileAndPreservesOriginal()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());

    VaultManager manager(temporary.path());
    QVERIFY2(manager.createVault(QStringLiteral("Import Test"),
                                 QStringLiteral("import test password"),
                                 QStringLiteral("import test password")),
             qPrintable(manager.lastError()));

    const QByteArray original("private media payload with binary");
    const QString sourcePath = temporary.filePath(QStringLiteral("holiday-photo.bin"));
    QFile source(sourcePath);
    QVERIFY(source.open(QIODevice::WriteOnly));
    QCOMPARE(source.write(original), qint64(original.size()));
    source.close();

    QVERIFY2(manager.importFile(sourcePath, QStringLiteral("holiday-photo.bin"),
                                QStringLiteral("application/octet-stream"),
                                QStringLiteral("Documents")),
             qPrintable(manager.lastError()));
    QTRY_VERIFY(!manager.importInProgress());

    // Import never deletes or modifies the user source file.
    QVERIFY(QFileInfo::exists(sourcePath));
    QFile preserved(sourcePath);
    QVERIFY(preserved.open(QIODevice::ReadOnly));
    QCOMPARE(preserved.readAll(), original);

    QCOMPARE(manager.files().size(), 1);
    const QVariantMap entry = manager.files().first().toMap();
    QCOMPARE(entry.value(QStringLiteral("name")).toString(),
             QStringLiteral("holiday-photo.bin"));
    QCOMPARE(entry.value(QStringLiteral("size")).toLongLong(),
             qint64(original.size()));

    manager.lockVault();
    QVERIFY(manager.files().isEmpty());
}

void VaultManagerTests::removesVaultOnlyAfterPinConfirmation()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());

    VaultManager manager(temporary.path());
    QVERIFY2(manager.createVault(QStringLiteral("Delete Me"),
                                 QStringLiteral("deletion test password"),
                                 QStringLiteral("deletion test password")),
             qPrintable(manager.lastError()));
    const QString vaultId = manager.activeVaultId();
    const QString vaultPath = QDir(temporary.path()).filePath(
        QStringLiteral("vaults/") + vaultId);
    QVERIFY(QFileInfo(vaultPath).isDir());

    // An unlocked vault must never be eligible for deletion.
    QVERIFY(!manager.beginVaultDeletion(vaultId));
    QVERIFY(QFileInfo(vaultPath).isDir());

    manager.lockVault();
    QVERIFY2(manager.beginVaultDeletion(vaultId), qPrintable(manager.lastError()));
    const QString firstPin = manager.deletionPin();
    QCOMPARE(firstPin.size(), 6);
    QVERIFY(firstPin.at(0).isDigit());
    QVERIFY(firstPin.at(5).isDigit());

    const QString wrongPin = firstPin == QStringLiteral("000000")
        ? QStringLiteral("000001") : QStringLiteral("000000");
    QVERIFY(!manager.confirmVaultDeletion(vaultId, wrongPin));
    QCOMPARE(manager.deletionPin(), firstPin);
    QVERIFY(QFileInfo(vaultPath).isDir());

    // Three incorrect attempts invalidate the one-time confirmation.
    QVERIFY(!manager.confirmVaultDeletion(vaultId, wrongPin));
    QVERIFY(!manager.confirmVaultDeletion(vaultId, wrongPin));
    QVERIFY(manager.deletionPin().isEmpty());
    QVERIFY(QFileInfo(vaultPath).isDir());

    // A fresh confirmation can then remove the locked vault.
    QVERIFY2(manager.beginVaultDeletion(vaultId), qPrintable(manager.lastError()));
    const QString secondPin = manager.deletionPin();
    QCOMPARE(secondPin.size(), 6);
    QVERIFY2(manager.confirmVaultDeletion(vaultId, secondPin),
             qPrintable(manager.lastError()));
    QVERIFY(!QFileInfo::exists(vaultPath));
    QVERIFY(manager.availableVaultIds().isEmpty());
    QVERIFY(manager.availableVaultNames().isEmpty());
}

void VaultManagerTests::createsNestedFoldersAndOrganisesImportedFiles()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());

    VaultManager manager(temporary.path());
    QVERIFY2(manager.createVault(QStringLiteral("Folder Test"),
                                 QStringLiteral("folder test password"),
                                 QStringLiteral("folder test password")),
             qPrintable(manager.lastError()));

    QVERIFY2(manager.createFolder(QStringLiteral("Travel")),
             qPrintable(manager.lastError()));
    QCOMPARE(manager.folders().size(), 1);
    const QString parentId = manager.folders().first().toMap()
                                 .value(QStringLiteral("id")).toString();
    QVERIFY(!parentId.isEmpty());

    QVERIFY2(manager.createFolder(QStringLiteral("2026"), parentId),
             qPrintable(manager.lastError()));
    QCOMPARE(manager.folders().size(), 2);
    const QString childId = manager.folders().last().toMap()
                                .value(QStringLiteral("id")).toString();

    QVERIFY2(manager.createFolder(QStringLiteral("Archive")),
             qPrintable(manager.lastError()));
    const QString archiveId = manager.folders().last().toMap()
                                  .value(QStringLiteral("id")).toString();

    // A folder cannot be moved into itself or any of its descendants.
    QVERIFY(!manager.moveFolderToFolder(parentId, childId));
    QVERIFY(!manager.lastError().isEmpty());

    // Moving a parent preserves the complete nested subtree.
    QVERIFY2(manager.moveFolderToFolder(parentId, archiveId),
             qPrintable(manager.lastError()));
    QCOMPARE(manager.folders().first().toMap()
                 .value(QStringLiteral("parentId")).toString(), archiveId);
    QCOMPARE(manager.folders().at(1).toMap()
                 .value(QStringLiteral("parentId")).toString(), parentId);
    QVERIFY2(manager.moveFolderToFolder(parentId, QString()),
             qPrintable(manager.lastError()));

    const QString sourcePath = temporary.filePath(QStringLiteral("ticket.pdf"));
    QFile source(sourcePath);
    QVERIFY(source.open(QIODevice::WriteOnly));
    QCOMPARE(source.write("ticket"), qint64(6));
    source.close();

    QVERIFY2(manager.importFile(sourcePath, QStringLiteral("ticket.pdf"),
                                QStringLiteral("application/pdf"),
                                QStringLiteral("Documents"), childId),
             qPrintable(manager.lastError()));
    QTRY_VERIFY(!manager.importInProgress());
    QCOMPARE(manager.files().size(), 1);
    QCOMPARE(manager.files().first().toMap()
                 .value(QStringLiteral("folderId")).toString(), childId);

    // A folder containing a file must not be removable.
    QVERIFY(!manager.removeFolder(childId));
    QVERIFY(!manager.lastError().isEmpty());

    // A parent with a nested folder must also be retained.
    QVERIFY(!manager.removeFolder(parentId));
    QVERIFY(!manager.lastError().isEmpty());

    const QString fileId = manager.files().first().toMap()
                               .value(QStringLiteral("id")).toString();
    QVERIFY2(manager.moveFileToFolder(fileId, QString()),
             qPrintable(manager.lastError()));
    QCOMPARE(manager.files().first().toMap()
                 .value(QStringLiteral("folderId")).toString(), QString());

    QVERIFY2(manager.removeFolder(childId), qPrintable(manager.lastError()));
    QVERIFY2(manager.removeFolder(parentId), qPrintable(manager.lastError()));
    QVERIFY2(manager.removeFolder(archiveId), qPrintable(manager.lastError()));
    QVERIFY(manager.folders().isEmpty());
    QVERIFY(QFileInfo::exists(sourcePath));
}

void VaultManagerTests::foldersRemainInTheirLibraryCategory()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());

    VaultManager manager(temporary.path());
    QVERIFY2(manager.createVault(QStringLiteral("Category Test"),
                                 QStringLiteral("category test password"),
                                 QStringLiteral("category test password")),
             qPrintable(manager.lastError()));

    QVERIFY2(manager.createFolder(QStringLiteral("Apple"), QString(),
                                  QStringLiteral("Photos")),
             qPrintable(manager.lastError()));
    QVERIFY2(manager.createFolder(QStringLiteral("Clips"), QString(),
                                  QStringLiteral("Videos")),
             qPrintable(manager.lastError()));
    QCOMPARE(manager.folders().size(), 2);

    QString photoFolderId;
    QString videoFolderId;
    for (const QVariant &value : manager.folders()) {
        const QVariantMap folder = value.toMap();
        if (folder.value(QStringLiteral("name")).toString() == QStringLiteral("Apple")) {
            photoFolderId = folder.value(QStringLiteral("id")).toString();
            QCOMPARE(folder.value(QStringLiteral("category")).toString(),
                     QStringLiteral("Photos"));
        } else if (folder.value(QStringLiteral("name")).toString() == QStringLiteral("Clips")) {
            videoFolderId = folder.value(QStringLiteral("id")).toString();
            QCOMPARE(folder.value(QStringLiteral("category")).toString(),
                     QStringLiteral("Videos"));
        }
    }
    QVERIFY(!photoFolderId.isEmpty());
    QVERIFY(!videoFolderId.isEmpty());

    QVERIFY2(manager.createFolder(QStringLiteral("iPhone"), photoFolderId,
                                  QStringLiteral("Photos")),
             qPrintable(manager.lastError()));
    QCOMPARE(manager.folders().size(), 3);
    QVERIFY(!manager.createFolder(QStringLiteral("Wrong category"), photoFolderId,
                                  QStringLiteral("Videos")));
    QVERIFY(!manager.moveFolderToFolder(photoFolderId, videoFolderId));

    const QString sourcePath = temporary.filePath(QStringLiteral("note.txt"));
    QFile source(sourcePath);
    QVERIFY(source.open(QIODevice::WriteOnly));
    QCOMPARE(source.write("note"), qint64(4));
    source.close();

    QVERIFY2(manager.importFile(sourcePath, QStringLiteral("note.txt"),
                                QStringLiteral("text/plain"),
                                QStringLiteral("Documents"), QString()),
             qPrintable(manager.lastError()));
    QTRY_VERIFY(!manager.importInProgress());
    const QString fileId = manager.files().first().toMap()
                               .value(QStringLiteral("id")).toString();
    QVERIFY(!manager.moveFileToFolder(fileId, photoFolderId));

    // Folder categories are authenticated metadata and survive a fresh unlock.
    const QString vaultId = manager.activeVaultId();
    manager.lockVault();
    QVERIFY2(manager.unlockVaultWithPassword(vaultId,
                                             QStringLiteral("category test password")),
             qPrintable(manager.lastError()));
    bool photoCategorySurvived = false;
    for (const QVariant &value : manager.folders()) {
        const QVariantMap folder = value.toMap();
        if (folder.value(QStringLiteral("id")).toString() == photoFolderId) {
            photoCategorySurvived =
                folder.value(QStringLiteral("category")).toString() == QStringLiteral("Photos");
        }
    }
    QVERIFY(photoCategorySurvived);
}


void VaultManagerTests::allFoldersCanContainMixedCategories()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());

    VaultManager manager(temporary.path());
    QVERIFY2(manager.createVault(QStringLiteral("All Folder Test"),
                                 QStringLiteral("all folder test password"),
                                 QStringLiteral("all folder test password")),
             qPrintable(manager.lastError()));

    QVERIFY2(manager.createFolder(QStringLiteral("Shared"), QString(),
                                  QStringLiteral("All")),
             qPrintable(manager.lastError()));
    QCOMPARE(manager.folders().size(), 1);
    const QString sharedFolderId = manager.folders().first().toMap()
                                       .value(QStringLiteral("id")).toString();
    QCOMPARE(manager.folders().first().toMap()
                 .value(QStringLiteral("category")).toString(),
             QStringLiteral("All"));

    const QString photoPath = temporary.filePath(QStringLiteral("photo.jpg"));
    QFile photo(photoPath);
    QVERIFY(photo.open(QIODevice::WriteOnly));
    QCOMPARE(photo.write("photo"), qint64(5));
    photo.close();
    QVERIFY2(manager.importFile(photoPath, QStringLiteral("photo.jpg"),
                                QStringLiteral("image/jpeg"),
                                QStringLiteral("Photos"), sharedFolderId),
             qPrintable(manager.lastError()));
    QTRY_VERIFY(!manager.importInProgress());

    const QString videoPath = temporary.filePath(QStringLiteral("clip.mp4"));
    QFile video(videoPath);
    QVERIFY(video.open(QIODevice::WriteOnly));
    QCOMPARE(video.write("video"), qint64(5));
    video.close();
    QVERIFY2(manager.importFile(videoPath, QStringLiteral("clip.mp4"),
                                QStringLiteral("video/mp4"),
                                QStringLiteral("Videos"), sharedFolderId),
             qPrintable(manager.lastError()));
    QTRY_VERIFY(!manager.importInProgress());

    const QString documentPath = temporary.filePath(QStringLiteral("notes.pdf"));
    QFile document(documentPath);
    QVERIFY(document.open(QIODevice::WriteOnly));
    QCOMPARE(document.write("document"), qint64(8));
    document.close();
    QVERIFY2(manager.importFile(documentPath, QStringLiteral("notes.pdf"),
                                QStringLiteral("application/pdf"),
                                QStringLiteral("Documents"), sharedFolderId),
             qPrintable(manager.lastError()));
    QTRY_VERIFY(!manager.importInProgress());

    QCOMPARE(manager.files().size(), 3);
    for (const QVariant &value : manager.files()) {
        const QVariantMap entry = value.toMap();
        QCOMPARE(entry.value(QStringLiteral("folderId")).toString(), sharedFolderId);
    }

    QVERIFY2(manager.createFolder(QStringLiteral("Nested"), sharedFolderId,
                                  QStringLiteral("All")),
             qPrintable(manager.lastError()));
    QCOMPARE(manager.folders().last().toMap()
                 .value(QStringLiteral("category")).toString(),
             QStringLiteral("All"));

    const QString vaultId = manager.activeVaultId();
    manager.lockVault();
    QVERIFY2(manager.unlockVaultWithPassword(vaultId,
                                             QStringLiteral("all folder test password")),
             qPrintable(manager.lastError()));
    QCOMPARE(manager.files().size(), 3);
    QCOMPARE(manager.folders().size(), 2);
}

void VaultManagerTests::opensPhotoAsTransientDataUrl()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());

    VaultManager manager(temporary.path());
    QVERIFY2(manager.createVault(QStringLiteral("Image Viewer Test"),
                                 QStringLiteral("image viewer test password"),
                                 QStringLiteral("image viewer test password")),
             qPrintable(manager.lastError()));

    const QString imagePath = temporary.filePath(QStringLiteral("sample.png"));
    QImage image(24, 16, QImage::Format_ARGB32);
    image.fill(Qt::red);
    QVERIFY(image.save(imagePath, "PNG"));

    QVERIFY2(manager.importFile(imagePath, QStringLiteral("sample.png"),
                                QStringLiteral("image/png"),
                                QStringLiteral("Photos"), QString()),
             qPrintable(manager.lastError()));
    QTRY_VERIFY(!manager.importInProgress());
    const QString fileId = manager.files().first().toMap()
                               .value(QStringLiteral("id")).toString();

    const QString dataUrl = manager.viewImage(fileId);
    QVERIFY2(dataUrl.startsWith(QStringLiteral("data:image/png;base64,")),
             qPrintable(manager.lastError()));
    QVERIFY(dataUrl.size() > 100);

    manager.lockVault();
    QVERIFY(manager.viewImage(fileId).isEmpty());
}


void VaultManagerTests::rejectsPlaybackForPhoto()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    VaultManager manager(temporary.path());
    QVERIFY(manager.createVault(QStringLiteral("Playback Test"),
                                QStringLiteral("playback test password"),
                                QStringLiteral("playback test password")));

    const QString imagePath = temporary.filePath(QStringLiteral("sample.png"));
    QImage image(16, 16, QImage::Format_ARGB32);
    image.fill(Qt::blue);
    QVERIFY(image.save(imagePath, "PNG"));
    QVERIFY(manager.importFile(imagePath, QStringLiteral("sample.png"),
                               QStringLiteral("image/png"),
                               QStringLiteral("Photos"), QString()));
    QTRY_VERIFY(!manager.importInProgress());

    const QString fileId = manager.files().first().toMap()
                               .value(QStringLiteral("id")).toString();
    QVERIFY(!manager.startVideoPlayback(fileId));
    QVERIFY(manager.lastError().contains(QStringLiteral("not a video")));
    manager.lockVault();
    QVERIFY(!manager.startVideoPlayback(fileId));
}

QTEST_APPLESS_MAIN(VaultManagerTests)

#include "tst_VaultManager.moc"
