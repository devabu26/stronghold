/*
 * Stronghold vault storage unit tests.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "../backend/VaultStorage.h"

#include <QtTest>
#include <QDir>
#include <QFile>
#include <QTemporaryDir>
#include <QBuffer>
#include <QFileInfo>
#include <QLockFile>
#include <QUuid>
#include <sodium.h>

using namespace Stronghold;

class VaultStorageTests final : public QObject
{
    Q_OBJECT

private slots:
    void createImportListExportAndRemove();
    void refusesMissingOrUnauthenticatedIndex();
    void tamperedFileDoesNotPublishPlaintext();
    void recoversOrphanedEncryptedFiles();
    void refusesMissingIndexedFile();
    void enforcesPrivateDirectoryPermissions();
    void refusesConcurrentMutation();
    void integrityRejectsUnindexedPayload();
    void rejectsOversizedEncryptedIndex();
    void refusesSymbolicLinkImport();
    void createsNestedFoldersAndMovesFiles();
    void movesAllFoldersIntoMatchingCategoryFolders();
    void importsSequentialDeviceWithoutPlaintextStaging();
    void storesAuthenticatedEncryptedThumbnails();
    void storesEncryptedFolderColours();
};

static bool makeKey(SecureKey *key, QString *error)
{
    QJsonObject envelope;
    QString recovery;
    return CryptoManager::createVault(QStringLiteral("storage-test-password"),
                                      &envelope, &recovery, error) &&
           CryptoManager::unlockWithPassword(QStringLiteral("storage-test-password"),
                                             envelope, key, error);
}

void VaultStorageTests::createImportListExportAndRemove()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    QString error;
    SecureKey key;
    QVERIFY2(makeKey(&key, &error), qPrintable(error));

    const QString vaultPath = temporary.filePath(QStringLiteral("vault"));
    VaultStorage storage(vaultPath);
    QVERIFY2(storage.createNew(key, &error), qPrintable(error));
    QVERIFY(!storage.createNew(key, &error));

    qint64 emptyFiles = -1;
    qint64 emptyBytes = -1;
    QVERIFY2(storage.verifyIntegrity(key, &emptyFiles, &emptyBytes, &error), qPrintable(error));
    QCOMPARE(emptyFiles, qint64(0));
    QCOMPARE(emptyBytes, qint64(0));

    const QByteArray original = QByteArray("private file contents\0with binary", 34);
    const QString sourcePath = temporary.filePath(QStringLiteral("source.bin"));
    QFile source(sourcePath);
    QVERIFY(source.open(QIODevice::WriteOnly));
    QCOMPARE(source.write(original), qint64(original.size()));
    source.close();

    QString id;
    QVERIFY2(storage.importFile(key, sourcePath, QStringLiteral("secret-name.bin"),
                                QStringLiteral("application/octet-stream"),
                                QStringLiteral("Documents"), QString(),
                                &id, &error), qPrintable(error));
    QVERIFY(!id.isEmpty());
    QVERIFY(!QFile::exists(QDir(vaultPath).filePath(QStringLiteral("secret-name.bin"))));

    QList<VaultFileEntry> entries;
    QVERIFY2(storage.listFiles(key, &entries, &error), qPrintable(error));
    QCOMPARE(entries.size(), 1);
    QCOMPARE(entries.first().name, QStringLiteral("secret-name.bin"));
    QCOMPARE(entries.first().size, qint64(original.size()));

    qint64 verifiedFiles = -1;
    qint64 verifiedBytes = -1;
    QVERIFY2(storage.verifyIntegrity(key, &verifiedFiles, &verifiedBytes, &error),
             qPrintable(error));
    QCOMPARE(verifiedFiles, qint64(1));
    QCOMPARE(verifiedBytes, qint64(original.size()));

    const QString outputPath = temporary.filePath(QStringLiteral("exported.bin"));
    QVERIFY2(storage.exportFile(key, id, outputPath, &error), qPrintable(error));
    QFile output(outputPath);
    QVERIFY(output.open(QIODevice::ReadOnly));
    QCOMPARE(output.readAll(), original);

    QVERIFY2(storage.removeFile(key, id, &error), qPrintable(error));
    QVERIFY(storage.listFiles(key, &entries, &error));
    QVERIFY(entries.isEmpty());
    QVERIFY(!QFile::exists(QDir(vaultPath).filePath(id + QStringLiteral(".shs"))));
}

/**
 * An All folder can be moved into a category folder when its entire
 * descendant tree contains only files belonging to that category.
 */
void VaultStorageTests::movesAllFoldersIntoMatchingCategoryFolders()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    QString error;
    SecureKey key;
    QVERIFY2(makeKey(&key, &error), qPrintable(error));

    VaultStorage storage(temporary.filePath(QStringLiteral("vault")));
    QVERIFY2(storage.createNew(key, &error), qPrintable(error));

    QString allFolderId;
    QString childFolderId;
    QString videosFolderId;
    QVERIFY2(storage.createFolder(key, QStringLiteral("From All"), QString(),
                                  QStringLiteral("All"), &allFolderId, &error), qPrintable(error));
    QVERIFY2(storage.createFolder(key, QStringLiteral("Nested"), allFolderId,
                                  QStringLiteral("All"), &childFolderId, &error), qPrintable(error));
    QVERIFY2(storage.createFolder(key, QStringLiteral("Video collection"), QString(),
                                  QStringLiteral("Videos"), &videosFolderId, &error), qPrintable(error));

    const QString videoPath = temporary.filePath(QStringLiteral("clip.mp4"));
    QFile video(videoPath);
    QVERIFY(video.open(QIODevice::WriteOnly));
    QCOMPARE(video.write("video-data"), qint64(10));
    video.close();

    QString videoId;
    QVERIFY2(storage.importFile(key, videoPath, QStringLiteral("clip.mp4"),
                                QStringLiteral("video/mp4"), QStringLiteral("Videos"),
                                childFolderId, &videoId, &error), qPrintable(error));

    QVERIFY2(storage.moveFolderToFolder(key, allFolderId, videosFolderId, &error),
             qPrintable(error));

    QList<VaultFolderEntry> folders;
    QVERIFY2(storage.listFolders(key, &folders, &error), qPrintable(error));
    for (const VaultFolderEntry &folder : folders) {
        if (folder.id == allFolderId || folder.id == childFolderId)
            QCOMPARE(folder.category, QStringLiteral("Videos"));
    }
    QList<VaultFileEntry> files;
    QVERIFY2(storage.listFiles(key, &files, &error), qPrintable(error));
    QCOMPARE(files.size(), 1);
    QCOMPARE(files.first().folderId, childFolderId);
    QCOMPARE(files.first().category, QStringLiteral("Videos"));
}

void VaultStorageTests::importsSequentialDeviceWithoutPlaintextStaging()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    QString error;
    SecureKey key;
    QVERIFY2(makeKey(&key, &error), qPrintable(error));

    VaultStorage storage(temporary.filePath(QStringLiteral("vault")));
    QVERIFY2(storage.createNew(key, &error), qPrintable(error));

    const QByteArray original = QByteArray("streamed archive member") +
            QByteArray(1, '\0') + QByteArray("with binary data");
    QBuffer source;
    source.setData(original);
    QVERIFY(source.open(QIODevice::ReadOnly));

    QString fileId;
    QVERIFY2(storage.importFileFromDevice(
                 key, &source, original.size(), QStringLiteral("member.bin"),
                 QStringLiteral("application/octet-stream"),
                 QStringLiteral("Documents"), QString(), &fileId, &error),
             qPrintable(error));
    QVERIFY(!fileId.isEmpty());

    QByteArray recovered;
    QVERIFY2(storage.readFileToMemory(key, fileId, &recovered, &error),
             qPrintable(error));
    QCOMPARE(recovered, original);

    // The storage API can authenticate and return a byte range without
    // decrypting the complete stored payload.
    QByteArray range;
    QVERIFY2(storage.readFileRange(key, fileId, 5, 12, &range, &error), qPrintable(error));
    QCOMPARE(range, original.mid(5, 12));
    QVERIFY2(storage.readFileRangeKnownSize(key, fileId, original.size(),
                                             5, 12, &range, &error), qPrintable(error));
    QCOMPARE(range, original.mid(5, 12));
    QVERIFY(!storage.readFileRange(key, fileId, original.size(), 1, &range, &error));
    QVERIFY(range.isEmpty());

    qint64 verifiedFiles = 0;
    qint64 verifiedBytes = 0;
    QVERIFY2(storage.verifyIntegrity(key, &verifiedFiles, &verifiedBytes, &error),
             qPrintable(error));
    QCOMPARE(verifiedFiles, qint64(1));
    QCOMPARE(verifiedBytes, qint64(original.size()));
}

void VaultStorageTests::refusesMissingOrUnauthenticatedIndex()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    QString error;
    SecureKey key;
    QVERIFY2(makeKey(&key, &error), qPrintable(error));

    VaultStorage missing(temporary.filePath(QStringLiteral("missing")));
    QVERIFY(!missing.openExisting(key, &error));
    QVERIFY(!QFileInfo::exists(temporary.filePath(QStringLiteral("missing"))));

    const QString vaultPath = temporary.filePath(QStringLiteral("vault"));
    VaultStorage storage(vaultPath);
    QVERIFY2(storage.createNew(key, &error), qPrintable(error));

    SecureKey wrongKey;
    QVERIFY2(makeKey(&wrongKey, &error), qPrintable(error));
    QVERIFY(!storage.openExisting(wrongKey, &error));
    QVERIFY(QFileInfo::exists(QDir(vaultPath).filePath(QStringLiteral(".stronghold-index"))));
}

void VaultStorageTests::tamperedFileDoesNotPublishPlaintext()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    QString error;
    SecureKey key;
    QVERIFY2(makeKey(&key, &error), qPrintable(error));

    const QString vaultPath = temporary.filePath(QStringLiteral("vault"));
    VaultStorage storage(vaultPath);
    QVERIFY2(storage.createNew(key, &error), qPrintable(error));

    const QString sourcePath = temporary.filePath(QStringLiteral("source.txt"));
    QFile source(sourcePath);
    QVERIFY(source.open(QIODevice::WriteOnly));
    source.write("do not leak on failed authentication");
    source.close();

    QString id;
    QVERIFY2(storage.importFile(key, sourcePath, QStringLiteral("source.txt"),
                                QStringLiteral("text/plain"), QString(), QString(),
                                &id, &error), qPrintable(error));

    const QString encryptedPath = QDir(vaultPath).filePath(id + QStringLiteral(".shs"));
    QFile encrypted(encryptedPath);
    QVERIFY(encrypted.open(QIODevice::ReadWrite));
    QByteArray bytes = encrypted.readAll();
    QVERIFY(bytes.size() > 8);
    bytes[bytes.size() - 1] = static_cast<char>(bytes.at(bytes.size() - 1) ^ 0x01);
    QVERIFY(encrypted.resize(0));
    QCOMPARE(encrypted.write(bytes), qint64(bytes.size()));
    encrypted.close();

    qint64 verifiedFiles = 123;
    qint64 verifiedBytes = 456;
    QVERIFY(!storage.verifyIntegrity(key, &verifiedFiles, &verifiedBytes, &error));
    // Failed verification must not publish misleading partial success counts.
    QCOMPARE(verifiedFiles, qint64(123));
    QCOMPARE(verifiedBytes, qint64(456));

    const QString outputPath = temporary.filePath(QStringLiteral("must-not-exist.txt"));
    QVERIFY(!storage.exportFile(key, id, outputPath, &error));
    QVERIFY(!QFileInfo::exists(outputPath));
}


void VaultStorageTests::recoversOrphanedEncryptedFiles()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    QString error;
    SecureKey key;
    QVERIFY2(makeKey(&key, &error), qPrintable(error));

    const QString vaultPath = temporary.filePath(QStringLiteral("vault"));
    VaultStorage storage(vaultPath);
    QVERIFY2(storage.createNew(key, &error), qPrintable(error));

    const QString orphanId = QUuid::createUuid().toString(QUuid::WithoutBraces);
    const QString orphanPath = QDir(vaultPath).filePath(orphanId + QStringLiteral(".shs"));
    QFile orphan(orphanPath);
    QVERIFY(orphan.open(QIODevice::WriteOnly));
    QCOMPARE(orphan.write("orphan"), qint64(6));
    orphan.close();

    QVERIFY2(storage.openExisting(key, &error), qPrintable(error));
    QVERIFY(!QFileInfo::exists(orphanPath));
}

void VaultStorageTests::refusesMissingIndexedFile()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    QString error;
    SecureKey key;
    QVERIFY2(makeKey(&key, &error), qPrintable(error));

    const QString vaultPath = temporary.filePath(QStringLiteral("vault"));
    VaultStorage storage(vaultPath);
    QVERIFY2(storage.createNew(key, &error), qPrintable(error));

    const QString sourcePath = temporary.filePath(QStringLiteral("source.txt"));
    QFile source(sourcePath);
    QVERIFY(source.open(QIODevice::WriteOnly));
    source.write("indexed data");
    source.close();

    QString id;
    QVERIFY2(storage.importFile(key, sourcePath, QStringLiteral("source.txt"),
                                QStringLiteral("text/plain"), QString(), QString(),
                                &id, &error), qPrintable(error));
    QVERIFY(QFile::remove(QDir(vaultPath).filePath(id + QStringLiteral(".shs"))));
    QVERIFY(!storage.openExisting(key, &error));
}

void VaultStorageTests::enforcesPrivateDirectoryPermissions()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    QString error;
    SecureKey key;
    QVERIFY2(makeKey(&key, &error), qPrintable(error));

    const QString vaultPath = temporary.filePath(QStringLiteral("vault"));
    VaultStorage storage(vaultPath);
    QVERIFY2(storage.createNew(key, &error), qPrintable(error));

    const QFile::Permissions permissions = QFileInfo(vaultPath).permissions();
    QVERIFY(permissions.testFlag(QFile::ReadOwner));
    QVERIFY(permissions.testFlag(QFile::WriteOwner));
    QVERIFY(permissions.testFlag(QFile::ExeOwner));
    QVERIFY(!permissions.testFlag(QFile::ReadGroup));
    QVERIFY(!permissions.testFlag(QFile::WriteGroup));
    QVERIFY(!permissions.testFlag(QFile::ExeGroup));
    QVERIFY(!permissions.testFlag(QFile::ReadOther));
    QVERIFY(!permissions.testFlag(QFile::WriteOther));
    QVERIFY(!permissions.testFlag(QFile::ExeOther));
}

void VaultStorageTests::refusesConcurrentMutation()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    QString error;
    SecureKey key;
    QVERIFY2(makeKey(&key, &error), qPrintable(error));

    const QString vaultPath = temporary.filePath(QStringLiteral("vault"));
    VaultStorage storage(vaultPath);
    QVERIFY2(storage.createNew(key, &error), qPrintable(error));

    QLockFile externalLock(vaultPath + QStringLiteral(".lock"));
    externalLock.setStaleLockTime(0);
    QVERIFY(externalLock.tryLock());

    const QString sourcePath = temporary.filePath(QStringLiteral("source.txt"));
    QFile source(sourcePath);
    QVERIFY(source.open(QIODevice::WriteOnly));
    source.write("locked");
    source.close();

    QString id;
    QVERIFY(!storage.importFile(key, sourcePath, QStringLiteral("locked.txt"),
                                QStringLiteral("text/plain"), QString(), QString(),
                                &id, &error));
    externalLock.unlock();
}


void VaultStorageTests::integrityRejectsUnindexedPayload()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    QString error;
    SecureKey key;
    QVERIFY2(makeKey(&key, &error), qPrintable(error));

    const QString vaultPath = temporary.filePath(QStringLiteral("vault"));
    VaultStorage storage(vaultPath);
    QVERIFY2(storage.createNew(key, &error), qPrintable(error));
    QVERIFY2(storage.openExisting(key, &error), qPrintable(error));

    const QString orphanId = QUuid::createUuid().toString(QUuid::WithoutBraces);
    const QString orphanPath = QDir(vaultPath).filePath(orphanId + QStringLiteral(".shs"));
    QFile orphan(orphanPath);
    QVERIFY(orphan.open(QIODevice::WriteOnly));
    QCOMPARE(orphan.write("unexpected"), qint64(10));
    orphan.close();

    qint64 verifiedFiles = 77;
    qint64 verifiedBytes = 88;
    QVERIFY(!storage.verifyIntegrity(key, &verifiedFiles, &verifiedBytes, &error));
    QCOMPARE(verifiedFiles, qint64(77));
    QCOMPARE(verifiedBytes, qint64(88));
}

void VaultStorageTests::rejectsOversizedEncryptedIndex()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    QString error;
    SecureKey key;
    QVERIFY2(makeKey(&key, &error), qPrintable(error));

    const QString vaultPath = temporary.filePath(QStringLiteral("vault"));
    VaultStorage storage(vaultPath);
    QVERIFY2(storage.createNew(key, &error), qPrintable(error));

    QFile index(QDir(vaultPath).filePath(QStringLiteral(".stronghold-index")));
    QVERIFY(index.open(QIODevice::WriteOnly | QIODevice::Truncate));
    // The parser must reject the size before attempting JSON or decryption.
    QByteArray oversized(64 * 1024 * 1024 + 1, 'X');
    QCOMPARE(index.write(oversized), qint64(oversized.size()));
    index.close();

    QVERIFY(!storage.openExisting(key, &error));
    QVERIFY(error.contains(QStringLiteral("too large")) ||
            error.contains(QStringLiteral("exceeds")));
}

void VaultStorageTests::refusesSymbolicLinkImport()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    QString error;
    SecureKey key;
    QVERIFY2(makeKey(&key, &error), qPrintable(error));

    const QString vaultPath = temporary.filePath(QStringLiteral("vault"));
    VaultStorage storage(vaultPath);
    QVERIFY2(storage.createNew(key, &error), qPrintable(error));

    const QString sourcePath = temporary.filePath(QStringLiteral("real-source.txt"));
    QFile source(sourcePath);
    QVERIFY(source.open(QIODevice::WriteOnly));
    QCOMPARE(source.write("private source"), qint64(14));
    source.close();

    const QString linkPath = temporary.filePath(QStringLiteral("source-link.txt"));
    if (!QFile::link(sourcePath, linkPath))
        QSKIP("The test filesystem does not support symbolic links.");

    QString id;
    QVERIFY(!storage.importFile(key, linkPath, QStringLiteral("linked.txt"),
                                QStringLiteral("text/plain"), QStringLiteral("Documents"),
                                QString(), &id, &error));
    QVERIFY(!error.isEmpty());

    // The same target remains importable when addressed directly.
    error.clear();
    QVERIFY2(storage.importFile(key, sourcePath, QStringLiteral("real-source.txt"),
                                QStringLiteral("text/plain"), QStringLiteral("Documents"),
                                QString(), &id, &error), qPrintable(error));
}

void VaultStorageTests::createsNestedFoldersAndMovesFiles()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    QString error;
    SecureKey key;
    QVERIFY2(makeKey(&key, &error), qPrintable(error));

    const QString vaultPath = temporary.filePath(QStringLiteral("vault"));
    VaultStorage storage(vaultPath);
    QVERIFY2(storage.createNew(key, &error), qPrintable(error));

    QString parentId;
    QVERIFY2(storage.createFolder(key, QStringLiteral("Trips"), QString(),
                                  QStringLiteral("All"), &parentId, &error),
             qPrintable(error));
    QString childId;
    QVERIFY2(storage.createFolder(key, QStringLiteral("2026"), parentId,
                                  QStringLiteral("All"), &childId, &error),
             qPrintable(error));
    QVERIFY(!parentId.isEmpty());
    QVERIFY(!childId.isEmpty());
    QVERIFY(parentId != childId);

    const QString sourcePath = temporary.filePath(QStringLiteral("photo.jpg"));
    QFile source(sourcePath);
    QVERIFY(source.open(QIODevice::WriteOnly));
    QCOMPARE(source.write("image-data"), qint64(10));
    source.close();
    QString fileId;
    QVERIFY2(storage.importFile(key, sourcePath, QStringLiteral("photo.jpg"),
                                QStringLiteral("image/jpeg"), QStringLiteral("Photos"),
                                QString(), &fileId, &error), qPrintable(error));
    QVERIFY2(storage.moveFileToFolder(key, fileId, childId, &error), qPrintable(error));

    QList<VaultFolderEntry> folders;
    QVERIFY2(storage.listFolders(key, &folders, &error), qPrintable(error));
    QCOMPARE(folders.size(), 2);
    QCOMPARE(folders.at(0).name, QStringLiteral("Trips"));
    QCOMPARE(folders.at(1).name, QStringLiteral("2026"));
    QCOMPARE(folders.at(1).parentId, parentId);

    QList<VaultFileEntry> files;
    QVERIFY2(storage.listFiles(key, &files, &error), qPrintable(error));
    QCOMPARE(files.size(), 1);
    QCOMPARE(files.first().folderId, childId);

    QVERIFY(!storage.removeFolder(key, parentId, &error));
    QVERIFY2(storage.moveFileToFolder(key, fileId, QString(), &error), qPrintable(error));
    QVERIFY2(storage.removeFolder(key, childId, &error), qPrintable(error));
    QVERIFY2(storage.removeFolder(key, parentId, &error), qPrintable(error));
    QVERIFY2(storage.openExisting(key, &error), qPrintable(error));
}


/** Thumbnail sidecars are authenticated, bounded, and removed with originals. */
void VaultStorageTests::storesEncryptedFolderColours()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    QString error;
    SecureKey key;
    QVERIFY2(makeKey(&key, &error), qPrintable(error));

    VaultStorage storage(temporary.filePath(QStringLiteral("vault")));
    QVERIFY2(storage.createNew(key, &error), qPrintable(error));

    QString folderId;
    QVERIFY2(storage.createFolder(key, QStringLiteral("Colour test"), QString(),
                                  QStringLiteral("Documents"), &folderId, &error),
             qPrintable(error));

    QVERIFY2(storage.setFolderColor(key, folderId, QStringLiteral("#2196F3"), &error),
             qPrintable(error));
    QList<VaultFolderEntry> folders;
    QVERIFY2(storage.listFolders(key, &folders, &error), qPrintable(error));
    QCOMPARE(folders.size(), 1);
    QCOMPARE(folders.first().color, QStringLiteral("#2196F3"));

    QVERIFY(!storage.setFolderColor(key, folderId, QStringLiteral("blue"), &error));
    QVERIFY2(storage.listFolders(key, &folders, &error), qPrintable(error));
    QCOMPARE(folders.first().color, QStringLiteral("#2196F3"));

    // Empty colour resets the folder to the theme's default presentation.
    QVERIFY2(storage.setFolderColor(key, folderId, QString(), &error), qPrintable(error));
    QVERIFY2(storage.listFolders(key, &folders, &error), qPrintable(error));
    QVERIFY(folders.first().color.isEmpty());
    QVERIFY2(storage.verifyIntegrity(key, nullptr, nullptr, &error), qPrintable(error));
}

void VaultStorageTests::storesAuthenticatedEncryptedThumbnails()
{
    QTemporaryDir temporary;
    QVERIFY(temporary.isValid());
    QString error;
    SecureKey key;
    QVERIFY2(makeKey(&key, &error), qPrintable(error));

    const QString vaultPath = temporary.filePath(QStringLiteral("vault"));
    VaultStorage storage(vaultPath);
    QVERIFY2(storage.createNew(key, &error), qPrintable(error));

    const QString sourcePath = temporary.filePath(QStringLiteral("photo.jpg"));
    QFile source(sourcePath);
    QVERIFY(source.open(QIODevice::WriteOnly));
    QCOMPARE(source.write("original image payload"), qint64(22));
    source.close();

    QString fileId;
    QVERIFY2(storage.importFile(key, sourcePath, QStringLiteral("photo.jpg"),
                                QStringLiteral("image/jpeg"), QStringLiteral("Photos"),
                                QString(), &fileId, &error), qPrintable(error));

    const QByteArray thumbnail("small jpeg thumbnail bytes");
    QVERIFY2(storage.writeFileThumbnail(key, fileId, thumbnail, &error),
             qPrintable(error));
    const QString sidecar = QDir(vaultPath).filePath(fileId + QStringLiteral(".sht"));
    QVERIFY(QFileInfo(sidecar).isFile());
    QFile encrypted(sidecar);
    QVERIFY(encrypted.open(QIODevice::ReadOnly));
    const QByteArray sealed = encrypted.readAll();
    QVERIFY(!sealed.contains(thumbnail));

    QByteArray recovered;
    QVERIFY2(storage.readFileThumbnail(key, fileId, &recovered, &error),
             qPrintable(error));
    QCOMPARE(recovered, thumbnail);

    // A modified sidecar must never release unauthenticated thumbnail bytes.
    encrypted.close();
    QVERIFY(encrypted.open(QIODevice::ReadWrite));
    QByteArray tampered = encrypted.readAll();
    QVERIFY(!tampered.isEmpty());
    tampered[tampered.size() - 1] =
        static_cast<char>(tampered.at(tampered.size() - 1) ^ 0x01);
    QVERIFY(encrypted.resize(0));
    QCOMPARE(encrypted.write(tampered), qint64(tampered.size()));
    encrypted.close();
    QVERIFY(!storage.readFileThumbnail(key, fileId, &recovered, &error));
    QVERIFY(recovered.isEmpty());

    QVERIFY2(storage.writeFileThumbnail(key, fileId, thumbnail, &error),
             qPrintable(error));
    QVERIFY2(storage.removeFile(key, fileId, &error), qPrintable(error));
    QVERIFY(!QFileInfo::exists(sidecar));
}

QTEST_APPLESS_MAIN(VaultStorageTests)
#include "tst_VaultStorage.moc"
