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
#include <sodium.h>

using namespace Stronghold;

class VaultStorageTests final : public QObject
{
    Q_OBJECT

private slots:
    void createImportListExportAndRemove();
    void refusesMissingOrUnauthenticatedIndex();
    void tamperedFileDoesNotPublishPlaintext();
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

    const QString outputPath = temporary.filePath(QStringLiteral("must-not-exist.txt"));
    QVERIFY(!storage.exportFile(key, id, outputPath, &error));
    QVERIFY(!QFileInfo::exists(outputPath));
}

QTEST_APPLESS_MAIN(VaultStorageTests)
#include "tst_VaultStorage.moc"
