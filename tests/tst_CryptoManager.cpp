/*
 * Stronghold cryptographic unit tests.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include "../backend/CryptoManager.h"

#include <QtTest>
#include <QBuffer>
#include <sodium.h>

using namespace Stronghold;

/**
 * Exercises the public cryptographic API with disposable keys and records.
 * These tests verify expected behaviour; they are not a substitute for an
 * independent cryptographic audit or fuzz testing.
 */
class CryptoManagerTests final : public QObject
{
    Q_OBJECT

private slots:
    /** A newly constructed key container must not expose a usable key. */
    void secureKeyStartsInvalid();

    /** Moving a key transfers validity and invalidates the source container. */
    void secureKeyMoveClearsSource();
    /** Clearing a key keeps its protected allocation reusable. */
    void secureKeyCanBeReusedAfterClear();

    /** A new vault can be opened using the password used at creation. */
    void createAndUnlockWithPassword();

    /** A wrong password must fail and leave the output key invalid. */
    void rejectIncorrectPassword();

    /** New envelopes record bounded Argon2id parameters and retain v1 compatibility. */
    void versionedKdfParametersAndLegacyUnlock();
    /** Invalid KDF identifiers or excessive parameters are rejected before derivation. */
    void rejectUnsafeKdfParameters();

    /** Malformed envelope structure and KDF fields are rejected before derivation. */
    void rejectMalformedEnvelopeStructure();
    /** Truncated wrapped-key fields fail authentication on both unlock routes. */
    void rejectTruncatedWrappedKeys();

    /** The independently generated recovery key must open the same vault. */
    void unlockWithRecoveryKey();

    /** A wrong recovery key must fail without leaving a usable key. */
    void rejectIncorrectRecoveryKey();

    /** Changing authenticated envelope data must prevent a password unlock. */
    void rejectTamperedEnvelope();

    /** Records round-trip, including empty content, under the same context. */
    void encryptDecryptRecord_data();
    void encryptDecryptRecord();

    /** A different context or associated-data value must fail authentication. */
    void rejectWrongRecordContext();
    void rejectWrongAssociatedData();

    /** A modified ciphertext must never produce accepted plaintext. */
    void rejectTamperedRecord();

    /** A different vault master key must not decrypt another vault's record. */
    void rejectRecordFromDifferentVault();
    void streamRoundTrip();
    void streamRejectsTampering();
    /** A later damaged chunk clears plaintext written by earlier chunks. */
    void streamFailureClearsOutput();
};

void CryptoManagerTests::secureKeyStartsInvalid()
{
    SecureKey key;
    QVERIFY(!key.isValid());
    key.clear();
    QVERIFY(!key.isValid());
}

void CryptoManagerTests::secureKeyMoveClearsSource()
{
    QJsonObject envelope;
    QString recoveryKey;
    QString error;
    QVERIFY2(CryptoManager::createVault(QStringLiteral("move-test-password"),
                                         &envelope, &recoveryKey, &error),
             qPrintable(error));

    SecureKey source;
    QVERIFY2(CryptoManager::unlockWithPassword(QStringLiteral("move-test-password"),
                                                envelope, &source, &error),
             qPrintable(error));
    QVERIFY(source.isValid());
    const bool sourceMemoryLocked = source.isMemoryLocked();

    SecureKey destination(std::move(source));
    QVERIFY(destination.isValid());
    QCOMPARE(destination.isMemoryLocked(), sourceMemoryLocked);
    QVERIFY(!source.isValid());
    QVERIFY(!source.isMemoryLocked());

    // A moved-from object no longer owns protected storage and must fail
    // safely rather than attempting to write a key through a null pointer.
    QVERIFY(!CryptoManager::unlockWithPassword(QStringLiteral("move-test-password"),
                                                envelope, &source, &error));
    QVERIFY(!source.isValid());

    SecureKey assigned;
    assigned = std::move(destination);
    QVERIFY(assigned.isValid());
    QVERIFY(!destination.isValid());

    assigned.clear();
    QVERIFY(!assigned.isValid());
}

void CryptoManagerTests::secureKeyCanBeReusedAfterClear()
{
    QJsonObject envelope;
    QString recoveryKey;
    QString error;
    QVERIFY2(CryptoManager::createVault(QStringLiteral("reuse-test-password"),
                                         &envelope, &recoveryKey, &error),
             qPrintable(error));

    SecureKey key;
    QVERIFY2(CryptoManager::unlockWithPassword(QStringLiteral("reuse-test-password"),
                                                envelope, &key, &error),
             qPrintable(error));
    QVERIFY(key.isValid());

    key.clear();
    QVERIFY(!key.isValid());

    QVERIFY2(CryptoManager::unlockWithPassword(QStringLiteral("reuse-test-password"),
                                                envelope, &key, &error),
             qPrintable(error));
    QVERIFY(key.isValid());
}

void CryptoManagerTests::createAndUnlockWithPassword()
{
    QJsonObject envelope;
    QString recoveryKey;
    QString error;
    QVERIFY2(CryptoManager::createVault(QStringLiteral("correct horse battery staple"),
                                         &envelope, &recoveryKey, &error),
             qPrintable(error));

    QVERIFY(!envelope.isEmpty());
    QCOMPARE(envelope.value(QStringLiteral("version")).toInt(), 2);
    QCOMPARE(envelope.value(QStringLiteral("kdf")).toString(), QStringLiteral("argon2id13"));
    QCOMPARE(envelope.value(QStringLiteral("kdf_opslimit")).toDouble(),
             static_cast<double>(crypto_pwhash_OPSLIMIT_INTERACTIVE));
    QCOMPARE(envelope.value(QStringLiteral("kdf_memlimit")).toDouble(),
             static_cast<double>(crypto_pwhash_MEMLIMIT_INTERACTIVE));
    QVERIFY(envelope.contains(QStringLiteral("password_wrapped_key")));
    QVERIFY(envelope.contains(QStringLiteral("recovery_wrapped_key")));
    QCOMPARE(recoveryKey.size(), 64);

    SecureKey key;
    QVERIFY2(CryptoManager::unlockWithPassword(QStringLiteral("correct horse battery staple"),
                                                envelope, &key, &error),
             qPrintable(error));
    QVERIFY(key.isValid());
}

void CryptoManagerTests::rejectIncorrectPassword()
{
    QJsonObject envelope;
    QString recoveryKey;
    QString error;
    QVERIFY2(CryptoManager::createVault(QStringLiteral("right-password"),
                                         &envelope, &recoveryKey, &error),
             qPrintable(error));

    SecureKey key;
    QVERIFY(!CryptoManager::unlockWithPassword(QStringLiteral("wrong-password"),
                                                envelope, &key, &error));
    QVERIFY(!key.isValid());
}

void CryptoManagerTests::unlockWithRecoveryKey()
{
    QJsonObject envelope;
    QString recoveryKey;
    QString error;
    QVERIFY2(CryptoManager::createVault(QStringLiteral("vault-password"),
                                         &envelope, &recoveryKey, &error),
             qPrintable(error));

    SecureKey key;
    QVERIFY2(CryptoManager::unlockWithRecoveryKey(recoveryKey, envelope, &key, &error),
             qPrintable(error));
    QVERIFY(key.isValid());

    // Recovery codes are case-insensitive hexadecimal input.
    SecureKey upperCaseKey;
    QVERIFY2(CryptoManager::unlockWithRecoveryKey(recoveryKey.toUpper(), envelope,
                                                   &upperCaseKey, &error),
             qPrintable(error));
    QVERIFY(upperCaseKey.isValid());
}

void CryptoManagerTests::rejectIncorrectRecoveryKey()
{
    QJsonObject envelope;
    QString recoveryKey;
    QString error;
    QVERIFY2(CryptoManager::createVault(QStringLiteral("vault-password"),
                                         &envelope, &recoveryKey, &error),
             qPrintable(error));

    QString wrongKey = recoveryKey;
    wrongKey[0] = wrongKey.at(0) == QLatin1Char('0') ? QLatin1Char('1') : QLatin1Char('0');

    SecureKey key;
    QVERIFY(!CryptoManager::unlockWithRecoveryKey(wrongKey, envelope, &key, &error));
    QVERIFY(!key.isValid());
}

void CryptoManagerTests::rejectTamperedEnvelope()
{
    QJsonObject envelope;
    QString recoveryKey;
    QString error;
    QVERIFY2(CryptoManager::createVault(QStringLiteral("vault-password"),
                                         &envelope, &recoveryKey, &error),
             qPrintable(error));

    // Altering the vault ID changes the AEAD associated data.
    QByteArray vaultId = QByteArray::fromBase64(
        envelope.value(QStringLiteral("vault_id")).toString().toLatin1());
    vaultId[0] = static_cast<char>(vaultId.at(0) ^ 0x01);
    envelope.insert(QStringLiteral("vault_id"), QString::fromLatin1(vaultId.toBase64()));

    SecureKey key;
    QVERIFY(!CryptoManager::unlockWithPassword(QStringLiteral("vault-password"),
                                                envelope, &key, &error));
    QVERIFY(!key.isValid());
}

void CryptoManagerTests::encryptDecryptRecord_data()
{
    QTest::addColumn<QByteArray>("plaintext");
    QTest::newRow("ordinary record") << QByteArray("Stronghold test record");
    QTest::newRow("empty record") << QByteArray();
    QTest::newRow("binary record") << QByteArray::fromHex("00010200ff7f");
}

void CryptoManagerTests::encryptDecryptRecord()
{
    QFETCH(QByteArray, plaintext);

    QJsonObject envelope;
    QString recoveryKey;
    QString error;
    QVERIFY2(CryptoManager::createVault(QStringLiteral("record-password"),
                                         &envelope, &recoveryKey, &error),
             qPrintable(error));

    SecureKey key;
    QVERIFY2(CryptoManager::unlockWithPassword(QStringLiteral("record-password"),
                                                envelope, &key, &error),
             qPrintable(error));

    const QByteArray context("STRHFILE", 8);
    const QByteArray aad("record-id:unit-test-1");
    QByteArray sealed;
    QVERIFY2(CryptoManager::encryptRecord(key, context, aad, plaintext, &sealed, &error),
             qPrintable(error));
    QVERIFY(sealed.size() >= 4 + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES
                             + crypto_aead_xchacha20poly1305_ietf_ABYTES);

    QByteArray recovered;
    QVERIFY2(CryptoManager::decryptRecord(key, context, aad, sealed, &recovered, &error),
             qPrintable(error));
    QCOMPARE(recovered, plaintext);
}

void CryptoManagerTests::rejectWrongRecordContext()
{
    QJsonObject envelope;
    QString recoveryKey;
    QString error;
    QVERIFY2(CryptoManager::createVault(QStringLiteral("record-password"),
                                         &envelope, &recoveryKey, &error),
             qPrintable(error));
    SecureKey key;
    QVERIFY2(CryptoManager::unlockWithPassword(QStringLiteral("record-password"),
                                                envelope, &key, &error),
             qPrintable(error));

    QByteArray sealed;
    QVERIFY(CryptoManager::encryptRecord(key, QByteArray("STRHFILE", 8),
                                          QByteArray("id"), QByteArray("secret"),
                                          &sealed, &error));
    QByteArray plaintext;
    QVERIFY(!CryptoManager::decryptRecord(key, QByteArray("STRHMETA", 8),
                                           QByteArray("id"), sealed, &plaintext, &error));
}

void CryptoManagerTests::rejectWrongAssociatedData()
{
    QJsonObject envelope;
    QString recoveryKey;
    QString error;
    QVERIFY2(CryptoManager::createVault(QStringLiteral("record-password"),
                                         &envelope, &recoveryKey, &error),
             qPrintable(error));
    SecureKey key;
    QVERIFY2(CryptoManager::unlockWithPassword(QStringLiteral("record-password"),
                                                envelope, &key, &error),
             qPrintable(error));

    QByteArray sealed;
    QVERIFY(CryptoManager::encryptRecord(key, QByteArray("STRHFILE", 8),
                                          QByteArray("record-A"), QByteArray("secret"),
                                          &sealed, &error));
    QByteArray plaintext;
    QVERIFY(!CryptoManager::decryptRecord(key, QByteArray("STRHFILE", 8),
                                           QByteArray("record-B"), sealed, &plaintext, &error));
}

void CryptoManagerTests::rejectTamperedRecord()
{
    QJsonObject envelope;
    QString recoveryKey;
    QString error;
    QVERIFY2(CryptoManager::createVault(QStringLiteral("record-password"),
                                         &envelope, &recoveryKey, &error),
             qPrintable(error));
    SecureKey key;
    QVERIFY2(CryptoManager::unlockWithPassword(QStringLiteral("record-password"),
                                                envelope, &key, &error),
             qPrintable(error));

    QByteArray sealed;
    QVERIFY(CryptoManager::encryptRecord(key, QByteArray("STRHFILE", 8),
                                          QByteArray("id"), QByteArray("secret"),
                                          &sealed, &error));
    sealed[sealed.size() - 1] = static_cast<char>(sealed.at(sealed.size() - 1) ^ 0x80);

    QByteArray plaintext("stale plaintext must be cleared");
    QVERIFY(!CryptoManager::decryptRecord(key, QByteArray("STRHFILE", 8),
                                           QByteArray("id"), sealed, &plaintext, &error));
    QVERIFY(plaintext.isEmpty());
}

void CryptoManagerTests::rejectRecordFromDifferentVault()
{
    QJsonObject firstEnvelope, secondEnvelope;
    QString firstRecovery, secondRecovery, error;
    QVERIFY2(CryptoManager::createVault(QStringLiteral("same-password"),
                                         &firstEnvelope, &firstRecovery, &error),
             qPrintable(error));
    QVERIFY2(CryptoManager::createVault(QStringLiteral("same-password"),
                                         &secondEnvelope, &secondRecovery, &error),
             qPrintable(error));

    SecureKey firstKey, secondKey;
    QVERIFY2(CryptoManager::unlockWithPassword(QStringLiteral("same-password"),
                                                firstEnvelope, &firstKey, &error),
             qPrintable(error));
    QVERIFY2(CryptoManager::unlockWithPassword(QStringLiteral("same-password"),
                                                secondEnvelope, &secondKey, &error),
             qPrintable(error));

    QByteArray sealed;
    QVERIFY(CryptoManager::encryptRecord(firstKey, QByteArray("STRHFILE", 8),
                                          QByteArray("id"), QByteArray("secret"),
                                          &sealed, &error));
    QByteArray plaintext;
    QVERIFY(!CryptoManager::decryptRecord(secondKey, QByteArray("STRHFILE", 8),
                                           QByteArray("id"), sealed, &plaintext, &error));
}


void CryptoManagerTests::streamRoundTrip()
{
    QJsonObject envelope;
    QString recoveryKey, error;
    QVERIFY(CryptoManager::createVault(QStringLiteral("stream-test"), &envelope,
                                        &recoveryKey, &error));
    SecureKey key;
    QVERIFY(CryptoManager::unlockWithPassword(QStringLiteral("stream-test"),
                                                envelope, &key, &error));

    const QList<QByteArray> samples = {
        QByteArray(),
        QByteArray("short stream"),
        QByteArray(2 * 1024 * 1024 + 137, 'A')
    };
    for (const QByteArray &original : samples) {
        QBuffer input;
        input.setData(original);
        QVERIFY(input.open(QIODevice::ReadOnly));
        QBuffer encrypted;
        QVERIFY(encrypted.open(QIODevice::ReadWrite));
        QVERIFY2(CryptoManager::encryptStream(key, QByteArray("STRHFILE", 8),
                                               QByteArray("file-1"), &input,
                                               &encrypted, &error), qPrintable(error));
        encrypted.seek(0);

        QBuffer output;
        QVERIFY(output.open(QIODevice::ReadWrite));
        QVERIFY2(CryptoManager::decryptStream(key, QByteArray("STRHFILE", 8),
                                               QByteArray("file-1"), &encrypted,
                                               &output, &error), qPrintable(error));
        QCOMPARE(output.data(), original);

        QByteArray range;
        const qint64 rangeOffset = original.size() > 1024 * 1024
            ? 1024 * 1024 - 31 : 0;
        const qint64 rangeLength = qMin<qint64>(256, original.size() - rangeOffset);
        QVERIFY2(CryptoManager::decryptStreamRange(key, QByteArray("STRHFILE", 8),
            QByteArray("file-1"), &encrypted, original.size(), rangeOffset,
            rangeLength, &range, &error), qPrintable(error));
        QCOMPARE(range, original.mid(static_cast<int>(rangeOffset),
                                     static_cast<int>(rangeLength)));
        if (original.size() >= 1024 * 1024) {
            QByteArray legacyFullRecord;
            QVERIFY2(CryptoManager::decryptStreamRange(
                key, QByteArray("STRHFILE", 8), QByteArray("file-1"),
                &encrypted, original.size(), 0, 1024 * 1024,
                &legacyFullRecord, &error), qPrintable(error));
            QCOMPARE(legacyFullRecord, original.left(1024 * 1024));
        }

        // The playback-session path validates framing once, then reuses the
        // guarded derived key while preserving per-chunk authentication.
        const auto session = CryptoManager::createStreamRangeSession(
            key, QByteArray("STRHFILE", 8), QByteArray("file-1"),
            &encrypted, original.size(), &error);
        QVERIFY2(session, qPrintable(error));
        QByteArray sessionRange;
        QVERIFY2(CryptoManager::decryptStreamRange(
            *session, &encrypted, rangeOffset, rangeLength,
            &sessionRange, &error), qPrintable(error));
        QCOMPARE(sessionRange, range);

        // Exercise the aligned full-record path, which now decrypts directly
        // into the final output allocation instead of copying a temporary
        // 1 MiB plaintext chunk into a second buffer.
        if (original.size() >= 1024 * 1024) {
            QByteArray fullRecord;
            QVERIFY2(CryptoManager::decryptStreamRange(
                *session, &encrypted, 0, 1024 * 1024,
                &fullRecord, &error), qPrintable(error));
            QCOMPARE(fullRecord, original.left(1024 * 1024));
        }
    }
}

void CryptoManagerTests::streamRejectsTampering()
{
    QJsonObject envelope;
    QString recoveryKey, error;
    QVERIFY(CryptoManager::createVault(QStringLiteral("stream-test"), &envelope,
                                        &recoveryKey, &error));
    SecureKey key;
    QVERIFY(CryptoManager::unlockWithPassword(QStringLiteral("stream-test"),
                                               envelope, &key, &error));

    QByteArray original("tamper test");
    QBuffer input(&original);
    QVERIFY(input.open(QIODevice::ReadOnly));
    QBuffer encrypted;
    QVERIFY(encrypted.open(QIODevice::ReadWrite));
    QVERIFY(CryptoManager::encryptStream(key, QByteArray("STRHFILE", 8),
                                          QByteArray("file-1"), &input,
                                          &encrypted, &error));
    QByteArray damaged = encrypted.data();
    // Corrupt the first independently authenticated SHS2 data chunk.
    const int firstChunkOffset = 4 + 16 + 8 + 16 + 1;
    damaged[firstChunkOffset] = static_cast<char>(
        static_cast<unsigned char>(damaged.at(firstChunkOffset)) ^ 0x01u);
    QBuffer damagedInput(&damaged);
    QVERIFY(damagedInput.open(QIODevice::ReadOnly));
    QBuffer output;
    QVERIFY(output.open(QIODevice::ReadWrite));
    QVERIFY(!CryptoManager::decryptStream(key, QByteArray("STRHFILE", 8),
                                           QByteArray("file-1"), &damagedInput,
                                           &output, &error));
}

void CryptoManagerTests::streamFailureClearsOutput()
{
    QJsonObject envelope;
    QString recoveryKey, error;
    QVERIFY2(CryptoManager::createVault(QStringLiteral("stream-cleanup-test"),
                                         &envelope, &recoveryKey, &error), qPrintable(error));
    SecureKey key;
    QVERIFY2(CryptoManager::unlockWithPassword(QStringLiteral("stream-cleanup-test"),
                                                envelope, &key, &error), qPrintable(error));

    // More than one SHS2 chunk ensures the first chunk is written before the
    // second independently authenticated chunk fails.
    const QByteArray original(2 * 1024 * 1024 + 99, 'S');
    QBuffer source;
    source.setData(original);
    QVERIFY(source.open(QIODevice::ReadOnly));
    QBuffer encrypted;
    QVERIFY(encrypted.open(QIODevice::ReadWrite));
    QVERIFY2(CryptoManager::encryptStream(key, QByteArray("STRHFILE", 8),
                                           QByteArray("cleanup-file"), &source,
                                           &encrypted, &error), qPrintable(error));

    QByteArray damaged = encrypted.data();
    const int firstChunkCipherLength = 1024 * 1024 + crypto_aead_xchacha20poly1305_ietf_ABYTES;
    const int secondChunkCipherOffset = 4 + 16 + 8 + 16 + firstChunkCipherLength;
    QVERIFY(damaged.size() > secondChunkCipherOffset);
    damaged[secondChunkCipherOffset] = static_cast<char>(
        static_cast<unsigned char>(damaged.at(secondChunkCipherOffset)) ^ 0x40u);

    QBuffer damagedInput;
    damagedInput.setData(damaged);
    QVERIFY(damagedInput.open(QIODevice::ReadOnly));
    QBuffer output;
    QVERIFY(output.open(QIODevice::ReadWrite));
    QVERIFY(!CryptoManager::decryptStream(key, QByteArray("STRHFILE", 8),
                                           QByteArray("cleanup-file"), &damagedInput,
                                           &output, &error));
    QVERIFY2(output.data().isEmpty(), "Partial plaintext remained after stream failure.");
}

void CryptoManagerTests::versionedKdfParametersAndLegacyUnlock()
{
    QJsonObject envelope;
    QString recoveryKey;
    QString error;
    QVERIFY2(CryptoManager::createVault(QStringLiteral("legacy-compatibility-password"),
                                         &envelope, &recoveryKey, &error), qPrintable(error));

    // Reconstruct the exact v1 metadata layout: the ciphertext and salt are
    // unchanged, and v1 implicitly selected libsodium's interactive profile.
    QJsonObject legacy = envelope;
    legacy.insert(QStringLiteral("version"), 1);
    legacy.insert(QStringLiteral("kdf"), QStringLiteral("argon2id13-interactive"));
    legacy.remove(QStringLiteral("kdf_opslimit"));
    legacy.remove(QStringLiteral("kdf_memlimit"));

    SecureKey key;
    QVERIFY2(CryptoManager::unlockWithPassword(QStringLiteral("legacy-compatibility-password"),
                                                legacy, &key, &error), qPrintable(error));
    QVERIFY(key.isValid());
}

void CryptoManagerTests::rejectUnsafeKdfParameters()
{
    QJsonObject envelope;
    QString recoveryKey;
    QString error;
    QVERIFY2(CryptoManager::createVault(QStringLiteral("kdf-validation-password"),
                                         &envelope, &recoveryKey, &error), qPrintable(error));

    QJsonObject excessiveMemory = envelope;
    excessiveMemory.insert(QStringLiteral("kdf_memlimit"),
                           static_cast<double>(1024ULL * 1024ULL * 1024ULL + 1ULL));
    SecureKey firstKey;
    QVERIFY(!CryptoManager::unlockWithPassword(QStringLiteral("kdf-validation-password"),
                                                excessiveMemory, &firstKey, &error));
    QVERIFY(!firstKey.isValid());

    QJsonObject unknownKdf = envelope;
    unknownKdf.insert(QStringLiteral("kdf"), QStringLiteral("unknown-kdf"));
    SecureKey secondKey;
    QVERIFY(!CryptoManager::unlockWithPassword(QStringLiteral("kdf-validation-password"),
                                                unknownKdf, &secondKey, &error));
    QVERIFY(!secondKey.isValid());
}


void CryptoManagerTests::rejectMalformedEnvelopeStructure()
{
    QJsonObject valid;
    QString recoveryKey;
    QString error;
    QVERIFY2(CryptoManager::createVault(QStringLiteral("envelope-parser-password"),
                                         &valid, &recoveryKey, &error), qPrintable(error));

    QList<QJsonObject> malformed;

    QJsonObject missingVaultId = valid;
    missingVaultId.remove(QStringLiteral("vault_id"));
    malformed.append(missingVaultId);

    QJsonObject invalidVaultId = valid;
    invalidVaultId.insert(QStringLiteral("vault_id"), QStringLiteral("not-base64!"));
    malformed.append(invalidVaultId);

    QJsonObject truncatedSalt = valid;
    truncatedSalt.insert(QStringLiteral("password_salt"),
                         QString::fromLatin1(QByteArray("short").toBase64()));
    malformed.append(truncatedSalt);

    QJsonObject unsupportedVersion = valid;
    unsupportedVersion.insert(QStringLiteral("version"), 99);
    malformed.append(unsupportedVersion);

    QJsonObject wrongFormat = valid;
    wrongFormat.insert(QStringLiteral("format"), QStringLiteral("other-format"));
    malformed.append(wrongFormat);

    QJsonObject stringOps = valid;
    stringOps.insert(QStringLiteral("kdf_opslimit"), QStringLiteral("3"));
    malformed.append(stringOps);

    QJsonObject fractionalOps = valid;
    fractionalOps.insert(QStringLiteral("kdf_opslimit"), 3.5);
    malformed.append(fractionalOps);

    QJsonObject tooFewOps = valid;
    tooFewOps.insert(QStringLiteral("kdf_opslimit"),
                     static_cast<double>(crypto_pwhash_OPSLIMIT_MIN - 1));
    malformed.append(tooFewOps);

    QJsonObject fractionalMemory = valid;
    fractionalMemory.insert(QStringLiteral("kdf_memlimit"),
                            static_cast<double>(crypto_pwhash_MEMLIMIT_MIN) + 0.5);
    malformed.append(fractionalMemory);

    for (int i = 0; i < malformed.size(); ++i) {
        SecureKey key;
        error.clear();
        QVERIFY2(!CryptoManager::unlockWithPassword(
                     QStringLiteral("envelope-parser-password"), malformed.at(i),
                     &key, &error),
                 qPrintable(QStringLiteral("Malformed envelope case %1 was accepted").arg(i)));
        QVERIFY2(!key.isValid(),
                 qPrintable(QStringLiteral("Malformed envelope case %1 left a valid key").arg(i)));
    }
}

void CryptoManagerTests::rejectTruncatedWrappedKeys()
{
    QJsonObject valid;
    QString recoveryKey;
    QString error;
    QVERIFY2(CryptoManager::createVault(QStringLiteral("truncated-envelope-password"),
                                         &valid, &recoveryKey, &error), qPrintable(error));

    QJsonObject shortPasswordNonce = valid;
    shortPasswordNonce.insert(QStringLiteral("password_nonce"),
                              QString::fromLatin1(QByteArray("short").toBase64()));
    SecureKey passwordNonceKey;
    QVERIFY(!CryptoManager::unlockWithPassword(QStringLiteral("truncated-envelope-password"),
                                                shortPasswordNonce, &passwordNonceKey, &error));
    QVERIFY(!passwordNonceKey.isValid());

    QJsonObject shortPasswordCipher = valid;
    shortPasswordCipher.insert(QStringLiteral("password_wrapped_key"),
                               QString::fromLatin1(QByteArray("short").toBase64()));
    SecureKey passwordCipherKey;
    QVERIFY(!CryptoManager::unlockWithPassword(QStringLiteral("truncated-envelope-password"),
                                                shortPasswordCipher, &passwordCipherKey, &error));
    QVERIFY(!passwordCipherKey.isValid());

    QJsonObject shortRecoveryNonce = valid;
    shortRecoveryNonce.insert(QStringLiteral("recovery_nonce"),
                              QString::fromLatin1(QByteArray("short").toBase64()));
    SecureKey recoveryNonceKey;
    QVERIFY(!CryptoManager::unlockWithRecoveryKey(recoveryKey, shortRecoveryNonce,
                                                   &recoveryNonceKey, &error));
    QVERIFY(!recoveryNonceKey.isValid());

    QJsonObject shortRecoveryCipher = valid;
    shortRecoveryCipher.insert(QStringLiteral("recovery_wrapped_key"),
                               QString::fromLatin1(QByteArray("short").toBase64()));
    SecureKey recoveryCipherKey;
    QVERIFY(!CryptoManager::unlockWithRecoveryKey(recoveryKey, shortRecoveryCipher,
                                                   &recoveryCipherKey, &error));
    QVERIFY(!recoveryCipherKey.isValid());
}

QTEST_APPLESS_MAIN(CryptoManagerTests)

#include "tst_CryptoManager.moc"
