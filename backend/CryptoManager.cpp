/*
 * Stronghold cryptographic foundation.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "CryptoManager.h"

#include <QJsonValue>
#include <QtGlobal>

#include <sodium.h>

#include <cstring>
#include <limits>

namespace Stronghold {
namespace {

const int KeyBytes = crypto_aead_xchacha20poly1305_ietf_KEYBYTES;
const int NonceBytes = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
const int SaltBytes = crypto_pwhash_SALTBYTES;
const int MasterKeyBytes = crypto_kdf_KEYBYTES;
const int RecoveryKeyBytes = 32;
const int EnvelopeVersion = 1;

QByteArray encode(const unsigned char *data, int size)
{
    return QByteArray(reinterpret_cast<const char *>(data), size).toBase64();
}

bool decode(const QJsonObject &object, const char *field, int expectedSize,
            QByteArray *out)
{
    const QJsonValue value = object.value(QLatin1String(field));
    if (!value.isString())
        return false;

    const QByteArray encoded = value.toString().toLatin1();
    const QByteArray decoded = QByteArray::fromBase64(encoded);
    if (decoded.size() != expectedSize || decoded.toBase64() != encoded)
        return false;

    *out = decoded;
    return true;
}

QByteArray wrapAssociatedData(const QByteArray &vaultId, const char *purpose)
{
    return QByteArray("Stronghold/v1/") + purpose + '/' + vaultId;
}

bool derivePasswordKey(const QString &password, const QByteArray &salt,
                       unsigned char *key, QString *error)
{
    if (password.isEmpty() || password.size() > 1024 || salt.size() != SaltBytes) {
        if (error) *error = QStringLiteral("Invalid password or salt.");
        return false;
    }

    QByteArray passwordBytes = password.toUtf8();
    const int result = crypto_pwhash(
        key, KeyBytes,
        passwordBytes.constData(),
        static_cast<unsigned long long>(passwordBytes.size()),
        reinterpret_cast<const unsigned char *>(salt.constData()),
        crypto_pwhash_OPSLIMIT_INTERACTIVE,
        crypto_pwhash_MEMLIMIT_INTERACTIVE,
        crypto_pwhash_ALG_ARGON2ID13);
    sodium_memzero(passwordBytes.data(), static_cast<size_t>(passwordBytes.size()));

    if (result != 0) {
        if (error) *error = QStringLiteral("Argon2id could not allocate the required memory.");
        return false;
    }
    return true;
}

bool sealMasterKey(const unsigned char *masterKey,
                   const unsigned char *wrappingKey,
                   const QByteArray &aad,
                   QByteArray *nonceOut,
                   QByteArray *cipherOut)
{
    unsigned char nonce[NonceBytes];
    randombytes_buf(nonce, sizeof nonce);

    unsigned char cipher[MasterKeyBytes + crypto_aead_xchacha20poly1305_ietf_ABYTES];
    unsigned long long cipherLength = 0;
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(
            cipher, &cipherLength, masterKey, MasterKeyBytes,
            reinterpret_cast<const unsigned char *>(aad.constData()),
            static_cast<unsigned long long>(aad.size()), nullptr,
            nonce, wrappingKey) != 0) {
        sodium_memzero(nonce, sizeof nonce);
        sodium_memzero(cipher, sizeof cipher);
        return false;
    }

    *nonceOut = QByteArray(reinterpret_cast<const char *>(nonce), sizeof nonce).toBase64();
    *cipherOut = QByteArray(reinterpret_cast<const char *>(cipher),
                            static_cast<int>(cipherLength)).toBase64();
    sodium_memzero(nonce, sizeof nonce);
    sodium_memzero(cipher, sizeof cipher);
    return true;
}

bool openMasterKey(const QByteArray &nonceEncoded,
                   const QByteArray &cipherEncoded,
                   const unsigned char *wrappingKey,
                   const QByteArray &aad,
                   unsigned char *masterKeyOut)
{
    const QByteArray nonce = QByteArray::fromBase64(nonceEncoded);
    const QByteArray cipher = QByteArray::fromBase64(cipherEncoded);
    if (nonce.size() != NonceBytes ||
        cipher.size() != MasterKeyBytes + crypto_aead_xchacha20poly1305_ietf_ABYTES ||
        nonce.toBase64() != nonceEncoded || cipher.toBase64() != cipherEncoded)
        return false;

    unsigned long long plainLength = 0;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
            masterKeyOut, &plainLength, nullptr,
            reinterpret_cast<const unsigned char *>(cipher.constData()),
            static_cast<unsigned long long>(cipher.size()),
            reinterpret_cast<const unsigned char *>(aad.constData()),
            static_cast<unsigned long long>(aad.size()),
            reinterpret_cast<const unsigned char *>(nonce.constData()),
            wrappingKey) != 0 || plainLength != MasterKeyBytes) {
        sodium_memzero(masterKeyOut, MasterKeyBytes);
        return false;
    }
    return true;
}

bool readEnvelope(const QJsonObject &envelope, QByteArray *vaultId,
                  QByteArray *salt, QString *error)
{
    if (envelope.value(QStringLiteral("format")).toString() != QStringLiteral("stronghold-vault") ||
        envelope.value(QStringLiteral("version")).toInt(-1) != EnvelopeVersion ||
        !decode(envelope, "vault_id", 16, vaultId) ||
        !decode(envelope, "password_salt", SaltBytes, salt)) {
        if (error) *error = QStringLiteral("Unsupported or invalid vault envelope.");
        return false;
    }
    return true;
}

} // namespace

SecureKey::SecureKey() : m_valid(false)
{
    sodium_memzero(m_bytes, sizeof m_bytes);
}

SecureKey::~SecureKey()
{
    clear();
}

SecureKey::SecureKey(SecureKey &&other) noexcept : m_valid(other.m_valid)
{
    std::memcpy(m_bytes, other.m_bytes, sizeof m_bytes);
    other.clear();
}

SecureKey &SecureKey::operator=(SecureKey &&other) noexcept
{
    if (this != &other) {
        clear();
        std::memcpy(m_bytes, other.m_bytes, sizeof m_bytes);
        m_valid = other.m_valid;
        other.clear();
    }
    return *this;
}

bool SecureKey::isValid() const
{
    return m_valid;
}

void SecureKey::clear()
{
    sodium_memzero(m_bytes, sizeof m_bytes);
    m_valid = false;
}

bool CryptoManager::createVault(const QString &password, QJsonObject *envelope,
                                QString *recoveryKeyHex, QString *error)
{
    if (!envelope || !recoveryKeyHex || password.isEmpty() || password.size() > 1024) {
        if (error) *error = QStringLiteral("A non-empty password and output values are required.");
        return false;
    }
    if (sodium_init() < 0) {
        if (error) *error = QStringLiteral("libsodium initialization failed.");
        return false;
    }

    unsigned char masterKey[MasterKeyBytes];
    unsigned char recoveryKey[RecoveryKeyBytes];
    unsigned char passwordKey[KeyBytes];
    unsigned char salt[SaltBytes];
    unsigned char vaultId[16];
    randombytes_buf(masterKey, sizeof masterKey);
    randombytes_buf(recoveryKey, sizeof recoveryKey);
    randombytes_buf(salt, sizeof salt);
    randombytes_buf(vaultId, sizeof vaultId);

    QByteArray saltBytes(reinterpret_cast<const char *>(salt), sizeof salt);
    QByteArray idBytes(reinterpret_cast<const char *>(vaultId), sizeof vaultId);
    QByteArray passwordNonce, passwordCipher, recoveryNonce, recoveryCipher;

    bool ok = derivePasswordKey(password, saltBytes, passwordKey, error);
    if (ok) {
        ok = sealMasterKey(masterKey, passwordKey,
                           wrapAssociatedData(idBytes, "password"),
                           &passwordNonce, &passwordCipher);
    }
    if (ok) {
        ok = sealMasterKey(masterKey, recoveryKey,
                           wrapAssociatedData(idBytes, "recovery"),
                           &recoveryNonce, &recoveryCipher);
    }

    if (ok) {
        QJsonObject result;
        result.insert(QStringLiteral("format"), QStringLiteral("stronghold-vault"));
        result.insert(QStringLiteral("version"), EnvelopeVersion);
        result.insert(QStringLiteral("vault_id"), QString::fromLatin1(encode(vaultId, sizeof vaultId)));
        result.insert(QStringLiteral("password_salt"), QString::fromLatin1(encode(salt, sizeof salt)));
        result.insert(QStringLiteral("password_nonce"), QString::fromLatin1(passwordNonce));
        result.insert(QStringLiteral("password_wrapped_key"), QString::fromLatin1(passwordCipher));
        result.insert(QStringLiteral("recovery_nonce"), QString::fromLatin1(recoveryNonce));
        result.insert(QStringLiteral("recovery_wrapped_key"), QString::fromLatin1(recoveryCipher));
        result.insert(QStringLiteral("kdf"), QStringLiteral("argon2id13-interactive"));
        *envelope = result;
        *recoveryKeyHex = QString::fromLatin1(
            QByteArray(reinterpret_cast<const char *>(recoveryKey), sizeof recoveryKey).toHex());
    } else if (error && error->isEmpty()) {
        *error = QStringLiteral("Could not create the vault key envelope.");
    }

    sodium_memzero(masterKey, sizeof masterKey);
    sodium_memzero(recoveryKey, sizeof recoveryKey);
    sodium_memzero(passwordKey, sizeof passwordKey);
    sodium_memzero(salt, sizeof salt);
    sodium_memzero(vaultId, sizeof vaultId);
    return ok;
}

bool CryptoManager::unlockWithPassword(const QString &password,
                                       const QJsonObject &envelope,
                                       SecureKey *masterKey, QString *error)
{
    if (!masterKey || sodium_init() < 0) {
        if (error) *error = QStringLiteral("Cryptography is unavailable.");
        return false;
    }
    masterKey->clear();
    QByteArray vaultId, salt;
    if (!readEnvelope(envelope, &vaultId, &salt, error))
        return false;

    unsigned char passwordKey[KeyBytes];
    const bool derived = derivePasswordKey(password, salt, passwordKey, error);
    if (!derived) {
        sodium_memzero(passwordKey, sizeof passwordKey);
        return false;
    }

    const QByteArray nonce = envelope.value(QStringLiteral("password_nonce")).toString().toLatin1();
    const QByteArray cipher = envelope.value(QStringLiteral("password_wrapped_key")).toString().toLatin1();
    const bool ok = openMasterKey(nonce, cipher, passwordKey,
                                  wrapAssociatedData(vaultId, "password"), masterKey->m_bytes);
    sodium_memzero(passwordKey, sizeof passwordKey);
    if (ok)
        masterKey->m_valid = true;
    else if (error)
        *error = QStringLiteral("Incorrect password or damaged vault data.");
    return ok;
}

bool CryptoManager::unlockWithRecoveryKey(const QString &recoveryKeyHex,
                                          const QJsonObject &envelope,
                                          SecureKey *masterKey, QString *error)
{
    if (!masterKey || sodium_init() < 0) {
        if (error) *error = QStringLiteral("Cryptography is unavailable.");
        return false;
    }
    masterKey->clear();
    QByteArray vaultId, salt;
    if (!readEnvelope(envelope, &vaultId, &salt, error))
        return false;

    const QByteArray encoded = recoveryKeyHex.toLatin1();
    QByteArray recoveryKey = QByteArray::fromHex(encoded);
    if (encoded.size() != RecoveryKeyBytes * 2 ||
        recoveryKey.size() != RecoveryKeyBytes ||
        recoveryKey.toHex() != encoded.toLower()) {
        if (error) *error = QStringLiteral("Recovery key must be 64 hexadecimal characters.");
        return false;
    }

    const QByteArray nonce = envelope.value(QStringLiteral("recovery_nonce")).toString().toLatin1();
    const QByteArray cipher = envelope.value(QStringLiteral("recovery_wrapped_key")).toString().toLatin1();
    const bool ok = openMasterKey(nonce, cipher,
                                  reinterpret_cast<const unsigned char *>(recoveryKey.constData()),
                                  wrapAssociatedData(vaultId, "recovery"), masterKey->m_bytes);
    sodium_memzero(recoveryKey.data(), static_cast<size_t>(recoveryKey.size()));
    if (ok)
        masterKey->m_valid = true;
    else if (error)
        *error = QStringLiteral("Incorrect recovery key or damaged vault data.");
    return ok;
}

bool CryptoManager::encryptRecord(const SecureKey &masterKey,
                                  const QByteArray &context,
                                  const QByteArray &associatedData,
                                  const QByteArray &plaintext,
                                  QByteArray *sealed, QString *error)
{
    if (!sealed || !masterKey.m_valid || context.size() != crypto_kdf_CONTEXTBYTES ||
        plaintext.size() > std::numeric_limits<int>::max() - NonceBytes - 4 - crypto_aead_xchacha20poly1305_ietf_ABYTES ||
        sodium_init() < 0) {
        if (error) *error = QStringLiteral("Invalid key, context, or plaintext size.");
        return false;
    }

    unsigned char subkey[crypto_kdf_KEYBYTES];
    if (crypto_kdf_derive_from_key(subkey, sizeof subkey, 1,
            context.constData(), masterKey.m_bytes) != 0) {
        if (error) *error = QStringLiteral("Could not derive the record key.");
        return false;
    }

    unsigned char nonce[NonceBytes];
    randombytes_buf(nonce, sizeof nonce);
    QByteArray output("SHR1", 4);
    output.append(reinterpret_cast<const char *>(nonce), sizeof nonce);
    output.resize(4 + NonceBytes + plaintext.size() +
                  crypto_aead_xchacha20poly1305_ietf_ABYTES);
    unsigned long long cipherLength = 0;
    const int result = crypto_aead_xchacha20poly1305_ietf_encrypt(
        reinterpret_cast<unsigned char *>(output.data() + 4 + NonceBytes),
        &cipherLength,
        reinterpret_cast<const unsigned char *>(plaintext.constData()),
        static_cast<unsigned long long>(plaintext.size()),
        reinterpret_cast<const unsigned char *>(associatedData.constData()),
        static_cast<unsigned long long>(associatedData.size()), nullptr,
        nonce, subkey);
    sodium_memzero(subkey, sizeof subkey);
    sodium_memzero(nonce, sizeof nonce);
    if (result != 0) {
        output.clear();
        if (error) *error = QStringLiteral("Record encryption failed.");
        return false;
    }
    output.resize(4 + NonceBytes + static_cast<int>(cipherLength));
    *sealed = output;
    return true;
}

bool CryptoManager::decryptRecord(const SecureKey &masterKey,
                                  const QByteArray &context,
                                  const QByteArray &associatedData,
                                  const QByteArray &sealed,
                                  QByteArray *plaintext, QString *error)
{
    if (!plaintext || !masterKey.m_valid || context.size() != crypto_kdf_CONTEXTBYTES ||
        sealed.size() < 4 + NonceBytes + crypto_aead_xchacha20poly1305_ietf_ABYTES ||
        sealed.left(4) != QByteArray("SHR1", 4) || sodium_init() < 0) {
        if (error) *error = QStringLiteral("Invalid key or encrypted record.");
        return false;
    }

    unsigned char subkey[crypto_kdf_KEYBYTES];
    if (crypto_kdf_derive_from_key(subkey, sizeof subkey, 1,
            context.constData(), masterKey.m_bytes) != 0) {
        if (error) *error = QStringLiteral("Could not derive the record key.");
        return false;
    }

    const unsigned char *nonce = reinterpret_cast<const unsigned char *>(sealed.constData() + 4);
    const unsigned char *cipher = reinterpret_cast<const unsigned char *>(sealed.constData() + 4 + NonceBytes);
    const unsigned long long cipherLength = static_cast<unsigned long long>(sealed.size() - 4 - NonceBytes);
    QByteArray result(static_cast<int>(cipherLength) -
                      crypto_aead_xchacha20poly1305_ietf_ABYTES, Qt::Uninitialized);
    unsigned long long plainLength = 0;
    const int status = crypto_aead_xchacha20poly1305_ietf_decrypt(
        reinterpret_cast<unsigned char *>(result.data()), &plainLength, nullptr,
        cipher, cipherLength,
        reinterpret_cast<const unsigned char *>(associatedData.constData()),
        static_cast<unsigned long long>(associatedData.size()), nonce, subkey);
    sodium_memzero(subkey, sizeof subkey);
    if (status != 0) {
        sodium_memzero(result.data(), static_cast<size_t>(result.size()));
        if (error) *error = QStringLiteral("Encrypted record authentication failed.");
        return false;
    }
    result.resize(static_cast<int>(plainLength));
    *plaintext = result;
    return true;
}

} // namespace Stronghold
