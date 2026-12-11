/*
 * Stronghold cryptographic foundation.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "CryptoManager.h"

#include <QJsonValue>
#include <QIODevice>
#include <QBuffer>
#include <QFileDevice>
#include <QtGlobal>
#include <QDebug>

#include <sodium.h>

#include <cstring>
#include <limits>
#include <utility>

namespace Stronghold {
namespace {

const int KeyBytes = crypto_aead_xchacha20poly1305_ietf_KEYBYTES;
const int NonceBytes = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
const int SaltBytes = crypto_pwhash_SALTBYTES;
const int MasterKeyBytes = crypto_kdf_KEYBYTES;
const int RecoveryKeyBytes = 32;
const int LegacyEnvelopeVersion = 1;
const int EnvelopeVersion = 2;
const unsigned long long CurrentKdfOpsLimit = crypto_pwhash_OPSLIMIT_INTERACTIVE;
const size_t CurrentKdfMemLimit = crypto_pwhash_MEMLIMIT_INTERACTIVE;
// Bounds prevent a tampered envelope from requesting unreasonable KDF work.
const unsigned long long MaximumKdfOpsLimit = 10;
const size_t MaximumKdfMemLimit = static_cast<size_t>(256) * 1024 * 1024;

/**
 * Best-effort cleanup for a private QString copy. Detaching first ensures
 * this instance does not overwrite another implicitly-shared QString value.
 * Other copies held by Qt/QML or the caller remain outside this object's control.
 */
class ScopedQStringWiper final
{
public:
    explicit ScopedQStringWiper(QString *value) : m_value(value) {}
    ~ScopedQStringWiper()
    {
        if (m_value && !m_value->isEmpty()) {
            m_value->detach();
            m_value->fill(QChar(0));
            m_value->clear();
        }
    }
    ScopedQStringWiper(const ScopedQStringWiper &) = delete;
    ScopedQStringWiper &operator=(const ScopedQStringWiper &) = delete;
private:
    QString *m_value;
};

/** Base64-encodes binary envelope data for JSON-safe storage. */
QByteArray encode(const unsigned char *data, int size)
{
    return QByteArray(reinterpret_cast<const char *>(data), size).toBase64();
}

/**
 * Reads a base64 field from the envelope and enforces both its decoded size
 * and canonical encoding. Strict validation avoids accepting ambiguous forms.
 */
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

/**
 * Domain-separates the password and recovery wrapping operations and binds
 * each wrapped key to its vault identifier. This value is authenticated by AEAD.
 */
QByteArray wrapAssociatedData(const QByteArray &vaultId, const char *purpose)
{
    return QByteArray("Stronghold/v1/") + purpose + '/' + vaultId;
}

/**
 * Derives the password wrapping key with libsodium's Argon2id13 profile.
 * The UTF-8 password buffer is wiped immediately after the KDF call. The
 * caller must also wipe the output key buffer after it has finished using it.
 */
bool derivePasswordKey(const QString &password, const QByteArray &salt,
                       unsigned long long opsLimit, size_t memLimit,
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
        opsLimit,
        memLimit,
        crypto_pwhash_ALG_ARGON2ID13);
    sodium_memzero(passwordBytes.data(), static_cast<size_t>(passwordBytes.size()));

    if (result != 0) {
        if (error) *error = QStringLiteral("Argon2id could not allocate the required memory.");
        return false;
    }
    return true;
}

/**
 * Encrypts the vault master key under a wrapping key using a fresh random
 * XChaCha20-Poly1305 nonce. Nonce and ciphertext are base64-encoded for the
 * JSON envelope; temporary binary buffers are wiped before returning.
 */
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

/**
 * Validates the encoded nonce/ciphertext lengths, then authenticates and
 * decrypts the wrapped master key. On any authentication or length failure,
 * the output key buffer is zeroed so callers cannot use partial output.
 */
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

/**
 * Checks the envelope's format/version and extracts the vault ID and KDF salt.
 * This is structural validation only; wrapped-key authentication happens later.
 */
bool readEnvelope(const QJsonObject &envelope, QByteArray *vaultId,
                  QByteArray *salt, unsigned long long *opsLimit,
                  size_t *memLimit, QString *error)
{
    const int version = envelope.value(QStringLiteral("version")).toInt(-1);
    if (envelope.value(QStringLiteral("format")).toString() != QStringLiteral("stronghold-vault") ||
        (version != LegacyEnvelopeVersion && version != EnvelopeVersion) ||
        !decode(envelope, "vault_id", 16, vaultId) ||
        !decode(envelope, "password_salt", SaltBytes, salt)) {
        if (error) *error = QStringLiteral("Unsupported or invalid vault envelope.");
        return false;
    }

    unsigned long long selectedOps = CurrentKdfOpsLimit;
    size_t selectedMem = CurrentKdfMemLimit;
    const QString kdf = envelope.value(QStringLiteral("kdf")).toString();
    if (version == LegacyEnvelopeVersion) {
        // Version 1 stored only the Argon2id interactive profile name.
        if (kdf != QStringLiteral("argon2id13-interactive")) {
            if (error) *error = QStringLiteral("Unsupported legacy key-derivation profile.");
            return false;
        }
    } else {
        const QJsonValue opsValue = envelope.value(QStringLiteral("kdf_opslimit"));
        const QJsonValue memValue = envelope.value(QStringLiteral("kdf_memlimit"));
        const double opsNumber = opsValue.toDouble(-1.0);
        const double memNumber = memValue.toDouble(-1.0);
        if (kdf != QStringLiteral("argon2id13") || !opsValue.isDouble() ||
            !memValue.isDouble() || opsNumber < crypto_pwhash_OPSLIMIT_MIN ||
            opsNumber > static_cast<double>(MaximumKdfOpsLimit) ||
            memNumber < static_cast<double>(crypto_pwhash_MEMLIMIT_MIN) ||
            memNumber > static_cast<double>(MaximumKdfMemLimit) ||
            opsNumber != static_cast<double>(static_cast<unsigned long long>(opsNumber)) ||
            memNumber != static_cast<double>(static_cast<size_t>(memNumber))) {
            if (error) *error = QStringLiteral("Unsupported or unsafe key-derivation parameters.");
            return false;
        }
        selectedOps = static_cast<unsigned long long>(opsNumber);
        selectedMem = static_cast<size_t>(memNumber);
    }

    if (opsLimit) *opsLimit = selectedOps;
    if (memLimit) *memLimit = selectedMem;
    return true;
}


const int StreamChunkBytes = 64 * 1024;
const char StreamMagic[] = "SHS1";

/** Wipes a QByteArray's current storage before it is released or reused. */
void wipe(QByteArray *bytes)
{
    if (bytes && !bytes->isEmpty())
        sodium_memzero(bytes->data(), static_cast<size_t>(bytes->size()));
}

/** Wipes secretstream's internal key and nonce state when leaving a scope. */
struct StreamStateWiper
{
    crypto_secretstream_xchacha20poly1305_state state;
    ~StreamStateWiper() { sodium_memzero(&state, sizeof state); }
};

/**
 * Remove plaintext already written by a failed stream decryption. File-backed
 * and QBuffer devices can be truncated and rewound. Sequential sinks cannot
 * generally be rolled back; callers must discard those after failure.
 */
bool clearDecryptionOutput(QIODevice *output)
{
    if (!output)
        return true;

    if (QBuffer *buffer = qobject_cast<QBuffer *>(output)) {
        QByteArray &bytes = buffer->buffer();
        if (!bytes.isEmpty())
            sodium_memzero(bytes.data(), static_cast<size_t>(bytes.size()));
        bytes.clear();
        return buffer->seek(0);
    }

    if (QFileDevice *file = qobject_cast<QFileDevice *>(output))
        return file->resize(0) && file->seek(0);

    return output->isSequential();
}

/** Writes every byte, handling devices that accept only partial writes. */
bool writeAll(QIODevice *device, const char *data, qint64 size)
{
    qint64 written = 0;
    while (written < size) {
        const qint64 count = device->write(data + written, size - written);
        if (count <= 0)
            return false;
        written += count;
    }
    return true;
}

/**
 * Reads an exact byte count. cleanEof is true only when EOF occurs before
 * any byte is read; EOF in the middle of a field is always a truncation.
 */
bool readExact(QIODevice *device, char *data, qint64 size, bool *cleanEof = nullptr)
{
    qint64 received = 0;
    if (cleanEof)
        *cleanEof = false;

    while (received < size) {
        const qint64 count = device->read(data + received, size - received);
        if (count > 0) {
            received += count;
            continue;
        }
        if (device->atEnd()) {
            if (received == 0 && cleanEof)
                *cleanEof = true;
            return false;
        }
        return false;
    }
    return true;
}

/** Reads up to one plaintext chunk, tolerating ordinary short reads. */
bool readPlainChunk(QIODevice *device, QByteArray *chunk)
{
    chunk->clear();
    while (chunk->size() < StreamChunkBytes) {
        const qint64 remaining = StreamChunkBytes - chunk->size();
        const QByteArray part = device->read(remaining);
        if (!part.isEmpty()) {
            chunk->append(part);
            continue;
        }
        if (device->atEnd())
            return true;
        return false;
    }
    return true;
}

/** Encodes a chunk length as a four-byte unsigned big-endian integer. */
void encodeLength(quint32 length, unsigned char output[4])
{
    output[0] = static_cast<unsigned char>((length >> 24) & 0xff);
    output[1] = static_cast<unsigned char>((length >> 16) & 0xff);
    output[2] = static_cast<unsigned char>((length >> 8) & 0xff);
    output[3] = static_cast<unsigned char>(length & 0xff);
}

/** Decodes a four-byte unsigned big-endian chunk length. */
quint32 decodeLength(const unsigned char input[4])
{
    return (static_cast<quint32>(input[0]) << 24) |
           (static_cast<quint32>(input[1]) << 16) |
           (static_cast<quint32>(input[2]) << 8) |
            static_cast<quint32>(input[3]);
}

} // namespace

/**
 * Allocate key storage using libsodium's guarded secure allocator. libsodium
 * attempts to lock this allocation in RAM and protects it with guard pages;
 * the allocation is kept separate from ordinary Qt-managed buffers.
 */
SecureKey::SecureKey() : m_bytes(nullptr), m_valid(false), m_memoryLocked(false)
{
    if (sodium_init() >= 0)
        m_bytes = static_cast<unsigned char *>(sodium_malloc(MasterKeyBytes));
    if (m_bytes) {
        sodium_memzero(m_bytes, MasterKeyBytes);
        // sodium_malloc() attempts mlock internally but does not expose its
        // result. Verify explicitly so callers can distinguish locked memory
        // from guarded-but-swappable memory. This also requests MADV_DONTDUMP
        // on platforms where libsodium supports it.
        m_memoryLocked = (sodium_mlock(m_bytes, MasterKeyBytes) == 0);
        if (!m_memoryLocked)
            qWarning() << "Stronghold: master-key memory is not confirmed locked; guarded allocation remains active, but swap exposure is possible.";
    }
}

/** Release the protected allocation; sodium_free wipes it before release. */
SecureKey::~SecureKey()
{
    m_valid = false;
    m_memoryLocked = false;
    if (m_bytes) {
        sodium_free(m_bytes);
        m_bytes = nullptr;
    }
}

/** Transfer the protected allocation without copying key material. */
SecureKey::SecureKey(SecureKey &&other) noexcept
    : m_bytes(other.m_bytes), m_valid(other.m_valid), m_memoryLocked(other.m_memoryLocked)
{
    other.m_bytes = nullptr;
    other.m_valid = false;
    other.m_memoryLocked = false;
}

/** Release this allocation, then take ownership of the source allocation. */
SecureKey &SecureKey::operator=(SecureKey &&other) noexcept
{
    if (this != &other) {
        if (m_bytes)
            sodium_free(m_bytes);
        m_bytes = other.m_bytes;
        m_valid = other.m_valid;
        m_memoryLocked = other.m_memoryLocked;
        other.m_bytes = nullptr;
        other.m_valid = false;
        other.m_memoryLocked = false;
    }
    return *this;
}

/** Report key availability without exposing the key bytes. */
bool SecureKey::isValid() const
{
    return m_bytes != nullptr && m_valid;
}

/** Report the result of the operating-system memory-lock request. */
bool SecureKey::isMemoryLocked() const
{
    return m_memoryLocked;
}

/** Overwrite all key bytes while retaining the allocation for reuse. */
void SecureKey::clear()
{
    if (m_bytes)
        sodium_memzero(m_bytes, MasterKeyBytes);
    m_valid = false;
}

/**
 * Build a new vault envelope. A random master key is wrapped twice, using
 * independent password-derived and recovery keys. The recovery-key string
 * is returned once, and an optional SecureKey receives ownership of the new
 * master key. All raw stack buffers are wiped on exit.
 */
bool CryptoManager::createVault(QString password, QJsonObject *envelope,
                                QString *recoveryKeyHex, QString *error,
                                SecureKey *masterKeyOut)
{
    const ScopedQStringWiper wipePassword(&password);
    if (masterKeyOut)
        masterKeyOut->clear();
    if (!envelope || !recoveryKeyHex || (masterKeyOut && !masterKeyOut->m_bytes) ||
        password.isEmpty() || password.size() > 1024) {
        if (error) *error = QStringLiteral("A password, output values, and protected key memory are required.");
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

    bool ok = derivePasswordKey(password, saltBytes, CurrentKdfOpsLimit,
                                CurrentKdfMemLimit, passwordKey, error);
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
        result.insert(QStringLiteral("kdf"), QStringLiteral("argon2id13"));
        result.insert(QStringLiteral("kdf_opslimit"), static_cast<double>(CurrentKdfOpsLimit));
        result.insert(QStringLiteral("kdf_memlimit"), static_cast<double>(CurrentKdfMemLimit));
        *envelope = result;
        QByteArray recoveryHex = QByteArray(
            reinterpret_cast<const char *>(recoveryKey), sizeof recoveryKey).toHex();
        *recoveryKeyHex = QString::fromLatin1(recoveryHex);
        sodium_memzero(recoveryHex.data(), static_cast<size_t>(recoveryHex.size()));
        // Transfer the freshly generated master key directly into its
        // non-copyable owner; do not derive it again or expose raw bytes.
        if (masterKeyOut) {
            std::memcpy(masterKeyOut->m_bytes, masterKey, sizeof masterKey);
            masterKeyOut->m_valid = true;
        }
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

/**
 * Unlock through the password route: validate public envelope fields, derive
 * the password key, then authenticate/decrypt the master key into SecureKey.
 */
bool CryptoManager::unlockWithPassword(QString password,
                                       const QJsonObject &envelope,
                                       SecureKey *masterKey, QString *error)
{
    const ScopedQStringWiper wipePassword(&password);
    if (!masterKey || !masterKey->m_bytes || sodium_init() < 0) {
        if (error) *error = QStringLiteral("Cryptography or protected key memory is unavailable.");
        return false;
    }
    masterKey->clear();
    QByteArray vaultId, salt;
    unsigned long long opsLimit = 0;
    size_t memLimit = 0;
    if (!readEnvelope(envelope, &vaultId, &salt, &opsLimit, &memLimit, error))
        return false;

    unsigned char passwordKey[KeyBytes];
    const bool derived = derivePasswordKey(password, salt, opsLimit, memLimit,
                                           passwordKey, error);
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

/**
 * Unlock through the independent recovery route. The supplied hex key is
 * validated, used only for authenticated decryption, and wiped afterwards.
 */
bool CryptoManager::unlockWithRecoveryKey(QString recoveryKeyHex,
                                          const QJsonObject &envelope,
                                          SecureKey *masterKey, QString *error)
{
    const ScopedQStringWiper wipeRecoveryKey(&recoveryKeyHex);
    if (!masterKey || !masterKey->m_bytes || sodium_init() < 0) {
        if (error) *error = QStringLiteral("Cryptography or protected key memory is unavailable.");
        return false;
    }
    masterKey->clear();
    QByteArray vaultId, salt;
    if (!readEnvelope(envelope, &vaultId, &salt, nullptr, nullptr, error))
        return false;

    QByteArray encoded = recoveryKeyHex.toLatin1();
    QByteArray recoveryKey = QByteArray::fromHex(encoded);
    if (encoded.size() != RecoveryKeyBytes * 2 ||
        recoveryKey.size() != RecoveryKeyBytes ||
        recoveryKey.toHex() != encoded.toLower()) {
        sodium_memzero(encoded.data(), static_cast<size_t>(encoded.size()));
        sodium_memzero(recoveryKey.data(), static_cast<size_t>(recoveryKey.size()));
        if (error) *error = QStringLiteral("Recovery key must be 64 hexadecimal characters.");
        return false;
    }

    const QByteArray nonce = envelope.value(QStringLiteral("recovery_nonce")).toString().toLatin1();
    const QByteArray cipher = envelope.value(QStringLiteral("recovery_wrapped_key")).toString().toLatin1();
    const bool ok = openMasterKey(nonce, cipher,
                                  reinterpret_cast<const unsigned char *>(recoveryKey.constData()),
                                  wrapAssociatedData(vaultId, "recovery"), masterKey->m_bytes);
    sodium_memzero(recoveryKey.data(), static_cast<size_t>(recoveryKey.size()));
    sodium_memzero(encoded.data(), static_cast<size_t>(encoded.size()));
    if (ok)
        masterKey->m_valid = true;
    else if (error)
        *error = QStringLiteral("Incorrect recovery key or damaged vault data.");
    return ok;
}

/**
 * Encrypt one bounded record. A context-derived subkey separates record
 * classes, while a fresh nonce prevents nonce reuse under that subkey. The
 * caller-provided associated data is authenticated but is not encrypted.
 */
bool CryptoManager::encryptRecord(const SecureKey &masterKey,
                                  const QByteArray &context,
                                  const QByteArray &associatedData,
                                  const QByteArray &plaintext,
                                  QByteArray *sealed, QString *error)
{
    if (!sealed || !masterKey.m_bytes || !masterKey.m_valid || context.size() != crypto_kdf_CONTEXTBYTES ||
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

/**
 * Parse the SHR1 record header and authenticate/decrypt its payload. No
 * plaintext is returned unless the AEAD tag verifies successfully.
 */
bool CryptoManager::decryptRecord(const SecureKey &masterKey,
                                  const QByteArray &context,
                                  const QByteArray &associatedData,
                                  const QByteArray &sealed,
                                  QByteArray *plaintext, QString *error)
{
    // Do not leave a previous successful plaintext result visible after a
    // later failed decrypt call. QByteArray copies elsewhere remain outside
    // this function's control, so callers must still minimise their lifetime.
    if (plaintext) {
        sodium_memzero(plaintext->data(), static_cast<size_t>(plaintext->size()));
        plaintext->clear();
    }
    if (!plaintext || !masterKey.m_bytes || !masterKey.m_valid || context.size() != crypto_kdf_CONTEXTBYTES ||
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
    *plaintext = std::move(result);
    return true;
}


/**
 * Encrypt a device in independent authenticated chunks. A separate KDF
 * subkey identifier keeps stream keys distinct from one-shot record keys.
 * The final empty chunk makes EOF explicit, including for empty input files.
 */
bool CryptoManager::encryptStream(const SecureKey &masterKey,
                                  const QByteArray &context,
                                  const QByteArray &associatedData,
                                  QIODevice *input, QIODevice *output,
                                  QString *error,
                                  const std::function<void(qint64)> &progress)
{
    if (!masterKey.m_bytes || !masterKey.m_valid || context.size() != crypto_kdf_CONTEXTBYTES ||
        !input || !output || input == output ||
        !input->isOpen() || !input->isReadable() ||
        !output->isOpen() || !output->isWritable() || sodium_init() < 0) {
        if (error) *error = QStringLiteral("Invalid key, context, or stream device.");
        return false;
    }

    unsigned char subkey[crypto_secretstream_xchacha20poly1305_KEYBYTES];
    if (crypto_kdf_derive_from_key(subkey, sizeof subkey, 2,
            context.constData(), masterKey.m_bytes) != 0) {
        if (error) *error = QStringLiteral("Could not derive the stream key.");
        return false;
    }

    StreamStateWiper stream;
    unsigned char header[crypto_secretstream_xchacha20poly1305_HEADERBYTES];
    const bool initialized =
        crypto_secretstream_xchacha20poly1305_init_push(&stream.state, header, subkey) == 0;
    sodium_memzero(subkey, sizeof subkey);
    if (!initialized) {
        sodium_memzero(header, sizeof header);
        if (error) *error = QStringLiteral("Could not initialize stream encryption.");
        return false;
    }

    const bool wroteHeader =
        writeAll(output, StreamMagic, 4) &&
        writeAll(output, reinterpret_cast<const char *>(header), sizeof header);
    sodium_memzero(header, sizeof header);
    if (!wroteHeader) {
        if (error) *error = QStringLiteral("Could not write the encrypted stream header.");
        return false;
    }

    QByteArray plaintext;
    QByteArray ciphertext;
    qint64 processedBytes = 0;
    while (true) {
        if (!readPlainChunk(input, &plaintext)) {
            wipe(&plaintext);
            if (error) *error = QStringLiteral("Could not read the input stream.");
            return false;
        }
        if (plaintext.isEmpty())
            break;
        processedBytes += plaintext.size();
        if (progress) progress(processedBytes);

        ciphertext.resize(plaintext.size() +
                          crypto_secretstream_xchacha20poly1305_ABYTES);
        unsigned long long ciphertextLength = 0;
        const int status = crypto_secretstream_xchacha20poly1305_push(
            &stream.state,
            reinterpret_cast<unsigned char *>(ciphertext.data()), &ciphertextLength,
            reinterpret_cast<const unsigned char *>(plaintext.constData()),
            static_cast<unsigned long long>(plaintext.size()),
            reinterpret_cast<const unsigned char *>(associatedData.constData()),
            static_cast<unsigned long long>(associatedData.size()),
            crypto_secretstream_xchacha20poly1305_TAG_MESSAGE);
        wipe(&plaintext);
        if (status != 0 || ciphertextLength > static_cast<unsigned long long>(StreamChunkBytes +
                crypto_secretstream_xchacha20poly1305_ABYTES)) {
            wipe(&ciphertext);
            if (error) *error = QStringLiteral("Stream chunk encryption failed.");
            return false;
        }

        unsigned char lengthBytes[4];
        encodeLength(static_cast<quint32>(ciphertextLength), lengthBytes);
        const bool written = writeAll(output, reinterpret_cast<const char *>(lengthBytes), 4) &&
            writeAll(output, ciphertext.constData(), static_cast<qint64>(ciphertextLength));
        wipe(&ciphertext);
        if (!written) {
            if (error) *error = QStringLiteral("Could not write an encrypted stream chunk.");
            return false;
        }
    }

    // The terminal frame is always empty and tagged FINAL, even for an empty file.
    ciphertext.resize(crypto_secretstream_xchacha20poly1305_ABYTES);
    unsigned long long finalLength = 0;
    const unsigned char emptyMessage = 0;
    const int finalStatus = crypto_secretstream_xchacha20poly1305_push(
        &stream.state,
        reinterpret_cast<unsigned char *>(ciphertext.data()), &finalLength,
        &emptyMessage, 0,
        reinterpret_cast<const unsigned char *>(associatedData.constData()),
        static_cast<unsigned long long>(associatedData.size()),
        crypto_secretstream_xchacha20poly1305_TAG_FINAL);

    unsigned char lengthBytes[4];
    encodeLength(static_cast<quint32>(finalLength), lengthBytes);
    const bool finalWritten = finalStatus == 0 &&
        finalLength == crypto_secretstream_xchacha20poly1305_ABYTES &&
        writeAll(output, reinterpret_cast<const char *>(lengthBytes), 4) &&
        writeAll(output, ciphertext.constData(), static_cast<qint64>(finalLength));
    wipe(&ciphertext);
    if (!finalWritten) {
        if (error) *error = QStringLiteral("Could not finalize the encrypted stream.");
        return false;
    }
    return true;
}

/**
 * Decrypt and authenticate each length-prefixed chunk. The mandatory empty
 * FINAL frame and strict EOF check reject truncation and trailing data.
 */
bool CryptoManager::decryptStream(const SecureKey &masterKey,
                                  const QByteArray &context,
                                  const QByteArray &associatedData,
                                  QIODevice *input, QIODevice *output,
                                  QString *error)
{
    if (!masterKey.m_bytes || !masterKey.m_valid || context.size() != crypto_kdf_CONTEXTBYTES ||
        !input || !output || input == output ||
        !input->isOpen() || !input->isReadable() ||
        !output->isOpen() || !output->isWritable() || sodium_init() < 0) {
        if (error) *error = QStringLiteral("Invalid key, context, or stream device.");
        return false;
    }

    // Start only with a fresh destination. Failure cleanup can then remove
    // every plaintext byte produced here without destroying prior caller data.
    if (!output->isSequential() && (output->pos() != 0 || output->size() != 0)) {
        if (error) *error = QStringLiteral("The decrypted output device must be empty and positioned at its beginning.");
        return false;
    }
    const auto fail = [output, error](const QString &message) {
        const bool cleared = clearDecryptionOutput(output);
        if (error) {
            *error = cleared ? message
                : message + QStringLiteral(" Partial plaintext output could not be cleared; discard the destination.");
        }
        return false;
    };

    unsigned char magic[4];
    unsigned char header[crypto_secretstream_xchacha20poly1305_HEADERBYTES];
    if (!readExact(input, reinterpret_cast<char *>(magic), sizeof magic) ||
        std::memcmp(magic, StreamMagic, sizeof magic) != 0 ||
        !readExact(input, reinterpret_cast<char *>(header), sizeof header)) {
        sodium_memzero(header, sizeof header);
        return fail(QStringLiteral("Invalid or truncated encrypted stream header."));
    }

    unsigned char subkey[crypto_secretstream_xchacha20poly1305_KEYBYTES];
    if (crypto_kdf_derive_from_key(subkey, sizeof subkey, 2,
            context.constData(), masterKey.m_bytes) != 0) {
        sodium_memzero(header, sizeof header);
        return fail(QStringLiteral("Could not derive the stream key."));
    }

    StreamStateWiper stream;
    const int initialized =
        crypto_secretstream_xchacha20poly1305_init_pull(&stream.state, header, subkey);
    sodium_memzero(subkey, sizeof subkey);
    sodium_memzero(header, sizeof header);
    if (initialized != 0) {
        return fail(QStringLiteral("Could not initialize stream decryption."));
    }

    while (true) {
        unsigned char lengthBytes[4];
        bool cleanEof = false;
        if (!readExact(input, reinterpret_cast<char *>(lengthBytes), 4, &cleanEof)) {
            return fail(cleanEof
                ? QStringLiteral("Encrypted stream is missing its final marker.")
                : QStringLiteral("Encrypted stream has a truncated chunk length."));
        }

        const quint32 ciphertextLength = decodeLength(lengthBytes);
        if (ciphertextLength < crypto_secretstream_xchacha20poly1305_ABYTES ||
            ciphertextLength > StreamChunkBytes +
                              crypto_secretstream_xchacha20poly1305_ABYTES) {
            return fail(QStringLiteral("Encrypted stream contains an invalid chunk size."));
        }

        QByteArray ciphertext(static_cast<int>(ciphertextLength), Qt::Uninitialized);
        if (!readExact(input, ciphertext.data(), ciphertext.size())) {
            wipe(&ciphertext);
            return fail(QStringLiteral("Encrypted stream contains a truncated chunk."));
        }

        int plaintextCapacity = static_cast<int>(ciphertextLength) -
                                crypto_secretstream_xchacha20poly1305_ABYTES;
        // Supply a real writable address for the valid zero-length FINAL message.
        if (plaintextCapacity == 0)
            plaintextCapacity = 1;
        QByteArray plaintext(plaintextCapacity, Qt::Uninitialized);
        unsigned long long plaintextLength = 0;
        unsigned char tag = 0;
        const int status = crypto_secretstream_xchacha20poly1305_pull(
            &stream.state,
            reinterpret_cast<unsigned char *>(plaintext.data()), &plaintextLength, &tag,
            reinterpret_cast<const unsigned char *>(ciphertext.constData()),
            static_cast<unsigned long long>(ciphertext.size()),
            reinterpret_cast<const unsigned char *>(associatedData.constData()),
            static_cast<unsigned long long>(associatedData.size()));
        wipe(&ciphertext);
        if (status != 0) {
            wipe(&plaintext);
            return fail(QStringLiteral("Encrypted stream authentication failed."));
        }

        if (tag == crypto_secretstream_xchacha20poly1305_TAG_FINAL) {
            const bool validFinal = plaintextLength == 0;
            wipe(&plaintext);
            if (!validFinal) {
                return fail(QStringLiteral("Encrypted stream has an invalid final chunk."));
            }
            // A valid final marker must be the last byte sequence in the file.
            const QByteArray trailing = input->read(1);
            if (!trailing.isEmpty() || !input->atEnd()) {
                return fail(QStringLiteral("Encrypted stream contains trailing data."));
            }
            return true;
        }

        if (tag != crypto_secretstream_xchacha20poly1305_TAG_MESSAGE ||
            plaintextLength == 0 || plaintextLength > StreamChunkBytes) {
            wipe(&plaintext);
            return fail(QStringLiteral("Encrypted stream contains an unexpected chunk tag."));
        }

        plaintext.resize(static_cast<int>(plaintextLength));
        const bool written = writeAll(output, plaintext.constData(), plaintext.size());
        wipe(&plaintext);
        if (!written) {
            return fail(QStringLiteral("Could not write decrypted stream data."));
        }
    }
}


} // namespace Stronghold
