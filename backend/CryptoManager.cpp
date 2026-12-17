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


const qint64 StreamChunkBytes = 1024 * 1024;
const char StreamMagic[] = "SHS2";
const int StreamSaltBytes = 16;
const int StreamTagBytes = crypto_aead_xchacha20poly1305_ietf_ABYTES;
const int StreamHeaderPrefixBytes = 4 + StreamSaltBytes + 8;
const int StreamHeaderBytes = StreamHeaderPrefixBytes + StreamTagBytes;

/* Helpers are defined below; SHS2 header parsing uses them before their bodies. */
void wipe(QByteArray *bytes);
bool readExact(QIODevice *device, char *data, qint64 size, bool *cleanEof = nullptr);

void putU64(quint64 value, unsigned char out[8])
{
    for (int i = 7; i >= 0; --i) { out[i] = static_cast<unsigned char>(value & 0xff); value >>= 8; }
}
quint64 getU64(const unsigned char in[8])
{
    quint64 value = 0;
    for (int i = 0; i < 8; ++i) value = (value << 8) | in[i];
    return value;
}
struct StreamKeyWiper {
    unsigned char key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES];
    ~StreamKeyWiper() { sodium_memzero(key, sizeof key); }
};
bool deriveFileKey(const unsigned char *master, const QByteArray &context,
                   const QByteArray &aad, const unsigned char salt[StreamSaltBytes],
                   unsigned char key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES])
{
    QByteArray material("Stronghold/SHS2/file-key/");
    material += context; material += aad;
    material.append(reinterpret_cast<const char *>(salt), StreamSaltBytes);
    const int rc = crypto_generichash(key, crypto_aead_xchacha20poly1305_ietf_KEYBYTES,
        reinterpret_cast<const unsigned char *>(material.constData()),
        static_cast<unsigned long long>(material.size()), master, crypto_kdf_KEYBYTES);
    wipe(&material);
    return rc == 0;
}
void streamNonce(const unsigned char *key, const char *domain, quint64 index,
                 unsigned char nonce[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES])
{
    QByteArray input(domain);
    unsigned char encoded[8]; putU64(index, encoded);
    input.append(reinterpret_cast<const char *>(encoded), sizeof encoded);
    crypto_generichash(nonce, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES,
        reinterpret_cast<const unsigned char *>(input.constData()),
        static_cast<unsigned long long>(input.size()), key,
        crypto_aead_xchacha20poly1305_ietf_KEYBYTES);
    wipe(&input);
}
QByteArray streamAad(const char *domain, const QByteArray &header,
                     const QByteArray &context, const QByteArray &aad,
                     quint64 index = 0, quint32 length = 0)
{
    QByteArray result("Stronghold/SHS2/");
    result += domain; result += '/'; result += header; result += context; result += aad;
    unsigned char fields[12]; putU64(index, fields);
    fields[8] = static_cast<unsigned char>(length >> 24);
    fields[9] = static_cast<unsigned char>(length >> 16);
    fields[10] = static_cast<unsigned char>(length >> 8);
    fields[11] = static_cast<unsigned char>(length);
    result.append(reinterpret_cast<const char *>(fields), sizeof fields);
    return result;
}
bool sealEmpty(const unsigned char *key, const char *domain, quint64 index,
               const QByteArray &aad, unsigned char tag[StreamTagBytes])
{
    unsigned char nonce[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES];
    unsigned long long length = 0; const unsigned char empty = 0;
    streamNonce(key, domain, index, nonce);
    const int rc = crypto_aead_xchacha20poly1305_ietf_encrypt(tag, &length, &empty, 0,
        reinterpret_cast<const unsigned char *>(aad.constData()),
        static_cast<unsigned long long>(aad.size()), nullptr, nonce, key);
    sodium_memzero(nonce, sizeof nonce);
    return rc == 0 && length == StreamTagBytes;
}
bool verifyEmpty(const unsigned char *key, const char *domain, quint64 index,
                 const QByteArray &aad, const unsigned char tag[StreamTagBytes])
{
    unsigned char nonce[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES];
    unsigned char empty = 0; unsigned long long length = 0;
    streamNonce(key, domain, index, nonce);
    const int rc = crypto_aead_xchacha20poly1305_ietf_decrypt(&empty, &length, nullptr,
        tag, StreamTagBytes, reinterpret_cast<const unsigned char *>(aad.constData()),
        static_cast<unsigned long long>(aad.size()), nonce, key);
    sodium_memzero(nonce, sizeof nonce); sodium_memzero(&empty, sizeof empty);
    return rc == 0 && length == 0;
}
bool readShs2Header(QIODevice *input, const QByteArray &context, const QByteArray &aad,
                    const unsigned char *master, QByteArray *header,
                    StreamKeyWiper *fileKey, qint64 *plainSize, QString *error)
{
    header->resize(StreamHeaderPrefixBytes);
    if (!readExact(input, header->data(), header->size()) ||
        header->left(4) != QByteArray(StreamMagic, 4)) {
        if (error) *error = QStringLiteral("Invalid or truncated SHS2 header.");
        return false;
    }
    const auto *raw = reinterpret_cast<const unsigned char *>(header->constData());
    if (!deriveFileKey(master, context, aad, raw + 4, fileKey->key)) {
        if (error) *error = QStringLiteral("Could not derive the SHS2 file key.");
        return false;
    }
    unsigned char tag[StreamTagBytes];
    if (!readExact(input, reinterpret_cast<char *>(tag), sizeof tag)) {
        if (error) *error = QStringLiteral("Truncated SHS2 header tag.");
        return false;
    }
    const QByteArray auth = streamAad("header", *header, context, aad);
    const bool valid = verifyEmpty(fileKey->key, "header", 0, auth, tag);
    sodium_memzero(tag, sizeof tag);
    if (!valid) {
        if (error) *error = QStringLiteral("SHS2 header authentication failed.");
        return false;
    }
    const quint64 size = getU64(raw + 4 + StreamSaltBytes);
    if (size > static_cast<quint64>(std::numeric_limits<qint64>::max())) {
        if (error) *error = QStringLiteral("SHS2 plaintext size is invalid.");
        return false;
    }
    *plainSize = static_cast<qint64>(size);
    return true;
}

/** Wipes a QByteArray's current storage before it is released or reused. */
void wipe(QByteArray *bytes)
{
    if (bytes && !bytes->isEmpty())
        sodium_memzero(bytes->data(), static_cast<size_t>(bytes->size()));
}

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
bool readExact(QIODevice *device, char *data, qint64 size, bool *cleanEof)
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
 * Copy a valid master key into a second libsodium guarded allocation.
 * Background playback reads own this allocation so the GUI-owned key is never
 * accessed concurrently; the destination wipes itself when its job finishes.
 */
bool CryptoManager::cloneKey(const SecureKey &source, SecureKey *destination,
                             QString *error)
{
    if (!destination || !source.m_bytes || !source.m_valid ||
        !destination->m_bytes || sodium_init() < 0) {
        if (error)
            *error = QStringLiteral("A valid source key and protected destination are required.");
        return false;
    }
    destination->clear();
    std::memcpy(destination->m_bytes, source.m_bytes, MasterKeyBytes);
    destination->m_valid = true;
    return true;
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
 * Encrypt a device as SHS2. Each fixed-position chunk has an independent
 * XChaCha20-Poly1305 tag, while the header authenticates the final plaintext
 * size and the footer authenticates the expected chunk count.
 */
bool CryptoManager::encryptStream(const SecureKey &masterKey,
                                  const QByteArray &context,
                                  const QByteArray &associatedData,
                                  QIODevice *input, QIODevice *output,
                                  QString *error,
                                  const std::function<void(qint64)> &progress)
{
    if (!masterKey.m_bytes || !masterKey.m_valid || context.size() != crypto_kdf_CONTEXTBYTES ||
        !input || !output || input == output || !input->isOpen() || !input->isReadable() ||
        !output->isOpen() || !output->isWritable() || sodium_init() < 0) {
        if (error) *error = QStringLiteral("Invalid key, context, or stream device.");
        return false;
    }
    // A seekable destination lets us finalise the authenticated size without
    // staging plaintext or requiring the source to be seekable.
    if (output->isSequential()) {
        if (error) *error = QStringLiteral("SHS2 encrypted output must support seeking.");
        return false;
    }
    if (output->pos() != 0 || output->size() != 0) {
        if (error) *error = QStringLiteral("The encrypted output device must be empty and positioned at its beginning.");
        return false;
    }

    unsigned char salt[StreamSaltBytes]; randombytes_buf(salt, sizeof salt);
    StreamKeyWiper fileKey;
    if (!deriveFileKey(masterKey.m_bytes, context, associatedData, salt, fileKey.key)) {
        sodium_memzero(salt, sizeof salt);
        if (error) *error = QStringLiteral("Could not derive the SHS2 file key.");
        return false;
    }
    QByteArray header(StreamMagic, 4);
    header.append(reinterpret_cast<const char *>(salt), sizeof salt);
    unsigned char zeroSize[8] = {};
    header.append(reinterpret_cast<const char *>(zeroSize), sizeof zeroSize);
    sodium_memzero(salt, sizeof salt);
    unsigned char placeholder[StreamTagBytes] = {};
    if (!writeAll(output, header.constData(), header.size()) ||
        !writeAll(output, reinterpret_cast<const char *>(placeholder), sizeof placeholder)) {
        if (error) *error = QStringLiteral("Could not reserve the SHS2 header.");
        return false;
    }

    qint64 total = 0; quint64 index = 0;
    while (true) {
        QByteArray plain;
        while (plain.size() < StreamChunkBytes) {
            const QByteArray part = input->read(StreamChunkBytes - plain.size());
            if (!part.isEmpty()) { plain.append(part); continue; }
            if (input->atEnd()) break;
            wipe(&plain);
            if (error) *error = QStringLiteral("Could not read the input stream.");
            return false;
        }
        if (plain.isEmpty()) break;
        if (total > std::numeric_limits<qint64>::max() - plain.size()) {
            wipe(&plain);
            if (error) *error = QStringLiteral("Input is too large for this vault format.");
            return false;
        }
        const quint32 plainLength = static_cast<quint32>(plain.size());
        QByteArray cipher(plain.size() + StreamTagBytes, Qt::Uninitialized);
        unsigned char nonce[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES];
        streamNonce(fileKey.key, "chunk", index, nonce);
        const QByteArray aad = streamAad("chunk", header.left(4 + StreamSaltBytes), context, associatedData, index, plainLength);
        unsigned long long cipherLength = 0;
        const int rc = crypto_aead_xchacha20poly1305_ietf_encrypt(
            reinterpret_cast<unsigned char *>(cipher.data()), &cipherLength,
            reinterpret_cast<const unsigned char *>(plain.constData()),
            static_cast<unsigned long long>(plain.size()),
            reinterpret_cast<const unsigned char *>(aad.constData()),
            static_cast<unsigned long long>(aad.size()), nullptr, nonce, fileKey.key);
        sodium_memzero(nonce, sizeof nonce); wipe(&plain);
        const bool ok = rc == 0 && cipherLength == static_cast<unsigned long long>(cipher.size()) &&
            writeAll(output, cipher.constData(), cipher.size());
        wipe(&cipher);
        if (!ok) {
            if (error) *error = QStringLiteral("SHS2 chunk encryption or write failed.");
            return false;
        }
        total += plainLength; ++index;
        if (progress) progress(total);
    }

    // Finalise the size field and authenticate the complete header.
    unsigned char encodedSize[8]; putU64(static_cast<quint64>(total), encodedSize);
    std::memcpy(header.data() + 4 + StreamSaltBytes, encodedSize, sizeof encodedSize);
    const QByteArray headerAuth = streamAad("header", header, context, associatedData);
    unsigned char headerTag[StreamTagBytes];
    if (!sealEmpty(fileKey.key, "header", 0, headerAuth, headerTag)) {
        if (error) *error = QStringLiteral("Could not authenticate the SHS2 header.");
        return false;
    }
    const qint64 endPosition = output->pos();
    if (!output->seek(0) || !writeAll(output, header.constData(), header.size()) ||
        !writeAll(output, reinterpret_cast<const char *>(headerTag), sizeof headerTag) ||
        !output->seek(endPosition)) {
        sodium_memzero(headerTag, sizeof headerTag);
        if (error) *error = QStringLiteral("Could not finalise the SHS2 header.");
        return false;
    }
    sodium_memzero(headerTag, sizeof headerTag);

    const QByteArray footerAuth = streamAad("footer", header, context, associatedData, index, 0);
    unsigned char footerTag[StreamTagBytes];
    const bool footerOk = sealEmpty(fileKey.key, "footer", index, footerAuth, footerTag) &&
        writeAll(output, reinterpret_cast<const char *>(footerTag), sizeof footerTag);
    sodium_memzero(footerTag, sizeof footerTag);
    if (!footerOk) {
        if (error) *error = QStringLiteral("Could not finalise the SHS2 footer.");
        return false;
    }
    return true;
}

bool CryptoManager::decryptStream(const SecureKey &masterKey,
                                  const QByteArray &context,
                                  const QByteArray &associatedData,
                                  QIODevice *input, QIODevice *output,
                                  QString *error)
{
    if (!masterKey.m_bytes || !masterKey.m_valid || context.size() != crypto_kdf_CONTEXTBYTES ||
        !input || !output || input == output || !input->isOpen() || !input->isReadable() ||
        !output->isOpen() || !output->isWritable() || sodium_init() < 0) {
        if (error) *error = QStringLiteral("Invalid key, context, or stream device.");
        return false;
    }
    if (!output->isSequential() && (output->pos() != 0 || output->size() != 0)) {
        if (error) *error = QStringLiteral("The decrypted output device must be empty and positioned at its beginning.");
        return false;
    }
    const auto fail = [output, error](const QString &message) {
        const bool cleared = clearDecryptionOutput(output);
        if (error) *error = cleared ? message :
            message + QStringLiteral(" Partial plaintext output could not be cleared; discard the destination.");
        return false;
    };
    QByteArray header; StreamKeyWiper fileKey; qint64 size = 0;
    if (!readShs2Header(input, context, associatedData, masterKey.m_bytes,
                        &header, &fileKey, &size, error))
        return fail(error && !error->isEmpty() ? *error : QStringLiteral("Invalid SHS2 header."));
    const quint64 count = size == 0 ? 0 :
        (static_cast<quint64>(size) + StreamChunkBytes - 1) / StreamChunkBytes;
    qint64 done = 0;
    for (quint64 i = 0; i < count; ++i) {
        const qint64 n = qMin<qint64>(StreamChunkBytes, size - done);
        QByteArray cipher(static_cast<int>(n) + StreamTagBytes, Qt::Uninitialized);
        if (!readExact(input, cipher.data(), cipher.size())) {
            wipe(&cipher); return fail(QStringLiteral("SHS2 chunk is truncated."));
        }
        QByteArray plain(static_cast<int>(n), Qt::Uninitialized);
        unsigned char nonce[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES];
        streamNonce(fileKey.key, "chunk", i, nonce);
        const QByteArray aad = streamAad("chunk", header.left(4 + StreamSaltBytes), context, associatedData, i, static_cast<quint32>(n));
        unsigned long long actual = 0;
        const int rc = crypto_aead_xchacha20poly1305_ietf_decrypt(
            reinterpret_cast<unsigned char *>(plain.data()), &actual, nullptr,
            reinterpret_cast<const unsigned char *>(cipher.constData()),
            static_cast<unsigned long long>(cipher.size()),
            reinterpret_cast<const unsigned char *>(aad.constData()),
            static_cast<unsigned long long>(aad.size()), nonce, fileKey.key);
        sodium_memzero(nonce, sizeof nonce); wipe(&cipher);
        if (rc != 0 || actual != static_cast<unsigned long long>(n)) {
            wipe(&plain); return fail(QStringLiteral("SHS2 chunk authentication failed."));
        }
        const bool ok = writeAll(output, plain.constData(), plain.size());
        wipe(&plain);
        if (!ok) return fail(QStringLiteral("Could not write decrypted SHS2 data."));
        done += n;
    }
    unsigned char footer[StreamTagBytes];
    if (!readExact(input, reinterpret_cast<char *>(footer), sizeof footer)) {
        sodium_memzero(footer, sizeof footer); return fail(QStringLiteral("SHS2 footer is missing."));
    }
    const QByteArray footerAuth = streamAad("footer", header, context, associatedData, count, 0);
    const bool valid = verifyEmpty(fileKey.key, "footer", count, footerAuth, footer);
    sodium_memzero(footer, sizeof footer);
    if (!valid) return fail(QStringLiteral("SHS2 footer authentication failed."));
    if (!input->read(1).isEmpty() || !input->atEnd())
        return fail(QStringLiteral("SHS2 stream contains trailing data."));
    return true;
}

std::shared_ptr<const StreamRangeSession> CryptoManager::createStreamRangeSession(
    const SecureKey &masterKey, const QByteArray &context,
    const QByteArray &associatedData, QIODevice *input,
    qint64 plaintextSize, QString *error)
{
    if (!masterKey.m_bytes || !masterKey.m_valid ||
        context.size() != crypto_kdf_CONTEXTBYTES || !input ||
        !input->isOpen() || !input->isReadable() || input->isSequential() ||
        plaintextSize < 0 || sodium_init() < 0) {
        if (error) *error = QStringLiteral("Invalid SHS2 playback session request.");
        return {};
    }
    QByteArray header;
    StreamKeyWiper fileKey;
    qint64 storedSize = 0;
    if (!input->seek(0) ||
        !readShs2Header(input, context, associatedData, masterKey.m_bytes,
                        &header, &fileKey, &storedSize, error) ||
        storedSize != plaintextSize) {
        if (error && error->isEmpty())
            *error = QStringLiteral("SHS2 size does not match the vault index.");
        return {};
    }
    const quint64 count = plaintextSize == 0 ? 0 :
        (static_cast<quint64>(plaintextSize) + StreamChunkBytes - 1) / StreamChunkBytes;
    const quint64 expected = static_cast<quint64>(StreamHeaderBytes) +
        static_cast<quint64>(plaintextSize) + count * StreamTagBytes + StreamTagBytes;
    if (expected > static_cast<quint64>(std::numeric_limits<qint64>::max()) ||
        input->size() != static_cast<qint64>(expected)) {
        if (error) *error = QStringLiteral("SHS2 encrypted file length is invalid.");
        return {};
    }
    const qint64 footerOffset = StreamHeaderBytes + plaintextSize +
        static_cast<qint64>(count) * StreamTagBytes;
    if (!input->seek(footerOffset)) {
        if (error) *error = QStringLiteral("Could not seek to SHS2 footer.");
        return {};
    }
    unsigned char footer[StreamTagBytes];
    const bool gotFooter = readExact(input, reinterpret_cast<char *>(footer), sizeof footer);
    const QByteArray footerAuth = streamAad("footer", header, context, associatedData, count, 0);
    const bool footerOk = gotFooter && verifyEmpty(fileKey.key, "footer", count, footerAuth, footer);
    sodium_memzero(footer, sizeof footer);
    if (!footerOk) {
        if (error) *error = QStringLiteral("SHS2 footer authentication failed.");
        return {};
    }
    std::shared_ptr<StreamRangeSession> session(new StreamRangeSession());
    if (!session->m_fileKey.m_bytes) {
        if (error) *error = QStringLiteral("Could not allocate guarded playback key memory.");
        return {};
    }
    session->m_header = std::move(header);
    session->m_context = context;
    session->m_associatedData = associatedData;
    session->m_plaintextSize = plaintextSize;
    session->m_encryptedSize = static_cast<qint64>(expected);
    std::memcpy(session->m_fileKey.m_bytes, fileKey.key, MasterKeyBytes);
    session->m_fileKey.m_valid = true;
    return session;
}

bool CryptoManager::decryptStreamRange(const StreamRangeSession &session,
                                       QIODevice *input, qint64 offset,
                                       qint64 length, QByteArray *plaintext,
                                       QString *error)
{
    if (plaintext) { wipe(plaintext); plaintext->clear(); }
    if (!plaintext || !session.m_fileKey.isValid() || !input ||
        !input->isOpen() || !input->isReadable() || input->isSequential() ||
        input->size() != session.m_encryptedSize || offset < 0 || length < 0 ||
        offset > session.m_plaintextSize || length > session.m_plaintextSize - offset ||
        length > std::numeric_limits<int>::max() || sodium_init() < 0) {
        if (error) *error = QStringLiteral("Invalid SHS2 playback range.");
        return false;
    }

    // Allocate the final range once. Complete SHS2 records decrypt directly
    // into this buffer, avoiding the former chunk -> result append copy.
    // Only partial boundary records need a temporary full-record plaintext
    // buffer because XChaCha20-Poly1305 authenticates each record as a unit.
    plaintext->resize(static_cast<int>(length));
    qint64 written = 0;
    const qint64 first = length == 0 ? 0 : offset / StreamChunkBytes;
    const qint64 last = length == 0 ? -1 : (offset + length - 1) / StreamChunkBytes;
    for (qint64 i = first; i <= last; ++i) {
        const qint64 start = i * StreamChunkBytes;
        const qint64 chunkSize = qMin<qint64>(StreamChunkBytes,
                                               session.m_plaintextSize - start);
        const qint64 cipherOffset = StreamHeaderBytes +
            i * (StreamChunkBytes + StreamTagBytes);
        if (!input->seek(cipherOffset)) {
            wipe(plaintext); plaintext->clear();
            if (error) *error = QStringLiteral("Could not seek to SHS2 chunk.");
            return false;
        }

        QByteArray cipher(static_cast<int>(chunkSize) + StreamTagBytes,
                          Qt::Uninitialized);
        if (!readExact(input, cipher.data(), cipher.size())) {
            wipe(&cipher); wipe(plaintext); plaintext->clear();
            if (error) *error = QStringLiteral("SHS2 chunk is truncated.");
            return false;
        }

        const qint64 from = qMax(offset, start) - start;
        const qint64 to = qMin(offset + length, start + chunkSize) - start;
        const qint64 selectedLength = to - from;
        const bool completeRecord = from == 0 && selectedLength == chunkSize;
        QByteArray partialPlaintext;
        if (!completeRecord)
            partialPlaintext.resize(static_cast<int>(chunkSize));
        char *decryptTarget = completeRecord
            ? plaintext->data() + (start - offset)
            : partialPlaintext.data();

        unsigned char nonce[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES];
        streamNonce(session.m_fileKey.m_bytes, "chunk",
                    static_cast<quint64>(i), nonce);
        const QByteArray aad = streamAad("chunk",
            session.m_header.left(4 + StreamSaltBytes), session.m_context,
            session.m_associatedData, static_cast<quint64>(i),
            static_cast<quint32>(chunkSize));
        unsigned long long actual = 0;
        const int rc = crypto_aead_xchacha20poly1305_ietf_decrypt(
            reinterpret_cast<unsigned char *>(decryptTarget), &actual, nullptr,
            reinterpret_cast<const unsigned char *>(cipher.constData()),
            static_cast<unsigned long long>(cipher.size()),
            reinterpret_cast<const unsigned char *>(aad.constData()),
            static_cast<unsigned long long>(aad.size()), nonce,
            session.m_fileKey.m_bytes);
        sodium_memzero(nonce, sizeof nonce);
        wipe(&cipher);

        if (rc != 0 || actual != static_cast<unsigned long long>(chunkSize)) {
            wipe(&partialPlaintext);
            wipe(plaintext); plaintext->clear();
            if (error) *error = QStringLiteral("SHS2 range chunk authentication failed.");
            return false;
        }

        if (!completeRecord) {
            std::memcpy(plaintext->data() + written,
                        partialPlaintext.constData() + from,
                        static_cast<size_t>(selectedLength));
            wipe(&partialPlaintext);
        }
        written += selectedLength;
    }

    if (written != length) {
        wipe(plaintext); plaintext->clear();
        if (error) *error = QStringLiteral("SHS2 requested range is incomplete.");
        return false;
    }
    return true;
}

bool CryptoManager::decryptStreamRange(const SecureKey &masterKey,
                                       const QByteArray &context,
                                       const QByteArray &associatedData,
                                       QIODevice *input, qint64 plaintextSize,
                                       qint64 offset, qint64 length,
                                       QByteArray *plaintext, QString *error)
{
    if (plaintext) {
        wipe(plaintext);
        plaintext->clear();
    }
    if (!masterKey.m_bytes || !masterKey.m_valid || context.size() != crypto_kdf_CONTEXTBYTES ||
        !input || !input->isOpen() || !input->isReadable() || input->isSequential() ||
        !plaintext || plaintextSize < 0 || offset < 0 || length < 0 ||
        offset > plaintextSize || length > plaintextSize - offset ||
        length > std::numeric_limits<int>::max() || sodium_init() < 0) {
        if (error) *error = QStringLiteral("Invalid SHS2 range request.");
        return false;
    }
    QByteArray header; StreamKeyWiper fileKey; qint64 storedSize = 0;
    if (!input->seek(0) || !readShs2Header(input, context, associatedData,
            masterKey.m_bytes, &header, &fileKey, &storedSize, error) ||
        storedSize != plaintextSize) {
        if (error && error->isEmpty()) *error = QStringLiteral("SHS2 size does not match the vault index.");
        return false;
    }
    const quint64 count = plaintextSize == 0 ? 0 :
        (static_cast<quint64>(plaintextSize) + StreamChunkBytes - 1) / StreamChunkBytes;
    const quint64 expected = static_cast<quint64>(StreamHeaderBytes) +
        static_cast<quint64>(plaintextSize) + count * StreamTagBytes + StreamTagBytes;
    if (expected > static_cast<quint64>(std::numeric_limits<qint64>::max()) ||
        input->size() != static_cast<qint64>(expected)) {
        if (error) *error = QStringLiteral("SHS2 encrypted file length is invalid.");
        return false;
    }
    // As in the persistent playback-session overload, decrypt complete
    // records directly into their final range allocation. Partial boundary
    // records still require a temporary full-record buffer for AEAD.
    plaintext->resize(static_cast<int>(length));
    qint64 written = 0;
    const qint64 first = length == 0 ? 0 : offset / StreamChunkBytes;
    const qint64 last = length == 0 ? -1 : (offset + length - 1) / StreamChunkBytes;
    for (qint64 i = first; i <= last; ++i) {
        const qint64 start = i * StreamChunkBytes;
        const qint64 n = qMin<qint64>(StreamChunkBytes, plaintextSize - start);
        const qint64 cipherOffset = StreamHeaderBytes +
            i * (StreamChunkBytes + StreamTagBytes);
        if (!input->seek(cipherOffset)) {
            wipe(plaintext); plaintext->clear();
            if (error) *error = QStringLiteral("Could not seek to SHS2 chunk.");
            return false;
        }
        QByteArray cipher(static_cast<int>(n) + StreamTagBytes, Qt::Uninitialized);
        if (!readExact(input, cipher.data(), cipher.size())) {
            wipe(&cipher); wipe(plaintext); plaintext->clear();
            if (error) *error = QStringLiteral("SHS2 chunk is truncated.");
            return false;
        }

        const qint64 from = qMax(offset, start) - start;
        const qint64 to = qMin(offset + length, start + n) - start;
        const qint64 selectedLength = to - from;
        const bool completeRecord = from == 0 && selectedLength == n;
        QByteArray partialPlaintext;
        if (!completeRecord)
            partialPlaintext.resize(static_cast<int>(n));
        char *decryptTarget = completeRecord
            ? plaintext->data() + (start - offset)
            : partialPlaintext.data();

        unsigned char nonce[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES];
        streamNonce(fileKey.key, "chunk", static_cast<quint64>(i), nonce);
        const QByteArray aad = streamAad("chunk",
            header.left(4 + StreamSaltBytes), context, associatedData,
            static_cast<quint64>(i), static_cast<quint32>(n));
        unsigned long long actual = 0;
        const int rc = crypto_aead_xchacha20poly1305_ietf_decrypt(
            reinterpret_cast<unsigned char *>(decryptTarget), &actual, nullptr,
            reinterpret_cast<const unsigned char *>(cipher.constData()),
            static_cast<unsigned long long>(cipher.size()),
            reinterpret_cast<const unsigned char *>(aad.constData()),
            static_cast<unsigned long long>(aad.size()), nonce, fileKey.key);
        sodium_memzero(nonce, sizeof nonce);
        wipe(&cipher);
        if (rc != 0 || actual != static_cast<unsigned long long>(n)) {
            wipe(&partialPlaintext);
            wipe(plaintext); plaintext->clear();
            if (error) *error = QStringLiteral("SHS2 range chunk authentication failed.");
            return false;
        }

        if (!completeRecord) {
            std::memcpy(plaintext->data() + written,
                        partialPlaintext.constData() + from,
                        static_cast<size_t>(selectedLength));
            wipe(&partialPlaintext);
        }
        written += selectedLength;
    }
    if (written != length) {
        wipe(plaintext); plaintext->clear();
        if (error) *error = QStringLiteral("SHS2 requested range is incomplete.");
        return false;
    }
    const qint64 footerOffset = StreamHeaderBytes + plaintextSize + static_cast<qint64>(count) * StreamTagBytes;
    if (!input->seek(footerOffset)) {
        wipe(plaintext); plaintext->clear();
        if (error) *error = QStringLiteral("Could not seek to SHS2 footer.");
        return false;
    }
    unsigned char footer[StreamTagBytes];
    const bool gotFooter = readExact(input, reinterpret_cast<char *>(footer), sizeof footer);
    const QByteArray footerAuth = streamAad("footer", header, context, associatedData, count, 0);
    const bool footerOk = gotFooter && verifyEmpty(fileKey.key, "footer", count, footerAuth, footer);
    sodium_memzero(footer, sizeof footer);
    if (!footerOk) {
        wipe(plaintext); plaintext->clear();
        if (error) *error = QStringLiteral("SHS2 footer or requested range is invalid.");
        return false;
    }
    return true;
}


} // namespace Stronghold
