/*
 * Stronghold cryptographic foundation.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include <QByteArray>
#include <QString>
#include <QJsonObject>
#include <QIODevice>
#include <functional>
#include <memory>

namespace Stronghold {

/**
 * Owns a vault master key in a non-copyable, move-only container.
 * The key bytes are kept private to CryptoManager and are wiped when this
 * object is cleared, destroyed, or moved from. Storage uses libsodium's
 * guarded secure allocator, which attempts to lock the allocation in RAM.
 * This reduces accidental key copies; it cannot guarantee that every copy
 * made by the OS or compiler is erased from memory.
 */
class SecureKey final
{
public:
    /** Creates an invalid key container using guarded libsodium memory. */
    SecureKey();
    /** Wipes and releases protected key storage before destruction. */
    ~SecureKey();
    SecureKey(const SecureKey &) = delete;
    SecureKey &operator=(const SecureKey &) = delete;
    /** Transfers key ownership and clears the source object. */
    SecureKey(SecureKey &&other) noexcept;
    /** Clears this key, transfers ownership, and clears the source object. */
    SecureKey &operator=(SecureKey &&other) noexcept;

    /** Returns true only while this container holds a usable master key. */
    bool isValid() const;
    /** Reports whether the operating system successfully locked this allocation. */
    bool isMemoryLocked() const;

    /** Securely overwrites the stored key bytes and marks the key invalid. */
    void clear();

private:
    friend class CryptoManager;
    unsigned char *m_bytes;
    bool m_valid;
    bool m_memoryLocked;
};

/**
 * Immutable authenticated SHS2 playback context. File framing is validated
 * once at open; every requested data chunk remains independently authenticated.
 */
class StreamRangeSession final
{
public:
    ~StreamRangeSession() = default;
    StreamRangeSession(const StreamRangeSession &) = delete;
    StreamRangeSession &operator=(const StreamRangeSession &) = delete;
private:
    friend class CryptoManager;
    StreamRangeSession() = default;
    QByteArray m_header;
    QByteArray m_context;
    QByteArray m_associatedData;
    SecureKey m_fileKey;
    qint64 m_plaintextSize = 0;
    qint64 m_encryptedSize = 0;
};

/**
 * Stateless cryptographic operations used by Stronghold's vault layer.
 * Password derivation and authenticated encryption are delegated to
 * libsodium; this class does not implement cryptographic primitives itself.
 */
class CryptoManager final
{
public:
    /**
     * Creates a fresh vault key hierarchy.
     * A random 256-bit master key is wrapped independently by an Argon2id-
     * derived password key and a random 256-bit recovery key. The envelope
     * contains only the wrapped master key and the public KDF/nonce metadata.
     * The recovery key is returned as 64 hexadecimal characters and must be
     * shown to the user for secure offline storage; it cannot be reconstructed.
     * When masterKeyOut is supplied, ownership of the freshly generated key
     * is transferred directly into that SecureKey without another KDF pass.
     */
    /** Make a separate guarded-memory copy for a bounded background operation. */
    static bool cloneKey(const SecureKey &source, SecureKey *destination,
                         QString *error = nullptr);

    static bool createVault(QString password,
                            QJsonObject *envelope,
                            QString *recoveryKeyHex,
                            QString *error = nullptr,
                            SecureKey *masterKeyOut = nullptr);

    /** Derives the password wrapping key and authenticates/opens the master key. */
    static bool unlockWithPassword(QString password,
                                   const QJsonObject &envelope,
                                   SecureKey *masterKey,
                                   QString *error = nullptr);

    /** Uses the supplied 256-bit recovery key to authenticate/open the master key. */
    static bool unlockWithRecoveryKey(QString recoveryKeyHex,
                                      const QJsonObject &envelope,
                                      SecureKey *masterKey,
                                      QString *error = nullptr);

    /**
     * Authenticates and encrypts one in-memory record using a context-derived
     * subkey and a fresh XChaCha20-Poly1305 nonce. `context` must be exactly
     * 8 bytes (for example "STRHFILE" or "STRHMETA"); `associatedData` is
     * authenticated but remains visible. The sealed format is SHR1 || nonce
     * || ciphertext/tag. This one-shot API is for bounded records, not large
     * media files; large files should use the streaming API below.
     */
    static bool encryptRecord(const SecureKey &masterKey,
                              const QByteArray &context,
                              const QByteArray &associatedData,
                              const QByteArray &plaintext,
                              QByteArray *sealed,
                              QString *error = nullptr);

    /**
     * Verifies the record's authentication tag before returning plaintext.
     * A wrong key, context, associated-data value, or modified ciphertext
     * causes failure. The caller remains responsible for wiping plaintext
     * buffers when they are no longer needed.
     */
    static bool decryptRecord(const SecureKey &masterKey,
                              const QByteArray &context,
                              const QByteArray &associatedData,
                              const QByteArray &sealed,
                              QByteArray *plaintext,
                              QString *error = nullptr);

    /**
     * Encrypts a readable device as SHS2: independently authenticated 1 MiB
     * chunks, authenticated size metadata and a terminal integrity tag.
     * The input may be sequential; the output must support seeking so the
     * authenticated size can be written into the header after streaming.
     */
    static bool encryptStream(const SecureKey &masterKey,
                              const QByteArray &context,
                              const QByteArray &associatedData,
                              QIODevice *input,
                              QIODevice *output,
                              QString *error = nullptr,
                              const std::function<void(qint64)> &progress = {});

    /** Authenticates and decrypts a complete SHS2 stream into an empty destination. */
    static bool decryptStream(const SecureKey &masterKey,
                              const QByteArray &context,
                              const QByteArray &associatedData,
                              QIODevice *input,
                              QIODevice *output,
                              QString *error = nullptr);

    static std::shared_ptr<const StreamRangeSession> createStreamRangeSession(
        const SecureKey &masterKey, const QByteArray &context,
        const QByteArray &associatedData, QIODevice *input,
        qint64 plaintextSize, QString *error = nullptr);
    static bool decryptStreamRange(const StreamRangeSession &session,
                                   QIODevice *input, qint64 offset,
                                   qint64 length, QByteArray *plaintext,
                                   QString *error = nullptr);

    /** Authenticates and decrypts only the SHS2 chunks intersecting a plaintext range. */
    static bool decryptStreamRange(const SecureKey &masterKey,
                                   const QByteArray &context,
                                   const QByteArray &associatedData,
                                   QIODevice *input,
                                   qint64 plaintextSize,
                                   qint64 offset,
                                   qint64 length,
                                   QByteArray *plaintext,
                                   QString *error = nullptr);
};

} // namespace Stronghold
