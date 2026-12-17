/*
 * Stronghold vault lifecycle controller.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include "CryptoManager.h"
#include "VideoPlaybackReader.h"
#include "VideoPlaybackServer.h"

#include <QObject>
#include <QMetaObject>
#include <QBuffer>
#include <QMediaPlayer>
#include <QMediaObject>
#include <QVideoProbe>
#include <QTimer>
#include <QQueue>
#include <QSet>
#include <QHash>
#include <QMap>
#include <QElapsedTimer>
#include <QUrl>
#include <QIODevice>
#include <QThreadPool>
#include <QString>
#include <QStringList>
#include <QVariantList>
#include <QTextDocument>
#include <QTcpServer>
#include <QTcpSocket>
#include <memory>
#include <atomic>

namespace Poppler { class Document; }

namespace Stronghold {

class VaultStorage;

/**
 * Adapter for Qt Quick VideoOutput.
 *
 * VideoOutput does not consume a bare C++ QMediaPlayer pointer as its source.
 * It expects a QObject exposing a mediaObject property that returns the
 * underlying QMediaObject. This adapter provides that documented interface.
 */
class VideoOutputSource final : public QObject
{
    Q_OBJECT
    Q_PROPERTY(QMediaObject* mediaObject READ mediaObject CONSTANT)

public:
    explicit VideoOutputSource(QMediaObject *mediaObject, QObject *parent = nullptr)
        : QObject(parent), m_mediaObject(mediaObject) {}

    QMediaObject *mediaObject() const { return m_mediaObject; }

private:
    QMediaObject *m_mediaObject = nullptr;
};

/**
 * Manages discovery, creation, unlocking, and locking of independent vaults.
 * Passwords and recovery keys are used transiently and are never persisted.
 *
 * Vault display names are deliberately stored as non-secret public metadata
 * so the locked vault picker can identify each vault. File metadata and
 * contents remain inside the authenticated encrypted index and payloads.
 */
class VaultManager final : public QObject
{
    Q_OBJECT
    Q_PROPERTY(bool unlocked READ isUnlocked NOTIFY unlockedChanged)
    Q_PROPERTY(bool externalTransferActive READ externalTransferActive NOTIFY externalTransferActiveChanged)
    Q_PROPERTY(bool importInProgress READ importInProgress NOTIFY importProgressChanged)
    Q_PROPERTY(int importProgress READ importProgress NOTIFY importProgressChanged)
    Q_PROPERTY(QString importStatus READ importStatus NOTIFY importProgressChanged)
    Q_PROPERTY(QString externalVaultDirectory READ externalVaultDirectory NOTIFY externalVaultDirectoryChanged)
    Q_PROPERTY(QStringList availableExternalStorageLocations READ availableExternalStorageLocations NOTIFY externalStorageLocationsChanged)
    Q_PROPERTY(QString activeVaultId READ activeVaultId NOTIFY activeVaultChanged)
    Q_PROPERTY(QString activeVaultName READ activeVaultName NOTIFY activeVaultChanged)
    Q_PROPERTY(QStringList availableVaultIds READ availableVaultIds NOTIFY vaultListChanged)
    Q_PROPERTY(QStringList availableVaultNames READ availableVaultNames NOTIFY vaultListChanged)
    Q_PROPERTY(QStringList availableVaultColors READ availableVaultColors NOTIFY vaultListChanged)
    Q_PROPERTY(QString recoveryKey READ recoveryKey NOTIFY recoveryKeyChanged)
    Q_PROPERTY(QString deletionPin READ deletionPin NOTIFY deletionPinChanged)
    Q_PROPERTY(QVariantList files READ files NOTIFY filesChanged)
    Q_PROPERTY(QVariantList folders READ folders NOTIFY foldersChanged)
    Q_PROPERTY(QString lastError READ lastError NOTIFY lastErrorChanged)
    Q_PROPERTY(bool playbackUsingHttpFallback READ playbackUsingHttpFallback NOTIFY playbackTransportChanged)
    Q_PROPERTY(QVariantMap playbackDiagnostics READ playbackDiagnostics NOTIFY playbackDiagnosticsChanged)
    Q_PROPERTY(bool playbackDiagnosticsEnabled READ playbackDiagnosticsEnabled NOTIFY playbackDiagnosticsChanged)
    Q_PROPERTY(QMediaPlayer* playbackPlayer READ playbackPlayer CONSTANT)
    Q_PROPERTY(QObject* playbackVideoSource READ playbackVideoSource CONSTANT)
    Q_PROPERTY(QMediaPlayer* previewPlayer READ previewPlayer CONSTANT)
    Q_PROPERTY(QObject* previewVideoSource READ previewVideoSource CONSTANT)

public:
    explicit VaultManager(const QString &dataDirectory = QString(),
                          QObject *parent = nullptr);
    ~VaultManager() override;

    bool isUnlocked() const;
    bool externalTransferActive() const;
    bool importInProgress() const;
    int importProgress() const;
    QString importStatus() const;
    QString externalVaultDirectory() const;
    QStringList availableExternalStorageLocations() const;
    QString activeVaultId() const;
    QString activeVaultName() const;
    QStringList availableVaultIds() const;
    QStringList availableVaultNames() const;
    QStringList availableVaultColors() const;
    QString recoveryKey() const;
    QString deletionPin() const;
    QVariantList files() const;
    QVariantList folders() const;
    QString lastError() const;
    bool playbackUsingHttpFallback() const;
    QVariantMap playbackDiagnostics() const;
    bool playbackDiagnosticsEnabled() const;
    QMediaPlayer *playbackPlayer() const;
    QObject *playbackVideoSource() const;
    QMediaPlayer *previewPlayer() const;
    QObject *previewVideoSource() const;

    /** Probe read/write access to the removable Documents directory and remove the test data. */
    Q_INVOKABLE bool testExternalStorageAccess();

    /** Configure the persistent removable-media directory used for new vaults. */
    Q_INVOKABLE bool configureExternalVaultDirectory(const QString &directory);
    /** Find mounted removable volumes with an accessible Documents directory. */
    Q_INVOKABLE void refreshExternalStorageLocations();

    /** Scan vault metadata without opening or decrypting vault contents. */
    Q_INVOKABLE bool refreshVaults();
    /** Change only the public display name of a locked vault. */
    Q_INVOKABLE bool renameVaultDisplayName(const QString &vaultId,
                                            const QString &displayName);
    /** Change the non-secret header colour of a locked vault. */
    Q_INVOKABLE bool setVaultHeaderColor(const QString &vaultId,
                                         const QString &color);

    /** Unlock an existing vault with its password. */
    Q_INVOKABLE bool unlockVaultWithPassword(const QString &vaultId,
                                             const QString &password);

    /** Unlock an existing vault with its independent recovery key. */
    Q_INVOKABLE bool unlockVaultWithRecoveryKey(const QString &vaultId,
                                                const QString &recoveryKey);

    /** Create a vault, initialize encrypted storage, and unlock it immediately. */
    Q_INVOKABLE bool createVault(const QString &name,
                                 const QString &password,
                                 const QString &passwordConfirmation);

    /** Refresh decrypted file metadata for the currently unlocked vault. */
    Q_INVOKABLE bool refreshFiles();
    Q_INVOKABLE bool createFolder(const QString &name, const QString &parentId = QString(),
                                  const QString &category = QStringLiteral("Documents"));
    Q_INVOKABLE bool setFolderColor(const QString &folderId, const QString &color);
    Q_INVOKABLE bool moveFileToFolder(const QString &fileId, const QString &folderId);
    /** Rename one file in the currently unlocked vault. */
    Q_INVOKABLE bool renameFile(const QString &fileId, const QString &newName);
    Q_INVOKABLE bool renameFolder(const QString &folderId, const QString &newName);
    Q_INVOKABLE bool moveFolderToFolder(const QString &folderId, const QString &parentId);
    Q_INVOKABLE bool removeFolder(const QString &folderId);

    /** Return a small, transient JPEG data URL for a stored photo; never writes plaintext to disk. */
    Q_INVOKABLE QString previewImage(const QString &fileId);
    /** Render the first page of a supported PDF or text document as a transient thumbnail. */
    Q_INVOKABLE QString previewDocument(const QString &fileId);
    /** Queue an authenticated photo or document thumbnail on a bounded worker pool. */
    Q_INVOKABLE bool requestFilePreview(const QString &fileId, const QString &kind);

    /** Return a bounded, transient data URL for opening a stored photo in the viewer. */
    Q_INVOKABLE QString viewImage(const QString &fileId);

    /** Open an encrypted PDF in memory and return its page count. */
    Q_INVOKABLE int openPdf(const QString &fileId);
    /** Render one PDF page as a transient PNG data URL. */
    Q_INVOKABLE QString renderPdfPage(int pageNumber, qreal scaleFactor);
    /** Close the active PDF and release its renderer resources. */
    Q_INVOKABLE void closePdf();

    /** Open a supported text or HTML file and return its rendered page count. */
    Q_INVOKABLE int openTextDocument(const QString &fileId);
    /** Render one page of the active text or HTML document. */
    Q_INVOKABLE QString renderTextPage(int pageNumber);
    /** Close the active text document and release its contents. */
    Q_INVOKABLE void closeTextDocument();

    /** Queue an authenticated, in-memory video poster-frame extraction. */
    Q_INVOKABLE void requestVideoPreview(const QString &fileId);
    /** Reorder queued video previews to match the current viewport priority. */
    Q_INVOKABLE void prioritizeVideoPreviews(const QStringList &orderedFileIds);

    /** Decrypt a bounded video and expose it through a private loopback HTTP source. */
    Q_INVOKABLE bool startVideoPlayback(const QString &fileId);
    Q_INVOKABLE void stopVideoPlayback();
    Q_INVOKABLE void toggleVideoPlayback();
    Q_INVOKABLE void seekVideoPlayback(qint64 positionMs);
    /** Enable decoded-frame instrumentation only while the diagnostic panel is open. */
    Q_INVOKABLE void setPlaybackDiagnosticsEnabled(bool enabled);
    /** Defer playback until the visible VideoOutput has completed a scene frame. */
    Q_INVOKABLE void startVideoPlaybackWhenSurfaceReady(const QString &fileId);
    /** Record VideoOutput visibility, source, window and geometry transitions. */
    Q_INVOKABLE void recordVideoSurfaceEvent(const QString &surface,
                                             const QString &event,
                                             bool visible, int width, int height,
                                             bool hasWindow);

    /** Import a local source file into encrypted storage; the original is never deleted. */
    Q_INVOKABLE bool importFile(const QString &sourcePath,
                                const QString &displayName,
                                const QString &mimeType,
                                const QString &category,
                                const QString &folderId = QString());

    /** Import a ZIP folder tree directly into encrypted storage without extracting plaintext files. */
    Q_INVOKABLE bool importZipArchive(const QString &sourcePath,
                                      const QString &category,
                                      const QString &parentFolderId = QString());

    /** Prepare authenticated decrypted copies for a Content Hub destination transfer. */
    Q_INVOKABLE QVariantList prepareFilesForContentHub(const QStringList &fileIds);
    /** Prepare a complete folder tree as a ZIP or TAR archive for Content Hub. */
    Q_INVOKABLE QVariantList prepareFolderArchiveForContentHub(const QString &folderId,
                                                               const QString &format);
    /** Remove temporary plaintext exports after Content Hub completes or cancels the transfer. */
    Q_INVOKABLE void cleanupContentHubExports();

    /** Remove one encrypted file from the currently unlocked vault. */
    Q_INVOKABLE bool removeImportedFile(const QString &fileId);

    /** Start a locked-vault deletion confirmation and generate a one-time PIN. */
    Q_INVOKABLE bool beginVaultDeletion(const QString &vaultId);

    /** Cancel deletion and immediately invalidate its confirmation PIN. */
    Q_INVOKABLE void cancelVaultDeletion();

    /** Delete a locked vault only after its one-time six-digit PIN is confirmed. */
    Q_INVOKABLE bool confirmVaultDeletion(const QString &vaultId, const QString &pin);

    /** Clear the one-time recovery-key display after the user has saved it. */
    Q_INVOKABLE void clearRecoveryKey();

    /** Wipe the in-memory master key and close the active vault. */
    Q_INVOKABLE void lockVault();
    Q_INVOKABLE void setExternalTransferActive(bool active);

signals:
    void unlockedChanged();
    void externalTransferActiveChanged();
    void importProgressChanged();
    void externalVaultDirectoryChanged();
    void externalStorageLocationsChanged();
    void activeVaultChanged();
    void vaultListChanged();
    void recoveryKeyChanged();
    void deletionPinChanged();
    void filesChanged();
    void foldersChanged();
    void lastErrorChanged();
    void playbackTransportChanged();
    void playbackDiagnosticsChanged();
    void videoPlaybackStartFailed(const QString &fileId, const QString &message);
    void vaultCreated();
    void videoPreviewReady(const QString &fileId, const QString &dataUrl);
    void filePreviewReady(const QString &fileId, const QString &kind, const QString &dataUrl);

private:
    // Takes a private credential copy so it can be wiped on every exit path.
    bool unlockVault(const QString &vaultId, QString credential,
                     bool useRecoveryKey);
    void setError(const QString &message);
    void clearError();
    QString vaultPathForId(const QString &vaultId) const;
    bool externalStorageMounted() const;
    bool externalVaultPathAvailable(const QString &vaultPath) const;
    bool ensureActiveStorageAvailable();
    void checkExternalStorageState();
    void handleFilePreviewReady(const QString &fileId, const QString &kind,
                                quint64 generation, const QString &dataUrl);
    void startNextVideoPreview();
    void finishVideoPreview(const QString &dataUrl = QString(),
                            bool persistThumbnail = true);
    void cancelVideoPreviews();
    void clearVideoPlayback();
    void createPlaybackProbe();
    void attachPlaybackPresentationDiagnostics();
    void detachPlaybackPresentationDiagnostics();
    void startPlaybackHttpFallback();
    void handlePlaybackClient(QTcpSocket *socket);
    void pumpPlaybackClient(QTcpSocket *socket);
    void drainPlaybackClient(QTcpSocket *socket);
    void finishPlaybackRange(QTcpSocket *socket, quint64 generation,
                             const std::shared_ptr<std::atomic_bool> &clientCancellation,
                             qint64 requestedOffset,
                             const std::shared_ptr<PlaybackPlaintext> &plaintext,
                             const QString &error);
    void closePdfDocument();
    void closeTextDocumentInternal();
    void beginImportProgress(const QString &status, qint64 totalBytes);
    void updateImportProgress(qint64 completedBytes, const QString &status = QString());
    void endImportProgress();

    QString m_dataDirectory;
    QString m_externalVaultDirectory;
    QStringList m_availableExternalStorageLocations;
    QHash<QString, QString> m_vaultPaths;
    QStringList m_availableVaultIds;
    QStringList m_availableVaultNames;
    QStringList m_availableVaultColors;
    QString m_activeVaultId;
    QString m_activeVaultName;
    QString m_activeVaultPath;
    quint64 m_activeStorageDevice = 0;
    bool m_activeVaultUsesExternalStorage = false;
    bool m_externalStorageAvailable = false;
    QTimer *m_externalStorageMonitor = nullptr;
    QString m_recoveryKey;
    QString m_deletionPin;
    QString m_pendingDeletionVaultId;
    int m_deletionPinAttempts = 0;
    QVariantList m_files;
    QVariantList m_folders;
    QString m_lastError;
    // Plaintext copies exist only while a Content Hub export is active.
    QString m_contentHubExportDirectory;
    bool m_externalTransferActive = false;
    bool m_importInProgress = false;
    bool m_lockRequestedDuringImport = false;
    int m_importProgress = -1;
    qint64 m_importTotalBytes = 0;
    qint64 m_importCompletedBytes = 0;
    QString m_importStatus;
    SecureKey m_masterKey;
    std::unique_ptr<VaultStorage> m_activeStorage;
    QMediaPlayer *m_videoPlayer = nullptr;
    VideoOutputSource *m_previewVideoSource = nullptr;
    QVideoProbe *m_videoProbe = nullptr;
    QTimer *m_videoPreviewTimeout = nullptr;
    QString m_activeVideoPreviewId;
    qint64 m_activeVideoPreviewSize = 0;
    // Requested seek target; remains -1 until the media duration is available.
    qint64 m_videoPreviewTargetPositionMs = -1;
    // First valid frame retained in memory in case MediaHub stalls on seeking.
    QByteArray m_videoPreviewFallbackJpeg;
    QQueue<QString> m_pendingVideoPreviewIds;
    QSet<QString> m_videoPreviewQueued;

    QMediaPlayer *m_playbackPlayer = nullptr;
    // The media service retains this seekable authenticated stream until detach.
    QIODevice *m_playbackStreamDevice = nullptr;
    // Retain the detached stream while the asynchronous media backend probes
    // the HTTP fallback; release it only when playback is cleared.
    QIODevice *m_retiredPlaybackStreamDevice = nullptr;
    QUrl m_playbackHttpUrl;
    bool m_playbackHttpFallbackActive = false;
    // Remains true for the entire playback session once the HTTP path is used,
    // including after its startup watchdog confirms successful playback.
    bool m_playbackUsingHttpFallback = false;
    bool m_playbackHttpRequestSeen = false;
    VideoOutputSource *m_playbackVideoSource = nullptr;
    QVideoProbe *m_playbackProbe = nullptr;
    // Opt-in decoded-frame telemetry; all counters are reset each reporting window.
    QElapsedTimer m_playbackFrameWindow;
    // frameSwapped is sampled directly on the render thread. Atomic counters
    // avoid queuing one GUI event per display refresh and preserve callback timing.
    QMetaObject::Connection m_playbackFrameSwapConnection;
    QElapsedTimer m_playbackPresentationWindow;
    std::atomic<qint64> m_playbackPresentationSwapCount{0};
    std::atomic<qint64> m_playbackPresentationLastSwapNs{0};
    std::atomic<qint64> m_playbackPresentationGapTotalNs{0};
    std::atomic<qint64> m_playbackPresentationGapMaximumNs{0};
    std::atomic<qint64> m_playbackPresentationGapCount{0};
    // Correlates the latest QVideoProbe PTS observed at each scene swap. This
    // is a renderer-cadence proxy, not proof of physical display scanout.
    std::atomic<qint64> m_playbackLatestDecodedPtsUs{-1};
    std::atomic<qint64> m_playbackPresentationLastPtsUs{-1};
    std::atomic<qint64> m_playbackPresentationPtsAdvanceCount{0};
    std::atomic<qint64> m_playbackPresentationPtsRepeatCount{0};
    std::atomic<qint64> m_playbackPresentationPtsReverseCount{0};
    QMetaObject::Connection m_playbackSurfaceReadyConnection;
    quint64 m_playbackSurfaceReadyGeneration = 0;
    QString m_pendingPlaybackSurfaceFileId;
    QElapsedTimer m_videoSurfaceEventClock;
    qint64 m_videoSurfaceTransitionCount = 0;
    qint64 m_videoSurfaceLastTransitionMs = -1;
    QString m_videoSurfaceLastTransition;
    int m_videoSurfaceLastWidth = 0;
    int m_videoSurfaceLastHeight = 0;
    qint64 m_playbackFrameCount = 0;
    qint64 m_playbackLastArrivalMs = -1;
    qint64 m_playbackArrivalGapTotalMs = 0;
    qint64 m_playbackArrivalGapMaxMs = 0;
    qint64 m_playbackArrivalGapCount = 0;
    qint64 m_playbackPtsValidCount = 0;
    qint64 m_playbackLastPtsUs = -1;
    qint64 m_playbackPtsGapTotalUs = 0;
    qint64 m_playbackPtsGapMaxUs = 0;
    qint64 m_playbackPtsGapCount = 0;
    qint64 m_playbackPtsDiscontinuities = 0;
    bool m_playbackDiagnosticsEnabled = false;
    int m_playbackBufferPercent = -1;
    int m_playbackDiagnosticFrameRate = 0;
    qint64 m_playbackDiagnosticArrivalGapAverageMs = 0;
    qint64 m_playbackDiagnosticArrivalGapMaximumMs = 0;
    qint64 m_playbackDiagnosticPtsGapAverageUs = 0;
    qint64 m_playbackDiagnosticPtsGapMaximumUs = 0;
    qint64 m_playbackDiagnosticPtsDiscontinuities = 0;
    int m_playbackDiagnosticFrameWidth = 0;
    int m_playbackDiagnosticFrameHeight = 0;
    int m_playbackDiagnosticFrameHandleType = -1;
    int m_playbackDiagnosticPixelFormat = -1;
    VideoPlaybackServer *m_playbackServer = nullptr;
    // Dedicated workers authenticate and decrypt bounded video ranges.
    VideoPlaybackReader m_playbackReader;
    // Two independent workers decode photo/document previews without blocking QML.
    QThreadPool m_filePreviewPool;
    QSet<QString> m_filePreviewQueued;
    quint64 m_filePreviewGeneration = 0;
    // Keep full-vault integrity verification off the UI thread.
    QThreadPool m_importVerificationPool;
    quint64 m_importVerificationGeneration = 0;
    quint64 m_playbackGeneration = 0;
    QByteArray m_playbackToken;
    QString m_playbackMimeType;
    QString m_playbackExtension;
    QString m_activePlaybackFileId;
    qint64 m_activePlaybackSize = 0;
    // State for WebM seek recovery; generations invalidate stale callbacks.
    QTimer *m_playbackSeekTimer = nullptr;
    QElapsedTimer m_playbackSeekClock;
    quint64 m_playbackSeekGeneration = 0;
    qint64 m_playbackSeekTargetMs = 0;
    bool m_playbackSeekFallbackActive = false;
    bool m_playbackSeekPending = false;
    bool m_playbackSeekRestorePaused = false;
    bool m_playbackSeekRestoreMuted = false;
    Poppler::Document *m_pdfDocument = nullptr;
    QString m_activePdfFileId;
    QTextDocument *m_textDocument = nullptr;
    QString m_activeTextFileId;
};

} // namespace Stronghold
