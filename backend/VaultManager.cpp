/*
 * Stronghold vault lifecycle controller.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "VaultManager.h"

#include "VaultStorage.h"
#include "VideoPlaybackReader.h"

#include <QDir>
#include <QCoreApplication>
#include <QDebug>
#include <QEventLoop>
#include <QBuffer>
#include <QMediaContent>
#include <QMediaPlayer>
#include <QVideoFrame>
#include <QAbstractVideoBuffer>
#include <QVideoProbe>
#include <QMediaService>
#include <QVideoRendererControl>
#include <QVideoWindowControl>
#include <QAbstractVideoSurface>
#include <QVideoSurfaceFormat>
#include <QTimer>
#include <QThread>
#include <QThreadPool>
#include <QMutex>
#include <QWaitCondition>
#include <QRunnable>
#include <QMetaObject>
#include <QPointer>
#include <QGuiApplication>
#include <QQuickWindow>
#include <chrono>
#include <QImage>
#include <QImageReader>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLockFile>
#include <QIODevice>
#include <QSaveFile>
#include <QStandardPaths>
#include <QSettings>
#include <QVariantMap>
#include <QUrl>
#include <QUuid>
#include <QMimeDatabase>
#include <QMimeType>
#include <QHostAddress>
#include <QTcpServer>
#include <QTcpSocket>
#include <QAbstractTextDocumentLayout>
#include <QPainter>
#include <QTextDocument>
#include <QTextCodec>
#include <QFont>
#include <cmath>
#include <cstring>

#include <poppler-qt5.h>
#include <QRegularExpression>
#include <QSet>
#include <QHash>
#include <QStringList>

#include <archive.h>
#include <archive_entry.h>

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/sysinfo.h>

#include <sodium.h>

#include <algorithm>
#include <atomic>
#include <memory>
#include <limits>
#include <utility>

namespace Stronghold {

namespace {
#ifdef STRONGHOLD_VIDEO_DIAGNOSTICS
constexpr bool VideoDiagnosticsEnabled = true;
#else
constexpr bool VideoDiagnosticsEnabled = false;
#endif

/**
 * QTextDocument renderer that never resolves external or embedded resources.
 * This keeps HTML viewing static: scripts are not executed by QTextDocument,
 * and images, stylesheets, and other linked resources are not fetched.
 */
class SafeTextDocument final : public QTextDocument
{
public:
    QVariant loadResource(int type, const QUrl &name) override
    {
        Q_UNUSED(type);
        Q_UNUSED(name);
        return QVariant();
    }
};


/**
 * Seekable, bounded-memory stream for Qt Multimedia. SHS2 records are
 * authenticated directly from the encrypted vault, with a small background
 * read-ahead queue. No plaintext staging file or network socket is involved.
 */
class VaultVideoStreamDevice final : public QIODevice
{
public:
    VaultVideoStreamDevice(const QString &vaultPath, const QString &fileId,
                           qint64 plaintextSize, SecureKey key,
                           QObject *parent = nullptr)
        : QIODevice(parent), m_storage(vaultPath), m_fileId(fileId),
          m_plaintextSize(plaintextSize), m_key(std::move(key)),
          m_vaultPath(vaultPath)
    {
        // Two speculative workers reduce CPU and memory-bandwidth
        // contention with MediaHub's decoder and the scene-graph renderer.
        // The separate required-read worker remains reserved for demand reads.
        m_prefetchPool.setMaxThreadCount(2);
        // Keep playback workers alive for the lifetime of this stream. The
        // first record after a 30-second idle period should not pay the cost
        // of recreating worker threads during playback.
        m_prefetchPool.setExpiryTimeout(-1);
        // A reserved worker services the record currently blocking Qt
        // Multimedia. Speculative decryptions can never occupy this slot.
        m_requiredReadPool.setMaxThreadCount(1);
        m_requiredReadPool.setExpiryTimeout(-1);
        m_streamTimer.start();
        m_rateSampleTimer.start();
        QString openError;
        m_playbackFile = m_storage.openPlaybackFile(
            m_key, m_fileId, m_plaintextSize, &openError);
        if (!m_playbackFile) {
            setErrorString(openError.isEmpty()
                ? QStringLiteral("Could not retain the encrypted playback file.")
                : openError);
            qWarning() << "Stronghold video: could not open persistent encrypted file"
                       << errorString();
            return;
        }
        // The session now owns a guarded copy of the derived SHS2 file key.
        // The playback device no longer needs to retain its master-key copy.
        m_key.clear();
        open(QIODevice::ReadOnly | QIODevice::Unbuffered);
        if (VideoDiagnosticsEnabled)
            qInfo() << "Stronghold video: encrypted playback file opened for session"
                << m_fileId << "bytes" << m_plaintextSize;
        // Warm the first authenticated record before Qt Multimedia asks for it.
        schedulePrefetchAhead(0);
    }

    ~VaultVideoStreamDevice() override
    {
        m_requiredReadPool.waitForDone();
        m_prefetchPool.waitForDone();
        wipeCache();
        wipeRecentRecords();
        QMutexLocker locker(&m_prefetchMutex);
        wipePrefetchedLocked();
    }

    bool isSequential() const override { return false; }
    qint64 size() const override { return m_plaintextSize; }

    QVariantMap diagnostics() const
    {
        QVariantMap values;
        double estimatedConsumptionBps = 0.0;
        {
            // All scheduler, seek and statistics fields below are mutated
            // under this mutex. Copy them together so the diagnostic snapshot
            // cannot combine values from different scheduler updates.
            QMutexLocker statsLocker(&m_statsMutex);
            estimatedConsumptionBps = m_estimatedConsumptionBps;
            values.insert(QStringLiteral("deviceReadCalls"), m_statsReadCalls);
            values.insert(QStringLiteral("deviceCacheHits"), m_statsCacheHits);
            values.insert(QStringLiteral("deviceCacheMisses"), m_statsCacheMisses);
            values.insert(QStringLiteral("deviceBytesServed"), m_statsBytesServed);
            values.insert(QStringLiteral("devicePrefetchRecords"), m_statsPrefetchRecords);
            values.insert(QStringLiteral("devicePrefetchWaitTotalMs"), m_statsWaitTotalMs);
            values.insert(QStringLiteral("devicePrefetchWaitMaximumMs"), m_statsWaitMaximumMs);
            values.insert(QStringLiteral("deviceDecryptTotalMs"), m_statsDecryptTotalMs);
            values.insert(QStringLiteral("deviceDecryptMaximumMs"), m_statsDecryptMaximumMs);
            values.insert(QStringLiteral("prefetchWaitCount"), m_statsWaitCount);
            values.insert(QStringLiteral("estimatedConsumptionBytesPerSecond"),
                          static_cast<qint64>(estimatedConsumptionBps));
            values.insert(QStringLiteral("estimatedDecryptBytesPerSecond"),
                m_statsDecryptTotalMs > 0
                    ? (m_statsDecryptBytes * 1000 / m_statsDecryptTotalMs) : 0);
            values.insert(QStringLiteral("targetReadAheadMs"), m_targetReadAheadMs);
            const int recoveryRemainingMs = m_seekActivityTimer.isValid()
                ? qMax(0, m_seekRecoveryDurationMs -
                         static_cast<int>(m_seekActivityTimer.elapsed())) : 0;
            const int effectivePrefetchDepth = recoveryRemainingMs == 0
                ? MaximumPrefetchedRecords : qBound(1, m_adaptivePrefetchDepth,
                                                     MaximumPrefetchedRecords);
            values.insert(QStringLiteral("seekRecoveryRemainingMs"), recoveryRemainingMs);
            values.insert(QStringLiteral("seekDirection"),
                          m_lastSeekDirection < 0 ? QStringLiteral("backward")
                                                   : QStringLiteral("forward"));
            values.insert(QStringLiteral("adaptivePrefetchDepth"), effectivePrefetchDepth);
            values.insert(QStringLiteral("lastSeekDistanceBytes"), m_lastSeekDistanceBytes);
            values.insert(QStringLiteral("lastSeekIntervalMs"), m_lastSeekIntervalMs);
        }
        {
            QMutexLocker prefetchLocker(&m_prefetchMutex);
            qint64 readyBytes = 0;
            for (auto it = m_prefetchedRecords.constBegin();
                 it != m_prefetchedRecords.constEnd(); ++it) {
                if (it.value())
                    readyBytes += it.value()->size();
            }
            values.insert(QStringLiteral("aggregateReadyPrefetchBytes"), readyBytes);
            values.insert(QStringLiteral("aggregateReadyPrefetchDurationMs"),
                estimatedConsumptionBps > 0.0
                    ? static_cast<qint64>(readyBytes * 1000.0 /
                                          estimatedConsumptionBps) : 0);
            values.insert(QStringLiteral("pendingPrefetchRecords"),
                          m_prefetchQueued.size());
            values.insert(QStringLiteral("readyPrefetchRecords"),
                          m_prefetchedRecords.size());
        }
        return values;
    }

    qint64 bytesAvailable() const override
    {
        return qMax<qint64>(0, m_plaintextSize - pos())
            + QIODevice::bytesAvailable();
    }

    bool seek(qint64 position) override
    {
        const qint64 previous = pos();
        if (position < 0 || position > m_plaintextSize) {
            qWarning() << "Stronghold video: QIODevice rejected seek"
                       << "from" << previous << "to" << position
                       << "size" << m_plaintextSize;
            return false;
        }
        const bool result = QIODevice::seek(position);
        if (result) {
            {
                QMutexLocker locker(&m_prefetchMutex);
                ++m_prefetchGeneration;
                wipePrefetchedLocked();
                m_prefetchQueued.clear();
                m_prefetchTasks.clear();
                m_prefetchCondition.wakeAll();
            }
            // Drop obsolete queued tasks so the new seek target is not left
            // behind speculative reads from the previous playback position.
            m_prefetchPool.clear();
            m_requiredReadPool.clear();

            constexpr qint64 RecordBytes = 1024 * 1024;
            qint64 seekDistance = qAbs(position - previous);
            qint64 seekIntervalMs = -1;
            const int seekDirection = position < previous ? -1 : 1;
            int recoveryDurationMs = 500;
            {
                QMutexLocker statsLocker(&m_statsMutex);
                m_deferredReadError.clear();
                if (m_seekActivityTimer.isValid())
                    seekIntervalMs = m_seekActivityTimer.elapsed();

                // Recovery is proportional to seek magnitude and direction.
                // A burst of scrub requests gets the longest window, but the
                // seek itself is never delayed waiting for this timer.
                if (seekDistance >= (8 * RecordBytes))
                    recoveryDurationMs = seekDirection < 0 ? 2000 : 1500;
                else if (seekDistance >= RecordBytes)
                    recoveryDurationMs = seekDirection < 0 ? 1000 : 750;
                if (seekIntervalMs >= 0 && seekIntervalMs < 700)
                    recoveryDurationMs = 3000;
                else if (seekIntervalMs >= 700 && seekIntervalMs < 1400)
                    recoveryDurationMs = qMin(3000, recoveryDurationMs + 500);

                m_adaptivePrefetchDepth = 1;
                m_lastSeekPosition = position;
                m_lastSeekDirection = seekDirection;
                m_lastSeekDistanceBytes = seekDistance;
                m_lastSeekIntervalMs = seekIntervalMs;
                m_seekRecoveryDurationMs = recoveryDurationMs;
                m_seekActivityTimer.restart();
            }

            // Coalesce rapid seeks: do not launch speculative reads for every
            // intermediate scrub position. readData() schedules the demanded
            // record urgently, then fills the window in playback order.
            // Keep only nearby authenticated records for a possible quick
            // reversal; wipe distant plaintext immediately.
            if (position < m_plaintextSize) {
                const qint64 targetRecord =
                    (position / RecordBytes) * RecordBytes;
                {
                    QMutexLocker cacheLocker(&m_prefetchMutex);
                    for (auto it = m_recentRecords.begin();
                         it != m_recentRecords.end();) {
                        if (qAbs(it.key() - targetRecord) <= 2 * RecordBytes) {
                            ++it;
                            continue;
                        }
                        if (!it.value().isEmpty())
                            sodium_memzero(it.value().data(),
                                           static_cast<size_t>(it.value().size()));
                        m_recentRecordOrder.removeAll(it.key());
                        it = m_recentRecords.erase(it);
                    }
                }
                if (VideoDiagnosticsEnabled)
                    qInfo() << "Stronghold video: coalesced seek recovery"
                        << "position" << position
                        << "target record" << targetRecord
                        << "distance" << seekDistance
                        << "direction" << (seekDirection < 0 ? "backward" : "forward")
                        << "interval ms" << seekIntervalMs
                        << "recovery ms" << recoveryDurationMs;
            }
        }
        if (VideoDiagnosticsEnabled)
            qInfo() << "Stronghold video: QIODevice seek"
                << "from" << previous << "to" << position
                << "result" << result << "reported position" << pos()
                << "thread" << QThread::currentThreadId();
        return result;
    }

protected:
    qint64 readData(char *destination, qint64 maximumSize) override
    {
        // QIODevice does not promise that callers will serialize readData()
        // invocations. The active plaintext cache is deliberately local to
        // this stream and must have one reader at a time. Do not take this
        // mutex in seek(): a demanded-record read may be blocked waiting for
        // authenticated I/O, and seek must still be able to invalidate and
        // wake that wait immediately.
        QMutexLocker readLocker(&m_readDataMutex);
        if (!destination || maximumSize <= 0)
            return 0;

        QString deferredError;
        {
            QMutexLocker statsLocker(&m_statsMutex);
            if (!m_deferredReadError.isEmpty()) {
                deferredError = m_deferredReadError;
                m_deferredReadError.clear();
            }
        }
        if (!deferredError.isEmpty()) {
            setErrorString(deferredError);
            return -1;
        }

        quint64 readGeneration = 0;
        {
            QMutexLocker prefetchLocker(&m_prefetchMutex);
            readGeneration = m_prefetchGeneration;
        }
        // Snapshot the generation before the position. If a seek lands
        // between these operations, the generation check below cancels this
        // read instead of pairing an old position with a new generation.
        const qint64 current = pos();
        if (!isCurrentPrefetchGeneration(readGeneration))
            return 0;
        quint64 readCall = 0;
        {
            QMutexLocker statsLocker(&m_statsMutex);
            readCall = ++m_readCallCount;
        }
        const bool traceRead = readCall <= 40 || (readCall % 64) == 0;
        QElapsedTimer readTimer;
        readTimer.start();
        if (VideoDiagnosticsEnabled && traceRead)
            qInfo() << "Stronghold video: QIODevice read request"
                    << "call" << readCall
                    << "position" << current
                    << "requested" << maximumSize
                    << "remaining" << (m_plaintextSize - current)
                    << "thread" << QThread::currentThreadId();
        if (current >= m_plaintextSize) {
            if (VideoDiagnosticsEnabled && traceRead)
                qInfo() << "Stronghold video: QIODevice reached EOF"
                        << "call" << readCall
                        << "position" << current;
            return 0;
        }

        // SHS2 authenticates 1 MiB records independently, but the media
        // backend expects normal stream reads to span record boundaries when
        // possible. Keep assembling the caller's requested range from the
        // ordered authenticated-record cache; do not expose record boundaries
        // as short reads to MediaHub.
        constexpr qint64 RecordBytes = 1024 * 1024;
        const qint64 wanted = qMin(maximumSize, m_plaintextSize - current);
        qint64 copied = 0;
        while (copied < wanted) {
            if (!isCurrentPrefetchGeneration(readGeneration)) {
                // A seek superseded this entire read, not just its current
                // record. Returning zero prevents QIODevice from advancing
                // its position using bytes assembled for the old position.
                wipeCache();
                return 0;
            }
            const qint64 absoluteOffset = current + copied;
            const bool cacheContainsOffset =
                m_cacheOffset >= 0 && absoluteOffset >= m_cacheOffset &&
                absoluteOffset < m_cacheOffset + m_cache.size();
            if (!cacheContainsOffset) {
                rememberCurrentCache(absoluteOffset, readGeneration);
                wipeCache();
                {
                    QMutexLocker statsLocker(&m_statsMutex);
                    ++m_statsCacheMisses;
                }
                m_cacheOffset = (absoluteOffset / RecordBytes) * RecordBytes;
                const qint64 length = qMin(RecordBytes,
                                           m_plaintextSize - m_cacheOffset);
                QString error;
                QElapsedTimer timer;
                timer.start();
                bool reusedRecentRecord = false;
                {
                    QMutexLocker cacheLocker(&m_prefetchMutex);
                    const auto reused = m_recentRecords.find(m_cacheOffset);
                    if (reused != m_recentRecords.end()) {
                        m_cache = std::move(reused.value());
                        m_recentRecords.erase(reused);
                        m_recentRecordOrder.removeAll(m_cacheOffset);
                        reusedRecentRecord = true;
                    }
                }
                if (!reusedRecentRecord)
                    scheduleRequiredRecord(m_cacheOffset, readGeneration);
                // Overlap following-record decryption with the demanded read.
                schedulePrefetchAhead(m_cacheOffset + RecordBytes, readGeneration);
                const PrefetchResult result = m_cache.size() == length
                    ? PrefetchResult::Ready
                    : takePrefetchedRecord(m_cacheOffset, &m_cache, &error, readGeneration);
                if (result == PrefetchResult::Cancelled) {
                    // A concurrent seek superseded this read. Do not turn a
                    // normal seek cancellation into a media-source error or
                    // leave an obsolete decrypted cache active.
                    wipeCache();
                    if (copied > 0)
                        break;
                    return 0;
                }
                if (result != PrefetchResult::Ready || m_cache.size() != length) {
                    wipeCache();
                    const QString readError = error.isEmpty()
                        ? QStringLiteral("Background authenticated video read was incomplete.")
                        : error;
                    qWarning() << "Stronghold video: background stream read failed"
                               << "offset" << absoluteOffset
                               << "after copying" << copied << readError;
                    if (copied > 0) {
                        // Preserve bytes already written to the caller. Report
                        // the terminal record error on the next read rather
                        // than returning -1 after modifying its destination.
                        QMutexLocker statsLocker(&m_statsMutex);
                        m_deferredReadError = readError;
                        break;
                    }
                    setErrorString(readError);
                    return -1;
                }
                m_hasActiveCache.store(true);
                if (VideoDiagnosticsEnabled)
                    qInfo() << "Stronghold video: authenticated stream record"
                        << "offset" << m_cacheOffset
                        << "bytes" << m_cache.size()
                        << "decrypt ms" << timer.elapsed();
            }

            else if (copied == 0) {
                QMutexLocker statsLocker(&m_statsMutex);
                ++m_statsCacheHits;
            }
            const qint64 withinRecord = absoluteOffset - m_cacheOffset;
            const qint64 available = m_cache.size() - withinRecord;
            if (available <= 0) {
                setErrorString(QStringLiteral("Authenticated video stream made no read progress."));
                wipeCache();
                return -1;
            }
            const qint64 chunk = qMin(wanted - copied, available);
            if (!isCurrentPrefetchGeneration(readGeneration)) {
                wipeCache();
                return 0;
            }
            std::memcpy(destination + copied,
                        m_cache.constData() + withinRecord,
                        static_cast<size_t>(chunk));
            copied += chunk;
        }

        if (!isCurrentPrefetchGeneration(readGeneration)) {
            wipeCache();
            return 0;
        }

        {
            QMutexLocker statsLocker(&m_statsMutex);
            ++m_statsReadCalls;
            m_statsBytesServed += copied;
        }
        if (VideoDiagnosticsEnabled && (traceRead || copied != maximumSize))
            qInfo() << "Stronghold video: QIODevice read result"
                    << "call" << readCall
                    << "position" << current
                    << "requested" << maximumSize
                    << "returned" << copied
                    << "next position" << (current + copied)
                    << "elapsed ms" << readTimer.elapsed()
                    << "thread" << QThread::currentThreadId();
        return copied;
    }

    qint64 writeData(const char *, qint64) override
    {
        setErrorString(QStringLiteral("The encrypted video stream is read-only."));
        return -1;
    }

private:
    static constexpr int MaximumPrefetchedRecords = 6;

    void wipePrefetchedLocked()
    {
        for (auto it = m_prefetchedRecords.begin();
             it != m_prefetchedRecords.end(); ++it) {
            if (it.value() && !it.value()->isEmpty())
                sodium_memzero(it.value()->data(),
                               static_cast<size_t>(it.value()->size()));
        }
        m_prefetchedRecords.clear();
        m_prefetchErrors.clear();
    }

    bool isCurrentPrefetchGeneration(quint64 generation) const
    {
        QMutexLocker locker(&m_prefetchMutex);
        return m_prefetchGeneration == generation;
    }

    void scheduleRequiredRecord(qint64 offset, quint64 expectedGeneration)
    {
        {
            QMutexLocker locker(&m_prefetchMutex);
            if (m_prefetchGeneration != expectedGeneration)
                return;
            // A ready record needs no work. More importantly, do not invalidate
            // the whole read-ahead generation when this record is already being
            // fetched: doing so discarded every other useful prefetched record
            // on ordinary record-boundary cache misses.
            if (m_prefetchedRecords.contains(offset))
                return;
            // A queued speculative read is not a reason to return: pass it
            // through schedulePrefetch() so it can be promoted to the urgent
            // pool if it has not started yet. A running read is left alone.
        }

        // A genuinely unplanned demand is submitted at high priority. Existing
        // speculative tasks remain valid and can still fill the following
        // records while this request is serviced.
        schedulePrefetch(offset, 10, expectedGeneration);
    }

    int adaptivePrefetchDepth()
    {
        constexpr qint64 RecordBytes = 1024 * 1024;
        QMutexLocker statsLocker(&m_statsMutex);

        // Estimate the byte rate delivered to Qt using a smoothed rolling
        // sample. The scheduler expresses its target as buffered media time,
        // then converts that runway into authenticated-record slots.
        const qint64 elapsedMs = m_streamTimer.elapsed();
        if (m_rateSampleTimer.elapsed() >= 750) {
            const qint64 sampleMs = m_rateSampleTimer.elapsed();
            const qint64 sampleBytes = qMax<qint64>(
                0, m_statsBytesServed - m_bytesAtLastRateSample);
            const double sampleBps = sampleMs > 0
                ? (static_cast<double>(sampleBytes) * 1000.0 / sampleMs)
                : 0.0;
            m_estimatedConsumptionBps = m_estimatedConsumptionBps <= 0.0
                ? sampleBps
                : (m_estimatedConsumptionBps * 0.70 + sampleBps * 0.30);
            m_bytesAtLastRateSample = m_statsBytesServed;
            m_rateSampleTimer.restart();
        }

        const double consumptionBps = m_estimatedConsumptionBps > 0.0
            ? m_estimatedConsumptionBps
            : (elapsedMs > 0
                ? (static_cast<double>(m_statsBytesServed) * 1000.0 / elapsedMs)
                : 0.0);
        const double decryptBps = m_statsDecryptTotalMs > 0
            ? (static_cast<double>(m_statsDecryptBytes) * 1000.0 /
               m_statsDecryptTotalMs) : 0.0;

        // Keep a normal ~1.75 s runway. If decryption has little headroom
        // over the observed delivery rate, increase it to 2.5 s. Actual
        // starvation waits add a short-lived margin rather than blindly
        // adding records regardless of media bitrate.
        qint64 targetBufferMs = 1750;
        if (decryptBps > 0.0 && consumptionBps > 0.0 &&
            decryptBps < consumptionBps * 1.5)
            targetBufferMs = 2500;

        const quint64 recentWaits = m_recentWaits;
        if (recentWaits > 0) {
            targetBufferMs = qMin<qint64>(3000,
                targetBufferMs + qMin<quint64>(750, recentWaits * 250));
            m_recentWaits = 0;
        }
        m_targetReadAheadMs = targetBufferMs;

        const double targetBytes = consumptionBps > 0.0
            ? consumptionBps * static_cast<double>(targetBufferMs) / 1000.0
            : 0.0;
        // One additional record covers the record currently being consumed
        // and normal demuxer request granularity; the total remains bounded.
        int target = consumptionBps > 0.0
            ? static_cast<int>(std::ceil(targetBytes /
                                         static_cast<double>(RecordBytes))) + 1
            : 2;

        int memoryLimit = MaximumPrefetchedRecords;
        struct sysinfo memoryInfo {};
        if (::sysinfo(&memoryInfo) == 0) {
            const quint64 availableBytes =
                static_cast<quint64>(memoryInfo.freeram) * memoryInfo.mem_unit;
            if (availableBytes < 256ULL * 1024ULL * 1024ULL)
                memoryLimit = 1;
            else if (availableBytes < 512ULL * 1024ULL * 1024ULL)
                memoryLimit = 2;
            else if (availableBytes < 1024ULL * 1024ULL * 1024ULL)
                memoryLimit = 4;
        }

        // Keep seek recovery conservative. A real blocking wait extends the
        // recovery period; otherwise the normal duration target is restored.
        int recoveryRemainingMs = 0;
        if (m_seekActivityTimer.isValid()) {
            recoveryRemainingMs = qMax(0, m_seekRecoveryDurationMs -
                static_cast<int>(m_seekActivityTimer.elapsed()));
            if (recoveryRemainingMs > 0 && recentWaits > 0) {
                m_seekRecoveryDurationMs = qMin(3000,
                    m_seekRecoveryDurationMs + qMin(500,
                        static_cast<int>(recentWaits) * 150));
                recoveryRemainingMs = qMax(0, m_seekRecoveryDurationMs -
                    static_cast<int>(m_seekActivityTimer.elapsed()));
            }
        }
        if (recoveryRemainingMs > 0)
            target = qMin(target, 1);
        else
            target = qMax(target, 2);

        m_adaptivePrefetchDepth = qBound(1, target,
                                         qMin(MaximumPrefetchedRecords, memoryLimit));
        return m_adaptivePrefetchDepth;
    }

    void schedulePrefetchAhead(
        qint64 firstOffset,
        quint64 expectedGeneration = std::numeric_limits<quint64>::max())
    {
        constexpr qint64 RecordBytes = 1024 * 1024;
        const int depth = adaptivePrefetchDepth();
        // The media stream plays forward after a seek, including after a
        // backward seek. Anchor read-ahead at the first record after the
        // demanded record and never continue the obsolete pre-seek window.
        const qint64 playbackDirection = RecordBytes;
        for (int i = 0; i < depth; ++i) {
            const qint64 offset = firstOffset + (i * playbackDirection);
            if (offset >= m_plaintextSize)
                break;
            const int distancePriority = depth - i;
            schedulePrefetch(offset, distancePriority, expectedGeneration);
        }
    }

    void schedulePrefetch(qint64 offset, int priority = 0,
                          quint64 expectedGeneration = std::numeric_limits<quint64>::max())
    {
        constexpr qint64 RecordBytes = 1024 * 1024;
        if (offset < 0 || offset >= m_plaintextSize)
            return;

        QMutexLocker locker(&m_prefetchMutex);
        const quint64 generation = m_prefetchGeneration;
        if (expectedGeneration != std::numeric_limits<quint64>::max() &&
            generation != expectedGeneration)
            return;
        if (m_prefetchedRecords.contains(offset) ||
            m_recentRecords.contains(offset))
            return;
        // Keep speculative read-ahead bounded, but never reject the
        // record the media backend is actively waiting for. Promote an
        // unstarted speculative task instead of decrypting a duplicate.
        if (m_prefetchQueued.contains(offset) &&
            m_prefetchQueued.value(offset) == generation) {
            if (priority < 10)
                return;
            auto queuedTask = m_prefetchTasks.find(offset);
            if (queuedTask != m_prefetchTasks.end() &&
                m_prefetchPool.tryTake(queuedTask.value())) {
                QRunnable *promotedTask = queuedTask.value();
                m_prefetchTasks.erase(queuedTask);
                m_prefetchQueued.remove(offset);
                locker.unlock();
                delete promotedTask;
                schedulePrefetch(offset, priority, expectedGeneration);
                return;
            }
            // A failed tryTake means the speculative task is already running.
            // Let it satisfy the demand instead of decrypting the same record twice.
            return;
        }
        // Keep one slot free for the next synchronous demand read. This
        // prevents a full speculative window from leaving the required
        // record with nowhere to land when its authenticated read completes.
        if (priority < 10 &&
            m_prefetchedRecords.size() + m_prefetchQueued.size() +
                m_recentRecords.size() + (m_hasActiveCache.load() ? 1 : 0)
                >= MaximumPrefetchedRecords - 1)
            return;

        const qint64 length = qMin(RecordBytes, m_plaintextSize - offset);
        m_prefetchQueued.insert(offset, generation);

        auto *task = QRunnable::create(
            [this, generation, offset, length, priority]() {
                // A seek can invalidate work while it is waiting in either
                // thread pool. Check the generation again on the worker before
                // opening/decrypting the record, rather than spending a full
                // authenticated read on a request that is already obsolete.
                {
                    QMutexLocker generationLocker(&m_prefetchMutex);
                    auto taskIt = m_prefetchTasks.find(offset);
                    if (taskIt != m_prefetchTasks.end())
                        m_prefetchTasks.erase(taskIt);
                    if (generation != m_prefetchGeneration) {
                        if (m_prefetchQueued.contains(offset) &&
                            m_prefetchQueued.value(offset) == generation)
                            m_prefetchQueued.remove(offset);
                        m_prefetchCondition.wakeAll();
                        return;
                    }
                }

                QByteArray plaintext;
                QString error;
                QElapsedTimer timer;
                timer.start();
                // The playback session's derived file key is immutable.
                // Workers share its authenticated context; the stream device
                // waits for this pool before destroying that guarded key.
                const bool ok = m_playbackFile &&
                    m_playbackFile->readRange(offset, length,
                                              &plaintext, &error) &&
                    plaintext.size() == length;
                const qint64 elapsed = timer.elapsed();
                {
                    QMutexLocker statsLocker(&m_statsMutex);
                    if (ok) {
                        ++m_statsPrefetchRecords;
                        m_statsDecryptBytes += length;
                        m_statsDecryptTotalMs += qMax<qint64>(1, elapsed);
                        m_statsDecryptMaximumMs =
                            qMax(m_statsDecryptMaximumMs, elapsed);
                    }
                }

                {
                    QMutexLocker resultLocker(&m_prefetchMutex);
                    if (m_prefetchQueued.contains(offset) &&
                        m_prefetchQueued.value(offset) == generation)
                        m_prefetchQueued.remove(offset);

                    if (generation == m_prefetchGeneration) {
                        if (ok) {
                            // A seek or a newer request may have filled the
                            // bounded queue while this task was running.
                            int retainedRecords =
                                m_prefetchedRecords.size() +
                                m_prefetchQueued.size() +
                                m_recentRecords.size() +
                                (m_hasActiveCache.load() ? 1 : 0);
                            // A demanded record must displace speculative
                            // plaintext rather than being dropped when the
                            // bounded window is full. Prefer evicting the
                            // least useful recent record, then the farthest
                            // prefetched record.
                            if (priority >= 10 &&
                                retainedRecords >= MaximumPrefetchedRecords) {
                                if (!m_recentRecordOrder.isEmpty()) {
                                    const qint64 expiredOffset =
                                        m_recentRecordOrder.takeFirst();
                                    auto expired = m_recentRecords.find(expiredOffset);
                                    if (expired != m_recentRecords.end()) {
                                        if (!expired.value().isEmpty())
                                            sodium_memzero(expired.value().data(),
                                                static_cast<size_t>(expired.value().size()));
                                        m_recentRecords.erase(expired);
                                        --retainedRecords;
                                    }
                                } else if (!m_prefetchedRecords.isEmpty()) {
                                    auto farthest = m_prefetchedRecords.begin();
                                    for (auto it = m_prefetchedRecords.begin();
                                         it != m_prefetchedRecords.end(); ++it) {
                                        if (qAbs(it.key() - offset) >
                                            qAbs(farthest.key() - offset))
                                            farthest = it;
                                    }
                                    if (farthest.value() &&
                                        !farthest.value()->isEmpty())
                                        sodium_memzero(farthest.value()->data(),
                                            static_cast<size_t>(farthest.value()->size()));
                                    m_prefetchedRecords.erase(farthest);
                                    --retainedRecords;
                                }
                            }
                            if (retainedRecords < MaximumPrefetchedRecords) {
                                m_prefetchedRecords.insert(
                                    offset, std::make_shared<QByteArray>(
                                        std::move(plaintext)));
                                if (VideoDiagnosticsEnabled)
                                    qInfo() << "Stronghold video: asynchronous record ready"
                                        << "offset" << offset
                                        << "bytes" << m_prefetchedRecords.value(offset)->size()
                                        << "queued" << m_prefetchQueued.size()
                                        << "decrypt ms" << elapsed;
                            } else if (!plaintext.isEmpty()) {
                                sodium_memzero(plaintext.data(),
                                              static_cast<size_t>(plaintext.size()));
                            }
                        } else {
                            if (!plaintext.isEmpty())
                                sodium_memzero(plaintext.data(),
                                              static_cast<size_t>(plaintext.size()));
                            m_prefetchErrors.insert(offset, error.isEmpty()
                                ? QStringLiteral("Asynchronous authenticated video read was incomplete.")
                                : error);
                            // Failed speculative records are metadata too:
                            // without a bound, repeated failures while playing
                            // forward can grow this map for the lifetime of a
                            // large video. Keep the failure most likely to be
                            // requested now and discard the farthest stale one.
                            while (m_prefetchErrors.size() >
                                   MaximumPrefetchedRecords) {
                                auto farthestError = m_prefetchErrors.end();
                                qint64 farthestDistance = -1;
                                for (auto it = m_prefetchErrors.begin();
                                     it != m_prefetchErrors.end(); ++it) {
                                    if (it.key() == offset)
                                        continue;
                                    const qint64 distance =
                                        qAbs(it.key() - offset);
                                    if (distance > farthestDistance) {
                                        farthestDistance = distance;
                                        farthestError = it;
                                    }
                                }
                                if (farthestError == m_prefetchErrors.end())
                                    break;
                                m_prefetchErrors.erase(farthestError);
                            }
                            qWarning() << "Stronghold video: asynchronous record read failed"
                                       << "offset" << offset << error;
                        }
                    } else if (!plaintext.isEmpty()) {
                        sodium_memzero(plaintext.data(),
                                      static_cast<size_t>(plaintext.size()));
                    }
                    m_prefetchCondition.wakeAll();
                }

                // Completion-driven read-ahead keeps the runway full even
                // when Qt pauses between readData() calls. schedulePrefetch()
                // deduplicates queued/running/ready records and respects the
                // current seek generation and bounded memory window.
                if (ok && isCurrentPrefetchGeneration(generation))
                    schedulePrefetchAhead(offset + length, generation);

            });
        task->setAutoDelete(true);
        m_prefetchTasks.insert(offset, task);
        // Keep demanded reads out of the speculative queue entirely. The
        // dedicated worker means a running read-ahead task cannot delay the
        // record the media backend is synchronously waiting for.
        if (priority >= 10)
            m_requiredReadPool.start(task, priority);
        else
            m_prefetchPool.start(task, priority);
    }

    enum class PrefetchResult { Ready, Cancelled, Failed };

    PrefetchResult takePrefetchedRecord(qint64 offset, QByteArray *record,
                                        QString *error, quint64 expectedGeneration)
    {
        QElapsedTimer waitTimer;
        waitTimer.start();
        bool waited = false;
        QMutexLocker locker(&m_prefetchMutex);
        const quint64 generation = expectedGeneration;
        if (m_prefetchGeneration != generation)
            return PrefetchResult::Cancelled;

        // This is a seekable random-access device. MediaHub expects a read
        // request to be fulfilled before readData() returns; returning zero
        // for a temporary cache miss makes some backends reject the source.
        // Wait only for this demanded record, and let seek() wake us when its
        // generation is superseded.
        while (m_prefetchGeneration == generation &&
               m_prefetchQueued.contains(offset) &&
               m_prefetchQueued.value(offset) == generation) {
            waited = true;
            m_prefetchCondition.wait(&m_prefetchMutex);
        }

        if (waited) {
            const qint64 elapsed = waitTimer.elapsed();
            locker.unlock();
            {
                QMutexLocker statsLocker(&m_statsMutex);
                ++m_statsWaitCount;
                ++m_recentWaits;
                m_statsWaitTotalMs += elapsed;
                m_statsWaitMaximumMs = qMax(m_statsWaitMaximumMs, elapsed);
            }
            if (VideoDiagnosticsEnabled && elapsed > 1)
                qInfo() << "Stronghold video: waited for read-ahead"
                        << "offset" << offset << "wait ms" << elapsed;
            locker.relock();
        }

        if (m_prefetchGeneration != generation)
            return PrefetchResult::Cancelled;

        auto ready = m_prefetchedRecords.find(offset);
        if (ready != m_prefetchedRecords.end()) {
            *record = std::move(*ready.value());
            m_prefetchedRecords.erase(ready);
            return PrefetchResult::Ready;
        }

        auto failed = m_prefetchErrors.find(offset);
        if (failed != m_prefetchErrors.end()) {
            if (error)
                *error = failed.value();
            m_prefetchErrors.erase(failed);
            return PrefetchResult::Failed;
        }

        return PrefetchResult::Failed;
    }

    void wipeRecentRecords()
    {
        for (auto it = m_recentRecords.begin();
             it != m_recentRecords.end(); ++it) {
            if (!it.value().isEmpty())
                sodium_memzero(it.value().data(),
                               static_cast<size_t>(it.value().size()));
        }
        m_recentRecords.clear();
        m_recentRecordOrder.clear();
    }

    void rememberCurrentCache(qint64 upcomingOffset,
                               quint64 expectedGeneration)
    {
        QMutexLocker cacheLocker(&m_prefetchMutex);
        // A seek may have pruned recent plaintext after readData() checked
        // its generation but before this cache transition. Never let that
        // superseded read reinsert its old record after the seek-time prune.
        if (m_prefetchGeneration != expectedGeneration ||
            m_cacheOffset < 0 || m_cache.isEmpty())
            return;

        // Retain a decrypted record only when it is close to the record the
        // current read is moving into. A seek can occur after the seek-time
        // recent-cache pruning, so deciding retention here avoids reintroducing
        // a distant pre-seek record after that pruning has completed.
        constexpr qint64 RecordBytes = 1024 * 1024;
        const qint64 upcomingRecord =
            (upcomingOffset / RecordBytes) * RecordBytes;
        if (qAbs(m_cacheOffset - upcomingRecord) > 2 * RecordBytes) {
            sodium_memzero(m_cache.data(),
                           static_cast<size_t>(m_cache.size()));
            m_cache.clear();
            m_cacheOffset = -1;
            m_hasActiveCache.store(false);
            return;
        }

        auto existing = m_recentRecords.find(m_cacheOffset);
        if (existing != m_recentRecords.end()) {
            if (!existing.value().isEmpty())
                sodium_memzero(existing.value().data(),
                               static_cast<size_t>(existing.value().size()));
            m_recentRecords.erase(existing);
            m_recentRecordOrder.removeAll(m_cacheOffset);
        }
        const qint64 previousOffset = m_cacheOffset;
        QByteArray previousRecord;
        previousRecord.swap(m_cache);
        m_recentRecords.insert(previousOffset, previousRecord);
        m_cacheOffset = -1;
        m_hasActiveCache.store(false);
        m_recentRecordOrder.append(previousOffset);
        while (m_recentRecordOrder.size() > 2) {
            const qint64 expiredOffset = m_recentRecordOrder.takeFirst();
            auto expired = m_recentRecords.find(expiredOffset);
            if (expired != m_recentRecords.end()) {
                if (!expired.value().isEmpty())
                    sodium_memzero(expired.value().data(),
                                   static_cast<size_t>(expired.value().size()));
                m_recentRecords.erase(expired);
            }
        }
    }

    void wipeCache()
    {
        if (!m_cache.isEmpty())
            sodium_memzero(m_cache.data(), static_cast<size_t>(m_cache.size()));
        m_cache.clear();
        m_cacheOffset = -1;
        m_hasActiveCache.store(false);
    }

    VaultStorage m_storage;
    std::unique_ptr<VaultStorage::PlaybackFile> m_playbackFile;
    QString m_fileId;
    qint64 m_plaintextSize = 0;
    SecureKey m_key;
    QString m_vaultPath;
    QByteArray m_cache;
    // Serializes active-cache ownership across potentially overlapping
    // readData() calls. seek() intentionally never acquires this mutex.
    QMutex m_readDataMutex;
    QThreadPool m_prefetchPool;
    QThreadPool m_requiredReadPool;
    mutable QMutex m_prefetchMutex;
    QWaitCondition m_prefetchCondition;
    QHash<qint64, std::shared_ptr<QByteArray>> m_prefetchedRecords;
    QHash<qint64, quint64> m_prefetchQueued;
    QHash<qint64, QRunnable *> m_prefetchTasks;
    QHash<qint64, QByteArray> m_recentRecords;
    QList<qint64> m_recentRecordOrder;
    QHash<qint64, QString> m_prefetchErrors;
    quint64 m_prefetchGeneration = 0;
    qint64 m_cacheOffset = -1;
    std::atomic_bool m_hasActiveCache{false};
    quint64 m_readCallCount = 0;
    QString m_deferredReadError;
    mutable QMutex m_statsMutex;
    quint64 m_statsReadCalls = 0;
    quint64 m_statsCacheHits = 0;
    quint64 m_statsCacheMisses = 0;
    quint64 m_statsBytesServed = 0;
    quint64 m_statsPrefetchRecords = 0;
    quint64 m_statsWaitCount = 0;
    quint64 m_recentWaits = 0;
    qint64 m_statsDecryptBytes = 0;
    qint64 m_statsWaitTotalMs = 0;
    qint64 m_statsWaitMaximumMs = 0;
    qint64 m_statsDecryptTotalMs = 0;
    qint64 m_statsDecryptMaximumMs = 0;
    int m_adaptivePrefetchDepth = MaximumPrefetchedRecords;
    qint64 m_lastSeekPosition = -1;
    int m_lastSeekDirection = 1;
    qint64 m_lastSeekDistanceBytes = 0;
    qint64 m_lastSeekIntervalMs = -1;
    int m_seekRecoveryDurationMs = 500;
    QElapsedTimer m_seekActivityTimer;
    QElapsedTimer m_streamTimer;
    QElapsedTimer m_rateSampleTimer;
    qint64 m_bytesAtLastRateSample = 0;
    double m_estimatedConsumptionBps = 0.0;
    qint64 m_targetReadAheadMs = 1750;
};


const QFile::Permissions PrivateDirectoryPermissions =
    QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner;
const QFile::Permissions PrivateFilePermissions =
    QFile::ReadOwner | QFile::WriteOwner;
const qint64 MaximumEnvelopeBytes = 64 * 1024;
const qint64 MaximumVaultInfoBytes = 4096;
// Avoid loading arbitrarily large media files into RAM just to make a poster.
// Full-resolution image viewing is bounded to avoid excessive mobile memory use.
const qint64 MaximumImageViewBytes = 32 * 1024 * 1024;
// PDFs are rendered from memory; keep document size and page rasterisation bounded.
const qint64 MaximumPdfBytes = 64 * 1024 * 1024;
// Allow sharper zoomed PDF pages while keeping each raster bounded for mobile RAM.
const qint64 MaximumPdfPagePixels = 16 * 1024 * 1024;
const double MaximumPdfPageDimension = 6144.0;
// Bound text/HTML input before parsing it into a document layout.
const qint64 MaximumTextDocumentBytes = 8 * 1024 * 1024;
const int TextDocumentPageWidth = 720;
const int TextDocumentPageHeight = 960;
const QString VaultInfoFileName = QStringLiteral("vault.info");
const QString DefaultVaultHeaderColor = QStringLiteral("#00BCD4");

/** Best-effort wipe of this object's private QString storage. */
void wipeQString(QString *value)
{
    if (!value || value->isEmpty())
        return;
    value->detach();
    value->fill(QChar(0));
    value->clear();
}

class ScopedQStringWiper final
{
public:
    explicit ScopedQStringWiper(QString *value) : m_value(value) {}
    ~ScopedQStringWiper() { wipeQString(m_value); }
    ScopedQStringWiper(const ScopedQStringWiper &) = delete;
    ScopedQStringWiper &operator=(const ScopedQStringWiper &) = delete;
private:
    QString *m_value;
};

void assignError(QString *error, const QString &message)
{
    if (error)
        *error = message;
}

/**
 * Find the real removable-media mount containing an existing path.
 *
 * QStorageInfo can report the sandbox's root filesystem for removable paths
 * on some Ubuntu Touch builds. The kernel mount table is authoritative here:
 * accept only a mount point beneath /media and choose the most specific one.
 */
QString removableMountRoot(const QString &path)
{
    const QString canonicalPath = QFileInfo(path).canonicalFilePath();
    if (canonicalPath.isEmpty())
        return QString();

    QFile mountTable(QStringLiteral("/proc/self/mountinfo"));
    QString bestMatch;

    // Mount-table access can be restricted by an application sandbox. Treat
    // it as the preferred source, but always continue to the device-ID
    // fallback below when the file cannot be opened or contains no match.
    if (mountTable.open(QIODevice::ReadOnly | QIODevice::Text)) {
      while (!mountTable.atEnd()) {
        const QList<QByteArray> fields = mountTable.readLine().simplified().split(' ');
        // mountinfo field 5 (zero-based 4) is the escaped mount-point path.
        if (fields.size() < 6)
            continue;

        QString mountPoint = QString::fromUtf8(fields.at(4));
        mountPoint.replace(QStringLiteral("\\040"), QStringLiteral(" "));
        mountPoint.replace(QStringLiteral("\\011"), QStringLiteral("\\t"));
        mountPoint.replace(QStringLiteral("\\012"), QStringLiteral("\n"));
        mountPoint.replace(QStringLiteral("\\134"), QStringLiteral("\\\\"));
        mountPoint = QDir::cleanPath(mountPoint);

        if (!mountPoint.startsWith(QStringLiteral("/media/")))
            continue;
        if (canonicalPath != mountPoint &&
            !canonicalPath.startsWith(mountPoint + QLatin1Char('/')))
            continue;
        if (mountPoint.size() > bestMatch.size())
            bestMatch = mountPoint;
      }
    }

    if (!bestMatch.isEmpty())
        return bestMatch;

    // Some Ubuntu Touch app sandboxes expose a mountinfo view that omits
    // the removable mount even though AppArmor permits access to it. As a
    // fallback, walk upward using filesystem device IDs. The mount root is
    // the first /media ancestor whose parent is on a different device.
    QString current = canonicalPath;
    while (current.startsWith(QStringLiteral("/media/"))) {
        struct stat currentStat;
        if (::stat(QFile::encodeName(current).constData(), &currentStat) != 0)
            return QString();

        const QString parent = QFileInfo(current).absolutePath();
        if (parent == current || !parent.startsWith(QStringLiteral("/media")))
            return QString();

        struct stat parentStat;
        if (::stat(QFile::encodeName(parent).constData(), &parentStat) != 0)
            return QString();

        if (currentStat.st_dev != parentStat.st_dev)
            return current;

        current = parent;
    }

    return QString();
}

/** Validate the random 128-bit lowercase hexadecimal directory identifier. */
bool isValidVaultId(const QString &vaultId)
{
    if (vaultId.size() != 32)
        return false;
    const QByteArray encoded = vaultId.toLatin1();
    const QByteArray decoded = QByteArray::fromHex(encoded);
    return decoded.size() == 16 && decoded.toHex() == encoded;
}

/** Create or secure a directory so only its owner can access it. */
bool makePrivateDirectory(const QString &path, QString *error)
{
    if (QFileInfo(path).isSymLink()) {
        assignError(error, QStringLiteral("The vault storage path must not be a symbolic link."));
        return false;
    }
    if (!QDir().mkpath(path)) {
        assignError(error, QStringLiteral("Could not create the vault storage directory."));
        return false;
    }
    if (QFileInfo(path).isSymLink() ||
        !QFile::setPermissions(path, PrivateDirectoryPermissions)) {
        assignError(error, QStringLiteral("Could not secure the vault storage directory permissions."));
        return false;
    }
    return true;
}

/** Atomically save the public display name and header colour with private permissions. */
bool writeVaultInfo(const QString &path, const QString &name, QString *error,
                    const QString &color = DefaultVaultHeaderColor)
{
    QJsonObject info;
    info.insert(QStringLiteral("format"), 1);
    info.insert(QStringLiteral("name"), name);
    info.insert(QStringLiteral("color"), color);
    const QByteArray data = QJsonDocument(info).toJson(QJsonDocument::Compact);

    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly)) {
        assignError(error, QStringLiteral("Could not create the vault display information."));
        return false;
    }
    if (!file.setPermissions(PrivateFilePermissions) ||
        file.write(data) != data.size() || !file.commit()) {
        file.cancelWriting();
        assignError(error, QStringLiteral("Could not securely save the vault display information."));
        return false;
    }
    return true;
}

/**
 * Read the non-secret display name for the locked picker. This value is
 * cosmetic only: it is never used to authenticate, unlock, or select a path.
 */
bool readVaultInfo(const QString &path, QString *name, QString *color = nullptr)
{
    const QFileInfo info(path);
    if (!name || info.isSymLink() || !info.isFile() ||
        info.size() <= 0 || info.size() > MaximumVaultInfoBytes)
        return false;

    QFile file(path);
    if (!file.open(QIODevice::ReadOnly))
        return false;
    const QByteArray bytes = file.readAll();
    if (bytes.size() != info.size())
        return false;

    QJsonParseError parseError;
    const QJsonDocument document = QJsonDocument::fromJson(bytes, &parseError);
    if (parseError.error != QJsonParseError::NoError || !document.isObject())
        return false;

    const QJsonObject object = document.object();
    const QString value = object.value(QStringLiteral("name")).toString().trimmed();
    if (object.value(QStringLiteral("format")).toInt() != 1 ||
        value.isEmpty() || value.size() > 80)
        return false;

    *name = value;
    // Older metadata files have no colour yet; keep their original cyan header.
    if (color) {
        const QString storedColor = object.value(QStringLiteral("color")).toString();
        static const QRegularExpression validColor(QStringLiteral("^#[0-9A-Fa-f]{6}$"));
        *color = validColor.match(storedColor).hasMatch()
                ? storedColor.toUpper() : DefaultVaultHeaderColor;
    }
    return true;
}

/** Atomically save the public key envelope with owner-only file permissions. */
bool writeEnvelope(const QString &path, const QJsonObject &envelope, QString *error)
{
    const QByteArray data = QJsonDocument(envelope).toJson(QJsonDocument::Compact);
    QSaveFile file(path);
    if (!file.open(QIODevice::WriteOnly)) {
        assignError(error, QStringLiteral("Could not create the vault key envelope."));
        return false;
    }
    if (!file.setPermissions(PrivateFilePermissions) ||
        file.write(data) != data.size() || !file.commit()) {
        file.cancelWriting();
        assignError(error, QStringLiteral("Could not securely save the vault key envelope."));
        return false;
    }
    return true;
}

/**
 * Read a bounded, regular envelope file. Symlinks and unexpectedly large
 * files are rejected before parsing to avoid following paths or loading
 * unbounded attacker-controlled data into memory.
 */
bool readEnvelope(const QString &path, QJsonObject *envelope, QString *error)
{
    const QFileInfo info(path);
    if (!envelope || info.isSymLink() || !info.isFile() ||
        info.size() <= 0 || info.size() > MaximumEnvelopeBytes) {
        assignError(error, QStringLiteral("The vault key envelope is missing or invalid."));
        return false;
    }

    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        assignError(error, QStringLiteral("Could not read the vault key envelope."));
        return false;
    }
    const QByteArray bytes = file.readAll();
    if (bytes.size() != info.size()) {
        assignError(error, QStringLiteral("The vault key envelope could not be read completely."));
        return false;
    }

    QJsonParseError parseError;
    const QJsonDocument document = QJsonDocument::fromJson(bytes, &parseError);
    if (parseError.error != QJsonParseError::NoError || !document.isObject()) {
        assignError(error, QStringLiteral("The vault key envelope is malformed."));
        return false;
    }
    *envelope = document.object();
    return true;
}

/**
 * A read-only QIODevice facade over the current libarchive member. It lets the
 * vault encrypt ZIP contents incrementally, without a plaintext temp file.
 */
class ArchiveMemberDevice final : public QIODevice
{
public:
    ArchiveMemberDevice(struct archive *reader, qint64 expectedSize)
        : m_reader(reader), m_expectedSize(expectedSize)
    {
        open(QIODevice::ReadOnly);
    }

    qint64 bytesConsumed() const { return m_bytesConsumed; }
    bool failed() const { return m_failed; }
    bool isSequential() const override { return true; }
    qint64 size() const override { return m_expectedSize; }

protected:
    qint64 readData(char *data, qint64 maximumSize) override
    {
        if (m_failed || !m_reader || maximumSize <= 0)
            return m_failed ? -1 : 0;
        if (m_bytesConsumed >= m_expectedSize)
            return 0;

        const qint64 remaining = m_expectedSize - m_bytesConsumed;
        const size_t requestSize = static_cast<size_t>(
            qMin(maximumSize, remaining));
        size_t totalRead = 0;
        while (totalRead < requestSize) {
            const la_ssize_t count = archive_read_data(
                m_reader, data + totalRead, requestSize - totalRead);
            if (count < 0) {
                m_failed = true;
                return -1;
            }
            if (count == 0)
                break;
            totalRead += static_cast<size_t>(count);
        }
        m_bytesConsumed += static_cast<qint64>(totalRead);
        return static_cast<qint64>(totalRead);
    }

    qint64 writeData(const char *, qint64) override { return -1; }

private:
    struct archive *m_reader = nullptr;
    qint64 m_expectedSize = 0;
    qint64 m_bytesConsumed = 0;
    bool m_failed = false;
};

/** Reject absolute paths, traversal, platform separators and unsafe components. */
bool safeArchivePath(const char *rawPath, QString *normalisedPath)
{
    if (!rawPath || !normalisedPath)
        return false;
    const QString path = QString::fromUtf8(rawPath);
    if (path.isEmpty() || path.size() > 1024 ||
        path.startsWith(QLatin1Char('/')) ||
        path.contains(QLatin1Char('\\')) ||
        path.contains(QLatin1Char(':')) ||
        path.contains(QChar::Null))
        return false;

    QStringList components = path.split(QLatin1Char('/'), Qt::SkipEmptyParts);
    if (components.isEmpty())
        return false;
    for (const QString &component : components) {
        if (component == QStringLiteral(".") ||
            component == QStringLiteral("..") ||
            component.size() > 255)
            return false;
    }
    *normalisedPath = components.join(QLatin1Char('/'));
    return true;
}

struct ZipMemberInfo
{
    QString path;
    bool directory = false;
    qint64 size = 0;
};
/**
 * Verify only the newly imported encrypted payload away from the UI thread.
 * The task owns a separate guarded key copy and storage object. On failure it
 * removes the new payload; rollback failure is reported for manual recovery.
 */
class IntegrityVerificationTask final : public QRunnable
{
public:
    using Completion = std::function<void(
        quint64, bool, const QString &, const QString &)>;

    IntegrityVerificationTask(QString vaultPath, QString fileId, qint64 fileSize,
                              SecureKey key, quint64 generation,
                              Completion completion)
        : m_vaultPath(std::move(vaultPath)),
          m_fileId(std::move(fileId)),
          m_fileSize(fileSize),
          m_key(std::move(key)),
          m_generation(generation),
          m_completion(std::move(completion))
    {
        setAutoDelete(true);
    }

    void run() override
    {
        VaultStorage storage(m_vaultPath);
        QString error;
        const bool verified = storage.verifyFileIntegrity(
            m_key, m_fileId, m_fileSize, &error);

        QString rollbackError;
        if (!verified)
            storage.removeFile(m_key, m_fileId, &rollbackError);

        m_completion(m_generation, verified, error, rollbackError);
        // m_key is wiped by SecureKey when this task is destroyed.
    }

private:
    QString m_vaultPath;
    QString m_fileId;
    qint64 m_fileSize = 0;
    SecureKey m_key;
    quint64 m_generation = 0;
    Completion m_completion;
};


/**
 * Decode one bounded photo/document thumbnail away from the GUI thread.
 * Each job owns a guarded key copy and a fresh storage handle. The worker
 * returns only a small JPEG data URL; decrypted source bytes stay transient.
 */
class FilePreviewTask final : public QRunnable
{
public:
    using Completion = std::function<void(
        const QString &, const QString &, quint64, const QString &)>;

    FilePreviewTask(QString vaultPath, QString fileId, QString kind,
                    QString fileName, QString mimeType, qint64 sourceSize,
                    SecureKey key, quint64 generation, Completion completion)
        : m_vaultPath(std::move(vaultPath)), m_fileId(std::move(fileId)),
          m_kind(std::move(kind)), m_fileName(std::move(fileName)),
          m_mimeType(std::move(mimeType)), m_sourceSize(sourceSize),
          m_key(std::move(key)), m_generation(generation),
          m_completion(std::move(completion))
    {
        setAutoDelete(true);
    }

    void run() override
    {
        QString dataUrl;
        QString error;
        QByteArray plaintext;
        VaultStorage storage(m_vaultPath);
        // Prefer the small encrypted sidecar. A failed authentication or
        // invalid image means it is missing/corrupt, so regenerate it below.
        QByteArray encoded;
        bool haveThumbnail = storage.readFileThumbnail(
            m_key, m_fileId, &encoded, &error);
        qInfo() << "Stronghold thumbnail: encrypted cache"
                << (haveThumbnail ? "hit" : "miss")
                << "kind" << m_kind << "file" << m_fileId
                << (haveThumbnail ? QString() : error);
        if (haveThumbnail) {
            QImageReader cachedReader;
            QBuffer cachedInput(&encoded);
            if (cachedInput.open(QIODevice::ReadOnly)) {
                cachedReader.setDevice(&cachedInput);
                QImage cachedImage = cachedReader.read();
                haveThumbnail = !cachedImage.isNull();
                if (haveThumbnail) {
                    dataUrl = QStringLiteral("data:image/jpeg;base64,")
                        + QString::fromLatin1(encoded.toBase64());
                    sodium_memzero(cachedImage.bits(),
                                   static_cast<size_t>(cachedImage.sizeInBytes()));
                }
            } else {
                haveThumbnail = false;
            }
            sodium_memzero(encoded.data(), static_cast<size_t>(encoded.size()));
            encoded.clear();
        }

        const bool read = haveThumbnail || storage.readFileRangeKnownSize(
            m_key, m_fileId, m_sourceSize, 0, m_sourceSize,
            &plaintext, &error);
        if (!haveThumbnail && read && plaintext.size() == m_sourceSize) {
            QImage thumbnail;
            if (m_kind == QStringLiteral("photo")) {
                // Ask the image plugin for a thumbnail-sized decode when the
                // format supports it, avoiding a full-resolution raster copy.
                QBuffer imageInput(&plaintext);
                if (imageInput.open(QIODevice::ReadOnly)) {
                    QImageReader reader(&imageInput);
                    const QSize sourceSize = reader.size();
                    if (sourceSize.isValid() && sourceSize.width() > 0 &&
                        sourceSize.height() > 0) {
                        reader.setScaledSize(sourceSize.scaled(
                            QSize(320, 320), Qt::KeepAspectRatio));
                        thumbnail = reader.read();
                    } else {
                        thumbnail = QImage::fromData(plaintext);
                        if (!thumbnail.isNull())
                            thumbnail = thumbnail.scaled(
                                320, 320, Qt::KeepAspectRatio,
                                Qt::SmoothTransformation);
                    }
                }
            } else {
                thumbnail = renderDocumentThumbnail(
                    plaintext, m_fileName, m_mimeType);
            }

            if (!thumbnail.isNull()) {
                QByteArray encoded;
                QBuffer output(&encoded);
                const int quality = m_kind == QStringLiteral("photo") ? 78 : 72;
                if (output.open(QIODevice::WriteOnly) &&
                    thumbnail.save(&output, "JPG", quality)) {
                    // Cache the encrypted sidecar for later sessions and
                    // folder visits. Failure is non-fatal: this preview can
                    // still be displayed and regenerated on the next request.
                    QString cacheError;
                    const bool cached = storage.writeFileThumbnail(
                        m_key, m_fileId, encoded, &cacheError);
                    if (cached) {
                        qInfo() << "Stronghold thumbnail: encrypted cache saved"
                                << "kind" << m_kind << "file" << m_fileId
                                << "bytes" << encoded.size();
                    } else {
                        qWarning() << "Stronghold thumbnail: encrypted cache save failed"
                                   << "kind" << m_kind << "file" << m_fileId
                                   << cacheError;
                    }
                    dataUrl = QStringLiteral("data:image/jpeg;base64,")
                        + QString::fromLatin1(encoded.toBase64());
                }
                if (!encoded.isEmpty())
                    sodium_memzero(encoded.data(),
                                   static_cast<size_t>(encoded.size()));
                sodium_memzero(thumbnail.bits(),
                               static_cast<size_t>(thumbnail.sizeInBytes()));
            }
        } else if (!haveThumbnail && error.isEmpty()) {
            error = QStringLiteral("The preview source could not be authenticated.");
        }

        if (!plaintext.isEmpty())
            sodium_memzero(plaintext.data(), static_cast<size_t>(plaintext.size()));
        plaintext.clear();
        m_completion(m_fileId, m_kind, m_generation, dataUrl);
        // m_key is wiped when this task is destroyed.
    }

private:
    static QImage renderDocumentThumbnail(const QByteArray &plaintext,
                                          const QString &fileName,
                                          const QString &mimeType)
    {
        const QString suffix = QFileInfo(fileName).suffix().toLower();
        const bool isPdf = mimeType.compare(QStringLiteral("application/pdf"),
                                            Qt::CaseInsensitive) == 0 ||
                           suffix == QStringLiteral("pdf");
        static const QSet<QString> textSuffixes = {
            QStringLiteral("txt"), QStringLiteral("text"), QStringLiteral("log"),
            QStringLiteral("md"), QStringLiteral("markdown"), QStringLiteral("csv"),
            QStringLiteral("tsv"), QStringLiteral("json"), QStringLiteral("xml"),
            QStringLiteral("yaml"), QStringLiteral("yml"), QStringLiteral("ini"),
            QStringLiteral("conf"), QStringLiteral("cfg"), QStringLiteral("html"),
            QStringLiteral("htm"), QStringLiteral("css"), QStringLiteral("js"),
            QStringLiteral("qml"), QStringLiteral("sh"), QStringLiteral("py"),
            QStringLiteral("c"), QStringLiteral("h"), QStringLiteral("cpp"),
            QStringLiteral("hpp"), QStringLiteral("rs"), QStringLiteral("sql"),
            QStringLiteral("toml")
        };
        const bool isText = mimeType.startsWith(QStringLiteral("text/"),
                                                 Qt::CaseInsensitive) ||
            mimeType.compare(QStringLiteral("application/json"), Qt::CaseInsensitive) == 0 ||
            mimeType.compare(QStringLiteral("application/xml"), Qt::CaseInsensitive) == 0 ||
            mimeType.compare(QStringLiteral("application/javascript"), Qt::CaseInsensitive) == 0 ||
            textSuffixes.contains(suffix);
        if (!isPdf && !isText)
            return QImage();

        QImage thumbnail;
        if (isPdf) {
            // Require the PDF signature before passing untrusted bytes to Poppler.
            if (plaintext.left(1024).indexOf("%PDF-") < 0)
                return QImage();
            std::unique_ptr<Poppler::Document> document(
                Poppler::Document::loadFromData(plaintext));
            if (!document || document->isLocked() || document->numPages() <= 0)
                return QImage();
            std::unique_ptr<Poppler::Page> page(document->page(0));
            if (!page)
                return QImage();
            const QSizeF points = page->pageSizeF();
            if (!std::isfinite(points.width()) || !std::isfinite(points.height()) ||
                points.width() <= 0.0 || points.height() <= 0.0)
                return QImage();
            double dpi = 48.0;
            const double longest = qMax(points.width(), points.height());
            dpi = qMin(dpi, 1024.0 * 72.0 / longest);
            const double pixelBudgetDpi = std::sqrt(
                2.0 * 1024.0 * 1024.0 * 72.0 * 72.0 /
                (points.width() * points.height()));
            dpi = qMin(dpi, pixelBudgetDpi);
            if (dpi >= 12.0) {
                QImage pageImage = page->renderToImage(dpi, dpi);
                if (!pageImage.isNull()) {
                    thumbnail = pageImage.scaled(320, 400, Qt::KeepAspectRatio,
                                                 Qt::SmoothTransformation);
                    sodium_memzero(pageImage.bits(),
                                   static_cast<size_t>(pageImage.sizeInBytes()));
                }
            }
            return thumbnail;
        }

        QString decoded;
        const bool hasUtf16Bom = plaintext.size() >= 2 &&
            ((static_cast<unsigned char>(plaintext.at(0)) == 0xFF &&
              static_cast<unsigned char>(plaintext.at(1)) == 0xFE) ||
             (static_cast<unsigned char>(plaintext.at(0)) == 0xFE &&
              static_cast<unsigned char>(plaintext.at(1)) == 0xFF));
        if (hasUtf16Bom) {
            QTextCodec *utf16 = QTextCodec::codecForName("UTF-16");
            decoded = utf16 ? utf16->toUnicode(plaintext) :
                QString::fromUtf8(plaintext.constData(), plaintext.size());
        } else {
            decoded = QString::fromUtf8(plaintext.constData(), plaintext.size());
            if (!decoded.isEmpty() && decoded.at(0) == QChar(0xFEFF))
                decoded.remove(0, 1);
        }

        SafeTextDocument document;
        document.setDocumentMargin(28.0);
        QFont documentFont(QStringLiteral("Noto Sans"));
        documentFont.setPointSize(10);
        document.setDefaultFont(documentFont);
        document.setPageSize(QSizeF(TextDocumentPageWidth, TextDocumentPageHeight));
        if (suffix == QStringLiteral("html") || suffix == QStringLiteral("htm") ||
            mimeType.compare(QStringLiteral("text/html"), Qt::CaseInsensitive) == 0)
            document.setHtml(decoded);
        else
            document.setPlainText(decoded);
        decoded.fill(QChar(0));
        decoded.clear();

        QImage pageImage(TextDocumentPageWidth, TextDocumentPageHeight,
                         QImage::Format_ARGB32_Premultiplied);
        if (!pageImage.isNull()) {
            pageImage.fill(Qt::white);
            QPainter painter(&pageImage);
            painter.setRenderHint(QPainter::TextAntialiasing, true);
            document.drawContents(&painter, QRectF(0, 0,
                TextDocumentPageWidth, TextDocumentPageHeight));
            painter.end();
            thumbnail = pageImage.scaled(320, 400, Qt::KeepAspectRatio,
                                         Qt::SmoothTransformation);
            sodium_memzero(pageImage.bits(),
                           static_cast<size_t>(pageImage.sizeInBytes()));
        }
        document.clear();
        return thumbnail;
    }

    QString m_vaultPath;
    QString m_fileId;
    QString m_kind;
    QString m_fileName;
    QString m_mimeType;
    qint64 m_sourceSize = 0;
    SecureKey m_key;
    quint64 m_generation = 0;
    Completion m_completion;
};

} // namespace

VaultManager::VaultManager(const QString &dataDirectory, QObject *parent)
    : QObject(parent),
      m_dataDirectory(dataDirectory.isEmpty()
          ? QStandardPaths::writableLocation(QStandardPaths::AppDataLocation)
          : QDir::cleanPath(QFileInfo(dataDirectory).absoluteFilePath()))
{
    // Keep authenticated video range reads in their dedicated component.
    // Two speculative workers limit CPU contention; its separate urgent
    // worker remains reserved for the range currently blocking playback.
    m_playbackReader.setMaxThreadCount(2);

    // Qt selects a media service using the requested feature flags. This
    // short-lived probe asks the Ubuntu Touch backend for a service that
    // supports both QIODevice streams and the video surface used by VideoOutput.
    // It does not change the active player or the existing HTTP playback path.
    {
        QMediaPlayer streamPlaybackProbe(
            nullptr, QMediaPlayer::Flags(QMediaPlayer::StreamPlayback) |
                QMediaPlayer::Flags(QMediaPlayer::VideoSurface));
        const QMediaPlayer::Flags streamVideoFlags =
            QMediaPlayer::Flags(QMediaPlayer::StreamPlayback) |
            QMediaPlayer::Flags(QMediaPlayer::VideoSurface);
        qInfo() << "Stronghold media capability:"
                << "StreamPlayback + VideoSurface availability"
                << static_cast<int>(streamPlaybackProbe.availability())
                << "error" << static_cast<int>(streamPlaybackProbe.error())
                << streamPlaybackProbe.errorString()
                << "MP4 support"
                << static_cast<int>(QMediaPlayer::hasSupport(
                       QStringLiteral("video/mp4"), QStringList(), streamVideoFlags))
                << "WebM support"
                << static_cast<int>(QMediaPlayer::hasSupport(
                       QStringLiteral("video/webm"), QStringList(), streamVideoFlags));
    }
    // Two workers improve preview throughput while bounding concurrent memory use.
    m_filePreviewPool.setMaxThreadCount(2);
    // Only one integrity scan runs at a time; imports are already serialised.
    m_importVerificationPool.setMaxThreadCount(1);

    // Store the removable-media choice in an explicit file under the app's
    // private data directory. This avoids relying on platform-default
    // QSettings organisation paths, which can vary between confined builds.
    const QString storageSettingsPath =
        QDir(m_dataDirectory).filePath(QStringLiteral("storage-settings.json"));
    QFile storageSettingsFile(storageSettingsPath);
    if (storageSettingsFile.open(QIODevice::ReadOnly)) {
        const QJsonDocument document =
            QJsonDocument::fromJson(storageSettingsFile.readAll());
        if (document.isObject())
            m_externalVaultDirectory =
                document.object().value(QStringLiteral("externalVaultDirectory")).toString();
    } else {
        // Migrate the earlier QSettings value once, if one was written.
        const QString legacyPath = QSettings().value(
            QStringLiteral("storage/externalVaultDirectory")).toString();
        if (!legacyPath.isEmpty()) {
            m_externalVaultDirectory = legacyPath;
            QDir().mkpath(m_dataDirectory);
            QSaveFile migratedFile(storageSettingsPath);
            if (migratedFile.open(QIODevice::WriteOnly)) {
                const QJsonObject settingsObject{
                    {QStringLiteral("externalVaultDirectory"), legacyPath}
                };
                migratedFile.write(QJsonDocument(settingsObject).toJson(QJsonDocument::Compact));
                migratedFile.commit();
            }
        }
    }

    // A single muted decoder processes queued video previews one at a time.
    // Enable VideoSurface so Ubuntu Touch's MediaHub backend exposes decoded
    // frames to QVideoProbe; without it, poster extraction silently gets none.
    m_videoPlayer = new QMediaPlayer(this, QMediaPlayer::VideoSurface);
    // Give the preview decoder the same mediaObject adapter used by the
    // working full-screen player. A QVideoProbe alone does not create the
    // renderer surface required by Ubuntu Touch's MediaHub backend.
    m_previewVideoSource = new VideoOutputSource(m_videoPlayer, this);
    // The Ubuntu Touch MediaHub backend only exposes a video renderer when
    // the player is created with VideoSurface enabled. Without this flag,
    // QML VideoOutput can bind to the player object but MediaHub keeps its
    // native video surface null and silently drops decoded frames.
    m_playbackPlayer = new QMediaPlayer(
        this, QMediaPlayer::Flags(QMediaPlayer::StreamPlayback) |
            QMediaPlayer::Flags(QMediaPlayer::VideoSurface));
    // Give QML VideoOutput the documented QObject/mediaObject source interface.
    m_playbackVideoSource = new VideoOutputSource(m_playbackPlayer, this);
    // MediaHub needs a normal URL source. This server is bound exclusively to
    // IPv4 loopback and serves authenticated plaintext ranges on demand.
    m_playbackServer = new VideoPlaybackServer(this);
    connect(m_playbackServer, &VideoPlaybackServer::clientReadyRead,
            this, [this](QTcpSocket *socket) {
        handlePlaybackClient(socket);
    });
    connect(m_playbackServer, &VideoPlaybackServer::clientBytesWritten,
            this, [this](QTcpSocket *socket, qint64 bytes) {
        auto client = m_playbackServer->clients().find(socket);
        if (client != m_playbackServer->clients().end()) {
            client->socketBytesDrained += bytes;
            ++client->bytesWrittenSignalCount;
            client->bytesWrittenSignalBytes += bytes;
            client->bytesWrittenSignalMaxBytes =
                qMax(client->bytesWrittenSignalMaxBytes, bytes);
            const qint64 elapsed = client->transferTimer.elapsed();
            if (client->lastBytesWrittenSignalMs >= 0) {
                const qint64 gap = elapsed - client->lastBytesWrittenSignalMs;
                client->bytesWrittenSignalGapTotalMs += gap;
                client->bytesWrittenSignalGapMaxMs =
                    qMax(client->bytesWrittenSignalGapMaxMs, gap);
                ++client->bytesWrittenSignalGapCount;
            }
            client->lastBytesWrittenSignalMs = elapsed;
            const qint64 queued = socket->bytesToWrite();
            client->bytesToWriteMin = client->bytesToWriteMin < 0
                ? queued : qMin(client->bytesToWriteMin, queued);
            client->bytesToWriteMax = qMax(client->bytesToWriteMax, queued);
            if (elapsed - client->lastReportMs >= 1000) {
                const qint64 interval = elapsed - client->lastReportMs;
                const qint64 intervalBytes =
                    client->socketBytesDrained - client->lastReportedSocketBytesDrained;
                qInfo() << "Stronghold video: stream throughput"
                        << (intervalBytes * 1000 / qMax<qint64>(1, interval))
                        << "bytes/s; queued" << socket->bytesToWrite()
                        << "remaining" << client->remaining
                        << "; decrypt avg/max ms"
                        << (client->decryptCalls
                            ? client->decryptTimeMs / client->decryptCalls : 0)
                        << client->decryptMaxMs
                        << "calls" << client->decryptCalls
                        << "; socket write total/max ms"
                        << client->writeTimeMs << client->writeMaxMs
                        << "; pump total/max ms"
                        << client->pumpTimeMs << client->pumpMaxMs
                        << "; queue >=2MiB ms" << client->queueHighWaterMs
                        << "; bytesWritten events" << client->bytesWrittenSignalCount
                        << "bytes avg/max"
                        << (client->bytesWrittenSignalCount
                            ? client->bytesWrittenSignalBytes /
                                client->bytesWrittenSignalCount : 0)
                        << client->bytesWrittenSignalMaxBytes
                        << "; event gap avg/max ms"
                        << (client->bytesWrittenSignalGapCount
                            ? client->bytesWrittenSignalGapTotalMs /
                                client->bytesWrittenSignalGapCount : 0)
                        << client->bytesWrittenSignalGapMaxMs
                        << "samples" << client->bytesWrittenSignalGapCount
                        << "; bytesToWrite min/max"
                        << client->bytesToWriteMin << client->bytesToWriteMax
                        << "; pump callbacks" << client->pumpCallbackCount
                        << "; socket state/error"
                        << socket->state() << socket->errorString()
                        << "; local write gap avg/max ms"
                        << (client->dataWriteGapCount
                            ? client->dataWriteGapTotalMs / client->dataWriteGapCount : 0)
                        << client->dataWriteGapMaxMs
                        << "samples" << client->dataWriteGapCount;
                client->lastReportedSocketBytesDrained = client->socketBytesDrained;
                client->lastReportMs = elapsed;
                client->bytesWrittenSignalCount = 0;
                client->bytesWrittenSignalBytes = 0;
                client->bytesWrittenSignalMaxBytes = 0;
                client->bytesWrittenSignalGapTotalMs = 0;
                client->bytesWrittenSignalGapMaxMs = 0;
                client->bytesWrittenSignalGapCount = 0;
                client->bytesToWriteMin = -1;
                client->bytesToWriteMax = 0;
                client->pumpCallbackCount = 0;
                client->decryptTimeMs = 0;
                client->decryptMaxMs = 0;
                client->decryptCalls = 0;
                client->writeTimeMs = 0;
                client->writeMaxMs = 0;
                client->pumpTimeMs = 0;
                client->pumpMaxMs = 0;
                client->queueHighWaterMs = 0;
                client->dataWriteGapTotalMs = 0;
                client->dataWriteGapMaxMs = 0;
                client->dataWriteGapCount = 0;
            }
        }
        pumpPlaybackClient(socket);
    });
    connect(m_playbackServer, &VideoPlaybackServer::clientResponseReady,
            this, [this](QTcpSocket *socket) {
        pumpPlaybackClient(socket);
    });
    connect(m_playbackServer, &VideoPlaybackServer::clientDisconnected,
            this, [this](QTcpSocket *socket) {
        const auto client = m_playbackServer->clients().constFind(socket);
        if (client != m_playbackServer->clients().constEnd()) {
            m_playbackReader.cancel(client->cancellation);
            qInfo() << "Stronghold video: HTTP disconnect"
                    << "offset" << client->offset
                    << "remaining" << client->remaining
                    << "Qt bytesWritten" << client->socketBytesDrained
                    << "socket state/error" << socket->state()
                    << socket->errorString();
        }
    });
    m_playbackPlayer->setVolume(100);
    m_playbackPlayer->setMuted(false);

    // WebM seeking on some Ubuntu Touch MediaHub builds reports success but
    // leaves the demuxer at its original timestamp. Supervise a sequential
    // decode fallback without adding a frame probe to normal playback.
    m_playbackSeekTimer = new QTimer(this);
    m_playbackSeekTimer->setInterval(100);
    connect(m_playbackSeekTimer, &QTimer::timeout, this, [this]() {
        if (!m_playbackSeekFallbackActive || !m_playbackPlayer)
            return;

        const qint64 position = m_playbackPlayer->position();
        if (position >= m_playbackSeekTargetMs - 500) {
            m_playbackSeekTimer->stop();
            m_playbackSeekFallbackActive = false;
            qInfo() << "Stronghold video: WebM sequential seek reached target"
                    << position << "ms target" << m_playbackSeekTargetMs;
            if (m_playbackSeekRestorePaused) {
                m_playbackPlayer->pause();
                m_playbackPlayer->setMuted(m_playbackSeekRestoreMuted);
            }
            return;
        }

        // Include the time needed to decode from the beginning to the target.
        if (m_playbackSeekClock.elapsed() >
                m_playbackSeekTargetMs + 30000) {
            m_playbackSeekTimer->stop();
            m_playbackSeekFallbackActive = false;
            qWarning() << "Stronghold video: WebM sequential seek timed out"
                       << "position" << position
                       << "target" << m_playbackSeekTargetMs;
            if (m_playbackSeekRestorePaused) {
                m_playbackPlayer->pause();
                m_playbackPlayer->setMuted(m_playbackSeekRestoreMuted);
            }
        }
    });

    // Report MediaHub's buffering transitions separately from decoded-frame
    // timing. This is observational only and does not alter playback policy.
    connect(m_playbackPlayer, &QMediaPlayer::bufferStatusChanged,
            this, [this](int percent) {
        if (!m_activePlaybackFileId.isEmpty())
            qInfo() << "Stronghold video: buffer status" << percent
                    << "%; position" << m_playbackPlayer->position()
                    << "ms; media status" << m_playbackPlayer->mediaStatus()
                    << "; playback state" << m_playbackPlayer->state();
    });
    connect(m_playbackPlayer, &QMediaPlayer::mediaStatusChanged,
            this, [this](QMediaPlayer::MediaStatus status) {
        if (!m_activePlaybackFileId.isEmpty())
            qInfo() << "Stronghold video: media status transition"
                    << status << "state" << m_playbackPlayer->state()
                    << "position" << m_playbackPlayer->position()
                    << "duration" << m_playbackPlayer->duration()
                    << "buffer" << m_playbackPlayer->bufferStatus()
                    << "error" << m_playbackPlayer->error()
                    << m_playbackPlayer->errorString();
        if (status != QMediaPlayer::InvalidMedia ||
            m_activePlaybackFileId.isEmpty())
            return;

        // MediaHub can deliver a delayed InvalidMedia notification from the
        // detached QIODevice after HTTP fallback has already recovered. Do
        // not let that stale notification tear down a healthy HTTP session.
        if (m_playbackUsingHttpFallback &&
            m_playbackPlayer->mediaStatus() != QMediaPlayer::InvalidMedia &&
            m_playbackPlayer->state() == QMediaPlayer::PlayingState &&
            m_playbackPlayer->position() > 0) {
            qInfo() << "Stronghold video: ignored stale InvalidMedia notification"
                    << "while HTTP playback is healthy";
            return;
        }

        // InvalidMedia can arrive before the detailed error signal. Switch
        // to HTTP, but retain the old QIODevice until playback is explicitly
        // stopped and the media source is detached in clearVideoPlayback().
        if (m_playbackStreamDevice && !m_playbackHttpFallbackActive &&
            !m_playbackHttpUrl.isEmpty()) {
            qWarning() << "Stronghold video: QIODevice reported InvalidMedia;"
                          " retrying with authenticated HTTP source";
            startPlaybackHttpFallback();
            return;
        }

        // A delayed InvalidMedia notification can belong to the old stream
        // while the HTTP fallback is already being probed. The watchdog above
        // owns timeout handling for this entire fallback attempt.
        if (m_playbackHttpFallbackActive)
            return;

        qWarning() << "Stronghold video: HTTP playback source was rejected"
                   << m_playbackPlayer->errorString();
        setError(QStringLiteral("This video could not be decoded by the device media backend."));
        clearVideoPlayback();
    });
    connect(m_playbackPlayer,
            QOverload<QMediaPlayer::Error>::of(&QMediaPlayer::error),
            this, [this](QMediaPlayer::Error error) {
        if (error == QMediaPlayer::NoError || m_activePlaybackFileId.isEmpty())
            return;
        if (m_playbackHttpFallbackActive) {
            // This may be a late error from the detached QIODevice. Keep the
            // fallback alive; its watchdog will decide whether HTTP recovered.
            qWarning() << "Stronghold video: media error during HTTP fallback"
                       << error << m_playbackPlayer->errorString();
            return;
        }
        if (m_playbackUsingHttpFallback &&
            m_playbackPlayer->state() == QMediaPlayer::PlayingState &&
            m_playbackPlayer->mediaStatus() != QMediaPlayer::InvalidMedia &&
            m_playbackPlayer->position() > 0) {
            qInfo() << "Stronghold video: ignored stale media error"
                    << error << "while HTTP playback is healthy";
            return;
        }
        if (m_playbackStreamDevice && !m_playbackHttpUrl.isEmpty()) {
            qWarning() << "Stronghold video: QIODevice media error" << error
                       << m_playbackPlayer->errorString()
                       << "; retrying with authenticated HTTP source";
            startPlaybackHttpFallback();
            return;
        }
        QString message = m_playbackPlayer->errorString();
        if (message.isEmpty())
            message = QStringLiteral("The device media backend could not play this video.");
        setError(QStringLiteral("Video playback failed: %1").arg(message));
    });

    connect(m_playbackPlayer, &QMediaPlayer::bufferStatusChanged,
            this, [this](int percent) {
        if (m_playbackBufferPercent == percent)
            return;
        m_playbackBufferPercent = percent;
        emit playbackDiagnosticsChanged();
    });
    connect(m_playbackPlayer, &QMediaPlayer::stateChanged,
            this, [this](QMediaPlayer::State state) {
        Q_UNUSED(state);
        if (!m_activePlaybackFileId.isEmpty())
            emit playbackDiagnosticsChanged();
    });
    connect(m_playbackPlayer, &QMediaPlayer::mediaStatusChanged,
            this, [this](QMediaPlayer::MediaStatus status) {
        Q_UNUSED(status);
        if (!m_activePlaybackFileId.isEmpty())
            emit playbackDiagnosticsChanged();
    });
    connect(m_playbackPlayer, &QMediaPlayer::stateChanged,
            this, [](QMediaPlayer::State state) {
        qInfo() << "Stronghold video: player state" << state;
    });
    connect(m_playbackPlayer, &QMediaPlayer::mediaStatusChanged,
            this, [](QMediaPlayer::MediaStatus status) {
        qInfo() << "Stronghold video: media status" << status;
    });
    connect(m_playbackPlayer, &QMediaPlayer::durationChanged,
            this, [](qint64 duration) {
        qInfo() << "Stronghold video: duration" << duration;
    });
    connect(m_playbackPlayer, &QMediaPlayer::bufferStatusChanged,
            this, [](int percent) {
        qInfo() << "Stronghold video: buffer" << percent << "%";
    });
    connect(m_playbackPlayer, &QMediaPlayer::positionChanged,
            this, [](qint64 position) {
        static qint64 lastLoggedSecond = -1;
        const qint64 second = position / 1000;
        if (second != lastLoggedSecond) {
            lastLoggedSecond = second;
            qInfo() << "Stronghold video: position" << position;
        }
    });
    m_videoProbe = new QVideoProbe(this);
    m_videoPreviewTimeout = new QTimer(this);
    m_videoPreviewTimeout->setSingleShot(true);
    m_videoPreviewTimeout->setInterval(8000);
    m_videoPlayer->setMuted(true);
    m_videoPlayer->setVolume(0);
    if (!m_videoProbe->setSource(m_videoPlayer))
        qWarning() << "Stronghold preview: could not attach video frame probe";

    // These signals distinguish a media-loading failure from a decoder or
    // frame-output failure when a poster image is not produced.
    connect(m_videoPlayer, &QMediaPlayer::stateChanged, this,
            [this](QMediaPlayer::State state) {
        if (!m_activeVideoPreviewId.isEmpty())
            qInfo() << "Stronghold preview: player state" << state;
    });
    connect(m_videoPlayer, &QMediaPlayer::mediaStatusChanged, this,
            [this](QMediaPlayer::MediaStatus status) {
        if (!m_activeVideoPreviewId.isEmpty())
            qInfo() << "Stronghold preview: media status" << status;
    });
    connect(m_videoPlayer, &QMediaPlayer::bufferStatusChanged, this,
            [this](int percent) {
        if (!m_activeVideoPreviewId.isEmpty())
            qInfo() << "Stronghold preview: buffer" << percent << "%";
    });
    connect(m_videoPlayer, &QMediaPlayer::durationChanged, this,
            [this](qint64 duration) {
        if (m_activeVideoPreviewId.isEmpty())
            return;

        qInfo() << "Stronghold preview: duration" << duration;
        // Seek once the container duration is known so the poster represents
        // the middle of the clip rather than its opening frame.
        if (duration > 0 && m_videoPreviewTargetPositionMs < 0) {
            m_videoPreviewTargetPositionMs = duration / 2;
            const QString previewFileId = m_activeVideoPreviewId;
            const qint64 targetPositionMs = m_videoPreviewTargetPositionMs;

            // MediaHub may emit durationChanged while it is still completing
            // container discovery. Seeking synchronously from that signal can
            // be too early: the backend then remains at the opening frame.
            // Defer the seek briefly so the initial demuxer setup can finish.
            QTimer::singleShot(250, this, [this, previewFileId, targetPositionMs]() {
                if (m_activeVideoPreviewId != previewFileId ||
                    m_videoPreviewTargetPositionMs != targetPositionMs)
                    return;

                qInfo() << "Stronghold preview: midpoint seek"
                        << "seekable" << m_videoPlayer->isSeekable()
                        << "from" << m_videoPlayer->position()
                        << "to" << targetPositionMs << "ms";
                m_videoPlayer->setPosition(targetPositionMs);

                // Some containers (notably certain WebM files) report that
                // they are seekable but MediaHub never advances after a seek.
                // For short clips, recover by restarting from the beginning
                // and decoding forward until the midpoint. Keep the midpoint
                // target active so opening frames are still rejected.
                QTimer::singleShot(2500, this, [this, previewFileId, targetPositionMs]() {
                    if (m_activeVideoPreviewId != previewFileId ||
                        m_videoPreviewTargetPositionMs != targetPositionMs)
                        return;

                    const qint64 durationMs = m_videoPlayer->duration();
                    if (durationMs > 0 && durationMs <= 30000) {
                        qWarning() << "Stronghold preview: midpoint seek stalled;"
                                      " decoding short clip from start"
                                   << "position" << m_videoPlayer->position()
                                   << "target" << targetPositionMs
                                   << "duration" << durationMs;

                        // Prefer a frame captured before the seek. On affected
                        // WebM files, stopping/restarting MediaHub can leave the
                        // player at 1 ms without delivering another frame.
                        if (!m_videoPreviewFallbackJpeg.isEmpty()) {
                            const QString fallbackUrl =
                                QStringLiteral("data:image/jpeg;base64,") +
                                QString::fromLatin1(
                                    m_videoPreviewFallbackJpeg.toBase64());
                            qWarning() << "Stronghold preview: midpoint seek failed;"
                                          " using retained opening-frame fallback";
                            finishVideoPreview(fallbackUrl);
                            return;
                        }

                        // No frame was available before the seek, so retain the
                        // sequential-decode recovery for this short clip.
                        m_videoPlayer->stop();
                        m_videoPlayer->setPosition(0);
                        m_videoPlayer->play();
                        m_videoPreviewTimeout->start(
                            static_cast<int>(targetPositionMs + 5000));
                    } else {
                        qWarning() << "Stronghold preview: midpoint seek did not"
                                       " produce a frame; using next available frame"
                                    << "position" << m_videoPlayer->position()
                                    << "target" << targetPositionMs
                                    << "duration" << durationMs;
                        m_videoPreviewTargetPositionMs = 0;
                    }
                });
            });
        }
    });
    connect(m_videoPlayer,
            QOverload<QMediaPlayer::Error>::of(&QMediaPlayer::error),
            this, [this](QMediaPlayer::Error error) {
        if (!m_activeVideoPreviewId.isEmpty() && error != QMediaPlayer::NoError)
            qWarning() << "Stronghold preview: player error" << error
                       << m_videoPlayer->errorString();
    });

    connect(m_videoProbe, &QVideoProbe::videoFrameProbed,
            this, [this](const QVideoFrame &frame) {
        if (m_activeVideoPreviewId.isEmpty())
            return;

        // Log a small sample before applying the midpoint filter. This tells
        // us whether MediaHub is delivering frames at all, independently of
        // whether the seek position is ready for poster extraction.
        static qint64 previewProbeFrameCount = 0;
        ++previewProbeFrameCount;
        if (previewProbeFrameCount <= 3 || previewProbeFrameCount % 25 == 0) {
            qInfo() << "Stronghold preview: probe frame"
                    << previewProbeFrameCount
                    << "frame" << frame.width() << "x" << frame.height()
                    << "position" << m_videoPlayer->position()
                    << "target" << m_videoPreviewTargetPositionMs
                    << "pixel format" << frame.pixelFormat();
        }

        // Keep the first decodable frame as a recovery poster while waiting
        // for duration discovery or a midpoint seek. Some MediaHub WebM
        // pipelines deliver opening frames, then stop producing frames after
        // a seek; retaining one lets the preview still populate its cache.
        const bool beforeTarget =
            m_videoPreviewTargetPositionMs < 0 ||
            (m_videoPreviewTargetPositionMs > 0 &&
             m_videoPlayer->position() + 500 < m_videoPreviewTargetPositionMs);

        if (!beforeTarget) {
            qInfo() << "Stronghold preview: decoded frame accepted"
                << "position" << m_videoPlayer->position()
                << "target" << m_videoPreviewTargetPositionMs;
        qInfo() << "Stronghold preview: decoded frame"
                << frame.width() << "x" << frame.height()
                << "pixel format" << frame.pixelFormat();
        }

        // Qt 5.12 does not expose QVideoFrame::image(). Map the frame and
        // copy it before releasing decoder memory. Ubuntu Touch's MediaHub
        // commonly supplies planar YUV420P, which Qt cannot wrap as a QImage.
        QVideoFrame mappedFrame(frame);
        QImage decoded;
        if (mappedFrame.map(QAbstractVideoBuffer::ReadOnly)) {
            if (mappedFrame.pixelFormat() == QVideoFrame::Format_YUV420P) {
                // YUV420P stores full-resolution luma followed by separate,
                // half-width/half-height U and V planes. Respect each plane's
                // stride; assuming tightly packed rows corrupts many decoders.
                const int width = mappedFrame.width();
                const int height = mappedFrame.height();
                const uchar *yPlane = mappedFrame.bits(0);
                const uchar *uPlane = mappedFrame.bits(1);
                const uchar *vPlane = mappedFrame.bits(2);
                const int yStride = mappedFrame.bytesPerLine(0);
                const int uStride = mappedFrame.bytesPerLine(1);
                const int vStride = mappedFrame.bytesPerLine(2);
                if (yPlane && uPlane && vPlane &&
                    yStride >= width && uStride >= (width + 1) / 2 &&
                    vStride >= (width + 1) / 2) {
                    decoded = QImage(width, height, QImage::Format_RGB32);
                    for (int row = 0; row < height; ++row) {
                        const uchar *yRow = yPlane + row * yStride;
                        const uchar *uRow = uPlane + (row / 2) * uStride;
                        const uchar *vRow = vPlane + (row / 2) * vStride;
                        QRgb *rgbRow = reinterpret_cast<QRgb *>(decoded.scanLine(row));
                        for (int column = 0; column < width; ++column) {
                            const int y = qMax(0, int(yRow[column]) - 16);
                            const int u = int(uRow[column / 2]) - 128;
                            const int v = int(vRow[column / 2]) - 128;
                            const int c = 298 * y;
                            const int red = (c + 409 * v + 128) >> 8;
                            const int green = (c - 100 * u - 208 * v + 128) >> 8;
                            const int blue = (c + 516 * u + 128) >> 8;
                            rgbRow[column] = qRgb(qBound(0, red, 255),
                                                  qBound(0, green, 255),
                                                  qBound(0, blue, 255));
                        }
                    }
                }
            } else {
                const QImage::Format imageFormat =
                    QVideoFrame::imageFormatFromPixelFormat(mappedFrame.pixelFormat());
                if (imageFormat != QImage::Format_Invalid) {
                    const QImage frameView(mappedFrame.bits(),
                                           mappedFrame.width(),
                                           mappedFrame.height(),
                                           mappedFrame.bytesPerLine(),
                                           imageFormat);
                    decoded = frameView.copy();
                }
            }
            mappedFrame.unmap();
        }
        if (decoded.isNull()) {
            qWarning() << "Stronghold preview: unsupported frame conversion"
                       << frame.pixelFormat();
            return;
        }

        const QImage thumbnail = decoded.scaled(
            320, 320, Qt::KeepAspectRatio, Qt::SmoothTransformation);
        QByteArray jpeg;
        QBuffer output(&jpeg);
        QString dataUrl;
        if (output.open(QIODevice::WriteOnly) && thumbnail.save(&output, "JPG", 78))
            dataUrl = QStringLiteral("data:image/jpeg;base64,")
                + QString::fromLatin1(jpeg.toBase64());
        if (beforeTarget) {
            // Keep only the first valid fallback frame; later frames would
            // merely replace it with another opening frame. The buffer is
            // wiped when a midpoint frame succeeds or this preview finishes.
            if (!jpeg.isEmpty() && m_videoPreviewFallbackJpeg.isEmpty()) {
                m_videoPreviewFallbackJpeg = jpeg;
                qInfo() << "Stronghold preview: retained opening-frame fallback"
                        << "bytes" << jpeg.size()
                        << "position" << m_videoPlayer->position()
                        << "target" << m_videoPreviewTargetPositionMs;
            }
            if (!jpeg.isEmpty())
                sodium_memzero(jpeg.data(), static_cast<size_t>(jpeg.size()));
            return;
        }

        if (!jpeg.isEmpty())
            sodium_memzero(jpeg.data(), static_cast<size_t>(jpeg.size()));
        finishVideoPreview(dataUrl);
    });

    connect(m_videoPreviewTimeout, &QTimer::timeout,
            this, [this]() {
        qWarning() << "Stronghold preview: timed out waiting for a usable frame"
                   << "file" << m_activeVideoPreviewId
                   << "state" << m_videoPlayer->state()
                   << "status" << m_videoPlayer->mediaStatus()
                   << "buffer" << m_videoPlayer->bufferStatus()
                   << "position" << m_videoPlayer->position()
                   << "duration" << m_videoPlayer->duration();
        finishVideoPreview();
    });
    connect(m_videoPlayer, &QMediaPlayer::mediaStatusChanged,
            this, [this](QMediaPlayer::MediaStatus status) {
        if (status == QMediaPlayer::InvalidMedia) {
            qWarning() << "Stronghold preview: media backend rejected preview"
                       << m_videoPlayer->errorString();
            finishVideoPreview();
        }
    });

    // Removable media can disappear without an application lifecycle event.
    // Poll the actual mounted path and lock an active external vault as soon
    // as the mount is lost or replaced. Reconnection only refreshes discovery;
    // it never restores an unlocked session.
    m_externalStorageMonitor = new QTimer(this);
    m_externalStorageMonitor->setInterval(1500);
    m_externalStorageAvailable = externalStorageMounted();
    connect(m_externalStorageMonitor, &QTimer::timeout,
            this, [this]() { checkExternalStorageState(); });
    refreshExternalStorageLocations();
    m_externalStorageMonitor->start();
}

VaultManager::~VaultManager()
{
    // Wait for background work before the manager's key and storage state die.
    // Queued completion callbacks cannot be relied on during destruction, so
    // invalidate them and clear the import guard before performing final lock.
    m_importVerificationPool.waitForDone();
    ++m_importVerificationGeneration;
    m_importInProgress = false;
    m_lockRequestedDuringImport = false;
    m_playbackReader.waitForDone();
    m_filePreviewPool.waitForDone();
    // A process exit is terminal for Content Hub, so no peer can still be
    // reading these staged files. Remove them before releasing vault state.
    cleanupContentHubExports();
    lockVault();
}

bool VaultManager::externalTransferActive() const { return m_externalTransferActive; }
bool VaultManager::importInProgress() const { return m_importInProgress; }
int VaultManager::importProgress() const { return m_importProgress; }
QString VaultManager::importStatus() const { return m_importStatus; }

void VaultManager::beginImportProgress(const QString &status, qint64 totalBytes)
{
    m_importInProgress = true; m_importTotalBytes = qMax<qint64>(0, totalBytes);
    m_importCompletedBytes = 0; m_importStatus = status;
    m_importProgress = m_importTotalBytes > 0 ? 0 : -1;
    emit importProgressChanged(); QCoreApplication::processEvents(QEventLoop::ExcludeUserInputEvents);
}
void VaultManager::updateImportProgress(qint64 completedBytes, const QString &status)
{
    m_importCompletedBytes = qBound<qint64>(0, completedBytes, m_importTotalBytes);
    if (!status.isEmpty()) m_importStatus = status;
    m_importProgress = m_importTotalBytes > 0 ? int((m_importCompletedBytes * 100) / m_importTotalBytes) : -1;
    emit importProgressChanged(); QCoreApplication::processEvents(QEventLoop::ExcludeUserInputEvents);
}
void VaultManager::endImportProgress()
{
    m_importInProgress = false; m_importProgress = -1; m_importTotalBytes = 0;
    m_importCompletedBytes = 0; m_importStatus.clear(); emit importProgressChanged();
    if (m_lockRequestedDuringImport) { m_lockRequestedDuringImport = false; lockVault(); }
}
QString VaultManager::externalVaultDirectory() const { return m_externalVaultDirectory; }
QStringList VaultManager::availableExternalStorageLocations() const
{
    return m_availableExternalStorageLocations;
}

/**
 * Discover removable volumes mounted directly below /media/phablet.
 * The only offered destination on each volume is Documents/Stronghold.
 */
void VaultManager::refreshExternalStorageLocations()
{
    QStringList locations;
    const QString mediaRoot = QStringLiteral("/media/phablet");
    QDir mediaDirectory(mediaRoot);
    const QFileInfoList volumes = mediaDirectory.entryInfoList(
        QDir::Dirs | QDir::NoDotAndDotDot, QDir::Name);

    for (const QFileInfo &volumeInfo : volumes) {
        if (volumeInfo.isSymLink() || !volumeInfo.isDir())
            continue;

        const QString volumePath = volumeInfo.canonicalFilePath();
        const QString mountRoot = removableMountRoot(volumePath);
        if (volumePath.isEmpty() || mountRoot.isEmpty() || volumePath != mountRoot)
            continue;

        const QString documentsPath = QDir(volumePath).filePath(QStringLiteral("Documents"));
        const QFileInfo documentsInfo(documentsPath);
        if (documentsInfo.isSymLink() || !documentsInfo.isDir() ||
            documentsInfo.canonicalFilePath().isEmpty() ||
            removableMountRoot(documentsPath) != mountRoot)
            continue;

        locations.append(QDir(documentsPath).filePath(QStringLiteral("Stronghold")));
    }

    locations.removeDuplicates();
    std::sort(locations.begin(), locations.end());
    if (locations != m_availableExternalStorageLocations) {
        m_availableExternalStorageLocations = locations;
        emit externalStorageLocationsChanged();
    }
}

QString VaultManager::vaultPathForId(const QString &vaultId) const
{
    return m_vaultPaths.value(vaultId);
}

/** Return true only when the configured path is on a currently mounted /media volume. */
bool VaultManager::externalStorageMounted() const
{
    if (m_externalVaultDirectory.isEmpty())
        return false;

    const QFileInfo info(m_externalVaultDirectory);
    const QString canonical = info.canonicalFilePath();
    const QString mountRoot = removableMountRoot(m_externalVaultDirectory);
    return !info.isSymLink() && info.isDir() && !canonical.isEmpty() &&
           !mountRoot.isEmpty() &&
           (canonical == mountRoot ||
            canonical.startsWith(mountRoot + QLatin1Char('/')));
}

/**
 * Refuse operations on a discovered external vault when its removable volume
 * is absent. This also protects locked-vault deletion from stale picker entries.
 */
bool VaultManager::externalVaultPathAvailable(const QString &vaultPath) const
{
    if (m_externalVaultDirectory.isEmpty())
        return true;

    const QString externalRoot = QFileInfo(m_externalVaultDirectory).canonicalFilePath();
    const QString expectedVaults = externalRoot.isEmpty()
        ? QString()
        : QDir(externalRoot).filePath(QStringLiteral("vaults"));
    if (expectedVaults.isEmpty() ||
        !vaultPath.startsWith(expectedVaults + QLatin1Char('/')))
        return true;

    const QString configuredMount = removableMountRoot(m_externalVaultDirectory);
    const QString vaultMount = removableMountRoot(vaultPath);
    struct stat vaultStat {};
    return !configuredMount.isEmpty() &&
           configuredMount == vaultMount &&
           ::stat(QFile::encodeName(vaultPath).constData(), &vaultStat) == 0;
}

bool VaultManager::ensureActiveStorageAvailable()
{
    if (!m_activeVaultUsesExternalStorage)
        return true;

    const QString canonicalVault = QFileInfo(m_activeVaultPath).canonicalFilePath();
    const QString canonicalExternal = QFileInfo(m_externalVaultDirectory).canonicalFilePath();
    const QString mountRoot = removableMountRoot(m_activeVaultPath);
    struct stat storageStat {};
    const bool sameDevice =
        !canonicalVault.isEmpty() &&
        ::stat(QFile::encodeName(canonicalVault).constData(), &storageStat) == 0 &&
        static_cast<quint64>(storageStat.st_dev) == m_activeStorageDevice;
    const QString expectedRoot = canonicalExternal.isEmpty()
        ? QString()
        : QDir(canonicalExternal).filePath(QStringLiteral("vaults"));
    const bool pathMatches = !expectedRoot.isEmpty() &&
        (canonicalVault == expectedRoot ||
         canonicalVault.startsWith(expectedRoot + QLatin1Char('/')));
    const bool mounted = !mountRoot.isEmpty() && pathMatches && sameDevice;

    if (mounted)
        return true;

    // Lock before exposing any further storage operation. Do not clear the
    // error after the lock: the UI needs to explain why the vault closed.
    lockVault();
    refreshVaults();
    setError(QStringLiteral("The SD card was removed or its storage changed. The vault has been locked; reconnect the original card and unlock it again."));
    return false;
}

/** Monitor card removal and reconnection while Stronghold remains running. */
void VaultManager::checkExternalStorageState()
{
    // Refresh the picker as soon as a removable volume appears or disappears,
    // even when no external location has been configured yet.
    refreshExternalStorageLocations();

    bool activeVaultLost = false;
    if (m_activeVaultUsesExternalStorage)
        activeVaultLost = !ensureActiveStorageAvailable();

    const bool available = externalStorageMounted();
    if (available != m_externalStorageAvailable) {
        m_externalStorageAvailable = available;

        // Refresh on both removal and reconnection so stale cards disappear
        // promptly and the original vaults reappear when the card returns.
        if (!isUnlocked())
            refreshVaults();
    }

    // refreshVaults() clears ordinary errors; restore the important removal
    // message after any refresh caused by this same mount transition.
    if (activeVaultLost) {
        setError(QStringLiteral("The SD card was removed or its storage changed. The vault has been locked; reconnect the original card and unlock it again."));
    }
}

/**
 * Accept only a real directory beneath a mounted removable-media Documents
 * folder. Every existing component is checked to reject symlink traversal.
 */
bool VaultManager::configureExternalVaultDirectory(const QString &directory)
{
    clearError();
    const QString requested = QDir::cleanPath(directory.trimmed());
    if (requested.isEmpty()) {
        if (!QDir().mkpath(m_dataDirectory)) {
            setError(QStringLiteral("Could not access Stronghold's settings directory."));
            return false;
        }
        const QString settingsPath =
            QDir(m_dataDirectory).filePath(QStringLiteral("storage-settings.json"));
        QSaveFile settingsFile(settingsPath);
        if (!settingsFile.open(QIODevice::WriteOnly) ||
            settingsFile.write(QJsonDocument(QJsonObject{
                {QStringLiteral("externalVaultDirectory"), QString()}
            }).toJson(QJsonDocument::Compact)) < 0 ||
            !settingsFile.commit()) {
            setError(QStringLiteral("Could not save the external storage setting."));
            return false;
        }
        m_externalVaultDirectory.clear();
        emit externalVaultDirectoryChanged();
        refreshVaults();
        return true;
    }
    static const QRegularExpression documentsPath(
        QStringLiteral("^/media/[^/]+/[^/]+/Documents(?:/.*)?$"));
    if (!documentsPath.match(requested).hasMatch()) {
        setError(QStringLiteral("Choose a folder inside the SD card's Documents directory."));
        return false;
    }

    QString current = QStringLiteral("/");
    const QStringList parts = requested.mid(1).split(QLatin1Char('/'), Qt::SkipEmptyParts);
    QString existingParent;
    for (const QString &part : parts) {
        current = QDir(current).filePath(part);
        const QFileInfo info(current);
        if (info.exists() && info.isSymLink()) {
            setError(QStringLiteral("External vault paths cannot contain symbolic links."));
            return false;
        }
        if (info.exists() && info.isDir())
            existingParent = current;
    }

    // Resolve the actual removable mount before creating anything. This
    // avoids accidentally creating vault directories on the phone's rootfs
    // when the card is absent, even if the mount-point directory still exists.
    const QString storageRoot = removableMountRoot(existingParent);
    if (existingParent.isEmpty() || storageRoot.isEmpty()) {
        setError(QStringLiteral("The selected SD card is not mounted or ready."));
        return false;
    }
    if (!QDir().mkpath(requested) || !QFileInfo(requested).isDir()) {
        setError(QStringLiteral("Could not create the external vault folder."));
        return false;
    }
    const QString canonical = QFileInfo(requested).canonicalFilePath();
    if (canonical.isEmpty() ||
        (canonical != storageRoot &&
         !canonical.startsWith(storageRoot + QLatin1Char('/')))) {
        setError(QStringLiteral("The external vault folder is not on the selected mounted storage."));
        return false;
    }

    // Atomically persist the selected path inside Stronghold's private app
    // data directory. This location survives app restarts and device reboots.
    if (!QDir().mkpath(m_dataDirectory)) {
        setError(QStringLiteral("Could not access Stronghold's settings directory."));
        return false;
    }
    QSaveFile settingsFile(
        QDir(m_dataDirectory).filePath(QStringLiteral("storage-settings.json")));
    const QJsonObject settingsObject{
        {QStringLiteral("externalVaultDirectory"), canonical}
    };
    if (!settingsFile.open(QIODevice::WriteOnly) ||
        settingsFile.write(QJsonDocument(settingsObject).toJson(QJsonDocument::Compact)) < 0 ||
        !settingsFile.commit()) {
        setError(QStringLiteral("Could not save the external storage setting."));
        return false;
    }

    m_externalVaultDirectory = canonical;
    emit externalVaultDirectoryChanged();
    refreshVaults();
    return true;
}

bool VaultManager::isUnlocked() const
{
    return m_masterKey.isValid() && static_cast<bool>(m_activeStorage);
}

QString VaultManager::activeVaultId() const { return m_activeVaultId; }
QString VaultManager::activeVaultName() const { return m_activeVaultName; }
QStringList VaultManager::availableVaultIds() const { return m_availableVaultIds; }
QStringList VaultManager::availableVaultNames() const { return m_availableVaultNames; }
QStringList VaultManager::availableVaultColors() const { return m_availableVaultColors; }
QString VaultManager::recoveryKey() const { return m_recoveryKey; }
QString VaultManager::deletionPin() const { return m_deletionPin; }
QVariantList VaultManager::files() const { return m_files; }
QVariantList VaultManager::folders() const { return m_folders; }
QString VaultManager::lastError() const { return m_lastError; }
bool VaultManager::playbackUsingHttpFallback() const { return m_playbackUsingHttpFallback; }
bool VaultManager::playbackDiagnosticsEnabled() const { return m_playbackDiagnosticsEnabled; }

QVariantMap VaultManager::playbackDiagnostics() const
{
    QVariantMap values;
    values.insert(QStringLiteral("transport"),
                  m_playbackUsingHttpFallback
                      ? QStringLiteral("HTTP fallback")
                      : QStringLiteral("QIODevice"));
    // Qt's percentage is a backend estimate, not Stronghold's decrypted
    // read-ahead. Keep it separate from the buffers we can measure directly.
    values.insert(QStringLiteral("backendBufferPercent"), m_playbackBufferPercent);
    values.insert(QStringLiteral("bufferPercent"), m_playbackBufferPercent); // legacy alias

    qint64 readyPlaintextBytes = 0;
    qint64 contiguousReadyPlaintextBytes = 0;
    qint64 socketQueuedBytes = 0;
    int pendingReadRecords = 0;
    int readyReadRecords = 0;
    int prefetchTargetRecords = 0;
    bool httpClientActive = false;
    if (m_playbackServer) {
        for (auto it = m_playbackServer->clients().cbegin();
             it != m_playbackServer->clients().cend(); ++it) {
            const auto &client = it.value();
            if (!client.headersSent)
                continue;
            httpClientActive = true;
            readyPlaintextBytes += client.cachedPlaintextBytes;
            // Only ranges contiguous with the next response byte can be
            // drained immediately. Total cached plaintext may include
            // out-of-order completions and is not an equivalent runway.
            qint64 contiguousCursor =
                client.offset - client.readyRangeBytesSent;
            while (true) {
                const auto ready = client.readyRanges.constFind(contiguousCursor);
                if (ready == client.readyRanges.constEnd() || !ready.value())
                    break;
                const qint64 rangeBytes = ready.value()->bytes.size();
                const qint64 alreadySent =
                    contiguousCursor == client.offset - client.readyRangeBytesSent
                        ? client.readyRangeBytesSent : 0;
                if (rangeBytes <= alreadySent)
                    break;
                contiguousReadyPlaintextBytes += rangeBytes - alreadySent;
                contiguousCursor += rangeBytes;
            }
            pendingReadRecords += client.pendingReadOffsets.size();
            readyReadRecords += client.readyRanges.size();
            prefetchTargetRecords = qMax(prefetchTargetRecords,
                                         client.adaptivePrefetchRecords);
            if (it.key())
                socketQueuedBytes += it.key()->bytesToWrite();
        }
    }
    const bool readAheadMetricsAvailable =
        m_playbackUsingHttpFallback && httpClientActive;
    values.insert(QStringLiteral("readAheadMetricsAvailable"),
                  readAheadMetricsAvailable);
    values.insert(QStringLiteral("readAheadBytes"),
                  readAheadMetricsAvailable ? readyPlaintextBytes : -1);
    values.insert(QStringLiteral("readAheadContiguousBytes"),
                  readAheadMetricsAvailable ? contiguousReadyPlaintextBytes : -1);
    values.insert(QStringLiteral("readAheadPendingRecords"),
                  readAheadMetricsAvailable ? pendingReadRecords : -1);
    values.insert(QStringLiteral("readAheadReadyRecords"),
                  readAheadMetricsAvailable ? readyReadRecords : -1);
    values.insert(QStringLiteral("readAheadTargetBytes"),
                  readAheadMetricsAvailable
                      ? prefetchTargetRecords * 1024 * 1024 : -1);
    values.insert(QStringLiteral("httpSocketQueuedBytes"),
                  readAheadMetricsAvailable ? socketQueuedBytes : -1);
    values.insert(QStringLiteral("httpClientActive"), httpClientActive);
    values.insert(QStringLiteral("readAheadDescription"),
                  m_playbackUsingHttpFallback
                      ? QStringLiteral("Authenticated HTTP read-ahead")
                      : QStringLiteral("Direct QIODevice background reads"));
    if (m_playbackStreamDevice) {
        // The manager stores the stream through QIODevice, while only the
        // authenticated vault stream exposes the detailed read diagnostics.
        const auto *vaultStream =
            dynamic_cast<const VaultVideoStreamDevice *>(m_playbackStreamDevice);
        if (vaultStream) {
            const QVariantMap deviceValues = vaultStream->diagnostics();
            for (auto it = deviceValues.cbegin();
                 it != deviceValues.cend(); ++it)
                values.insert(it.key(), it.value());
        }
    }
    const qint64 presentationElapsedMs =
        m_playbackPresentationWindow.isValid()
            ? m_playbackPresentationWindow.elapsed() : 0;
    const qint64 presentationSwaps =
        m_playbackPresentationSwapCount.load(std::memory_order_relaxed);
    const qint64 presentationGapCount =
        m_playbackPresentationGapCount.load(std::memory_order_relaxed);
    const qint64 presentationGapTotalNs =
        m_playbackPresentationGapTotalNs.load(std::memory_order_relaxed);
    values.insert(QStringLiteral("presentationRate"),
                  presentationElapsedMs > 0
                      ? presentationSwaps * 1000 / presentationElapsedMs : 0);
    values.insert(QStringLiteral("presentationGapAverageMs"),
                  presentationGapCount > 0
                      ? presentationGapTotalNs / presentationGapCount / 1000000 : 0);
    values.insert(QStringLiteral("presentationGapMaximumMs"),
                  m_playbackPresentationGapMaximumNs.load(std::memory_order_relaxed) /
                      1000000);
    values.insert(QStringLiteral("presentationPtsAdvanceCount"),
                  m_playbackPresentationPtsAdvanceCount.load(std::memory_order_relaxed));
    values.insert(QStringLiteral("presentationPtsRepeatCount"),
                  m_playbackPresentationPtsRepeatCount.load(std::memory_order_relaxed));
    values.insert(QStringLiteral("presentationPtsReverseCount"),
                  m_playbackPresentationPtsReverseCount.load(std::memory_order_relaxed));
    values.insert(QStringLiteral("presentationLatestDecodedPtsUs"),
                  m_playbackLatestDecodedPtsUs.load(std::memory_order_relaxed));
    values.insert(QStringLiteral("presentationLastPtsAtSwapUs"),
                  m_playbackPresentationLastPtsUs.load(std::memory_order_relaxed));
    values.insert(QStringLiteral("surfaceTransitionCount"), m_videoSurfaceTransitionCount);
    values.insert(QStringLiteral("surfaceLastTransition"), m_videoSurfaceLastTransition);
    values.insert(QStringLiteral("surfaceLastTransitionAgeMs"),
                  m_videoSurfaceLastTransitionMs >= 0 && m_videoSurfaceEventClock.isValid()
                      ? m_videoSurfaceEventClock.elapsed() - m_videoSurfaceLastTransitionMs : -1);
    values.insert(QStringLiteral("surfaceLastSize"),
                  QStringLiteral("%1 × %2").arg(m_videoSurfaceLastWidth)
                      .arg(m_videoSurfaceLastHeight));
    values.insert(QStringLiteral("frameRate"), m_playbackDiagnosticFrameRate);
    values.insert(QStringLiteral("arrivalGapAverageMs"),
                  m_playbackDiagnosticArrivalGapAverageMs);
    values.insert(QStringLiteral("arrivalGapMaximumMs"),
                  m_playbackDiagnosticArrivalGapMaximumMs);
    values.insert(QStringLiteral("ptsGapAverageUs"),
                  m_playbackDiagnosticPtsGapAverageUs);
    values.insert(QStringLiteral("ptsGapMaximumUs"),
                  m_playbackDiagnosticPtsGapMaximumUs);
    values.insert(QStringLiteral("ptsDiscontinuities"),
                  m_playbackDiagnosticPtsDiscontinuities);
    values.insert(QStringLiteral("frameWidth"), m_playbackDiagnosticFrameWidth);
    values.insert(QStringLiteral("frameHeight"), m_playbackDiagnosticFrameHeight);
    values.insert(QStringLiteral("frameHandleType"), m_playbackDiagnosticFrameHandleType);
    values.insert(QStringLiteral("framePixelFormat"), m_playbackDiagnosticPixelFormat);
    values.insert(QStringLiteral("playerState"),
                  m_playbackPlayer ? static_cast<int>(m_playbackPlayer->state()) : -1);
    values.insert(QStringLiteral("mediaStatus"),
                  m_playbackPlayer ? static_cast<int>(m_playbackPlayer->mediaStatus()) : -1);
    values.insert(QStringLiteral("positionMs"),
                  m_playbackPlayer ? m_playbackPlayer->position() : 0);
    values.insert(QStringLiteral("durationMs"),
                  m_playbackPlayer ? m_playbackPlayer->duration() : 0);
    values.insert(QStringLiteral("enabled"), m_playbackDiagnosticsEnabled);
    return values;
}

QMediaPlayer *VaultManager::playbackPlayer() const { return m_playbackPlayer; }
QObject *VaultManager::playbackVideoSource() const { return m_playbackVideoSource; }
QMediaPlayer *VaultManager::previewPlayer() const { return m_videoPlayer; }
QObject *VaultManager::previewVideoSource() const { return m_previewVideoSource; }

void VaultManager::setError(const QString &message)
{
    // An identical non-empty message still represents a new failed attempt.
    // Emit it again so the UI can restart its transient notification timer.
    if (message.isEmpty() && m_lastError.isEmpty())
        return;
    m_lastError = message;
    emit lastErrorChanged();
}

void VaultManager::clearError()
{
    setError(QString());
}

/**
 * Rename only the non-secret label shown in the locked vault picker.
 * The encrypted index and its authoritative vault name are never opened
 * or modified by this operation.
 */
bool VaultManager::renameVaultDisplayName(const QString &vaultId,
                                          const QString &displayName)
{
    clearError();
    const QString cleanName = displayName.trimmed();
    if (isUnlocked()) {
        setError(QStringLiteral("Lock the active vault before changing a display name."));
        return false;
    }
    if (!isValidVaultId(vaultId) || !m_availableVaultIds.contains(vaultId)) {
        setError(QStringLiteral("Select a valid vault to rename."));
        return false;
    }
    if (cleanName.isEmpty() || cleanName.size() > 80) {
        setError(QStringLiteral("Choose a display name between 1 and 80 characters."));
        return false;
    }

    const QString vaultPath = vaultPathForId(vaultId);
    const QFileInfo vaultInfo(vaultPath);
    const QFileInfo rootInfo(vaultInfo.absolutePath());
    if (!externalVaultPathAvailable(vaultPath)) {
        refreshVaults();
        setError(QStringLiteral("The storage containing this vault is unavailable."));
        return false;
    }
    if (vaultPath.isEmpty() || rootInfo.isSymLink() || !rootInfo.isDir() ||
        vaultInfo.isSymLink() || !vaultInfo.isDir()) {
        setError(QStringLiteral("The selected vault storage path is invalid."));
        return false;
    }

    const QString envelopePath = QDir(vaultPath).filePath(QStringLiteral("vault.envelope"));
    const QFileInfo envelopeInfo(envelopePath);
    if (envelopeInfo.isSymLink() || !envelopeInfo.isFile() ||
        envelopeInfo.size() <= 0 || envelopeInfo.size() > MaximumEnvelopeBytes) {
        setError(QStringLiteral("The selected vault envelope is invalid."));
        return false;
    }

    const QString infoPath = QDir(vaultPath).filePath(VaultInfoFileName);
    const QFileInfo existingInfo(infoPath);
    if (existingInfo.exists() &&
        (existingInfo.isSymLink() || !existingInfo.isFile())) {
        setError(QStringLiteral("The vault display information file is invalid."));
        return false;
    }

    // Serialize metadata changes with all other vault storage operations.
    QLockFile lock(vaultPath + QStringLiteral(".lock"));
    lock.setStaleLockTime(30000);
    if (!lock.tryLock(5000)) {
        setError(QStringLiteral("The vault is busy or its storage lock is unavailable."));
        return false;
    }

    QString existingName;
    QString existingColor = DefaultVaultHeaderColor;
    readVaultInfo(infoPath, &existingName, &existingColor);

    QString error;
    if (!writeVaultInfo(infoPath, cleanName, &error, existingColor)) {
        setError(error);
        return false;
    }
    if (!refreshVaults())
        return false;
    return true;
}

bool VaultManager::setVaultHeaderColor(const QString &vaultId, const QString &color)
{
    clearError();
    static const QRegularExpression validColor(QStringLiteral("^#[0-9A-Fa-f]{6}$"));
    if (!validColor.match(color).hasMatch()) {
        setError(QStringLiteral("Choose a valid six-digit colour."));
        return false;
    }
    if (isUnlocked()) {
        setError(QStringLiteral("Lock the active vault before changing its header colour."));
        return false;
    }
    if (!isValidVaultId(vaultId) || !m_availableVaultIds.contains(vaultId)) {
        setError(QStringLiteral("Select a valid vault to change its colour."));
        return false;
    }

    const QString vaultPath = vaultPathForId(vaultId);
    const QFileInfo vaultInfo(vaultPath);
    const QFileInfo rootInfo(vaultInfo.absolutePath());
    if (!externalVaultPathAvailable(vaultPath)) {
        refreshVaults();
        setError(QStringLiteral("The storage containing this vault is unavailable."));
        return false;
    }
    if (vaultPath.isEmpty() || rootInfo.isSymLink() || !rootInfo.isDir() ||
        vaultInfo.isSymLink() || !vaultInfo.isDir()) {
        setError(QStringLiteral("The selected vault storage path is invalid."));
        return false;
    }

    const QString envelopePath = QDir(vaultPath).filePath(QStringLiteral("vault.envelope"));
    const QFileInfo envelopeInfo(envelopePath);
    if (envelopeInfo.isSymLink() || !envelopeInfo.isFile() ||
        envelopeInfo.size() <= 0 || envelopeInfo.size() > MaximumEnvelopeBytes) {
        setError(QStringLiteral("The selected vault envelope is invalid."));
        return false;
    }

    const QString infoPath = QDir(vaultPath).filePath(VaultInfoFileName);
    const QFileInfo existingInfo(infoPath);
    if (existingInfo.isSymLink() || !existingInfo.isFile()) {
        setError(QStringLiteral("The vault display information file is unavailable. Unlock this vault once, then try again."));
        return false;
    }

    // Serialize public metadata updates with the same per-vault lock used by rename.
    QLockFile lock(vaultPath + QStringLiteral(".lock"));
    lock.setStaleLockTime(30000);
    if (!lock.tryLock(5000)) {
        setError(QStringLiteral("The vault is busy or its storage lock is unavailable."));
        return false;
    }

    QString displayName;
    QString existingColor = DefaultVaultHeaderColor;
    if (!readVaultInfo(infoPath, &displayName, &existingColor)) {
        setError(QStringLiteral("The vault display information is invalid."));
        return false;
    }
    QString error;
    if (!writeVaultInfo(infoPath, displayName, &error, color.toUpper())) {
        setError(error);
        return false;
    }
    return refreshVaults();
}

bool VaultManager::refreshVaults()
{
    clearError();
    if (m_dataDirectory.isEmpty()) {
        setError(QStringLiteral("The application data directory is unavailable."));
        return false;
    }

    QStringList discovered;
    QStringList discoveredNames;
    QStringList discoveredColors;
    QHash<QString, QString> paths;
    QStringList roots;
    roots.append(QDir(m_dataDirectory).filePath(QStringLiteral("vaults")));

    // An unavailable removable volume is skipped, never replaced by an
    // internal path. Its saved location remains configured for reconnection.
    if (!m_externalVaultDirectory.isEmpty()) {
        const QString storageRoot = removableMountRoot(m_externalVaultDirectory);
        const QString canonicalDirectory =
            QFileInfo(m_externalVaultDirectory).canonicalFilePath();
        if (!storageRoot.isEmpty() && !canonicalDirectory.isEmpty() &&
            (canonicalDirectory == storageRoot ||
             canonicalDirectory.startsWith(storageRoot + QLatin1Char('/'))) &&
            QFileInfo(m_externalVaultDirectory).isDir() &&
            !QFileInfo(m_externalVaultDirectory).isSymLink())
            roots.append(QDir(m_externalVaultDirectory).filePath(QStringLiteral("vaults")));
    }

    for (const QString &vaultsPath : roots) {
        const QFileInfo rootInfo(vaultsPath);
        if (!rootInfo.exists())
            continue;
        if (rootInfo.isSymLink() || !rootInfo.isDir())
            continue;

        const QDir directory(vaultsPath);
        const QStringList names = directory.entryList(
            QDir::Dirs | QDir::NoDotAndDotDot | QDir::Hidden | QDir::NoSymLinks,
            QDir::Name);
        for (const QString &name : names) {
            if (!isValidVaultId(name) || paths.contains(name))
                continue;
            const QFileInfo vaultInfo(directory.filePath(name));
            if (vaultInfo.isSymLink() || !vaultInfo.isDir())
                continue;
            const QFileInfo envelopeInfo(directory.filePath(
                name + QStringLiteral("/vault.envelope")));
            if (envelopeInfo.isSymLink() || !envelopeInfo.isFile() ||
                envelopeInfo.size() <= 0 || envelopeInfo.size() > MaximumEnvelopeBytes)
                continue;

            QString displayName;
            QString headerColor = DefaultVaultHeaderColor;
            if (!readVaultInfo(directory.filePath(
                    name + QLatin1Char('/') + VaultInfoFileName),
                    &displayName, &headerColor))
                displayName = QStringLiteral("Unnamed vault");
            discovered.append(name);
            discoveredNames.append(displayName);
            discoveredColors.append(headerColor);
            paths.insert(name, directory.filePath(name));
        }
    }

    m_vaultPaths = paths;
    if (m_availableVaultIds != discovered ||
        m_availableVaultNames != discoveredNames ||
        m_availableVaultColors != discoveredColors) {
        m_availableVaultIds = discovered;
        m_availableVaultNames = discoveredNames;
        m_availableVaultColors = discoveredColors;
        emit vaultListChanged();
    }
    m_externalStorageAvailable = externalStorageMounted();
    return true;
}

bool VaultManager::unlockVaultWithPassword(const QString &vaultId,
                                           const QString &password)
{
    return unlockVault(vaultId, password, false);
}

bool VaultManager::unlockVaultWithRecoveryKey(const QString &vaultId,
                                              const QString &recoveryKey)
{
    return unlockVault(vaultId, recoveryKey, true);
}

/**
 * Unlock only after validating the selected ID, envelope, wrapped master key,
 * and authenticated encrypted index. No partially opened vault is published.
 */
bool VaultManager::unlockVault(const QString &vaultId, QString credential,
                               bool useRecoveryKey)
{
    const ScopedQStringWiper wipeCredential(&credential);
    clearError();
    if (isUnlocked()) {
        setError(QStringLiteral("Lock the current vault before opening another."));
        return false;
    }
    if (!isValidVaultId(vaultId) || credential.isEmpty()) {
        setError(QStringLiteral("Select a valid vault and enter its credential."));
        return false;
    }

    const QString vaultPath = vaultPathForId(vaultId);
    const QFileInfo vaultInfo(vaultPath);
    if (vaultPath.isEmpty() || vaultInfo.isSymLink() || !vaultInfo.isDir()) {
        setError(QStringLiteral("The selected vault could not be found. Reconnect its storage device and refresh the vault list."));
        return false;
    }
    if (!m_externalVaultDirectory.isEmpty() &&
        vaultPath.startsWith(QDir(m_externalVaultDirectory).filePath(QStringLiteral("vaults")) +
                             QLatin1Char('/'))) {
        const QString storageRoot = removableMountRoot(m_externalVaultDirectory);
        const QString externalPath = QFileInfo(m_externalVaultDirectory).canonicalFilePath();
        if (storageRoot.isEmpty() || externalPath.isEmpty() ||
            (externalPath != storageRoot &&
             !externalPath.startsWith(storageRoot + QLatin1Char('/')))) {
            setError(QStringLiteral("The SD card containing this vault is unavailable. Reconnect it before unlocking."));
            return false;
        }
    }

    QJsonObject envelope;
    QString error;
    if (!readEnvelope(QDir(vaultPath).filePath(QStringLiteral("vault.envelope")),
                      &envelope, &error)) {
        setError(error);
        return false;
    }

    // The envelope's authenticated vault ID must match its directory name.
    const QByteArray envelopeId = QByteArray::fromBase64(
        envelope.value(QStringLiteral("vault_id")).toString().toLatin1());
    if (envelopeId.size() != 16 ||
        QString::fromLatin1(envelopeId.toHex()) != vaultId) {
        setError(QStringLiteral("The vault identifier does not match its key envelope."));
        return false;
    }

    SecureKey unlockedKey;
    const bool keyOpened = useRecoveryKey
        ? CryptoManager::unlockWithRecoveryKey(credential, envelope, &unlockedKey, &error)
        : CryptoManager::unlockWithPassword(credential, envelope, &unlockedKey, &error);
    if (!keyOpened) {
        setError(error.isEmpty()
            ? QStringLiteral("The vault could not be unlocked.")
            : error);
        return false;
    }

    std::unique_ptr<VaultStorage> storage(new VaultStorage(vaultPath));
    QString vaultName;
    if (!storage->openExisting(unlockedKey, &error) ||
        !storage->readVaultName(unlockedKey, &vaultName, &error)) {
        unlockedKey.clear();
        setError(error.isEmpty()
            ? QStringLiteral("The encrypted vault index could not be opened.")
            : error);
        return false;
    }

    // Older vaults created before vault.info existed are upgraded lazily.
    // The encrypted index is authoritative; this merely refreshes its public
    // display-name copy for the locked vault picker on the next launch.
    const QString publicInfoPath = QDir(vaultPath).filePath(VaultInfoFileName);
    if (!QFileInfo::exists(publicInfoPath)) {
        QString metadataError;
        writeVaultInfo(publicInfoPath, vaultName, &metadataError);
    }

    // Capture the filesystem identity for removable vaults. This prevents a
    // different card mounted at the same /media pathname from being treated
    // as the original vault device after a removal/replacement.
    const QString configuredVaultRoot = m_externalVaultDirectory.isEmpty()
        ? QString()
        : QDir(m_externalVaultDirectory).filePath(QStringLiteral("vaults"));
    const bool usesExternalStorage = !configuredVaultRoot.isEmpty() &&
        vaultPath.startsWith(configuredVaultRoot + QLatin1Char('/'));
    struct stat activeStorageStat {};
    if (usesExternalStorage &&
        ::stat(QFile::encodeName(vaultPath).constData(), &activeStorageStat) != 0) {
        unlockedKey.clear();
        setError(QStringLiteral("The SD card became unavailable while the vault was opening. Reconnect it and try again."));
        return false;
    }

    // Commit the unlocked state only after the key and encrypted index verify.
    // The encrypted index remains authoritative for the actual vault name.
    m_masterKey = std::move(unlockedKey);
    m_activeStorage = std::move(storage);
    m_activeVaultId = vaultId;
    m_activeVaultName = vaultName;
    m_activeVaultPath = vaultPath;
    m_activeVaultUsesExternalStorage = usesExternalStorage;
    m_activeStorageDevice = usesExternalStorage
        ? static_cast<quint64>(activeStorageStat.st_dev) : 0;
    emit unlockedChanged();
    emit activeVaultChanged();
    refreshFiles();
    return isUnlocked();
}

bool VaultManager::createVault(const QString &name,
                               const QString &password,
                               const QString &passwordConfirmation)
{
    clearError();

    // Keep private working copies so they can be overwritten on every return
    // path. The original QML-owned values may still have independent copies.
    QString passwordCopy = password;
    QString confirmationCopy = passwordConfirmation;
    const ScopedQStringWiper wipePassword(&passwordCopy);
    const ScopedQStringWiper wipeConfirmation(&confirmationCopy);

    const QString cleanName = name.trimmed();
    if (cleanName.isEmpty() || cleanName.size() > 80) {
        setError(QStringLiteral("Choose a vault name between 1 and 80 characters."));
        return false;
    }
    // This policy applies only to new passwords. Existing vaults remain
    // unlockable with their original credentials.
    if (passwordCopy.size() < 6 || passwordCopy.size() > 1024) {
        setError(QStringLiteral("Choose a vault password with at least 6 characters."));
        return false;
    }
    if (passwordCopy != confirmationCopy) {
        setError(QStringLiteral("The password confirmation does not match."));
        return false;
    }
    if (isUnlocked()) {
        setError(QStringLiteral("Lock the current vault before creating another."));
        return false;
    }
    if (m_dataDirectory.isEmpty()) {
        setError(QStringLiteral("The application data directory is unavailable."));
        return false;
    }

    const bool useExternal = !m_externalVaultDirectory.isEmpty();
    const QString vaultsPath = useExternal
        ? QDir(m_externalVaultDirectory).filePath(QStringLiteral("vaults"))
        : QDir(m_dataDirectory).filePath(QStringLiteral("vaults"));
    if (useExternal) {
        const QString storageRoot = removableMountRoot(m_externalVaultDirectory);
        const QString externalPath = QFileInfo(m_externalVaultDirectory).canonicalFilePath();
        if (storageRoot.isEmpty() || externalPath.isEmpty() ||
            !QFileInfo(externalPath).isDir() ||
            (externalPath != storageRoot &&
             !externalPath.startsWith(storageRoot + QLatin1Char('/')))) {
            setError(QStringLiteral("The configured SD card is unavailable. Reconnect it or choose another location."));
            return false;
        }
    }
    QString error;
    if (useExternal) {
        if (!QDir().mkpath(vaultsPath)) {
            setError(QStringLiteral("Could not create the external vault directory."));
            return false;
        }
    } else if (!makePrivateDirectory(vaultsPath, &error)) {
        setError(error);
        return false;
    }

    QJsonObject envelope;
    QString recovery;
    SecureKey newMasterKey;
    if (!CryptoManager::createVault(passwordCopy, &envelope, &recovery,
                                     &error, &newMasterKey)) {
        setError(error);
        return false;
    }

    // Derive the on-disk directory name from the random vault ID, not from
    // the user-visible name. The name is duplicated in vault.info for display
    // while locked; the encrypted index remains authoritative after unlock.
    const auto wipeRecovery = [&recovery]() {
        recovery.fill(QChar(0));
        recovery.clear();
    };
    const QByteArray vaultIdBytes = QByteArray::fromBase64(
        envelope.value(QStringLiteral("vault_id")).toString().toLatin1());
    if (vaultIdBytes.size() != 16) {
        wipeRecovery();
        newMasterKey.clear();
        setError(QStringLiteral("The generated vault identifier is invalid."));
        return false;
    }
    const QString vaultId = QString::fromLatin1(vaultIdBytes.toHex());
    const QString finalPath = QDir(vaultsPath).filePath(vaultId);
    if (QFileInfo::exists(finalPath)) {
        wipeRecovery();
        newMasterKey.clear();
        setError(QStringLiteral("A vault with this identifier already exists. Please try again."));
        return false;
    }

    const QString stagingName = QStringLiteral(".creating-") +
        QUuid::createUuid().toString(QUuid::WithoutBraces);
    const QString stagingPath = QDir(vaultsPath).filePath(stagingName);
    if (!makePrivateDirectory(stagingPath, &error)) {
        wipeRecovery();
        newMasterKey.clear();
        setError(error);
        return false;
    }

    VaultStorage stagingStorage(stagingPath);
    if (!stagingStorage.createNew(newMasterKey, cleanName, &error) ||
        !writeEnvelope(QDir(stagingPath).filePath(QStringLiteral("vault.envelope")),
                       envelope, &error) ||
        !writeVaultInfo(QDir(stagingPath).filePath(VaultInfoFileName),
                        cleanName, &error)) {
        QDir(stagingPath).removeRecursively();
        QFile::remove(stagingPath + QStringLiteral(".lock"));
        wipeRecovery();
        newMasterKey.clear();
        setError(error);
        return false;
    }

    // Both paths are under the same private directory, so this publishes the
    // fully initialized vault atomically instead of exposing a partial vault.
    if (!QDir(vaultsPath).rename(stagingName, vaultId)) {
        QDir(stagingPath).removeRecursively();
        QFile::remove(stagingPath + QStringLiteral(".lock"));
        wipeRecovery();
        newMasterKey.clear();
        setError(QStringLiteral("Could not finalize the new vault directory."));
        return false;
    }

    struct stat activeStorageStat {};
    if (useExternal &&
        (::stat(QFile::encodeName(finalPath).constData(), &activeStorageStat) != 0 ||
         !externalStorageMounted())) {
        setError(QStringLiteral("The SD card became unavailable while the vault was being created. Reconnect it and refresh the vault list."));
        return false;
    }

    m_masterKey = std::move(newMasterKey);
    m_activeStorage.reset(new VaultStorage(finalPath));
    m_activeVaultId = vaultId;
    m_activeVaultName = cleanName;
    m_activeVaultPath = finalPath;
    m_activeVaultUsesExternalStorage = useExternal;
    m_activeStorageDevice = useExternal
        ? static_cast<quint64>(activeStorageStat.st_dev) : 0;
    m_recoveryKey = recovery;
    wipeRecovery();

    // Keep the locked-vault picker synchronized with newly created vaults.
    refreshVaults();
    emit unlockedChanged();
    emit activeVaultChanged();
    emit recoveryKeyChanged();
    refreshFiles();
    if (!isUnlocked())
        return false;
    emit vaultCreated();
    return true;
}


/**
 * Refresh the QML-facing list of decrypted file metadata. The storage layer
 * authenticates the encrypted index before returning any names or metadata.
 */
QString VaultManager::previewImage(const QString &fileId)
{
    if (!ensureActiveStorageAvailable() || !isUnlocked() || !m_activeStorage || fileId.isEmpty())
        return QString();

    // Only photo entries are decoded as images. Video data is never passed to
    // an image decoder and remains encrypted until a dedicated video-frame
    // preview path is available.
    bool isPhoto = false;
    for (const QVariant &value : m_files) {
        const QVariantMap item = value.toMap();
        if (item.value(QStringLiteral("id")).toString() == fileId) {
            isPhoto = item.value(QStringLiteral("category")).toString()
                .compare(QStringLiteral("Photos"), Qt::CaseInsensitive) == 0;
            break;
        }
    }
    if (!isPhoto)
        return QString();

    QByteArray plaintext;
    QString error;
    if (!m_activeStorage->readFileToMemory(m_masterKey, fileId, &plaintext, &error)) {
        setError(error);
        return QString();
    }

    QImage image = QImage::fromData(plaintext);
    if (!plaintext.isEmpty())
        sodium_memzero(plaintext.data(), static_cast<size_t>(plaintext.size()));
    plaintext.clear();

    if (image.isNull())
        return QString();

    // Bound memory use and avoid retaining a full-resolution decoded source.
    const QImage thumbnail = image.scaled(320, 320, Qt::KeepAspectRatio,
                                          Qt::SmoothTransformation);
    image = QImage();
    QByteArray encoded;
    QBuffer buffer(&encoded);
    if (!buffer.open(QIODevice::WriteOnly) ||
        !thumbnail.save(&buffer, "JPG", 78))
        return QString();

    const QString dataUrl = QStringLiteral("data:image/jpeg;base64,")
        + QString::fromLatin1(encoded.toBase64());
    if (!encoded.isEmpty())
        sodium_memzero(encoded.data(), static_cast<size_t>(encoded.size()));
    encoded.clear();
    return dataUrl;
}


/**
 * Render a small first-page preview for PDFs and supported text documents.
 *
 * The source is decrypted only into memory, parser resources are short-lived,
 * and the resulting thumbnail is deliberately small for the file grid.
 * HTML is rendered through SafeTextDocument, which blocks external resources.
 */
QString VaultManager::previewDocument(const QString &fileId)
{
    if (!ensureActiveStorageAvailable() || !isUnlocked() ||
        !m_activeStorage || fileId.isEmpty())
        return QString();

    QString fileName;
    QString mimeType;
    qint64 sourceSize = -1;
    bool found = false;
    for (const QVariant &value : m_files) {
        const QVariantMap item = value.toMap();
        if (item.value(QStringLiteral("id")).toString() != fileId)
            continue;
        found = true;
        fileName = item.value(QStringLiteral("name")).toString();
        mimeType = item.value(QStringLiteral("mimeType")).toString();
        sourceSize = item.value(QStringLiteral("size")).toLongLong();
        break;
    }
    if (!found)
        return QString();

    const QString suffix = QFileInfo(fileName).suffix().toLower();
    const bool isPdf = mimeType.compare(QStringLiteral("application/pdf"),
                                        Qt::CaseInsensitive) == 0 ||
                       suffix == QStringLiteral("pdf");
    static const QSet<QString> textSuffixes = {
        QStringLiteral("txt"), QStringLiteral("text"), QStringLiteral("log"),
        QStringLiteral("md"), QStringLiteral("markdown"), QStringLiteral("csv"),
        QStringLiteral("tsv"), QStringLiteral("json"), QStringLiteral("xml"),
        QStringLiteral("yaml"), QStringLiteral("yml"), QStringLiteral("ini"),
        QStringLiteral("conf"), QStringLiteral("cfg"), QStringLiteral("html"),
        QStringLiteral("htm"), QStringLiteral("css"), QStringLiteral("js"),
        QStringLiteral("qml"), QStringLiteral("sh"), QStringLiteral("py"),
        QStringLiteral("c"), QStringLiteral("h"), QStringLiteral("cpp"),
        QStringLiteral("hpp"), QStringLiteral("rs"), QStringLiteral("sql"),
        QStringLiteral("toml")
    };
    const bool isText = mimeType.startsWith(QStringLiteral("text/"),
                                             Qt::CaseInsensitive) ||
        mimeType.compare(QStringLiteral("application/json"), Qt::CaseInsensitive) == 0 ||
        mimeType.compare(QStringLiteral("application/xml"), Qt::CaseInsensitive) == 0 ||
        mimeType.compare(QStringLiteral("application/javascript"), Qt::CaseInsensitive) == 0 ||
        textSuffixes.contains(suffix);
    if (!isPdf && !isText)
        return QString();

    const qint64 maximumSize = isPdf ? MaximumPdfBytes : MaximumTextDocumentBytes;
    if (sourceSize <= 0 || sourceSize > maximumSize)
        return QString();

    QByteArray plaintext;
    QString error;
    if (!m_activeStorage->readFileToMemory(m_masterKey, fileId, &plaintext, &error)) {
        qWarning() << "Stronghold: document preview decryption failed:" << error;
        return QString();
    }

    QImage thumbnail;
    if (isPdf) {
        // Do not hand arbitrary content to Poppler unless its PDF signature is present.
        if (plaintext.left(1024).indexOf("%PDF-") >= 0) {
            std::unique_ptr<Poppler::Document> document(
                Poppler::Document::loadFromData(plaintext));
            if (document && !document->isLocked() && document->numPages() > 0) {
                std::unique_ptr<Poppler::Page> page(document->page(0));
                if (page) {
                    const QSizeF points = page->pageSizeF();
                    if (std::isfinite(points.width()) && std::isfinite(points.height()) &&
                        points.width() > 0.0 && points.height() > 0.0) {
                        double dpi = 48.0;
                        const double longest = qMax(points.width(), points.height());
                        dpi = qMin(dpi, 1024.0 * 72.0 / longest);
                        const double pixelBudgetDpi = std::sqrt(
                            2.0 * 1024.0 * 1024.0 * 72.0 * 72.0 /
                            (points.width() * points.height()));
                        dpi = qMin(dpi, pixelBudgetDpi);
                        if (dpi >= 12.0) {
                            QImage pageImage = page->renderToImage(dpi, dpi);
                            if (!pageImage.isNull())
                                thumbnail = pageImage.scaled(
                                    320, 400, Qt::KeepAspectRatio,
                                    Qt::SmoothTransformation);
                            if (!pageImage.isNull())
                                sodium_memzero(pageImage.bits(),
                                    static_cast<size_t>(pageImage.sizeInBytes()));
                        }
                    }
                }
            }
        }
    } else {
        QString decoded;
        const bool hasUtf16Bom = plaintext.size() >= 2 &&
            ((static_cast<unsigned char>(plaintext.at(0)) == 0xFF &&
              static_cast<unsigned char>(plaintext.at(1)) == 0xFE) ||
             (static_cast<unsigned char>(plaintext.at(0)) == 0xFE &&
              static_cast<unsigned char>(plaintext.at(1)) == 0xFF));
        if (hasUtf16Bom) {
            QTextCodec *utf16 = QTextCodec::codecForName("UTF-16");
            decoded = utf16 ? utf16->toUnicode(plaintext) :
                QString::fromUtf8(plaintext.constData(), plaintext.size());
        } else {
            decoded = QString::fromUtf8(plaintext.constData(), plaintext.size());
            if (!decoded.isEmpty() && decoded.at(0) == QChar(0xFEFF))
                decoded.remove(0, 1);
        }

        SafeTextDocument document;
        document.setDocumentMargin(28.0);
        QFont documentFont(QStringLiteral("Noto Sans"));
        documentFont.setPointSize(10);
        document.setDefaultFont(documentFont);
        document.setPageSize(QSizeF(TextDocumentPageWidth, TextDocumentPageHeight));
        if (suffix == QStringLiteral("html") || suffix == QStringLiteral("htm") ||
            mimeType.compare(QStringLiteral("text/html"), Qt::CaseInsensitive) == 0)
            document.setHtml(decoded);
        else
            document.setPlainText(decoded);
        decoded.fill(QChar(0));
        decoded.clear();

        QImage pageImage(TextDocumentPageWidth, TextDocumentPageHeight,
                         QImage::Format_ARGB32_Premultiplied);
        if (!pageImage.isNull()) {
            pageImage.fill(Qt::white);
            QPainter painter(&pageImage);
            painter.setRenderHint(QPainter::TextAntialiasing, true);
            document.drawContents(&painter, QRectF(0, 0,
                TextDocumentPageWidth, TextDocumentPageHeight));
            painter.end();
            thumbnail = pageImage.scaled(320, 400, Qt::KeepAspectRatio,
                                         Qt::SmoothTransformation);
            sodium_memzero(pageImage.bits(),
                           static_cast<size_t>(pageImage.sizeInBytes()));
        }
        document.clear();
    }

    if (!plaintext.isEmpty())
        sodium_memzero(plaintext.data(), static_cast<size_t>(plaintext.size()));
    plaintext.clear();

    if (thumbnail.isNull())
        return QString();

    QByteArray encoded;
    QBuffer output(&encoded);
    if (!output.open(QIODevice::WriteOnly) || !thumbnail.save(&output, "JPG", 72))
        return QString();
    sodium_memzero(thumbnail.bits(), static_cast<size_t>(thumbnail.sizeInBytes()));
    thumbnail = QImage();

    const QString dataUrl = QStringLiteral("data:image/jpeg;base64,")
        + QString::fromLatin1(encoded.toBase64());
    if (!encoded.isEmpty())
        sodium_memzero(encoded.data(), static_cast<size_t>(encoded.size()));
    encoded.clear();
    return dataUrl;
}

QString VaultManager::viewImage(const QString &fileId)
{
    clearError();
    if (!ensureActiveStorageAvailable())
        return QString();
    if (!isUnlocked() || !m_activeStorage || fileId.isEmpty()) {
        setError(QStringLiteral("Unlock a vault before viewing images."));
        return QString();
    }

    qint64 sourceSize = -1;
    bool found = false;
    for (const QVariant &value : m_files) {
        const QVariantMap item = value.toMap();
        if (item.value(QStringLiteral("id")).toString() != fileId)
            continue;
        found = true;
        sourceSize = item.value(QStringLiteral("size")).toLongLong();
        break;
    }

    if (!found) {
        setError(QStringLiteral("The selected image is not in this vault."));
        return QString();
    }
    if (sourceSize <= 0 || sourceSize > MaximumImageViewBytes) {
        setError(QStringLiteral("This image is too large to open safely in memory (maximum 32 MiB)."));
        return QString();
    }

    QByteArray plaintext;
    QString error;
    if (!m_activeStorage->readFileToMemory(m_masterKey, fileId, &plaintext, &error)) {
        setError(error);
        return QString();
    }

    // Detect the actual encoded image format from its bytes rather than
    // trusting imported MIME metadata, which can be generic or inconsistent.
    // QImageReader keeps SVG and non-image payloads out of this raster viewer.
    QBuffer sourceBuffer(&plaintext);
    QByteArray imageFormat;
    if (sourceBuffer.open(QIODevice::ReadOnly)) {
        QImageReader reader(&sourceBuffer);
        if (reader.canRead())
            imageFormat = reader.format().toLower();
    }

    QString detectedMimeType;
    if (imageFormat == "jpg" || imageFormat == "jpeg")
        detectedMimeType = QStringLiteral("image/jpeg");
    else if (imageFormat == "png")
        detectedMimeType = QStringLiteral("image/png");
    else if (imageFormat == "gif")
        detectedMimeType = QStringLiteral("image/gif");
    else if (imageFormat == "webp")
        detectedMimeType = QStringLiteral("image/webp");
    else if (imageFormat == "bmp")
        detectedMimeType = QStringLiteral("image/bmp");
    else if (imageFormat == "tif" || imageFormat == "tiff")
        detectedMimeType = QStringLiteral("image/tiff");
    else if (imageFormat == "ico")
        detectedMimeType = QStringLiteral("image/x-icon");

    if (detectedMimeType.isEmpty()) {
        if (!plaintext.isEmpty())
            sodium_memzero(plaintext.data(), static_cast<size_t>(plaintext.size()));
        plaintext.clear();
        setError(QStringLiteral("This file is not a supported raster image or its image decoder is unavailable."));
        return QString();
    }

    // The viewer receives an in-memory data URL only. No decrypted file is
    // written to disk; both byte buffers are overwritten before this returns.
    QByteArray encoded = plaintext.toBase64();
    if (!plaintext.isEmpty())
        sodium_memzero(plaintext.data(), static_cast<size_t>(plaintext.size()));
    plaintext.clear();

    const QString dataUrl = QStringLiteral("data:") + detectedMimeType
        + QStringLiteral(";base64,") + QString::fromLatin1(encoded);
    if (!encoded.isEmpty())
        sodium_memzero(encoded.data(), static_cast<size_t>(encoded.size()));
    encoded.clear();
    return dataUrl;
}


int VaultManager::openPdf(const QString &fileId)
{
    clearError();
    if (!ensureActiveStorageAvailable())
        return 0;
    if (!isUnlocked() || !m_activeStorage || fileId.isEmpty()) {
        setError(QStringLiteral("Unlock a vault before opening a PDF."));
        return 0;
    }

    // Only one document is kept open at a time. Replacing it first releases
    // the previous Poppler document and any renderer-side cached page data.
    closeTextDocumentInternal();
    closePdfDocument();

    qint64 sourceSize = -1;
    bool isPdfEntry = false;
    for (const QVariant &value : m_files) {
        const QVariantMap item = value.toMap();
        if (item.value(QStringLiteral("id")).toString() != fileId)
            continue;
        const QString mimeType = item.value(QStringLiteral("mimeType")).toString();
        const QString fileName = item.value(QStringLiteral("name")).toString();
        isPdfEntry = mimeType.compare(QStringLiteral("application/pdf"),
                                      Qt::CaseInsensitive) == 0 ||
                     fileName.endsWith(QStringLiteral(".pdf"), Qt::CaseInsensitive);
        sourceSize = item.value(QStringLiteral("size")).toLongLong();
        break;
    }

    if (!isPdfEntry) {
        setError(QStringLiteral("The selected item is not a PDF document."));
        return 0;
    }
    if (sourceSize <= 0 || sourceSize > MaximumPdfBytes) {
        setError(QStringLiteral("This PDF is empty or exceeds the 64 MiB in-memory viewing limit."));
        return 0;
    }

    QByteArray plaintext;
    QString error;
    if (!m_activeStorage->readFileToMemory(m_masterKey, fileId, &plaintext, &error)) {
        setError(error);
        return 0;
    }

    // Reject mislabeled content before passing it to the PDF parser. PDF
    // headers may legally follow a short prefix, so inspect the first 1 KiB.
    if (plaintext.left(1024).indexOf("%PDF-") < 0) {
        if (!plaintext.isEmpty())
            sodium_memzero(plaintext.data(), static_cast<size_t>(plaintext.size()));
        plaintext.clear();
        setError(QStringLiteral("The selected file does not contain a valid PDF header."));
        return 0;
    }

    Poppler::Document *document = Poppler::Document::loadFromData(plaintext);
    if (!plaintext.isEmpty())
        sodium_memzero(plaintext.data(), static_cast<size_t>(plaintext.size()));
    plaintext.clear();

    if (!document) {
        setError(QStringLiteral("Stronghold could not read this PDF."));
        return 0;
    }
    if (document->isLocked()) {
        delete document;
        setError(QStringLiteral("Password-protected PDFs are not supported yet."));
        return 0;
    }

    const int pageCount = document->numPages();
    if (pageCount <= 0 || pageCount > 100000) {
        delete document;
        setError(QStringLiteral("This PDF has an invalid or unsupported page count."));
        return 0;
    }

    m_pdfDocument = document;
    m_activePdfFileId = fileId;
    return pageCount;
}

QString VaultManager::renderPdfPage(int pageNumber, qreal scaleFactor)
{
    clearError();
    if (!ensureActiveStorageAvailable())
        return QString();
    if (!isUnlocked() || !m_pdfDocument || m_activePdfFileId.isEmpty()) {
        setError(QStringLiteral("Open a PDF before rendering a page."));
        return QString();
    }
    if (pageNumber < 0 || pageNumber >= m_pdfDocument->numPages()) {
        setError(QStringLiteral("The requested PDF page does not exist."));
        return QString();
    }

    std::unique_ptr<Poppler::Page> page(m_pdfDocument->page(pageNumber));
    if (!page) {
        setError(QStringLiteral("Could not read this PDF page."));
        return QString();
    }

    const QSizeF pagePoints = page->pageSizeF();
    if (!std::isfinite(pagePoints.width()) ||
        !std::isfinite(pagePoints.height()) ||
        pagePoints.width() <= 0.0 || pagePoints.height() <= 0.0) {
        setError(QStringLiteral("This PDF page has invalid dimensions."));
        return QString();
    }

    // Render at the requested zoom density instead of enlarging the original
    // 96-DPI bitmap. Clamp the request and retain strict page-size limits so
    // unusually large or malicious PDFs cannot trigger unbounded allocations.
    const double safeScale = std::isfinite(scaleFactor)
        ? qBound(1.0, static_cast<double>(scaleFactor), 5.0) : 1.0;
    double dpi = 96.0 * safeScale;
    const double longestPointEdge = qMax(pagePoints.width(), pagePoints.height());
    dpi = qMin(dpi, MaximumPdfPageDimension * 72.0 / longestPointEdge);
    const double pixelBudgetDpi = std::sqrt(
        static_cast<double>(MaximumPdfPagePixels) * 72.0 * 72.0 /
        (pagePoints.width() * pagePoints.height()));
    dpi = qMin(dpi, pixelBudgetDpi);
    if (dpi < 12.0) {
        setError(QStringLiteral("This PDF page is too large to render safely."));
        return QString();
    }

    QImage image = page->renderToImage(dpi, dpi);
    if (image.isNull()) {
        setError(QStringLiteral("Could not render this PDF page."));
        return QString();
    }

    QByteArray encoded;
    QBuffer output(&encoded);
    if (!output.open(QIODevice::WriteOnly) || !image.save(&output, "PNG")) {
        if (!image.isNull())
            sodium_memzero(image.bits(), static_cast<size_t>(image.sizeInBytes()));
        if (!encoded.isEmpty())
            sodium_memzero(encoded.data(), static_cast<size_t>(encoded.size()));
        encoded.clear();
        setError(QStringLiteral("Could not encode the rendered PDF page."));
        return QString();
    }

    // Best-effort cleanup of the raster and encoded page bytes. The QML image
    // provider and Qt may retain their own transient copies until the viewer
    // releases the data URL.
    if (!image.isNull())
        sodium_memzero(image.bits(), static_cast<size_t>(image.sizeInBytes()));
    image = QImage();
    QByteArray base64 = encoded.toBase64();
    const QString dataUrl = QStringLiteral("data:image/png;base64,")
        + QString::fromLatin1(base64);
    if (!base64.isEmpty())
        sodium_memzero(base64.data(), static_cast<size_t>(base64.size()));
    base64.clear();
    if (!encoded.isEmpty())
        sodium_memzero(encoded.data(), static_cast<size_t>(encoded.size()));
    encoded.clear();
    return dataUrl;
}

void VaultManager::closePdf()
{
    closePdfDocument();
}

void VaultManager::closePdfDocument()
{
    m_activePdfFileId.clear();
    if (m_pdfDocument) {
        delete m_pdfDocument;
        m_pdfDocument = nullptr;
    }
}


int VaultManager::openTextDocument(const QString &fileId)
{
    clearError();
    if (!ensureActiveStorageAvailable())
        return 0;
    if (!isUnlocked() || !m_activeStorage || fileId.isEmpty()) {
        setError(QStringLiteral("Unlock a vault before opening a text document."));
        return 0;
    }

    closePdfDocument();
    closeTextDocumentInternal();

    QString fileName;
    QString mimeType;
    qint64 sourceSize = -1;
    bool found = false;
    for (const QVariant &value : m_files) {
        const QVariantMap item = value.toMap();
        if (item.value(QStringLiteral("id")).toString() != fileId)
            continue;
        found = true;
        fileName = item.value(QStringLiteral("name")).toString();
        mimeType = item.value(QStringLiteral("mimeType")).toString();
        sourceSize = item.value(QStringLiteral("size")).toLongLong();
        break;
    }

    if (!found) {
        setError(QStringLiteral("The selected text document could not be found."));
        return 0;
    }

    const QString suffix = QFileInfo(fileName).suffix().toLower();
    static const QSet<QString> supportedSuffixes = {
        QStringLiteral("txt"), QStringLiteral("text"), QStringLiteral("log"),
        QStringLiteral("md"), QStringLiteral("markdown"), QStringLiteral("csv"),
        QStringLiteral("tsv"), QStringLiteral("json"), QStringLiteral("xml"),
        QStringLiteral("yaml"), QStringLiteral("yml"), QStringLiteral("ini"),
        QStringLiteral("conf"), QStringLiteral("cfg"), QStringLiteral("html"),
        QStringLiteral("htm"), QStringLiteral("css"), QStringLiteral("js"),
        QStringLiteral("qml"), QStringLiteral("sh"), QStringLiteral("py"),
        QStringLiteral("c"), QStringLiteral("h"), QStringLiteral("cpp"),
        QStringLiteral("hpp"), QStringLiteral("rs"), QStringLiteral("sql"),
        QStringLiteral("toml")
    };
    const bool supportedMime = mimeType.startsWith(QStringLiteral("text/"),
                                                     Qt::CaseInsensitive) ||
        mimeType.compare(QStringLiteral("application/json"), Qt::CaseInsensitive) == 0 ||
        mimeType.compare(QStringLiteral("application/xml"), Qt::CaseInsensitive) == 0 ||
        mimeType.compare(QStringLiteral("application/javascript"), Qt::CaseInsensitive) == 0;
    const bool isHtml = suffix == QStringLiteral("html") ||
                        suffix == QStringLiteral("htm") ||
                        mimeType.compare(QStringLiteral("text/html"),
                                         Qt::CaseInsensitive) == 0;

    if (!supportedSuffixes.contains(suffix) && !supportedMime) {
        setError(QStringLiteral("This file format is not supported by the text reader."));
        return 0;
    }
    if (sourceSize <= 0 || sourceSize > MaximumTextDocumentBytes) {
        setError(QStringLiteral("Text documents must be between 1 byte and 8 MiB to open."));
        return 0;
    }

    QByteArray plaintext;
    QString error;
    if (!m_activeStorage->readFileToMemory(m_masterKey, fileId, &plaintext, &error)) {
        setError(error);
        return 0;
    }

    // Decode UTF-8 by default, while also accepting UTF-16 files carrying
    // the standard byte-order mark.
    QString decoded;
    const bool hasUtf16Bom = plaintext.size() >= 2 &&
        ((static_cast<unsigned char>(plaintext.at(0)) == 0xFF &&
          static_cast<unsigned char>(plaintext.at(1)) == 0xFE) ||
         (static_cast<unsigned char>(plaintext.at(0)) == 0xFE &&
          static_cast<unsigned char>(plaintext.at(1)) == 0xFF));
    if (hasUtf16Bom) {
        QTextCodec *utf16 = QTextCodec::codecForName("UTF-16");
        decoded = utf16 ? utf16->toUnicode(plaintext) :
                          QString::fromUtf8(plaintext.constData(), plaintext.size());
    } else {
        decoded = QString::fromUtf8(plaintext.constData(), plaintext.size());
        if (!decoded.isEmpty() && decoded.at(0) == QChar(0xFEFF))
            decoded.remove(0, 1);
    }
    if (!plaintext.isEmpty())
        sodium_memzero(plaintext.data(), static_cast<size_t>(plaintext.size()));
    plaintext.clear();

    SafeTextDocument *document = new SafeTextDocument();
    document->setDocumentMargin(28.0);
    QFont documentFont(QStringLiteral("Noto Sans"));
    documentFont.setPointSize(10);
    document->setDefaultFont(documentFont);
    document->setPageSize(QSizeF(TextDocumentPageWidth, TextDocumentPageHeight));

    if (isHtml)
        document->setHtml(decoded);
    else
        document->setPlainText(decoded);

    // Best-effort cleanup of the decoded temporary; QTextDocument owns the
    // display copy until the user closes the reader or locks the vault.
    decoded.fill(QChar(0));
    decoded.clear();

    const int pages = document->documentLayout()->pageCount();
    if (pages <= 0 || pages > 10000) {
        document->clear();
        delete document;
        setError(QStringLiteral("This text document is too long to display safely."));
        return 0;
    }

    m_textDocument = document;
    m_activeTextFileId = fileId;
    return pages;
}

QString VaultManager::renderTextPage(int pageNumber)
{
    clearError();
    if (!ensureActiveStorageAvailable())
        return QString();
    if (!isUnlocked() || !m_textDocument || m_activeTextFileId.isEmpty()) {
        setError(QStringLiteral("Open a text document before rendering a page."));
        return QString();
    }

    const int pageCount = m_textDocument->documentLayout()->pageCount();
    if (pageNumber < 0 || pageNumber >= pageCount) {
        setError(QStringLiteral("The requested text page does not exist."));
        return QString();
    }

    QImage image(TextDocumentPageWidth, TextDocumentPageHeight,
                 QImage::Format_ARGB32_Premultiplied);
    if (image.isNull()) {
        setError(QStringLiteral("Not enough memory to render this text page."));
        return QString();
    }
    image.fill(Qt::white);

    QPainter painter(&image);
    painter.setRenderHint(QPainter::TextAntialiasing, true);
    painter.translate(0, -pageNumber * TextDocumentPageHeight);
    const QRectF pageRect(0, pageNumber * TextDocumentPageHeight,
                          TextDocumentPageWidth, TextDocumentPageHeight);
    m_textDocument->drawContents(&painter, pageRect);
    painter.end();

    QByteArray encoded;
    QBuffer output(&encoded);
    if (!output.open(QIODevice::WriteOnly) || !image.save(&output, "PNG")) {
        sodium_memzero(image.bits(), static_cast<size_t>(image.sizeInBytes()));
        if (!encoded.isEmpty())
            sodium_memzero(encoded.data(), static_cast<size_t>(encoded.size()));
        encoded.clear();
        setError(QStringLiteral("Could not encode this text page."));
        return QString();
    }

    sodium_memzero(image.bits(), static_cast<size_t>(image.sizeInBytes()));
    image = QImage();
    QByteArray base64 = encoded.toBase64();
    const QString dataUrl = QStringLiteral("data:image/png;base64,")
        + QString::fromLatin1(base64);
    if (!base64.isEmpty())
        sodium_memzero(base64.data(), static_cast<size_t>(base64.size()));
    base64.clear();
    if (!encoded.isEmpty())
        sodium_memzero(encoded.data(), static_cast<size_t>(encoded.size()));
    encoded.clear();
    return dataUrl;
}

void VaultManager::closeTextDocument()
{
    closeTextDocumentInternal();
}

void VaultManager::closeTextDocumentInternal()
{
    m_activeTextFileId.clear();
    if (m_textDocument) {
        // Clear the document before destruction as a best-effort reduction of
        // plaintext lifetime. Qt may retain internal copies in its allocator.
        m_textDocument->clear();
        delete m_textDocument;
        m_textDocument = nullptr;
    }
}

void VaultManager::recordVideoSurfaceEvent(const QString &surface,
                                                const QString &event,
                                                bool visible, int width, int height,
                                                bool hasWindow)
{
    if (!m_videoSurfaceEventClock.isValid())
        m_videoSurfaceEventClock.start();
    ++m_videoSurfaceTransitionCount;
    m_videoSurfaceLastTransitionMs = m_videoSurfaceEventClock.elapsed();
    m_videoSurfaceLastTransition =
        QStringLiteral("%1: %2 (visible=%3, window=%4)")
            .arg(surface).arg(event)
            .arg(visible ? QStringLiteral("yes") : QStringLiteral("no"))
            .arg(hasWindow ? QStringLiteral("yes") : QStringLiteral("no"));
    m_videoSurfaceLastWidth = width;
    m_videoSurfaceLastHeight = height;
    qInfo() << "Stronghold video: surface transition"
            << surface << event << "visible" << visible
            << "window" << hasWindow << "size" << width << "x" << height;
}

void VaultManager::startVideoPlaybackWhenSurfaceReady(const QString &fileId)
{
    if (fileId.isEmpty() || !isUnlocked()) {
        emit videoPlaybackStartFailed(fileId,
            QStringLiteral("Unlock a vault before playing videos."));
        return;
    }
    if (m_pendingPlaybackSurfaceFileId == fileId)
        return;

    ++m_playbackSurfaceReadyGeneration;
    const quint64 generation = m_playbackSurfaceReadyGeneration;
    m_pendingPlaybackSurfaceFileId = fileId;
    if (m_playbackSurfaceReadyConnection)
        disconnect(m_playbackSurfaceReadyConnection);
    m_playbackSurfaceReadyConnection = QMetaObject::Connection();

    QQuickWindow *targetWindow = nullptr;
    for (QWindow *window : QGuiApplication::allWindows()) {
        auto *quickWindow = qobject_cast<QQuickWindow *>(window);
        if (quickWindow && quickWindow->isVisible()) {
            targetWindow = quickWindow;
            break;
        }
    }
    if (!targetWindow) {
        m_pendingPlaybackSurfaceFileId.clear();
        emit videoPlaybackStartFailed(fileId,
            QStringLiteral("The video output surface is not ready."));
        return;
    }

    qInfo() << "Stronghold video: waiting for visible VideoOutput scene frame"
            << "file" << fileId << "window" << targetWindow;
    m_playbackSurfaceReadyConnection = connect(
        targetWindow, &QQuickWindow::frameSwapped, this,
        [this, fileId, generation]() {
            if (generation != m_playbackSurfaceReadyGeneration ||
                fileId != m_pendingPlaybackSurfaceFileId)
                return;
            if (m_playbackSurfaceReadyConnection)
                disconnect(m_playbackSurfaceReadyConnection);
            m_playbackSurfaceReadyConnection = QMetaObject::Connection();
            m_pendingPlaybackSurfaceFileId.clear();
            qInfo() << "Stronghold video: visible VideoOutput scene frame observed;"
                       " starting media source" << fileId;
            if (!startVideoPlayback(fileId))
                emit videoPlaybackStartFailed(fileId, lastError());
        }, Qt::QueuedConnection);

    // Do not start against a surface that never becomes exposed. Unlike the
    // old fixed delay, this timeout is only a failure guard; it never starts
    // playback without observing an actual scene-frame swap.
    QTimer::singleShot(5000, this, [this, fileId, generation]() {
        if (generation != m_playbackSurfaceReadyGeneration ||
            fileId != m_pendingPlaybackSurfaceFileId)
            return;
        if (m_playbackSurfaceReadyConnection)
            disconnect(m_playbackSurfaceReadyConnection);
        m_playbackSurfaceReadyConnection = QMetaObject::Connection();
        m_pendingPlaybackSurfaceFileId.clear();
        emit videoPlaybackStartFailed(fileId,
            QStringLiteral("The video output did not become ready."));
    });
}

bool VaultManager::startVideoPlayback(const QString &fileId)
{
    clearError();
    if (!ensureActiveStorageAvailable())
        return false;
    if (!isUnlocked() || !m_activeStorage || fileId.isEmpty()) {
        setError(QStringLiteral("Unlock a vault before playing videos."));
        return false;
    }

    qint64 sourceSize = -1;
    bool found = false;
    QString mimeType;
    QString displayName;
    for (const QVariant &value : m_files) {
        const QVariantMap item = value.toMap();
        if (item.value(QStringLiteral("id")).toString() != fileId)
            continue;
        found = true;
        const QString category = item.value(QStringLiteral("category")).toString();
        mimeType = item.value(QStringLiteral("mimeType")).toString();
        displayName = item.value(QStringLiteral("name")).toString();
        if (category.compare(QStringLiteral("Videos"), Qt::CaseInsensitive) != 0 &&
                !mimeType.startsWith(QStringLiteral("video/"), Qt::CaseInsensitive)) {
            setError(QStringLiteral("The selected item is not a video."));
            return false;
        }
        sourceSize = item.value(QStringLiteral("size")).toLongLong();
        break;
    }

    if (!found) {
        setError(QStringLiteral("The selected video is not in this vault."));
        return false;
    }
    if (sourceSize <= 0) {
        setError(QStringLiteral("This video is empty."));
        return false;
    }

    // Do not let poster extraction and playback compete for the decoder or RAM.
    cancelVideoPreviews();
    clearVideoPlayback();

    // Do not decrypt even the first SHS2 record on the GUI thread. The
    // loopback server's first worker request authenticates the header, footer
    // and requested record before any plaintext is delivered to MediaHub.

    // Prefer the authenticated file metadata, but infer a video MIME type
    // from the original display name when older imports stored a generic type.
    if (!mimeType.startsWith(QStringLiteral("video/"), Qt::CaseInsensitive)) {
        QMimeDatabase mimeDatabase;
        const QString detected = mimeDatabase.mimeTypeForFile(
            displayName, QMimeDatabase::MatchExtension).name();
        if (detected.startsWith(QStringLiteral("video/"), Qt::CaseInsensitive))
            mimeType = detected;
    }
    // File metadata is imported content, so validate it before placing it
    // in an HTTP response header (preventing header injection).
    const QRegularExpression mimePattern(
        QStringLiteral("^[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+$"));
    if (!mimeType.startsWith(QStringLiteral("video/"), Qt::CaseInsensitive) ||
        !mimePattern.match(mimeType).hasMatch())
        mimeType = QStringLiteral("application/octet-stream");

    QString extension = QFileInfo(displayName).suffix().toLower();
    if (!QRegularExpression(QStringLiteral("^[a-z0-9]{1,8}$")).match(extension).hasMatch())
        extension = QStringLiteral("bin");

    // A per-session random path acts as a bearer token. The listener is
    // loopback-only; no LAN or mobile-network interface is ever exposed.
    QByteArray tokenBytes(32, '\0');
    randombytes_buf(tokenBytes.data(), static_cast<size_t>(tokenBytes.size()));
    m_playbackToken = tokenBytes.toHex();
    sodium_memzero(tokenBytes.data(), static_cast<size_t>(tokenBytes.size()));
    m_playbackMimeType = mimeType;
    m_playbackExtension = extension;
    m_activePlaybackFileId = fileId;
    m_activePlaybackSize = sourceSize;

    if (!m_playbackServer ||
        !m_playbackServer->listen(QHostAddress::LocalHost, 0)) {
        setError(QStringLiteral("Could not start the private video playback service."));
        clearVideoPlayback();
        return false;
    }
    qInfo() << "Stronghold video: endpoint ready"
            << "bytes" << sourceSize
            << "mime" << m_playbackMimeType
            << "extension" << m_playbackExtension
            << "port" << m_playbackServer->serverPort();

    QUrl playbackUrl;
    playbackUrl.setScheme(QStringLiteral("http"));
    playbackUrl.setHost(QStringLiteral("127.0.0.1"));
    playbackUrl.setPort(m_playbackServer->serverPort());
    playbackUrl.setPath(QStringLiteral("/") + QString::fromLatin1(m_playbackToken)
                        + QStringLiteral("/media.") + extension);

    // Reduce positionChanged traffic from MediaHub. The viewer only needs
    // smooth-enough progress updates; frequent notifications can trigger
    // avoidable QML binding and layout work on lower-powered devices.
    m_playbackPlayer->setNotifyInterval(500);

    // Keep frame instrumentation detached during ordinary playback. When
    // diagnostics are enabled, attach decoded-frame and render-thread cadence
    // probes before the media service starts producing frames.
    if (m_playbackProbe) {
        if (m_playbackDiagnosticsEnabled) {
            m_playbackFrameCount = 0;
            m_playbackLastArrivalMs = -1;
            m_playbackArrivalGapTotalMs = 0;
            m_playbackArrivalGapMaxMs = 0;
            m_playbackArrivalGapCount = 0;
            m_playbackPtsValidCount = 0;
            m_playbackLastPtsUs = -1;
            m_playbackPtsGapTotalUs = 0;
            m_playbackPtsGapMaxUs = 0;
            m_playbackPtsGapCount = 0;
            m_playbackPtsDiscontinuities = 0;
            m_playbackFrameWindow.invalidate();
            if (m_playbackProbe->setSource(m_playbackPlayer))
                attachPlaybackPresentationDiagnostics();
            else
                qWarning() << "Stronghold video: could not attach decoded-frame probe";
        } else {
            m_playbackProbe->setSource(static_cast<QMediaObject *>(nullptr));
            m_playbackFrameWindow.invalidate();
            detachPlaybackPresentationDiagnostics();
        }
    }
    m_playbackPlayer->setMuted(false);
    m_playbackPlayer->setVolume(100);
    SecureKey streamKey;
    QString streamKeyError;
    if (!CryptoManager::cloneKey(m_masterKey, &streamKey, &streamKeyError)) {
        setError(streamKeyError.isEmpty()
            ? QStringLiteral("Could not prepare the authenticated video stream key.")
            : streamKeyError);
        clearVideoPlayback();
        return false;
    }
    m_playbackStreamDevice = new VaultVideoStreamDevice(
        m_activeVaultPath, fileId, sourceSize, std::move(streamKey), this);
    if (!m_playbackStreamDevice->isOpen()) {
        setError(QStringLiteral("Could not open the authenticated video stream."));
        clearVideoPlayback();
        return false;
    }

    m_playbackHttpUrl = playbackUrl;
    m_playbackHttpFallbackActive = false;
    if (m_playbackUsingHttpFallback) {
        m_playbackUsingHttpFallback = false;
        emit playbackTransportChanged();
        emit playbackDiagnosticsChanged();
    }
    m_playbackHttpRequestSeen = false;
    qInfo() << "Stronghold video: assigning authenticated QIODevice stream"
            << "bytes" << sourceSize << "mime" << mimeType
            << "HTTP fallback ready" << playbackUrl.toString();
    m_playbackPlayer->setMedia(QMediaContent(playbackUrl), m_playbackStreamDevice);
    m_playbackPlayer->play();

    // Do not request or release media-service controls here: VideoOutput owns
    // the renderer control, and releasing a cached control can detach its surface.

    return true;
}

void VaultManager::toggleVideoPlayback()
{
    if (!ensureActiveStorageAvailable() || !isUnlocked() ||
        m_activePlaybackFileId.isEmpty() || !m_playbackPlayer)
        return;

    const bool currentlyPlaying =
        m_playbackPlayer->state() == QMediaPlayer::PlayingState;

    if (m_playbackSeekFallbackActive) {
        // Sequential recovery must keep decoding to reach the requested
        // timestamp. A pause request therefore silences the temporary decode
        // and pauses at the target, rather than freezing recovery in place.
        if (currentlyPlaying) {
            m_playbackSeekRestorePaused = true;
            m_playbackPlayer->setMuted(true);
        } else {
            m_playbackSeekRestorePaused = false;
            m_playbackPlayer->setMuted(m_playbackSeekRestoreMuted);
            m_playbackPlayer->play();
        }
        return;
    }

    if (m_playbackSeekPending)
        m_playbackSeekRestorePaused = currentlyPlaying;

    if (currentlyPlaying)
        m_playbackPlayer->pause();
    else
        m_playbackPlayer->play();
}

void VaultManager::createPlaybackProbe()
{
    if (m_playbackProbe)
        return;

    // Allocate the decoded-frame observer only while the information panel
    // is requested. A detached QVideoProbe is cheap, but keeping its entire
    // lifetime opt-in makes the normal playback path unambiguously probe-free.
    m_playbackProbe = new QVideoProbe(this);
    connect(m_playbackProbe, &QVideoProbe::videoFrameProbed,
            this, [this](const QVideoFrame &frame) {
        if (m_activePlaybackFileId.isEmpty() || !m_playbackDiagnosticsEnabled)
            return;

        // Start the sampling window on the first decoded frame, not when the
        // user opens diagnostics; startup buffering must not depress FPS.
        if (!m_playbackFrameWindow.isValid())
            m_playbackFrameWindow.start();
        const qint64 nowMs = m_playbackFrameWindow.elapsed();
        ++m_playbackFrameCount;

        if (m_playbackLastArrivalMs >= 0) {
            const qint64 gapMs = nowMs - m_playbackLastArrivalMs;
            m_playbackArrivalGapTotalMs += gapMs;
            m_playbackArrivalGapMaxMs =
                qMax(m_playbackArrivalGapMaxMs, gapMs);
        }
        m_playbackLastArrivalMs = nowMs;

        // QVideoFrame timestamps are expressed in microseconds. They describe
        // decoded media timing, not the exact moment a frame reaches the panel.
        const qint64 ptsUs = frame.startTime();
        m_playbackLatestDecodedPtsUs.store(ptsUs, std::memory_order_relaxed);
        if (ptsUs >= 0) {
            ++m_playbackPtsValidCount;
            if (m_playbackLastPtsUs >= 0) {
                const qint64 ptsGapUs = ptsUs - m_playbackLastPtsUs;
                if (ptsGapUs <= 0 || ptsGapUs > 100000)
                    ++m_playbackPtsDiscontinuities;
                if (ptsGapUs > 0) {
                    m_playbackPtsGapTotalUs += ptsGapUs;
                    m_playbackPtsGapMaxUs =
                        qMax(m_playbackPtsGapMaxUs, ptsGapUs);
                    ++m_playbackPtsGapCount;
                }
            }
            m_playbackLastPtsUs = ptsUs;
        }

        m_playbackDiagnosticFrameWidth = frame.width();
        m_playbackDiagnosticFrameHeight = frame.height();
        m_playbackDiagnosticFrameHandleType = static_cast<int>(frame.handleType());
        m_playbackDiagnosticPixelFormat = static_cast<int>(frame.pixelFormat());

        // Emit bounded summaries rather than logging on every frame.
        if (nowMs >= 1000) {
            const qint64 averageArrivalGap = m_playbackArrivalGapCount > 0
                ? m_playbackArrivalGapTotalMs / m_playbackArrivalGapCount : 0;
            const qint64 averagePtsGap = m_playbackPtsGapCount > 0
                ? m_playbackPtsGapTotalUs / m_playbackPtsGapCount : 0;
            m_playbackDiagnosticFrameRate =
                static_cast<int>(m_playbackFrameCount * 1000 /
                                 qMax<qint64>(1, nowMs));
            m_playbackDiagnosticArrivalGapAverageMs = averageArrivalGap;
            m_playbackDiagnosticArrivalGapMaximumMs = m_playbackArrivalGapMaxMs;
            m_playbackDiagnosticPtsGapAverageUs = averagePtsGap;
            m_playbackDiagnosticPtsGapMaximumUs = m_playbackPtsGapMaxUs;
            m_playbackDiagnosticPtsDiscontinuities = m_playbackPtsDiscontinuities;
            emit playbackDiagnosticsChanged();

            qInfo() << "Stronghold video: decoded frames"
                    << m_playbackFrameCount << "fps"
                    << m_playbackDiagnosticFrameRate
                    << "arrival gap avg/max ms"
                    << averageArrivalGap << m_playbackArrivalGapMaxMs
                    << "PTS gap avg/max us"
                    << averagePtsGap << m_playbackPtsGapMaxUs
                    << "PTS valid" << m_playbackPtsValidCount
                    << "PTS discontinuities" << m_playbackPtsDiscontinuities
                    << "frame" << frame.width() << "x" << frame.height()
                    << "handle type" << static_cast<int>(frame.handleType())
                    << "pixel format" << static_cast<int>(frame.pixelFormat());

            m_playbackFrameWindow.restart();
            m_playbackFrameCount = 0;
            m_playbackLastArrivalMs = -1;
            m_playbackArrivalGapTotalMs = 0;
            m_playbackArrivalGapMaxMs = 0;
            m_playbackArrivalGapCount = 0;
            m_playbackPtsValidCount = 0;
            m_playbackPtsGapTotalUs = 0;
            m_playbackPtsGapMaxUs = 0;
            m_playbackPtsGapCount = 0;
            m_playbackPtsDiscontinuities = 0;
            m_playbackLastPtsUs = -1;
        } else if (m_playbackLastArrivalMs >= 0) {
            ++m_playbackArrivalGapCount;
        }
    });

}

void VaultManager::setPlaybackDiagnosticsEnabled(bool enabled)
{
    if (m_playbackDiagnosticsEnabled == enabled)
        return;

    m_playbackDiagnosticsEnabled = enabled;
    if (enabled) {
        createPlaybackProbe();
        if (m_playbackProbe && m_playbackPlayer &&
                !m_activePlaybackFileId.isEmpty()) {
            m_playbackFrameCount = 0;
            m_playbackLastArrivalMs = -1;
            m_playbackArrivalGapTotalMs = 0;
            m_playbackArrivalGapMaxMs = 0;
            m_playbackArrivalGapCount = 0;
            m_playbackPtsValidCount = 0;
            m_playbackLastPtsUs = -1;
            m_playbackPtsGapTotalUs = 0;
            m_playbackPtsGapMaxUs = 0;
            m_playbackPtsGapCount = 0;
            m_playbackPtsDiscontinuities = 0;
            m_playbackDiagnosticFrameRate = 0;
            m_playbackDiagnosticArrivalGapAverageMs = 0;
            m_playbackDiagnosticArrivalGapMaximumMs = 0;
            m_playbackDiagnosticPtsGapAverageUs = 0;
            m_playbackDiagnosticPtsGapMaximumUs = 0;
            m_playbackDiagnosticPtsDiscontinuities = 0;
            m_playbackLatestDecodedPtsUs.store(-1, std::memory_order_relaxed);
            m_playbackFrameWindow.invalidate();
            if (m_playbackProbe->setSource(m_playbackPlayer))
                attachPlaybackPresentationDiagnostics();
            else
                qWarning() << "Stronghold video: could not attach decoded-frame probe";
        }
    } else {
        if (m_playbackProbe) {
            m_playbackProbe->setSource(static_cast<QMediaObject *>(nullptr));
            delete m_playbackProbe;
            m_playbackProbe = nullptr;
        }
        m_playbackFrameWindow.invalidate();
        m_playbackLatestDecodedPtsUs.store(-1, std::memory_order_relaxed);
        detachPlaybackPresentationDiagnostics();
    }
    emit playbackDiagnosticsChanged();
}

void VaultManager::attachPlaybackPresentationDiagnostics()
{
    detachPlaybackPresentationDiagnostics();
    m_playbackPresentationSwapCount.store(0, std::memory_order_relaxed);
    m_playbackPresentationLastSwapNs.store(0, std::memory_order_relaxed);
    m_playbackPresentationGapTotalNs.store(0, std::memory_order_relaxed);
    m_playbackPresentationGapMaximumNs.store(0, std::memory_order_relaxed);
    m_playbackPresentationGapCount.store(0, std::memory_order_relaxed);
    m_playbackPresentationPtsAdvanceCount.store(0, std::memory_order_relaxed);
    m_playbackPresentationPtsRepeatCount.store(0, std::memory_order_relaxed);
    m_playbackPresentationPtsReverseCount.store(0, std::memory_order_relaxed);
    m_playbackLatestDecodedPtsUs.store(-1, std::memory_order_relaxed);
    m_playbackPresentationLastPtsUs.store(-1, std::memory_order_relaxed);
    m_playbackPresentationWindow.start();

    QQuickWindow *targetWindow = nullptr;
    for (QWindow *window : QGuiApplication::allWindows()) {
        auto *quickWindow = qobject_cast<QQuickWindow *>(window);
        if (quickWindow && quickWindow->isVisible()) {
            targetWindow = quickWindow;
            break;
        }
    }
    if (!targetWindow) {
        m_playbackPresentationWindow.invalidate();
        qWarning() << "Stronghold video: no exposed Qt Quick window for presentation diagnostics";
        return;
    }

    // frameSwapped is emitted after the scene frame has been submitted. A
    // direct, atomic-only callback avoids GUI-queue latency contaminating gaps.
    m_playbackFrameSwapConnection = connect(
        targetWindow, &QQuickWindow::frameSwapped, this, [this]() {
            using Clock = std::chrono::steady_clock;
            const qint64 nowNs = std::chrono::duration_cast<std::chrono::nanoseconds>(
                Clock::now().time_since_epoch()).count();
            const qint64 previousNs =
                m_playbackPresentationLastSwapNs.exchange(
                    nowNs, std::memory_order_relaxed);
            if (previousNs > 0 && nowNs > previousNs) {
                const qint64 gapNs = nowNs - previousNs;
                m_playbackPresentationGapTotalNs.fetch_add(
                    gapNs, std::memory_order_relaxed);
                m_playbackPresentationGapCount.fetch_add(
                    1, std::memory_order_relaxed);
                qint64 maximum = m_playbackPresentationGapMaximumNs.load(
                    std::memory_order_relaxed);
                while (gapNs > maximum &&
                       !m_playbackPresentationGapMaximumNs.compare_exchange_weak(
                           maximum, gapNs, std::memory_order_relaxed)) {}
            }

            const qint64 ptsUs =
                m_playbackLatestDecodedPtsUs.load(std::memory_order_relaxed);
            const qint64 previousPtsUs =
                m_playbackPresentationLastPtsUs.exchange(
                    ptsUs, std::memory_order_relaxed);
            if (ptsUs >= 0 && previousPtsUs >= 0) {
                if (ptsUs == previousPtsUs)
                    m_playbackPresentationPtsRepeatCount.fetch_add(
                        1, std::memory_order_relaxed);
                else if (ptsUs > previousPtsUs)
                    m_playbackPresentationPtsAdvanceCount.fetch_add(
                        1, std::memory_order_relaxed);
                else
                    m_playbackPresentationPtsReverseCount.fetch_add(
                        1, std::memory_order_relaxed);
            }
            m_playbackPresentationSwapCount.fetch_add(
                1, std::memory_order_relaxed);
        }, Qt::DirectConnection);
}

void VaultManager::detachPlaybackPresentationDiagnostics()
{
    if (m_playbackFrameSwapConnection)
        disconnect(m_playbackFrameSwapConnection);
    m_playbackFrameSwapConnection = QMetaObject::Connection();
    m_playbackPresentationWindow.invalidate();
}

void VaultManager::seekVideoPlayback(qint64 positionMs)
{
    if (!ensureActiveStorageAvailable() || !isUnlocked() ||
        m_activePlaybackFileId.isEmpty() || !m_playbackPlayer)
        return;

    const qint64 bounded = qBound<qint64>(0, positionMs,
                                          m_playbackPlayer->duration());

    // A new user seek supersedes any pending native-seek check or fallback.
    // If it interrupts sequential recovery, preserve the user's original
    // pause/mute intent rather than mistaking the temporary decoder playback
    // state for the user's choice.
    const bool wasSequentialFallback = m_playbackSeekFallbackActive;
    const bool restorePaused = wasSequentialFallback
        ? m_playbackSeekRestorePaused
        : m_playbackPlayer->state() == QMediaPlayer::PausedState;
    const bool restoreMuted = wasSequentialFallback
        ? m_playbackSeekRestoreMuted : m_playbackPlayer->isMuted();
    if (wasSequentialFallback && restorePaused)
        m_playbackPlayer->pause();
    m_playbackPlayer->setMuted(restoreMuted);

    ++m_playbackSeekGeneration;
    if (m_playbackSeekTimer)
        m_playbackSeekTimer->stop();
    m_playbackSeekFallbackActive = false;
    m_playbackSeekPending = false;
    m_playbackSeekTargetMs = bounded;
    m_playbackSeekRestorePaused = restorePaused;
    m_playbackSeekRestoreMuted = restoreMuted;

    // Keep native timestamp seeking for formats whose backend handles it.
    m_playbackPlayer->setPosition(bounded);
    if (m_playbackExtension.compare(QStringLiteral("webm"),
                                    Qt::CaseInsensitive) != 0 ||
        bounded <= 0)
        return;

    m_playbackSeekPending = true;
    const quint64 seekGeneration = m_playbackSeekGeneration;
    const QString fileId = m_activePlaybackFileId;

    // Give MediaHub 2.5 seconds to complete its normal WebM seek first.
    QTimer::singleShot(2500, this, [this, seekGeneration, fileId, bounded]() {
        if (seekGeneration != m_playbackSeekGeneration ||
            fileId != m_activePlaybackFileId || !m_playbackPlayer ||
            !m_playbackSeekPending)
            return;

        const qint64 current = m_playbackPlayer->position();
        if (qAbs(current - bounded) <= 1000) {
            m_playbackSeekPending = false;
            qInfo() << "Stronghold video: native WebM seek completed"
                    << current << "ms";
            return;
        }

        qWarning() << "Stronghold video: native WebM seek stalled;"
                      " restarting and decoding forward"
                   << "position" << current << "target" << bounded;

        // MediaHub can claim WebM is seekable while its demuxer remains at
        // the old position. Reopen from zero and decode forward. The source
        // remains encrypted at rest; no plaintext file is written to disk.
        m_playbackPlayer->stop();
        m_playbackPlayer->setPosition(0);
        m_playbackSeekPending = false;
        m_playbackSeekFallbackActive = true;
        m_playbackSeekClock.start();
        // A paused seek still needs decoding to advance to the target. Run
        // the sequential recovery silently, then restore the paused/mute state
        // once the requested frame has been reached.
        if (m_playbackSeekRestorePaused)
            m_playbackPlayer->setMuted(true);
        m_playbackPlayer->play();
        if (m_playbackSeekTimer)
            m_playbackSeekTimer->start();
    });
}

void VaultManager::stopVideoPlayback()
{
    clearVideoPlayback();
}

void VaultManager::startPlaybackHttpFallback()
{
    if (!m_playbackPlayer || !m_playbackStreamDevice ||
        m_playbackHttpUrl.isEmpty() || m_playbackHttpFallbackActive ||
        m_activePlaybackFileId.isEmpty())
        return;

    m_playbackPlayer->stop();
    m_playbackPlayer->setMedia(QMediaContent());
    // The media service is asynchronous. Keep its old QIODevice alive until
    // clearVideoPlayback() stops the player and detaches all media.
    m_retiredPlaybackStreamDevice = m_playbackStreamDevice;
    m_playbackStreamDevice = nullptr;
    m_playbackHttpFallbackActive = true;
    if (!m_playbackUsingHttpFallback) {
        m_playbackUsingHttpFallback = true;
        emit playbackTransportChanged();
        emit playbackDiagnosticsChanged();
    }
    m_playbackHttpRequestSeen = false;

    const quint64 generation = m_playbackGeneration;
    const QString fileId = m_activePlaybackFileId;
    // Let the media service process the empty source before assigning the URL.
    // Setting both sources synchronously can race MediaHub's asynchronous
    // detach and cause the replacement URL to be rejected without a request.
    QTimer::singleShot(150, this, [this, generation, fileId]() {
        if (generation != m_playbackGeneration ||
            fileId != m_activePlaybackFileId ||
            !m_playbackHttpFallbackActive || !m_playbackPlayer)
            return;
        m_playbackPlayer->setMedia(QMediaContent(m_playbackHttpUrl));
        m_playbackPlayer->play();
    });

    // Always arm a watchdog when fallback begins. It must not depend on a
    // second InvalidMedia signal, which some MediaHub versions never emit.
    QTimer::singleShot(12000, this, [this, generation, fileId]() {
        if (generation != m_playbackGeneration ||
            fileId.isEmpty() || fileId != m_activePlaybackFileId ||
            !m_playbackHttpFallbackActive || !m_playbackPlayer)
            return;
        const auto status = m_playbackPlayer->mediaStatus();
        const auto state = m_playbackPlayer->state();
        const qint64 position = m_playbackPlayer->position();
        qInfo() << "Stronghold video: HTTP fallback watchdog"
                << "request seen" << m_playbackHttpRequestSeen
                << "media status" << status << "state" << state
                << "position" << position
                << "error" << m_playbackPlayer->errorString();
        if (m_playbackHttpRequestSeen && position > 0 &&
            state == QMediaPlayer::PlayingState &&
             (status == QMediaPlayer::LoadedMedia ||
              status == QMediaPlayer::BufferedMedia)) {
            qInfo() << "Stronghold video: HTTP fallback recovered";
            m_playbackHttpFallbackActive = false;
            return;
        }
        if (!m_playbackHttpRequestSeen ||
            status == QMediaPlayer::InvalidMedia ||
            status == QMediaPlayer::NoMedia) {
            setError(QStringLiteral("The device media backend could not open this video."));
            clearVideoPlayback();
            return;
        }

        // A request reached the private server, so allow one longer window
        // for MediaHub to finish probing/buffering the source.
        QTimer::singleShot(15000, this, [this, generation, fileId]() {
            if (generation != m_playbackGeneration ||
                fileId != m_activePlaybackFileId ||
                !m_playbackHttpFallbackActive || !m_playbackPlayer)
                return;
            const auto status = m_playbackPlayer->mediaStatus();
            const auto state = m_playbackPlayer->state();
            if (m_playbackHttpRequestSeen &&
                m_playbackPlayer->position() > 0 &&
                state == QMediaPlayer::PlayingState &&
                 (status == QMediaPlayer::LoadedMedia ||
                  status == QMediaPlayer::BufferedMedia)) {
                qInfo() << "Stronghold video: HTTP fallback recovered after extended probe";
                m_playbackHttpFallbackActive = false;
                return;
            }
            qWarning() << "Stronghold video: HTTP fallback timed out"
                       << "request seen" << m_playbackHttpRequestSeen
                       << "media status" << m_playbackPlayer->mediaStatus()
                       << "state" << m_playbackPlayer->state()
                       << m_playbackPlayer->errorString();
            setError(QStringLiteral("The device media backend could not start this video."));
            clearVideoPlayback();
        });
    });
}

void VaultManager::clearVideoPlayback()
{
    ++m_playbackSurfaceReadyGeneration;
    m_pendingPlaybackSurfaceFileId.clear();
    if (m_playbackSurfaceReadyConnection)
        disconnect(m_playbackSurfaceReadyConnection);
    m_playbackSurfaceReadyConnection = QMetaObject::Connection();
    detachPlaybackPresentationDiagnostics();
    ++m_playbackGeneration;
    ++m_playbackSeekGeneration;
    if (m_playbackSeekFallbackActive && m_playbackPlayer)
        m_playbackPlayer->setMuted(m_playbackSeekRestoreMuted);
    m_playbackSeekPending = false;
    m_playbackSeekFallbackActive = false;
    if (m_playbackSeekTimer)
        m_playbackSeekTimer->stop();
    // Detach the player before closing the private HTTP endpoint.
    m_activePlaybackFileId.clear();
    m_activePlaybackSize = 0;
    if (m_playbackProbe)
        m_playbackProbe->setSource(static_cast<QMediaObject *>(nullptr));
    m_playbackFrameWindow.invalidate();
    m_playbackFrameCount = 0;
    m_playbackBufferPercent = 0;
    m_playbackDiagnosticFrameRate = 0;
    m_playbackDiagnosticArrivalGapAverageMs = 0;
    m_playbackDiagnosticArrivalGapMaximumMs = 0;
    m_playbackDiagnosticPtsGapAverageUs = 0;
    m_playbackDiagnosticPtsGapMaximumUs = 0;
    m_playbackDiagnosticPtsDiscontinuities = 0;
    m_playbackDiagnosticFrameWidth = 0;
    m_playbackDiagnosticFrameHeight = 0;
    m_playbackDiagnosticFrameHandleType = -1;
    m_playbackDiagnosticPixelFormat = -1;
    emit playbackDiagnosticsChanged();
    m_playbackLastArrivalMs = -1;
    m_playbackLastPtsUs = -1;
    if (m_playbackPlayer) {
        m_playbackPlayer->stop();
        m_playbackPlayer->setMedia(QMediaContent());
    }
    // stop() plus clearing the media source asks the backend to cease I/O.
    // Queue destruction rather than deleting a QIODevice synchronously from
    // inside a media-status/error callback.
    if (m_playbackStreamDevice) {
        m_playbackStreamDevice->deleteLater();
        m_playbackStreamDevice = nullptr;
    }
    if (m_retiredPlaybackStreamDevice) {
        m_retiredPlaybackStreamDevice->deleteLater();
        m_retiredPlaybackStreamDevice = nullptr;
    }
    m_playbackHttpUrl = QUrl();
    m_playbackHttpFallbackActive = false;
    if (m_playbackUsingHttpFallback) {
        m_playbackUsingHttpFallback = false;
        emit playbackTransportChanged();
        emit playbackDiagnosticsChanged();
    }
    m_playbackHttpRequestSeen = false;

    // Cancel queued range tasks before the server drops its client states.
    // Running tasks observe the token and wipe any plaintext they finish with.
    if (m_playbackServer) {
        for (auto it = m_playbackServer->clients().cbegin();
             it != m_playbackServer->clients().cend(); ++it)
            m_playbackReader.cancel(it->cancellation);
        m_playbackServer->stop();
    }

    if (!m_playbackToken.isEmpty())
        sodium_memzero(m_playbackToken.data(),
                       static_cast<size_t>(m_playbackToken.size()));
    m_playbackToken.clear();
    m_playbackMimeType.clear();
    m_playbackExtension.clear();

}

void VaultManager::handlePlaybackClient(QTcpSocket *socket)
{
    if (!m_playbackServer || !socket)
        return;

    const QByteArray expectedPath = m_playbackToken.isEmpty()
        ? QByteArray()
        : "/" + m_playbackToken + "/media." + m_playbackExtension.toLatin1();
    const bool previewActive = !m_activeVideoPreviewId.isEmpty();
    if (!previewActive && m_playbackHttpFallbackActive &&
        !m_playbackHttpRequestSeen) {
        m_playbackHttpRequestSeen = true;
        qInfo() << "Stronghold video: HTTP fallback request reached private server"
                << "socket" << socket;
    }
    qint64 totalSize = previewActive ? m_activeVideoPreviewSize : m_activePlaybackSize;
    if (!previewActive) {
        totalSize = -1;
        for (const QVariant &value : m_files) {
            const QVariantMap item = value.toMap();
            if (item.value(QStringLiteral("id")).toString() == m_activePlaybackFileId) {
                totalSize = item.value(QStringLiteral("size")).toLongLong();
                break;
            }
        }
    }

    m_playbackServer->processRequest(
        socket, expectedPath, m_playbackMimeType.toLatin1(), totalSize);
}

void VaultManager::pumpPlaybackClient(QTcpSocket *socket)
{
    auto it = m_playbackServer->clients().find(socket);
    if (it == m_playbackServer->clients().end() || !it->headersSent ||
        socket->state() != QAbstractSocket::ConnectedState)
        return;

    constexpr qint64 HighWaterBytes = 2 * 1024 * 1024;
    constexpr qint64 LowWaterBytes = 512 * 1024;
    constexpr int MaximumPrefetchRecords = 6;
    constexpr qint64 RecordBytes = 1024 * 1024;

    const qint64 pumpStartedMs = it->transferTimer.elapsed();
    ++it->pumpCallbackCount;
    const qint64 queuedAtPump = socket->bytesToWrite();
    it->bytesToWriteMin = it->bytesToWriteMin < 0
        ? queuedAtPump : qMin(it->bytesToWriteMin, queuedAtPump);
    it->bytesToWriteMax = qMax(it->bytesToWriteMax, queuedAtPump);
    if (it->lastQueueHigh && it->lastPumpMs > 0)
        it->queueHighWaterMs += qMax<qint64>(0, pumpStartedMs - it->lastPumpMs);
    it->lastPumpMs = pumpStartedMs;
    it->lastQueueHigh = queuedAtPump >= HighWaterBytes;

    if (it->remaining <= 0) {
        if (queuedAtPump == 0)
            socket->disconnectFromHost();
        return;
    }

    // Use matching rolling windows for socket-drain and authenticated decrypt
    // throughput. The counter is accumulated from QTcpSocket::bytesWritten,
    // so it measures data handed to the local TCP stack, not media consumption.
    // The queued-byte watermarks below separately account for socket pressure.
    double socketDrainBps = 0.0;
    double decryptBps = 0.0;
    const qint64 sampleElapsedMs = pumpStartedMs - it->lastRateSampleMs;
    if (it->lastRateSampleMs == 0) {
        it->lastRateSampleMs = pumpStartedMs;
        it->lastRateSampleSocketBytesDrained = it->socketBytesDrained;
        it->lastRateSampleDecryptBytes = it->decryptBytes;
        it->lastRateSampleDecryptTimeMs = it->totalDecryptTimeMs;
    } else if (sampleElapsedMs >= 250) {
        const qint64 socketDrainedBytes = qMax<qint64>(
            0, it->socketBytesDrained - it->lastRateSampleSocketBytesDrained);
        const qint64 decryptedBytes = qMax<qint64>(
            0, it->decryptBytes - it->lastRateSampleDecryptBytes);
        const qint64 decryptElapsedMs = qMax<qint64>(
            0, it->totalDecryptTimeMs - it->lastRateSampleDecryptTimeMs);
        const double socketDrainSampleBps =
            static_cast<double>(socketDrainedBytes) * 1000.0 /
            static_cast<double>(sampleElapsedMs);
        it->estimatedSocketDrainBps =
            it->estimatedSocketDrainBps <= 0.0
                ? socketDrainSampleBps
                : (it->estimatedSocketDrainBps * 0.70 +
                   socketDrainSampleBps * 0.30);
        socketDrainBps = it->estimatedSocketDrainBps;
        decryptBps = decryptElapsedMs > 0
            ? static_cast<double>(decryptedBytes) * 1000.0 /
                  static_cast<double>(decryptElapsedMs)
            : 0.0;
        it->lastRateSampleMs = pumpStartedMs;
        it->lastRateSampleSocketBytesDrained = it->socketBytesDrained;
        it->lastRateSampleDecryptBytes = it->decryptBytes;
        it->lastRateSampleDecryptTimeMs = it->totalDecryptTimeMs;
    }

    if (pumpStartedMs - it->lastPrefetchAdjustmentMs >= 250) {
        // Express the HTTP read-ahead target as a media-time runway. Socket
        // drain is only a transport proxy, so queued-byte watermarks remain
        // the independent back-pressure guard.
        qint64 targetBufferMs = 1500;
        if (decryptBps > 0.0 && socketDrainBps > 0.0 &&
            decryptBps < socketDrainBps * 1.5)
            targetBufferMs = 2500;
        it->targetBufferMs = targetBufferMs;
        const int predictedRecords = socketDrainBps > 0.0
            ? static_cast<int>(std::ceil(
                  socketDrainBps * static_cast<double>(targetBufferMs) /
                  (1000.0 * static_cast<double>(RecordBytes)))) + 1
            : 2;

        // Measure contiguous authenticated data at the next response byte,
        // not just total ready ranges (which may be out of order). Convert it
        // into seconds of transport runway using the smoothed drain estimate.
        qint64 contiguousReadyBytes = 0;
        qint64 cursor = it->offset - it->readyRangeBytesSent;
        while (true) {
            const auto ready = it->readyRanges.constFind(cursor);
            if (ready == it->readyRanges.constEnd() || !ready.value())
                break;
            const qint64 rangeSize = ready.value()->bytes.size();
            const qint64 alreadySent = cursor == it->offset - it->readyRangeBytesSent
                ? it->readyRangeBytesSent : 0;
            if (rangeSize <= alreadySent)
                break;
            contiguousReadyBytes += rangeSize - alreadySent;
            cursor += rangeSize;
        }

        const qint64 inFlightRecords = it->pendingReadOffsets.size() +
                                       it->readyRanges.size();
        const double contiguousSeconds = socketDrainBps > 0.0
            ? static_cast<double>(contiguousReadyBytes) / socketDrainBps : 0.0;
        const bool approachingStarvation = it->remaining > 0 &&
            queuedAtPump < LowWaterBytes &&
            (socketDrainBps <= 0.0 || contiguousSeconds < 0.75) &&
            inFlightRecords < MaximumPrefetchRecords;
        const int starvationTarget = approachingStarvation
            ? static_cast<int>(qMin<qint64>(MaximumPrefetchRecords,
                                            inFlightRecords + 2))
            : predictedRecords;
        const int memoryLimit = it->cachedPlaintextBytes >= 6 * RecordBytes
            ? 1 : (it->cachedPlaintextBytes >= 5 * RecordBytes ? 2 : 6);
        const int desiredRecords = qMax(predictedRecords, starvationTarget);
        it->adaptivePrefetchRecords = qBound(1,
            queuedAtPump >= HighWaterBytes ? desiredRecords - 1
                                           : desiredRecords,
            qMin(MaximumPrefetchRecords, memoryLimit));
        it->lastPrefetchAdjustmentMs = pumpStartedMs;
    }

    // Hysteresis prevents repeatedly waking the producer while the socket is
    // still congested. Resume only after the queued data falls below 512 KiB.
    if (queuedAtPump >= HighWaterBytes && !it->socketBackpressured) {
        it->socketBackpressured = true;
        qInfo() << "Stronghold video: HTTP socket backpressure engaged"
                << "queued" << queuedAtPump
                << "high watermark" << HighWaterBytes;
    }
    if (it->socketBackpressured) {
        if (queuedAtPump > LowWaterBytes)
            return;
        it->socketBackpressured = false;
        qInfo() << "Stronghold video: HTTP socket backpressure released"
                << "queued" << queuedAtPump
                << "low watermark" << LowWaterBytes;
    }

    // First drain any already-authenticated data. Writes are capped separately
    // so one large record cannot overshoot the socket high-water mark.
    drainPlaybackClient(socket);
    if (m_playbackDiagnosticsEnabled)
        emit playbackDiagnosticsChanged();
    it = m_playbackServer->clients().find(socket);
    if (it == m_playbackServer->clients().end() ||
        socket->state() != QAbstractSocket::ConnectedState)
        return;

    if (socket->bytesToWrite() >= HighWaterBytes) {
        it->socketBackpressured = true;
        return;
    }

    const bool previewActive = !m_activeVideoPreviewId.isEmpty();
    const QString sourceFileId = previewActive
        ? m_activeVideoPreviewId : m_activePlaybackFileId;
    const qint64 sourcePlaintextSize = previewActive
        ? m_activeVideoPreviewSize : m_activePlaybackSize;
    if (sourceFileId.isEmpty() || sourcePlaintextSize <= 0 ||
        !isUnlocked() || !m_masterKey.isValid() || m_activeVaultPath.isEmpty()) {
        socket->abort();
        return;
    }

    // The adaptive target remains a hard per-client plaintext-memory bound
    // of at most six 1 MiB authenticated ranges.
    // Seek/initial reads are submitted at higher priority than speculative
    // read-ahead so a newly requested range can jump ahead of queued prefetch.
    while (it->pendingReadOffsets.size() + it->readyRanges.size()
               < it->adaptivePrefetchRecords &&
           it->nextReadRemaining > 0 &&
           socket->bytesToWrite() < HighWaterBytes) {
        const qint64 recordRemaining = RecordBytes -
            (it->nextReadOffset % RecordBytes);
        const qint64 chunkSize = qMin(recordRemaining, it->nextReadRemaining);
        const qint64 requestedOffset = it->nextReadOffset;

        SecureKey workerKey;
        QString cloneError;
        if (!CryptoManager::cloneKey(m_masterKey, &workerKey, &cloneError)) {
            qWarning() << "Stronghold video: could not prepare guarded worker key"
                       << cloneError;
            socket->abort();
            return;
        }

        const quint64 generation = m_playbackGeneration;
        it->pendingReadOffsets.insert(requestedOffset);
        it->nextReadOffset += chunkSize;
        it->nextReadRemaining -= chunkSize;

        QPointer<VaultManager> manager(this);
        const auto clientCancellation = it->cancellation;
        auto completion = [manager, clientCancellation](
                                    QTcpSocket *target, quint64 jobGeneration,
                                    qint64 offset,
                                    const std::shared_ptr<PlaybackPlaintext> &plaintext,
                                    const QString &error) {
            if (!manager)
                return;
            QMetaObject::invokeMethod(manager.data(),
                [manager, clientCancellation, target, jobGeneration, offset,
                 plaintext, error]() {
                    if (manager)
                        manager->finishPlaybackRange(target, jobGeneration,
                            clientCancellation, offset, plaintext, error);
                }, Qt::QueuedConnection);
        };

        // Keep the first range on the reserved urgent pool. Within the
        // speculative pool, prioritize ranges by distance from the next byte
        // the client still needs; this matters when several ranges are queued
        // and a seek or slow decrypt leaves work waiting for a worker.
        const bool firstDemandedRange =
            it->socketBytesDrained == 0 && it->pendingReadOffsets.size() == 1 &&
            it->readyRanges.isEmpty();
        const qint64 distanceRecords = qMax<qint64>(
            0, (requestedOffset - it->offset) / RecordBytes);
        const int speculativePriority = qMax(
            0, MaximumPrefetchRecords -
                   static_cast<int>(qMin<qint64>(
                       MaximumPrefetchRecords - 1, distanceRecords)));
        const int readPriority = firstDemandedRange
            ? 10 : speculativePriority;
        m_playbackReader.readRange(
            m_activeVaultPath, sourceFileId, sourcePlaintextSize, requestedOffset,
            chunkSize, generation, socket, it->cancellation,
            std::move(workerKey), std::move(completion), readPriority);
    }
}

void VaultManager::drainPlaybackClient(QTcpSocket *socket)
{
    auto it = m_playbackServer->clients().find(socket);
    if (it == m_playbackServer->clients().end() || !it->headersSent ||
        socket->state() != QAbstractSocket::ConnectedState)
        return;

    constexpr qint64 HighWaterBytes = 2 * 1024 * 1024;
    constexpr qint64 MaximumWriteBytes = 256 * 1024;

    while (socket->bytesToWrite() < HighWaterBytes) {
        // If a previous write consumed only part of a plaintext range, derive
        // its original map key from the current response offset and cursor.
        const qint64 rangeKey = it->offset - it->readyRangeBytesSent;
        auto ready = it->readyRanges.find(rangeKey);
        if (ready == it->readyRanges.end())
            break;

        const std::shared_ptr<PlaybackPlaintext> batch = ready.value();
        const qint64 batchSize = batch->bytes.size();
        const qint64 available = batchSize - it->readyRangeBytesSent;
        if (available <= 0) {
            it->cachedPlaintextBytes -= batchSize;
            it->readyRanges.erase(ready);
            it->readyRangeBytesSent = 0;
            continue;
        }

        const qint64 capacity = HighWaterBytes - socket->bytesToWrite();
        const qint64 writeSize = qMin(available,
            qMin(capacity, MaximumWriteBytes));
        if (writeSize <= 0)
            break;

        QElapsedTimer writeTimer;
        writeTimer.start();
        const qint64 written = socket->write(
            batch->bytes.constData() + it->readyRangeBytesSent, writeSize);
        const qint64 writeElapsed = writeTimer.elapsed();
        it->writeTimeMs += writeElapsed;
        it->writeMaxMs = qMax(it->writeMaxMs, writeElapsed);
        if (written <= 0) {
            socket->abort();
            return;
        }

        it->offset += written;
        it->remaining -= written;
        it->readyRangeBytesSent += written;
        if (it->readyRangeBytesSent == batchSize) {
            // The shared plaintext owner wipes the complete record as soon
            // as the final queued write no longer references it.
            it->cachedPlaintextBytes -= batchSize;
            it->readyRanges.erase(ready);
            it->readyRangeBytesSent = 0;
        }

        if (written < writeSize)
            break;
    }

    if (it->remaining <= 0 && socket->bytesToWrite() == 0)
        socket->disconnectFromHost();
}

void VaultManager::finishPlaybackRange(
    QTcpSocket *socket, quint64 generation,
    const std::shared_ptr<std::atomic_bool> &clientCancellation,
    qint64 requestedOffset,
    const std::shared_ptr<PlaybackPlaintext> &plaintext, const QString &error)
{
    if (generation != m_playbackGeneration || !clientCancellation ||
        clientCancellation->load(std::memory_order_acquire))
        return;
    auto it = m_playbackServer->clients().find(socket);
    if (it == m_playbackServer->clients().end() ||
        it->cancellation != clientCancellation)
        return;
    it->pendingReadOffsets.remove(requestedOffset);

    if (!isUnlocked() || !m_masterKey.isValid() ||
        socket->state() != QAbstractSocket::ConnectedState ||
        !plaintext || !error.isEmpty() || plaintext->bytes.isEmpty()) {
        if (!error.isEmpty())
            qWarning() << "Stronghold video: authenticated background range read failed"
                       << error;
        socket->abort();
        return;
    }

    // Ignore a completed range if a seek/restart has moved this response
    // window. Its shared plaintext owner wipes the discarded bytes.
    if (requestedOffset < it->offset - it->readyRangeBytesSent ||
        requestedOffset >= it->nextReadOffset ||
        it->readyRanges.contains(requestedOffset)) {
        // A completed range can become obsolete when the response window
        // moves (for example, during a seek). Do not let that completion leave
        // the producer idle: immediately refill the current window.
        pumpPlaybackClient(socket);
        return;
    }

    const qint64 decryptElapsedMs = qMax<qint64>(1, plaintext->elapsedMs);
    it->decryptTimeMs += decryptElapsedMs;
    it->totalDecryptTimeMs += decryptElapsedMs;
    it->decryptBytes += plaintext->bytes.size();
    it->decryptMaxMs = qMax(it->decryptMaxMs, plaintext->elapsedMs);
    ++it->decryptCalls;
    it->cachedPlaintextBytes += plaintext->bytes.size();
    it->readyRanges.insert(requestedOffset, plaintext);

    // Drain in byte order, respecting the socket's bounded queue. The
    // bytesWritten callback will resume this pump after backpressure clears.
    pumpPlaybackClient(socket);
    if (m_playbackDiagnosticsEnabled)
        emit playbackDiagnosticsChanged();
}

/**
 * Queue a photo or document preview for background generation.
 * Metadata is copied on the manager thread; workers never inspect QML-facing
 * lists or touch QObject state owned by the GUI thread.
 */
bool VaultManager::requestFilePreview(const QString &fileId, const QString &kind)
{
    if (!ensureActiveStorageAvailable() || !isUnlocked() ||
        !m_activeStorage || fileId.isEmpty() ||
        (kind != QStringLiteral("photo") && kind != QStringLiteral("document")))
        return false;

    QString fileName;
    QString mimeType;
    qint64 sourceSize = -1;
    bool found = false;
    for (const QVariant &value : m_files) {
        const QVariantMap item = value.toMap();
        if (item.value(QStringLiteral("id")).toString() != fileId)
            continue;
        found = true;
        fileName = item.value(QStringLiteral("name")).toString();
        mimeType = item.value(QStringLiteral("mimeType")).toString();
        sourceSize = item.value(QStringLiteral("size")).toLongLong();
        break;
    }
    if (!found)
        return true;

    // Keep concurrent source buffers bounded on mobile hardware.
    const qint64 maximumSize = kind == QStringLiteral("photo")
        ? MaximumImageViewBytes
        : ((mimeType.compare(QStringLiteral("application/pdf"),
                             Qt::CaseInsensitive) == 0 ||
            QFileInfo(fileName).suffix().compare(QStringLiteral("pdf"),
                                                 Qt::CaseInsensitive) == 0)
            ? MaximumPdfBytes : MaximumTextDocumentBytes);
    if (sourceSize <= 0 || sourceSize > maximumSize)
        return true;

    const QString queueKey = kind + QLatin1Char(':') + fileId;
    if (m_filePreviewQueued.contains(queueKey))
        return true;

    // Bound active plus waiting jobs so a large folder cannot accumulate an
    // unbounded number of guarded key copies and decrypted source buffers.
    if (m_filePreviewQueued.size() >= 4)
        return false;

    SecureKey workerKey;
    QString error;
    if (!CryptoManager::cloneKey(m_masterKey, &workerKey, &error)) {
        qWarning() << "Stronghold: could not prepare background preview key:" << error;
        return true;
    }

    m_filePreviewQueued.insert(queueKey);
    const quint64 generation = m_filePreviewGeneration;
    QPointer<VaultManager> manager(this);
    auto completion = [manager](const QString &completedId,
                                const QString &completedKind,
                                quint64 completedGeneration,
                                const QString &dataUrl) {
        if (!manager)
            return;
        QMetaObject::invokeMethod(manager.data(),
            [manager, completedId, completedKind, completedGeneration, dataUrl]() {
                if (manager)
                    manager->handleFilePreviewReady(completedId, completedKind,
                                                    completedGeneration, dataUrl);
            }, Qt::QueuedConnection);
    };

    m_filePreviewPool.start(new FilePreviewTask(
        m_activeVaultPath, fileId, kind, fileName, mimeType, sourceSize,
        std::move(workerKey), generation, std::move(completion)));
    return true;
}

/** Publish a completed thumbnail only if the same vault session is still active. */
void VaultManager::handleFilePreviewReady(const QString &fileId,
                                          const QString &kind,
                                          quint64 generation,
                                          const QString &dataUrl)
{
    // An old vault's callback must not remove a same-ID job queued after unlock.
    if (generation != m_filePreviewGeneration || !isUnlocked())
        return;
    m_filePreviewQueued.remove(kind + QLatin1Char(':') + fileId);
    emit filePreviewReady(fileId, kind, dataUrl);
}

void VaultManager::requestVideoPreview(const QString &fileId)
{
    if (!ensureActiveStorageAvailable() || !isUnlocked() || !m_activeStorage || fileId.isEmpty() ||
        m_videoPreviewQueued.contains(fileId))
        return;

    bool isVideo = false;
    for (const QVariant &value : m_files) {
        const QVariantMap item = value.toMap();
        if (item.value(QStringLiteral("id")).toString() == fileId) {
            isVideo =
                item.value(QStringLiteral("category")).toString()
                    .compare(QStringLiteral("Videos"), Qt::CaseInsensitive) == 0 ||
                item.value(QStringLiteral("mimeType")).toString()
                    .startsWith(QStringLiteral("video/"), Qt::CaseInsensitive);
            break;
        }
    }
    if (!isVideo)
        return;

    m_videoPreviewQueued.insert(fileId);
    m_pendingVideoPreviewIds.enqueue(fileId);
    startNextVideoPreview();
}

void VaultManager::prioritizeVideoPreviews(const QStringList &orderedFileIds)
{
    // Keep the active decoder untouched. Reorder only waiting previews, then
    // append queued items that are absent from the latest viewport snapshot.
    QQueue<QString> reordered;
    QSet<QString> added;
    for (const QString &fileId : orderedFileIds) {
        if (fileId.isEmpty() || fileId == m_activeVideoPreviewId ||
            added.contains(fileId) || !m_pendingVideoPreviewIds.contains(fileId))
            continue;
        reordered.enqueue(fileId);
        added.insert(fileId);
    }
    for (const QString &fileId : m_pendingVideoPreviewIds) {
        if (fileId.isEmpty() || fileId == m_activeVideoPreviewId ||
            added.contains(fileId))
            continue;
        reordered.enqueue(fileId);
        added.insert(fileId);
    }
    m_pendingVideoPreviewIds = reordered;
}

void VaultManager::startNextVideoPreview()
{
    if (!ensureActiveStorageAvailable() || !m_activeVideoPreviewId.isEmpty() || !isUnlocked() ||
        !m_activeStorage || m_pendingVideoPreviewIds.isEmpty())
        return;

    const QString fileId = m_pendingVideoPreviewIds.dequeue();
    m_activeVideoPreviewId = fileId;

    // Reuse a previously generated encrypted video poster before starting
    // MediaHub. Invalid or unauthenticated sidecars fall through to decoding.
    QByteArray cachedPoster;
    QString thumbnailReadError;
    const bool haveCachedPoster = m_activeStorage->readFileThumbnail(
        m_masterKey, fileId, &cachedPoster, &thumbnailReadError);
    qInfo() << "Stronghold thumbnail: encrypted video cache"
            << (haveCachedPoster ? "hit" : "miss")
            << "file" << fileId
            << (haveCachedPoster ? QString() : thumbnailReadError);
    if (haveCachedPoster) {
        QImage cachedImage = QImage::fromData(cachedPoster, "JPG");
        if (!cachedImage.isNull()) {
            const QString cachedUrl =
                QStringLiteral("data:image/jpeg;base64,") +
                QString::fromLatin1(cachedPoster.toBase64());
            sodium_memzero(cachedImage.bits(),
                           static_cast<size_t>(cachedImage.sizeInBytes()));
            sodium_memzero(cachedPoster.data(),
                           static_cast<size_t>(cachedPoster.size()));
            // A cache hit is already persisted; do not rewrite it on every view.
            finishVideoPreview(cachedUrl, false);
            return;
        }
    }
    if (!cachedPoster.isEmpty())
        sodium_memzero(cachedPoster.data(),
                       static_cast<size_t>(cachedPoster.size()));

    // MediaHub on Ubuntu Touch rejects QIODevice-backed media with an empty
    // URI. Serve the decrypted preview from the same loopback-only HTTP
    // mechanism used by full playback instead.
    qint64 sourceSize = -1;
    QString displayName;
    QString mimeType;
    for (const QVariant &value : m_files) {
        const QVariantMap item = value.toMap();
        if (item.value(QStringLiteral("id")).toString() == fileId) {
            sourceSize = item.value(QStringLiteral("size")).toLongLong();
            displayName = item.value(QStringLiteral("name")).toString();
            mimeType = item.value(QStringLiteral("mimeType")).toString();
            break;
        }
    }
    if (sourceSize <= 0) {
        qWarning() << "Stronghold: video preview has an invalid size" << sourceSize;
        finishVideoPreview();
        return;
    }

    // Keep previews bounded in memory: MediaHub requests only the byte ranges
    // it needs, and each range is authenticated/decrypted on demand just like
    // full playback. This also removes the old 64 MiB preview size ceiling.
    m_activeVideoPreviewSize = sourceSize;
    m_videoPreviewTargetPositionMs = -1;
    if (!m_videoPreviewFallbackJpeg.isEmpty()) {
        sodium_memzero(m_videoPreviewFallbackJpeg.data(),
                       static_cast<size_t>(m_videoPreviewFallbackJpeg.size()));
        m_videoPreviewFallbackJpeg.clear();
    }

    if (!mimeType.startsWith(QStringLiteral("video/"), Qt::CaseInsensitive)) {
        QMimeDatabase mimeDatabase;
        const QString detected = mimeDatabase.mimeTypeForFile(
            displayName, QMimeDatabase::MatchExtension).name();
        if (detected.startsWith(QStringLiteral("video/"), Qt::CaseInsensitive))
            mimeType = detected;
    }
    const QRegularExpression mimePattern(
        QStringLiteral("^[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+$"));
    if (!mimeType.startsWith(QStringLiteral("video/"), Qt::CaseInsensitive) ||
        !mimePattern.match(mimeType).hasMatch())
        mimeType = QStringLiteral("application/octet-stream");

    QString extension = QFileInfo(displayName).suffix().toLower();
    if (!QRegularExpression(QStringLiteral("^[a-z0-9]{1,8}$")).match(extension).hasMatch())
        extension = QStringLiteral("bin");

    QByteArray tokenBytes(32, '\0');
    randombytes_buf(tokenBytes.data(), static_cast<size_t>(tokenBytes.size()));
    m_playbackToken = tokenBytes.toHex();
    sodium_memzero(tokenBytes.data(), static_cast<size_t>(tokenBytes.size()));
    m_playbackMimeType = mimeType;
    m_playbackExtension = extension;

    if (!m_playbackServer ||
        !m_playbackServer->listen(QHostAddress::LocalHost, 0)) {
        qWarning() << "Stronghold: could not start private preview endpoint";
        finishVideoPreview();
        return;
    }

    QUrl previewUrl;
    previewUrl.setScheme(QStringLiteral("http"));
    previewUrl.setHost(QStringLiteral("127.0.0.1"));
    previewUrl.setPort(m_playbackServer->serverPort());
    previewUrl.setPath(QStringLiteral("/") + QString::fromLatin1(m_playbackToken)
                       + QStringLiteral("/media.") + extension);

    m_videoPlayer->setMuted(true);
    m_videoPlayer->setVolume(0);
    m_videoPlayer->setMedia(QMediaContent(previewUrl));
    m_videoPreviewTimeout->start();
    qInfo() << "Stronghold preview: starting"
            << "file" << fileId
            << "bytes" << m_activeVideoPreviewSize
            << "mime" << m_playbackMimeType
            << "extension" << m_playbackExtension
            << "port" << m_playbackServer->serverPort();
    m_videoPlayer->play();
}

void VaultManager::finishVideoPreview(const QString &dataUrl, bool persistThumbnail)
{
    ++m_playbackGeneration;
    if (m_activeVideoPreviewId.isEmpty())
        return;

    const QString fileId = m_activeVideoPreviewId;
    // A completed preview no longer needs its temporary plaintext fallback.
    if (!m_videoPreviewFallbackJpeg.isEmpty()) {
        sodium_memzero(m_videoPreviewFallbackJpeg.data(),
                       static_cast<size_t>(m_videoPreviewFallbackJpeg.size()));
        m_videoPreviewFallbackJpeg.clear();
    }
    // Persist a valid decoded poster as the same encrypted sidecar used by
    // photo/document previews. Cache failures never affect preview display.
    static const QString jpegPrefix =
        QStringLiteral("data:image/jpeg;base64,");
    if (persistThumbnail && m_activeStorage && isUnlocked() &&
        dataUrl.startsWith(jpegPrefix)) {
        QByteArray jpeg = QByteArray::fromBase64(
            dataUrl.mid(jpegPrefix.size()).toLatin1());
        QImage poster = QImage::fromData(jpeg, "JPG");
        if (!poster.isNull()) {
            QString cacheError;
            if (!m_activeStorage->writeFileThumbnail(
                    m_masterKey, fileId, jpeg, &cacheError)) {
                qWarning() << "Stronghold thumbnail: encrypted video cache save failed"
                           << "file" << fileId << cacheError;
            } else {
                qInfo() << "Stronghold thumbnail: encrypted video cache saved"
                        << "file" << fileId << "bytes" << jpeg.size();
            }
            sodium_memzero(poster.bits(),
                           static_cast<size_t>(poster.sizeInBytes()));
        }
        if (!jpeg.isEmpty())
            sodium_memzero(jpeg.data(), static_cast<size_t>(jpeg.size()));
    }
    m_videoPreviewTimeout->stop();
    m_videoPlayer->stop();
    m_videoPlayer->setMedia(QMediaContent());
    // Stop accepting requests before wiping the preview's bearer token and
    // decrypted bytes. Preview and full playback never share the endpoint.
    // Stop the private endpoint and wipe all per-client cached plaintext.
    if (m_playbackServer)
        m_playbackServer->stop();
    if (!m_playbackToken.isEmpty())
        sodium_memzero(m_playbackToken.data(),
                       static_cast<size_t>(m_playbackToken.size()));
    m_playbackToken.clear();
    m_playbackMimeType.clear();
    m_playbackExtension.clear();


    m_activeVideoPreviewId.clear();
    m_activeVideoPreviewSize = 0;
    m_videoPreviewTargetPositionMs = -1;
    m_videoPreviewQueued.remove(fileId);
    emit videoPreviewReady(fileId, dataUrl);
    QTimer::singleShot(0, this, [this]() { startNextVideoPreview(); });
}

void VaultManager::cancelVideoPreviews()
{
    ++m_playbackGeneration;
    m_videoPreviewTimeout->stop();
    m_videoPlayer->stop();
    m_videoPlayer->setMedia(QMediaContent());
    // Stop accepting requests before wiping the preview's bearer token and
    // decrypted bytes. Preview and full playback never share the endpoint.
    // Stop the private endpoint and wipe all per-client cached plaintext.
    if (m_playbackServer)
        m_playbackServer->stop();
    if (!m_playbackToken.isEmpty())
        sodium_memzero(m_playbackToken.data(),
                       static_cast<size_t>(m_playbackToken.size()));
    m_playbackToken.clear();
    m_playbackMimeType.clear();
    m_playbackExtension.clear();


    if (!m_activeVideoPreviewId.isEmpty())
        emit videoPreviewReady(m_activeVideoPreviewId, QString());
    m_activeVideoPreviewId.clear();
    m_activeVideoPreviewSize = 0;
    m_videoPreviewTargetPositionMs = -1;
    m_pendingVideoPreviewIds.clear();
    m_videoPreviewQueued.clear();
}

bool VaultManager::refreshFiles()
{
    if (!ensureActiveStorageAvailable() || !isUnlocked() || !m_activeStorage) {
        if (!m_files.isEmpty()) {
            m_files.clear();
            emit filesChanged();
        }
        return false;
    }

    QList<VaultFileEntry> entries;
    QString error;
    if (!m_activeStorage->listFiles(m_masterKey, &entries, &error)) {
        setError(error);
        return false;
    }

    QVariantList updated;
    updated.reserve(entries.size());
    for (const VaultFileEntry &entry : entries) {
        QVariantMap item;
        item.insert(QStringLiteral("id"), entry.id);
        item.insert(QStringLiteral("name"), entry.name);
        item.insert(QStringLiteral("mimeType"), entry.mimeType);
        item.insert(QStringLiteral("category"), entry.category);
        item.insert(QStringLiteral("folderId"), entry.folderId);
        item.insert(QStringLiteral("size"), entry.size);
        item.insert(QStringLiteral("createdUtc"), entry.createdUtc);
        updated.append(item);
    }

    if (m_files != updated) {
        m_files = updated;
        emit filesChanged();
    }
    QList<VaultFolderEntry> folderEntries;
    if (!m_activeStorage->listFolders(m_masterKey, &folderEntries, &error)) {
        setError(error);
        return false;
    }
    QVariantList updatedFolders;
    updatedFolders.reserve(folderEntries.size());
    for (const VaultFolderEntry &folder : folderEntries) {
        QVariantMap item;
        item.insert(QStringLiteral("id"), folder.id);
        item.insert(QStringLiteral("name"), folder.name);
        item.insert(QStringLiteral("parentId"), folder.parentId);
        item.insert(QStringLiteral("category"), folder.category);
        item.insert(QStringLiteral("color"), folder.color);
        item.insert(QStringLiteral("createdUtc"), folder.createdUtc);
        updatedFolders.append(item);
    }
    if (m_folders != updatedFolders) {
        m_folders = updatedFolders;
        emit foldersChanged();
    }
    return true;
}

/** Create a private folder or nested subfolder in the active vault. */
bool VaultManager::createFolder(const QString &name, const QString &parentId,
                                const QString &category)
{
    clearError();
    if (!ensureActiveStorageAvailable())
        return false;
    if (!isUnlocked() || !m_activeStorage) { setError(QStringLiteral("Unlock a vault before creating folders.")); return false; }
    QString folderId, error;
    if (!m_activeStorage->createFolder(m_masterKey, name, parentId, category,
                                       &folderId, &error)) { setError(error); return false; }
    return refreshFiles();
}

bool VaultManager::setFolderColor(const QString &folderId, const QString &color)
{
    clearError();
    if (!ensureActiveStorageAvailable())
        return false;
    if (!isUnlocked() || !m_activeStorage) {
        setError(QStringLiteral("Unlock a vault before changing folder colours."));
        return false;
    }
    if (!m_activeStorage->setFolderColor(m_masterKey, folderId, color, &m_lastError)) {
        emit lastErrorChanged();
        return false;
    }
    return refreshFiles();
}

/** Move an encrypted item by changing only its authenticated folder metadata. */
bool VaultManager::moveFileToFolder(const QString &fileId, const QString &folderId)
{
    clearError();
    if (!ensureActiveStorageAvailable())
        return false;
    if (!isUnlocked() || !m_activeStorage) { setError(QStringLiteral("Unlock a vault before organising files.")); return false; }
    QString error;
    if (!m_activeStorage->moveFileToFolder(m_masterKey, fileId, folderId, &error)) { setError(error); return false; }
    return refreshFiles();
}

/** Rename a file by changing only its authenticated metadata, then refresh the UI model. */
bool VaultManager::renameFile(const QString &fileId, const QString &newName)
{
    clearError();
    if (!ensureActiveStorageAvailable())
        return false;
    if (!isUnlocked() || !m_activeStorage) {
        setError(QStringLiteral("Unlock a vault before renaming files."));
        return false;
    }
    QString error;
    if (!m_activeStorage->renameFile(m_masterKey, fileId, newName, &error)) {
        setError(error);
        return false;
    }
    return refreshFiles();
}

bool VaultManager::renameFolder(const QString &folderId, const QString &newName)
{
    clearError();
    if (!ensureActiveStorageAvailable())
        return false;
    if (!isUnlocked() || !m_activeStorage) {
        setError(QStringLiteral("Unlock a vault before renaming folders."));
        return false;
    }
    QString error;
    if (!m_activeStorage->renameFolder(m_masterKey, folderId, newName, &error)) {
        setError(error);
        return false;
    }
    return refreshFiles();
}

/** Move a folder together with all descendants by updating encrypted hierarchy metadata. */
bool VaultManager::moveFolderToFolder(const QString &folderId, const QString &parentId)
{
    clearError();
    if (!ensureActiveStorageAvailable())
        return false;
    if (!isUnlocked() || !m_activeStorage) {
        setError(QStringLiteral("Unlock a vault before organising folders."));
        return false;
    }
    QString error;
    if (!m_activeStorage->moveFolderToFolder(m_masterKey, folderId, parentId, &error)) {
        setError(error);
        return false;
    }
    return refreshFiles();
}

/** Remove only an empty folder; contents must be moved or deleted first. */
bool VaultManager::removeFolder(const QString &folderId)
{
    clearError();
    if (!ensureActiveStorageAvailable())
        return false;
    if (!isUnlocked() || !m_activeStorage) { setError(QStringLiteral("Unlock a vault before deleting folders.")); return false; }
    QString error;
    if (!m_activeStorage->removeFolder(m_masterKey, folderId, &error)) { setError(error); return false; }
    return refreshFiles();
}

/**
 * Decrypt selected vault items into a private, short-lived staging directory.
 *
 * Content Hub needs a local file URL to hand an item to the selected
 * destination application. The staging directory remains inside Stronghold's
 * confined cache; it is removed as soon as the transfer completes or aborts.
 * The encrypted originals and authenticated vault index are never modified.
 */
QVariantList VaultManager::prepareFilesForContentHub(const QStringList &fileIds)
{
    clearError();
    if (!ensureActiveStorageAvailable())
        return {};
    if (!isUnlocked() || !m_activeStorage) {
        setError(QStringLiteral("Unlock a vault before downloading files."));
        return {};
    }
    if (fileIds.isEmpty()) {
        setError(QStringLiteral("Select at least one file to download."));
        return {};
    }

    // Only one export can be active because the UI blocks other transfers.
    cleanupContentHubExports();

    const QString cachePath =
        QStandardPaths::writableLocation(QStandardPaths::CacheLocation);
    if (cachePath.isEmpty()) {
        setError(QStringLiteral("The application cache directory is unavailable."));
        return {};
    }

    QDir cacheDirectory(cachePath);
    if (!cacheDirectory.exists() && !cacheDirectory.mkpath(QStringLiteral("."))) {
        setError(QStringLiteral("Could not prepare private export storage."));
        return {};
    }

    const QString stagingName =
        QStringLiteral("content-export-%1").arg(
            QUuid::createUuid().toString(QUuid::WithoutBraces));
    const QString stagingPath = cacheDirectory.filePath(stagingName);
    if (!cacheDirectory.mkpath(stagingName)) {
        setError(QStringLiteral("Could not create private export storage."));
        return {};
    }
    // Content Hub's transfer helper must be able to traverse the staging
    // directory. Keep it non-writable to other users; AppArmor's
    // content_exchange_source policy controls which confined apps can access
    // this export during the hand-off.
    if (!QFile::setPermissions(stagingPath,
            QFileDevice::ReadOwner | QFileDevice::WriteOwner |
            QFileDevice::ExeOwner | QFileDevice::ReadGroup |
            QFileDevice::ExeGroup | QFileDevice::ReadOther |
            QFileDevice::ExeOther)) {
        QDir(stagingPath).removeRecursively();
        setError(QStringLiteral("Could not secure private export storage."));
        return {};
    }
    m_contentHubExportDirectory = stagingPath;

    QVariantList preparedItems;
    QSet<QString> usedNames;
    for (const QString &fileId : fileIds) {
        QString displayName;
        for (const QVariant &value : m_files) {
            const QVariantMap item = value.toMap();
            if (item.value(QStringLiteral("id")).toString() == fileId) {
                displayName = item.value(QStringLiteral("name")).toString();
                break;
            }
        }
        if (displayName.isEmpty()) {
            cleanupContentHubExports();
            setError(QStringLiteral("A selected file is no longer available."));
            return {};
        }

        // Use only the basename from authenticated metadata; never accept a
        // path supplied by QML as an export destination or filename.
        QString safeName = QFileInfo(displayName).fileName();
        if (safeName.isEmpty() || safeName == QStringLiteral(".") ||
            safeName == QStringLiteral("..")) {
            cleanupContentHubExports();
            setError(QStringLiteral("A stored filename is invalid."));
            return {};
        }

        // Keep duplicate names distinct within this one transfer.
        const QFileInfo nameInfo(safeName);
        const QString baseName = nameInfo.completeBaseName().isEmpty()
            ? nameInfo.fileName() : nameInfo.completeBaseName();
        const QString suffix = nameInfo.completeSuffix();
        int duplicate = 1;
        while (usedNames.contains(safeName)) {
            safeName = baseName + QStringLiteral(" (%1)").arg(duplicate++);
            if (!suffix.isEmpty())
                safeName += QStringLiteral(".") + suffix;
        }
        usedNames.insert(safeName);

        const QString destinationPath =
            QDir(stagingPath).filePath(safeName);
        QString error;
        if (!m_activeStorage->exportFile(m_masterKey, fileId,
                                         destinationPath, &error)) {
            cleanupContentHubExports();
            setError(error);
            return {};
        }
        // QSaveFile creates the staged file atomically. Grant read access so
        // the Content Hub transfer helper can copy it to the selected
        // destination; AppArmor still confines access to approved transfers.
        if (!QFile::setPermissions(destinationPath,
                QFileDevice::ReadOwner | QFileDevice::WriteOwner |
                QFileDevice::ReadGroup | QFileDevice::ReadOther)) {
            cleanupContentHubExports();
            setError(QStringLiteral("Could not secure a temporary export file."));
            return {};
        }

        QVariantMap contentItem;
        contentItem.insert(QStringLiteral("name"), safeName);
        contentItem.insert(QStringLiteral("url"),
                           QUrl::fromLocalFile(destinationPath));
        preparedItems.append(contentItem);
    }

    return preparedItems;
}

QVariantList VaultManager::prepareFolderArchiveForContentHub(
    const QString &folderId, const QString &format)
{
    clearError();
    if (!ensureActiveStorageAvailable())
        return {};
    if (!isUnlocked() || !m_activeStorage) {
        setError(QStringLiteral("Unlock a vault before downloading folders."));
        return {};
    }
    const QString archiveFormat = format.trimmed().toLower();
    if (archiveFormat != QStringLiteral("zip") &&
        archiveFormat != QStringLiteral("tar")) {
        setError(QStringLiteral("Choose ZIP or TAR format."));
        return {};
    }

    QVariantMap rootFolder;
    QHash<QString, QVariantMap> folderById;
    for (const QVariant &value : m_folders) {
        const QVariantMap folder = value.toMap();
        const QString id = folder.value(QStringLiteral("id")).toString();
        if (!id.isEmpty())
            folderById.insert(id, folder);
        if (id == folderId)
            rootFolder = folder;
    }
    if (rootFolder.isEmpty()) {
        setError(QStringLiteral("The selected folder is no longer available."));
        return {};
    }

    auto safeComponent = [](const QString &name) {
        return !name.isEmpty() && name != QStringLiteral(".") &&
            name != QStringLiteral("..") &&
            !name.contains(QLatin1Char('/')) &&
            !name.contains(QLatin1Char('\\')) &&
            !name.contains(QChar::Null);
    };
    const QString rootName = rootFolder.value(QStringLiteral("name")).toString();
    if (!safeComponent(rootName)) {
        setError(QStringLiteral("The folder contains an invalid name."));
        return {};
    }

    // Resolve the complete descendant tree using authenticated in-memory
    // metadata. Stable folder IDs, not names, determine ancestry.
    QSet<QString> subtree;
    subtree.insert(folderId);
    bool added = true;
    while (added) {
        added = false;
        for (auto it = folderById.cbegin(); it != folderById.cend(); ++it) {
            if (!subtree.contains(it.key()) &&
                subtree.contains(it.value().value(QStringLiteral("parentId")).toString())) {
                subtree.insert(it.key());
                added = true;
            }
        }
    }

    auto relativeFolderPath = [&](const QString &id, QString *path) {
        QStringList components;
        QString current = id;
        QSet<QString> visited;
        while (!current.isEmpty()) {
            if (visited.contains(current) || !folderById.contains(current))
                return false;
            visited.insert(current);
            const QVariantMap folder = folderById.value(current);
            const QString name = folder.value(QStringLiteral("name")).toString();
            if (!safeComponent(name))
                return false;
            components.prepend(name);
            if (current == folderId)
                break;
            current = folder.value(QStringLiteral("parentId")).toString();
        }
        if (components.isEmpty() || components.first() != rootName)
            return false;
        *path = components.join(QLatin1Char('/'));
        return true;
    };

    // Only one Content Hub export can be active at a time.
    cleanupContentHubExports();
    const QString cachePath =
        QStandardPaths::writableLocation(QStandardPaths::CacheLocation);
    if (cachePath.isEmpty()) {
        setError(QStringLiteral("The application cache directory is unavailable."));
        return {};
    }
    QDir cacheDirectory(cachePath);
    if (!cacheDirectory.exists() && !cacheDirectory.mkpath(QStringLiteral("."))) {
        setError(QStringLiteral("Could not prepare private export storage."));
        return {};
    }
    const QString stagingName =
        QStringLiteral("content-export-%1").arg(
            QUuid::createUuid().toString(QUuid::WithoutBraces));
    const QString stagingPath = cacheDirectory.filePath(stagingName);
    if (!cacheDirectory.mkpath(stagingName)) {
        setError(QStringLiteral("Could not create private export storage."));
        return {};
    }
    m_contentHubExportDirectory = stagingPath;
    auto fail = [&](const QString &message) -> QVariantList {
        cleanupContentHubExports();
        setError(message);
        return {};
    };

    const QString payloadDirectory = QDir(stagingPath).filePath(QStringLiteral("payloads"));
    if (!QDir().mkpath(payloadDirectory) ||
        !QFile::setPermissions(payloadDirectory,
            QFileDevice::ReadOwner | QFileDevice::WriteOwner |
            QFileDevice::ExeOwner))
        return fail(QStringLiteral("Could not prepare private temporary archive contents."));

    const QString archiveName = rootName + QLatin1Char('.') + archiveFormat;
    const QString archivePath = QDir(stagingPath).filePath(archiveName);
    struct archive *writer = archive_write_new();
    if (!writer)
        return fail(QStringLiteral("Could not create the archive writer."));
    const int formatStatus = archiveFormat == QStringLiteral("zip")
        ? archive_write_set_format_zip(writer)
        : archive_write_set_format_pax_restricted(writer);
    if (formatStatus != ARCHIVE_OK ||
        archive_write_open_filename(writer, QFile::encodeName(archivePath).constData()) != ARCHIVE_OK) {
        const QString message = QString::fromLocal8Bit(archive_error_string(writer)
            ? archive_error_string(writer) : "Could not open the archive destination.");
        archive_write_free(writer);
        return fail(message);
    }

    bool ok = true;
    QString archiveError;
    auto addEntry = [&](const QString &archivePathName, const QString &sourcePath,
                        bool directory, qint64 size) {
        struct archive_entry *entry = archive_entry_new();
        if (!entry) {
            archiveError = QStringLiteral("Could not allocate an archive entry.");
            return false;
        }
        const QByteArray encodedName = archivePathName.toUtf8();
        archive_entry_set_pathname_utf8(entry, encodedName.constData());
        archive_entry_set_filetype(entry, directory ? AE_IFDIR : AE_IFREG);
        archive_entry_set_perm(entry, directory ? 0755 : 0644);
        archive_entry_set_size(entry, directory ? 0 : size);
        if (archive_write_header(writer, entry) != ARCHIVE_OK) {
            archiveError = QString::fromLocal8Bit(archive_error_string(writer)
                ? archive_error_string(writer) : "Could not write an archive entry.");
            archive_entry_free(entry);
            return false;
        }
        if (!directory) {
            QFile input(sourcePath);
            if (!input.open(QIODevice::ReadOnly)) {
                archiveError = QStringLiteral("Could not read a decrypted archive member.");
                archive_entry_free(entry);
                return false;
            }
            QByteArray buffer(64 * 1024, Qt::Uninitialized);
            struct PlaintextBufferWiper {
                QByteArray &bytes;
                ~PlaintextBufferWiper() {
                    if (!bytes.isEmpty())
                        sodium_memzero(bytes.data(), static_cast<size_t>(bytes.size()));
                }
            } bufferWiper{buffer};
            while (!input.atEnd()) {
                const qint64 count = input.read(buffer.data(), buffer.size());
                if (count < 0) {
                    archiveError = QStringLiteral("Could not read a decrypted archive member completely.");
                    archive_entry_free(entry);
                    return false;
                }
                if (count == 0)
                    break;
                qint64 written = 0;
                while (written < count) {
                    const la_ssize_t result = archive_write_data(
                        writer, buffer.constData() + written,
                        static_cast<size_t>(count - written));
                    if (result <= 0) {
                        archiveError = QString::fromLocal8Bit(archive_error_string(writer)
                            ? archive_error_string(writer) : "Could not write archive data.");
                        archive_entry_free(entry);
                        return false;
                    }
                    written += result;
                }
            }
        }
        archive_entry_free(entry);
        return true;
    };

    // Add directories first so empty folders survive extraction.
    QStringList folderIds = subtree.values();
    std::sort(folderIds.begin(), folderIds.end(), [&](const QString &a, const QString &b) {
        QString pa, pb;
        relativeFolderPath(a, &pa);
        relativeFolderPath(b, &pb);
        return pa.count(QLatin1Char('/')) < pb.count(QLatin1Char('/'));
    });
    QSet<QString> usedArchivePaths;
    for (const QString &id : folderIds) {
        QString path;
        if (!relativeFolderPath(id, &path) ||
            usedArchivePaths.contains(path) ||
            !addEntry(path + QLatin1Char('/'), QString(), true, 0)) {
            ok = false;
            break;
        }
        usedArchivePaths.insert(path);
    }


    if (ok) {
        for (const QVariant &value : m_files) {
            const QVariantMap file = value.toMap();
            const QString parentId = file.value(QStringLiteral("folderId")).toString();
            if (!subtree.contains(parentId))
                continue;
            const QString fileId = file.value(QStringLiteral("id")).toString();
            const QString fileName = file.value(QStringLiteral("name")).toString();
            if (fileId.isEmpty() || !safeComponent(fileName)) {
                archiveError = QStringLiteral("The folder contains an invalid file name.");
                ok = false;
                break;
            }
            QString parentPath;
            if (!relativeFolderPath(parentId, &parentPath)) {
                archiveError = QStringLiteral("The folder hierarchy is invalid.");
                ok = false;
                break;
            }
            const QString memberPath = parentPath + QLatin1Char('/') + fileName;
            if (usedArchivePaths.contains(memberPath)) {
                archiveError = QStringLiteral("The folder contains duplicate archive paths.");
                ok = false;
                break;
            }
            usedArchivePaths.insert(memberPath);

            const QString stagedFile = QDir(payloadDirectory).filePath(fileId);
            QString exportError;
            if (!m_activeStorage->exportFile(m_masterKey, fileId, stagedFile, &exportError)) {
                archiveError = exportError;
                ok = false;
                break;
            }
            if (!QFile::setPermissions(stagedFile,
                    QFileDevice::ReadOwner | QFileDevice::WriteOwner)) {
                archiveError = QStringLiteral("Could not secure a temporary decrypted archive member.");
                ok = false;
                break;
            }
            const qint64 size = QFileInfo(stagedFile).size();
            if (!addEntry(memberPath, stagedFile, false, size)) {
                ok = false;
                break;
            }
        }
    }

    if (archive_write_close(writer) != ARCHIVE_OK && ok) {
        archiveError = QString::fromLocal8Bit(archive_error_string(writer)
            ? archive_error_string(writer) : "Could not finish the archive.");
        ok = false;
    }
    archive_write_free(writer);
    if (!ok)
        return fail(archiveError.isEmpty()
            ? QStringLiteral("Could not create the folder archive.") : archiveError);

    if (!QFile::setPermissions(archivePath,
            QFileDevice::ReadOwner | QFileDevice::WriteOwner |
            QFileDevice::ReadGroup | QFileDevice::ReadOther))
        return fail(QStringLiteral("Could not secure the folder archive."));

    QVariantMap contentItem;
    contentItem.insert(QStringLiteral("name"), archiveName);
    contentItem.insert(QStringLiteral("url"), QUrl::fromLocalFile(archivePath));
    return { contentItem };
}

/** Wipe the temporary export directory after Content Hub has finished with it. */
void VaultManager::cleanupContentHubExports()
{
    if (m_contentHubExportDirectory.isEmpty())
        return;

    // The directory name is generated internally and is always a direct child
    // of the app-private cache directory.
    QDir exportDirectory(m_contentHubExportDirectory);
    if (exportDirectory.exists())
        exportDirectory.removeRecursively();
    m_contentHubExportDirectory.clear();
}

/**
 * Import one regular local file. The encrypted payload and authenticated
 * metadata are committed by VaultStorage; then the complete vault is verified
 * before this method reports success. The source is deliberately preserved.
 */
bool VaultManager::importFile(const QString &sourcePath,
                              const QString &displayName,
                              const QString &mimeType,
                              const QString &category,
                              const QString &folderId)
{
    clearError();
    if (m_importInProgress) { setError(QStringLiteral("Another import is already in progress.")); return false; }
    if (!ensureActiveStorageAvailable())
        return false;
    if (!isUnlocked() || !m_activeStorage) {
        setError(QStringLiteral("Unlock a vault before importing files."));
        return false;
    }

    // Content Hub supplies file URLs, while tests and internal callers may
    // supply ordinary paths. Normalize both forms before checking the source.
    const QUrl sourceUrl = QUrl::fromUserInput(sourcePath);
    const QString localSourcePath = sourceUrl.isLocalFile()
        ? sourceUrl.toLocalFile() : sourcePath;
    const QFileInfo sourceInfo(localSourcePath);
    if (localSourcePath.isEmpty() || sourceInfo.isSymLink() ||
        !sourceInfo.isFile() || !sourceInfo.isReadable() ||
        sourceInfo.canonicalFilePath().isEmpty()) {
        setError(QStringLiteral("Choose a readable, regular file. Symbolic links are not accepted."));
        return false;
    }
    if (displayName.size() > 255 || mimeType.size() > 255 ||
        category.size() > 80 || folderId.size() > 128) {
        setError(QStringLiteral("The file name or metadata is invalid."));
        return false;
    }

    // Some Content Hub providers return a generic label such as "Imported
    // video" instead of the original filename. Prefer the real source
    // filename in those cases so the vault retains a useful title.
    QString storedDisplayName = displayName.trimmed();
    static const QSet<QString> genericImportNames = {
        QStringLiteral("imported video"),
        QStringLiteral("imported file"),
        QStringLiteral("imported image"),
        QStringLiteral("imported photo"),
        QStringLiteral("imported document"),
        QStringLiteral("video"),
        QStringLiteral("file"),
        QStringLiteral("image"),
        QStringLiteral("photo"),
        QStringLiteral("document")
    };
    if (storedDisplayName.isEmpty() ||
        genericImportNames.contains(storedDisplayName.toLower())) {
        const QString sourceFileName = sourceInfo.fileName().trimmed();
        if (!sourceFileName.isEmpty() &&
            !genericImportNames.contains(sourceFileName.toLower()) &&
            sourceFileName.size() <= 255) {
            storedDisplayName = sourceFileName;
        }
    }
    if (storedDisplayName.isEmpty()) {
        setError(QStringLiteral("The source file has no usable filename."));
        return false;
    }

    const QString canonicalSource = sourceInfo.canonicalFilePath();
    beginImportProgress(QStringLiteral("Encrypting %1").arg(storedDisplayName), sourceInfo.size());
    QString fileId;
    QString error;
    if (!m_activeStorage->importFile(m_masterKey, canonicalSource,
                                     storedDisplayName, mimeType,
                                     category, folderId, &fileId, &error,
                                     [this](qint64 bytes) { updateImportProgress(bytes); })) {
        setError(error);
        endImportProgress();
        return false;
    }

    // Re-authenticate only this newly written payload in the background.
    // The import transaction already authenticated and saved the vault index;
    // unrelated encrypted files do not need to be decrypted again.
    SecureKey verificationKey;
    if (!CryptoManager::cloneKey(m_masterKey, &verificationKey, &error)) {
        QString rollbackError;
        if (!m_activeStorage->removeFile(m_masterKey, fileId, &rollbackError)) {
            setError(QStringLiteral("Could not prepare import verification (%1). The encrypted copy remains stored as an unverified item (%2).")
                         .arg(error, fileId));
        } else {
            setError(QStringLiteral("Could not prepare import verification; the incomplete import was removed. %1")
                         .arg(error));
        }
        endImportProgress();
        return false;
    }

    const quint64 generation = ++m_importVerificationGeneration;
    const QString vaultPath = m_activeVaultPath;
    m_importProgress = 0;
    m_importStatus = QStringLiteral("Verifying imported file…");
    emit importProgressChanged();

    // Queue completion back to the manager thread and reject stale callbacks
    // if the vault is being shut down or a newer import supersedes this task.
    QPointer<VaultManager> guard(this);
    auto completion = [guard, fileId](quint64 taskGeneration, bool verified,
                              const QString &verificationError,
                              const QString &rollbackError) {
        if (!guard)
            return;
        QMetaObject::invokeMethod(guard.data(),
            [guard, taskGeneration, verified, verificationError, rollbackError, fileId]() {
                if (!guard || taskGeneration != guard->m_importVerificationGeneration ||
                    !guard->m_importInProgress)
                    return;

                if (!verified) {
                    if (!rollbackError.isEmpty()) {
                        guard->setError(QStringLiteral(
                            "Import verification failed (%1). The encrypted copy remains stored as an unverified item; rollback also failed: %2")
                            .arg(verificationError, rollbackError));
                    } else {
                        guard->setError(QStringLiteral(
                            "Import verification failed; the incomplete import was removed. %1")
                            .arg(verificationError));
                    }
                } else if (guard->refreshFiles()) {
                    // Warm the encrypted thumbnail sidecar immediately after
                    // successful verification. This is deliberately best
                    // effort and never changes the import's success result.
                    for (const QVariant &value : guard->m_files) {
                        const QVariantMap item = value.toMap();
                        if (item.value(QStringLiteral("id")).toString() !=
                            fileId)
                            continue;
                        const QString category =
                            item.value(QStringLiteral("category")).toString();
                        const QString mime = item.value(QStringLiteral("mimeType")).toString();
                        if (category.compare(QStringLiteral("Videos"),
                                                 Qt::CaseInsensitive) == 0 ||
                            mime.startsWith(QStringLiteral("video/"),
                                            Qt::CaseInsensitive)) {
                            guard->requestVideoPreview(fileId);
                        } else if (category.compare(QStringLiteral("Photos"), Qt::CaseInsensitive) == 0 ||
                                   mime.startsWith(QStringLiteral("image/"), Qt::CaseInsensitive)) {
                            guard->requestFilePreview(fileId,
                                                      QStringLiteral("photo"));
                        } else {
                            const QString suffix =
                                QFileInfo(item.value(QStringLiteral("name")).toString())
                                    .suffix().toLower();
                            const bool isDocument =
                                category.compare(QStringLiteral("Documents"),
                                                 Qt::CaseInsensitive) == 0 ||
                                mime.compare(QStringLiteral("application/pdf"),
                                             Qt::CaseInsensitive) == 0 ||
                                mime.startsWith(QStringLiteral("text/"),
                                                Qt::CaseInsensitive) ||
                                suffix == QStringLiteral("pdf") ||
                                suffix == QStringLiteral("txt") ||
                                suffix == QStringLiteral("md") ||
                                suffix == QStringLiteral("csv") ||
                                suffix == QStringLiteral("json");
                            if (isDocument)
                                guard->requestFilePreview(fileId,
                                                          QStringLiteral("document"));
                        }
                        break;
                    }
                }

                guard->endImportProgress();
            }, Qt::QueuedConnection);
    };

    m_importVerificationPool.start(new IntegrityVerificationTask(
        vaultPath, fileId, sourceInfo.size(), std::move(verificationKey),
        generation, std::move(completion)));

    // true means the import was stored and background verification started;
    // importInProgress remains true until the final verification callback.
    return true;
}

/**
 * Import a ZIP archive as a folder tree. ZIP members are streamed straight
 * into authenticated vault payloads; no extracted plaintext files are created.
 */
bool VaultManager::importZipArchive(const QString &sourcePath,
                                    const QString &category,
                                    const QString &parentFolderId)
{
    clearError();
    if (m_importInProgress) { setError(QStringLiteral("Another import is already in progress.")); return false; }
    if (!ensureActiveStorageAvailable())
        return false;
    if (!isUnlocked() || !m_activeStorage) {
        setError(QStringLiteral("Unlock a vault before importing a folder."));
        return false;
    }
    if (category != QStringLiteral("Photos") &&
        category != QStringLiteral("Videos") &&
        category != QStringLiteral("Documents") &&
        category != QStringLiteral("All")) {
        setError(QStringLiteral("The destination category is invalid."));
        return false;
    }

    const QUrl sourceUrl = QUrl::fromUserInput(sourcePath);
    const QString localPath = sourceUrl.isLocalFile()
        ? sourceUrl.toLocalFile() : sourcePath;
    const QFileInfo sourceInfo(localPath);
    const QString canonicalPath = sourceInfo.canonicalFilePath();
    // ZIP import is streamed directly into encrypted storage. Do not impose
    // arbitrary archive, per-file, expanded-size, or entry-count ceilings.
    // Keep path/type/link validation below to prevent unsafe archive contents.
    if (localPath.isEmpty() || sourceInfo.isSymLink() ||
        !sourceInfo.isFile() || !sourceInfo.isReadable() ||
        canonicalPath.isEmpty() || sourceInfo.size() <= 0) {
        setError(QStringLiteral("Choose a readable, non-empty ZIP archive."));
        return false;
    }

    const QByteArray encodedPath = QFile::encodeName(canonicalPath);
    const int archiveFd = ::open(encodedPath.constData(),
                                 O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (archiveFd < 0) {
        setError(QStringLiteral("Could not safely open the ZIP archive."));
        return false;
    }

    struct stat archiveStat {};
    if (::fstat(archiveFd, &archiveStat) != 0 ||
        !S_ISREG(archiveStat.st_mode) ||
        archiveStat.st_size <= 0) {
        ::close(archiveFd);
        setError(QStringLiteral("The selected archive is not a valid regular file."));
        return false;
    }

    auto newZipReader = [archiveFd]() -> struct archive * {
        struct archive *reader = archive_read_new();
        if (!reader)
            return nullptr;
        archive_read_support_filter_none(reader);
        archive_read_support_format_zip(reader);
        if (archive_read_open_fd(reader, archiveFd, 64 * 1024) != ARCHIVE_OK) {
            archive_read_free(reader);
            return nullptr;
        }
        return reader;
    };

    beginImportProgress(QStringLiteral("Scanning ZIP archive…"), 0);
    struct ImportProgressCleanup { VaultManager *manager; ~ImportProgressCleanup() { manager->endImportProgress(); } } progressCleanup{this};
    QList<ZipMemberInfo> members;
    QSet<QString> seenPaths;
    QSet<QString> filePaths;
    QString archiveError;
    struct archive *reader = newZipReader();
    if (!reader) {
        ::close(archiveFd);
        setError(QStringLiteral("The selected file could not be opened as a ZIP archive."));
        return false;
    }

    bool scanOk = true;
    bool formatChecked = false;
    struct archive_entry *entry = nullptr;
    int archiveStatus = ARCHIVE_OK;
    while ((archiveStatus = archive_read_next_header(reader, &entry)) == ARCHIVE_OK) {
        if (!formatChecked) {
            formatChecked = true;
            if ((archive_format(reader) & ARCHIVE_FORMAT_BASE_MASK) != ARCHIVE_FORMAT_ZIP) {
                archiveError = QStringLiteral("Only standard ZIP archives are supported.");
                scanOk = false;
                break;
            }
        }

        const char *rawName = archive_entry_pathname_utf8(entry);
        QString memberPath;
        const mode_t fileType = archive_entry_filetype(entry);
        const bool isDirectory = fileType == AE_IFDIR;
        if (!safeArchivePath(rawName, &memberPath) ||
            (fileType != AE_IFDIR && fileType != AE_IFREG) ||
            archive_entry_symlink(entry) || archive_entry_hardlink(entry) ||
            archive_entry_is_encrypted(entry) != 0 || seenPaths.contains(memberPath)) {
            archiveError = QStringLiteral("The ZIP contains an unsafe, unsupported, or duplicate path.");
            scanOk = false;
            break;
        }

        const qint64 memberSize = isDirectory ? 0 : archive_entry_size(entry);
        if (memberSize < 0) {
            archiveError = QStringLiteral("The ZIP contains an entry with an invalid size.");
            scanOk = false;
            break;
        }

        seenPaths.insert(memberPath);
        if (!isDirectory) {
            filePaths.insert(memberPath);
        }
        ZipMemberInfo member;
        member.path = memberPath;
        member.directory = isDirectory;
        member.size = memberSize;
        members.append(member);

        if (archive_read_data_skip(reader) != ARCHIVE_OK) {
            archiveError = QStringLiteral("The ZIP archive could not be read completely.");
            scanOk = false;
            break;
        }
    }
    if (scanOk && archiveStatus != ARCHIVE_EOF) {
        archiveError = QStringLiteral("The ZIP archive is damaged or incomplete.");
        scanOk = false;
    }
    if (scanOk && !formatChecked) {
        archiveError = QStringLiteral("The ZIP archive is empty or invalid.");
        scanOk = false;
    }
    archive_read_free(reader);
    reader = nullptr;

    // A regular file cannot also be a parent directory of another member.
    if (scanOk) {
        for (const ZipMemberInfo &member : members) {
            const QStringList components = member.path.split(QLatin1Char('/'));
            QString parentPath;
            for (int i = 0; i < components.size() - 1; ++i) {
                parentPath = parentPath.isEmpty()
                    ? components.at(i)
                    : parentPath + QLatin1Char('/') + components.at(i);
                if (filePaths.contains(parentPath)) {
                    archiveError = QStringLiteral("The ZIP contains conflicting file and folder paths.");
                    scanOk = false;
                    break;
                }
            }
            if (!scanOk)
                break;
        }
    }

    if (!scanOk) {
        ::close(archiveFd);
        setError(archiveError);
        return false;
    }

    // If every member is wrapped in one top-level directory, use that name
    // for the imported folder and remove the redundant archive path prefix.
    QString wrapperName;
    bool hasSingleWrapper = !members.isEmpty();
    for (const ZipMemberInfo &member : members) {
        const QStringList components = member.path.split(QLatin1Char('/'));
        if (components.isEmpty() ||
            (components.size() == 1 && !member.directory)) {
            hasSingleWrapper = false;
            break;
        }
        if (wrapperName.isEmpty())
            wrapperName = components.first();
        else if (wrapperName != components.first()) {
            hasSingleWrapper = false;
            break;
        }
    }

    QString rootFolderName = QFileInfo(canonicalPath).completeBaseName().trimmed();
    if (hasSingleWrapper && !wrapperName.isEmpty())
        rootFolderName = wrapperName;
    if (rootFolderName.isEmpty())
        rootFolderName = QStringLiteral("Imported folder");
    if (rootFolderName.size() > 255) {
        ::close(archiveFd);
        setError(QStringLiteral("The archive's folder name is too long."));
        return false;
    }

    qint64 totalImportBytes = 0;
    for (const ZipMemberInfo &member : members) if (!member.directory && member.size > 0) totalImportBytes += member.size;
    m_importTotalBytes = totalImportBytes; m_importCompletedBytes = 0;
    m_importProgress = totalImportBytes > 0 ? 0 : -1;
    m_importStatus = QStringLiteral("Importing %1 files…").arg(filePaths.size());
    emit importProgressChanged(); QCoreApplication::processEvents(QEventLoop::ExcludeUserInputEvents);
    QStringList createdFolderIds;
    QStringList importedFileIds;
    QString rootFolderId;
    QString operationError;

    auto rollbackImport = [&]() {
        bool rollbackOk = true;
        for (auto it = importedFileIds.crbegin(); it != importedFileIds.crend(); ++it) {
            QString rollbackError;
            if (!m_activeStorage->removeFile(m_masterKey, *it, &rollbackError))
                rollbackOk = false;
        }
        for (auto it = createdFolderIds.crbegin(); it != createdFolderIds.crend(); ++it) {
            QString rollbackError;
            if (!m_activeStorage->removeFolder(m_masterKey, *it, &rollbackError))
                rollbackOk = false;
        }
        return rollbackOk;
    };

    if (!m_activeStorage->createFolder(m_masterKey, rootFolderName,
                                       parentFolderId, category,
                                       &rootFolderId, &operationError)) {
        ::close(archiveFd);
        setError(operationError);
        return false;
    }
    createdFolderIds.append(rootFolderId);

    QHash<QString, QString> folderIds;
    folderIds.insert(QString(), rootFolderId);
    auto ensureFolder = [&](const QString &relativePath, QString *folderId) -> bool {
        if (folderIds.contains(relativePath)) {
            *folderId = folderIds.value(relativePath);
            return true;
        }
        const QStringList components = relativePath.split(QLatin1Char('/'));
        QString parentPath;
        for (int i = 0; i < components.size(); ++i) {
            const QString currentPath = parentPath.isEmpty()
                ? components.at(i)
                : parentPath + QLatin1Char('/') + components.at(i);
            if (!folderIds.contains(currentPath)) {
                QString newId;
                const QString parentId = folderIds.value(parentPath);
                if (!m_activeStorage->createFolder(m_masterKey, components.at(i),
                                                   parentId, category,
                                                   &newId, &operationError))
                    return false;
                folderIds.insert(currentPath, newId);
                createdFolderIds.append(newId);
            }
            parentPath = currentPath;
        }
        *folderId = folderIds.value(relativePath);
        return !folderId->isEmpty();
    };

    if (::lseek(archiveFd, 0, SEEK_SET) < 0) {
        rollbackImport();
        ::close(archiveFd);
        setError(QStringLiteral("Could not rewind the ZIP archive for import."));
        return false;
    }
    reader = newZipReader();
    if (!reader) {
        rollbackImport();
        ::close(archiveFd);
        setError(QStringLiteral("Could not reopen the ZIP archive for import."));
        return false;
    }

    QMimeDatabase mimeDatabase;
    int memberIndex = 0;
    qint64 completedImportBytes = 0;
    bool importOk = true;
    archiveStatus = ARCHIVE_OK;
    while ((archiveStatus = archive_read_next_header(reader, &entry)) == ARCHIVE_OK) {
        if (memberIndex >= members.size()) {
            operationError = QStringLiteral("The ZIP archive changed while it was being imported.");
            importOk = false;
            break;
        }
        const ZipMemberInfo &member = members.at(memberIndex++);
        QString currentPath;
        const mode_t currentType = archive_entry_filetype(entry);
        if (!safeArchivePath(archive_entry_pathname_utf8(entry), &currentPath) ||
            currentPath != member.path ||
            currentType != (member.directory ? AE_IFDIR : AE_IFREG) ||
            archive_entry_symlink(entry) || archive_entry_hardlink(entry) ||
            archive_entry_is_encrypted(entry) != 0 ||
            (!member.directory && archive_entry_size(entry) != member.size)) {
            operationError = QStringLiteral("The ZIP archive changed while it was being imported.");
            importOk = false;
            break;
        }

        QString relativePath = member.path;
        if (hasSingleWrapper) {
            if (relativePath == wrapperName) {
                if (archive_read_data_skip(reader) != ARCHIVE_OK) {
                    operationError = QStringLiteral("Could not read a ZIP folder entry.");
                    importOk = false;
                    break;
                }
                continue;
            }
            relativePath.remove(0, wrapperName.size() + 1);
        }
        if (relativePath.isEmpty()) {
            if (archive_read_data_skip(reader) != ARCHIVE_OK) {
                operationError = QStringLiteral("Could not read a ZIP folder entry.");
                importOk = false;
                break;
            }
            continue;
        }

        if (member.directory) {
            QString ignoredFolderId;
            if (!ensureFolder(relativePath, &ignoredFolderId)) {
                importOk = false;
                break;
            }
            if (archive_read_data_skip(reader) != ARCHIVE_OK) {
                operationError = QStringLiteral("Could not read a ZIP folder entry.");
                importOk = false;
                break;
            }
            continue;
        }

        const int separator = relativePath.lastIndexOf(QLatin1Char('/'));
        const QString parentPath = separator >= 0
            ? relativePath.left(separator) : QString();
        const QString fileName = separator >= 0
            ? relativePath.mid(separator + 1) : relativePath;
        QString destinationFolderId = rootFolderId;
        if (!parentPath.isEmpty() &&
            !ensureFolder(parentPath, &destinationFolderId)) {
            importOk = false;
            break;
        }

        const QMimeType mimeType = mimeDatabase.mimeTypeForFile(
            fileName, QMimeDatabase::MatchExtension);
        const QString mimeName = mimeType.isValid()
            ? mimeType.name() : QStringLiteral("application/octet-stream");
        QString fileCategory = category;
        if (category == QStringLiteral("All")) {
            if (mimeName.startsWith(QStringLiteral("image/")))
                fileCategory = QStringLiteral("Photos");
            else if (mimeName.startsWith(QStringLiteral("video/")))
                fileCategory = QStringLiteral("Videos");
            else
                fileCategory = QStringLiteral("Documents");
        }

        ArchiveMemberDevice memberDevice(reader, member.size);
        QString fileId;
        const bool fileStored = m_activeStorage->importFileFromDevice(
            m_masterKey, &memberDevice, member.size, fileName,
            mimeName, fileCategory, destinationFolderId,
            &fileId, &operationError,
            [this, &completedImportBytes, &fileName](qint64 bytes) {
                updateImportProgress(completedImportBytes + bytes, QStringLiteral("Encrypting %1").arg(fileName));
            });
        if (fileStored)
            importedFileIds.append(fileId);
        bool memberComplete = fileStored && !memberDevice.failed() &&
                memberDevice.bytesConsumed() == member.size;
        if (memberComplete) {
            // Force libarchive to report a trailing-data or CRC error before
            // accepting the member as complete.
            char extraByte = 0;
            const la_ssize_t extraCount = archive_read_data(reader, &extraByte, 1);
            memberComplete = extraCount == 0;
        }
        if (memberComplete) {
            completedImportBytes += member.size;
            updateImportProgress(completedImportBytes, QStringLiteral("Imported %1 of %2 files").arg(importedFileIds.size()).arg(filePaths.size()));
        }
        if (!memberComplete) {
            if (operationError.isEmpty())
                operationError = QStringLiteral("A ZIP file could not be read completely or failed its integrity check.");
            importOk = false;
            break;
        }
    }
    if (importOk && (archiveStatus != ARCHIVE_EOF || memberIndex != members.size())) {
        operationError = QStringLiteral("The ZIP archive ended unexpectedly.");
        importOk = false;
    }
    archive_read_free(reader);
    ::close(archiveFd);

    if (importOk) {
        m_importProgress = 0;
        m_importStatus = QStringLiteral("Verifying vault contents…");
        emit importProgressChanged();
        QCoreApplication::processEvents(QEventLoop::ExcludeUserInputEvents);
        qint64 verifiedFiles = 0;
        qint64 verifiedBytes = 0;
        importOk = m_activeStorage->verifyIntegrity(
            m_masterKey, &verifiedFiles, &verifiedBytes, &operationError,
            [this](qint64 completed, qint64 total) {
                m_importProgress = total > 0
                    ? int((completed * 100) / total) : 100;
                m_importStatus = QStringLiteral("Verifying vault: %1 of %2 files")
                    .arg(completed).arg(total);
                emit importProgressChanged();
                QCoreApplication::processEvents(QEventLoop::ExcludeUserInputEvents);
            });
    }

    if (!importOk) {
        const bool rollbackOk = rollbackImport();
        if (!rollbackOk)
            operationError += QStringLiteral(" Some imported items could not be rolled back; refresh the vault to inspect them.");
        setError(operationError.isEmpty()
                 ? QStringLiteral("The folder could not be imported.")
                 : operationError);
        refreshFiles();
        return false;
    }

    if (!refreshFiles())
        return isUnlocked();
    return true;
}

/**
 * Remove a single encrypted item from the active vault. The storage layer
 * updates the authenticated encrypted index before removing its payload;
 * refresh the visible metadata only after the operation succeeds.
 */
bool VaultManager::removeImportedFile(const QString &fileId)
{
    clearError();
    if (!ensureActiveStorageAvailable())
        return false;
    if (!isUnlocked() || !m_activeStorage) {
        setError(QStringLiteral("Unlock a vault before deleting files."));
        return false;
    }

    const QString cleanId = fileId.trimmed();
    if (cleanId.isEmpty() || cleanId.size() > 128) {
        setError(QStringLiteral("The selected file identifier is invalid."));
        return false;
    }

    QString error;
    if (!m_activeStorage->removeFile(m_masterKey, cleanId, &error)) {
        setError(error.isEmpty()
            ? QStringLiteral("The encrypted file could not be removed.")
            : error);
        return false;
    }

    return refreshFiles();
}

/**
 * Begin deletion only from the locked vault picker. The confirmation code is
 * generated by libsodium's CSPRNG, held only in memory, and never written to disk.
 */
bool VaultManager::beginVaultDeletion(const QString &vaultId)
{
    clearError();
    cancelVaultDeletion();

    if (isUnlocked()) {
        setError(QStringLiteral("Lock the active vault before removing any vault."));
        return false;
    }
    if (!isValidVaultId(vaultId) || !m_availableVaultIds.contains(vaultId)) {
        setError(QStringLiteral("Select a valid vault to remove."));
        return false;
    }

    const QString vaultPath = vaultPathForId(vaultId);
    const QString vaultsPath = QFileInfo(vaultPath).absolutePath();
    const QFileInfo rootInfo(vaultsPath);
    const QFileInfo vaultInfo(vaultPath);
    if (!externalVaultPathAvailable(vaultPath)) {
        refreshVaults();
        setError(QStringLiteral("The SD card containing this vault is unavailable. Reconnect it before removing the vault."));
        return false;
    }
    if (vaultPath.isEmpty() || rootInfo.isSymLink() || !rootInfo.isDir() ||
        vaultInfo.isSymLink() || !vaultInfo.isDir()) {
        setError(QStringLiteral("The selected vault storage path is invalid."));
        return false;
    }
    if (sodium_init() < 0) {
        setError(QStringLiteral("Secure random number generation is unavailable."));
        return false;
    }

    // Uniform sampling avoids modulo bias; leading zeroes are retained.
    const quint32 value = randombytes_uniform(1000000);
    m_deletionPin = QString::number(value).rightJustified(6, QLatin1Char('0'));
    m_pendingDeletionVaultId = vaultId;
    m_deletionPinAttempts = 0;
    emit deletionPinChanged();
    return true;
}

/** Invalidate the one-time PIN whenever the confirmation flow is abandoned. */
void VaultManager::cancelVaultDeletion()
{
    const bool hadConfirmation = !m_deletionPin.isEmpty() ||
                                 !m_pendingDeletionVaultId.isEmpty();
    m_deletionPin.fill(QChar(0));
    m_deletionPin.clear();
    m_pendingDeletionVaultId.clear();
    m_deletionPinAttempts = 0;
    if (hadConfirmation)
        emit deletionPinChanged();
}

/**
 * Confirm and remove a locked vault. The directory is first atomically moved
 * to a hidden tombstone while holding the same lock used by VaultStorage.
 * This prevents discovery or new opens during recursive removal.
 */
bool VaultManager::confirmVaultDeletion(const QString &vaultId, const QString &pin)
{
    clearError();
    if (isUnlocked()) {
        cancelVaultDeletion();
        setError(QStringLiteral("Lock the active vault before removing any vault."));
        return false;
    }
    if (m_pendingDeletionVaultId.isEmpty() ||
        vaultId != m_pendingDeletionVaultId || m_deletionPin.isEmpty()) {
        cancelVaultDeletion();
        setError(QStringLiteral("The deletion confirmation has expired. Start again."));
        return false;
    }

    if (pin.size() != 6 || pin != m_deletionPin) {
        ++m_deletionPinAttempts;
        if (m_deletionPinAttempts >= 3) {
            cancelVaultDeletion();
            setError(QStringLiteral("Too many incorrect PIN attempts. Start the removal process again."));
        } else {
            setError(QStringLiteral("The confirmation PIN is incorrect."));
        }
        return false;
    }

    // A correct code is single-use, even if the filesystem operation fails.
    cancelVaultDeletion();

    if (!isValidVaultId(vaultId)) {
        setError(QStringLiteral("The selected vault identifier is invalid."));
        return false;
    }

    const QString vaultPath = vaultPathForId(vaultId);
    const QString vaultsPath = QFileInfo(vaultPath).absolutePath();
    const QFileInfo rootInfo(vaultsPath);
    const QFileInfo vaultInfo(vaultPath);
    if (!externalVaultPathAvailable(vaultPath)) {
        refreshVaults();
        setError(QStringLiteral("The SD card containing this vault is unavailable. Reconnect it before removing the vault."));
        return false;
    }
    if (vaultPath.isEmpty() || rootInfo.isSymLink() || !rootInfo.isDir() ||
        vaultInfo.isSymLink() || !vaultInfo.isDir()) {
        setError(QStringLiteral("The selected vault storage path is invalid."));
        return false;
    }

    // Match VaultStorage's lock path so an in-progress import/export cannot
    // race with deletion. A busy lock leaves the original vault untouched.
    QLockFile vaultLock(vaultPath + QStringLiteral(".lock"));
    vaultLock.setStaleLockTime(30000);
    if (!vaultLock.tryLock(5000)) {
        setError(QStringLiteral("The vault is busy. Wait for its operation to finish and try again."));
        return false;
    }

    const QString tombstoneName = QStringLiteral(".deleting-") +
        QUuid::createUuid().toString(QUuid::WithoutBraces);
    const QString tombstonePath = QDir(vaultsPath).filePath(tombstoneName);
    if (!QDir(vaultsPath).rename(vaultId, tombstoneName)) {
        setError(QStringLiteral("Could not safely detach the vault for deletion."));
        return false;
    }

    // Unlock removes the sibling lock file before the detached directory is
    // recursively deleted. If cleanup fails, the hidden tombstone is not
    // discoverable as a vault and cannot be opened through the normal UI.
    vaultLock.unlock();
    if (!QDir(tombstonePath).removeRecursively()) {
        refreshVaults();
        setError(QStringLiteral("The vault was detached, but some encrypted files could not be removed. Restart and check device storage."));
        return false;
    }

    refreshVaults();
    return true;
}

void VaultManager::clearRecoveryKey()
{
    if (m_recoveryKey.isEmpty())
        return;
    wipeQString(&m_recoveryKey);
    emit recoveryKeyChanged();
}

void VaultManager::setExternalTransferActive(bool active)
{
    if (m_externalTransferActive == active)
        return;
    m_externalTransferActive = active;
    emit externalTransferActiveChanged();
}

void VaultManager::lockVault()
{
    if (m_importInProgress) { m_lockRequestedDuringImport = true; return; }
    // An active Content Hub destination may still be reading the staged
    // files. Its terminal transfer callback (or the destructor) removes them.
    stopVideoPlayback();
    closePdfDocument();
    closeTextDocumentInternal();
    cancelVideoPreviews();
    // AEAD cannot be interrupted mid-record. Wait for all bounded in-flight
    // playback reads; their stale results are discarded before key destruction.
    m_playbackReader.waitForDone();
    // Preview jobs own guarded key copies; finish them before wiping the vault key.
    ++m_filePreviewGeneration;
    m_filePreviewPool.waitForDone();
    m_filePreviewQueued.clear();
    if (m_externalTransferActive) {
        m_externalTransferActive = false;
        emit externalTransferActiveChanged();
    }
    const bool wasUnlocked = isUnlocked();
    m_masterKey.clear();
    m_activeStorage.reset();
    wipeQString(&m_activeVaultId);
    wipeQString(&m_activeVaultName);
    m_activeVaultPath.clear();
    m_activeStorageDevice = 0;
    m_activeVaultUsesExternalStorage = false;
    if (!m_folders.isEmpty()) {
        for (QVariant &value : m_folders) {
            QVariantMap item = value.toMap();
            const QStringList sensitiveFields = {
                QStringLiteral("id"), QStringLiteral("name"),
                QStringLiteral("parentId"), QStringLiteral("category"),
                QStringLiteral("createdUtc")
            };
            for (const QString &field : sensitiveFields) {
                QString fieldValue = item.value(field).toString();
                wipeQString(&fieldValue);
                item.insert(field, fieldValue);
            }
            value = item;
        }
        m_folders.clear();
        emit foldersChanged();
    }
    if (!m_files.isEmpty()) {
        // Clear the QML-facing metadata values before releasing this list.
        // Copies already handed to QML cannot be reliably revoked here.
        for (QVariant &value : m_files) {
            QVariantMap item = value.toMap();
            const QStringList sensitiveFields = {
                QStringLiteral("id"), QStringLiteral("name"),
                QStringLiteral("mimeType"), QStringLiteral("category"),
                QStringLiteral("folderId"), QStringLiteral("createdUtc")
            };
            for (const QString &field : sensitiveFields) {
                QString fieldValue = item.value(field).toString();
                wipeQString(&fieldValue);
                item.insert(field, fieldValue);
            }
            value = item;
        }
        m_files.clear();
        emit filesChanged();
    }
    clearRecoveryKey();

    if (wasUnlocked) {
        emit unlockedChanged();
        emit activeVaultChanged();
    }
}


/**
 * Test the confined app's real access to the removable SD-card Documents
 * directory. A unique temporary directory prevents collisions with user data.
 * The probe writes and reads a harmless marker, verifies it, then removes both
 * test objects before reporting success.
 */
bool VaultManager::testExternalStorageAccess()
{
    clearError();

    if (m_externalVaultDirectory.isEmpty()) {
        setError(QStringLiteral("Select an SD card before testing external storage."));
        return false;
    }

    const QString documentsPath = QFileInfo(m_externalVaultDirectory).absolutePath();
    const QFileInfo documentsInfo(documentsPath);
    const QString mountRoot = removableMountRoot(documentsPath);

    // Test only the selected removable volume's Documents directory.
    if (documentsInfo.isSymLink() || !documentsInfo.isDir() ||
        mountRoot.isEmpty() ||
        !documentsInfo.canonicalFilePath().startsWith(mountRoot + QLatin1Char('/'))) {
        setError(QStringLiteral("The selected SD card's Documents directory is not available."));
        return false;
    }

    const QString testDirectoryName = QStringLiteral(".stronghold-access-test-") +
        QUuid::createUuid().toString(QUuid::WithoutBraces);
    const QString testDirectoryPath = QDir(documentsPath).filePath(testDirectoryName);
    QDir documentsDirectory(documentsPath);
    if (!documentsDirectory.mkdir(testDirectoryName)) {
        setError(QStringLiteral("Stronghold cannot create a test folder in the SD card's Documents directory."));
        return false;
    }

    const QString testFilePath = QDir(testDirectoryPath).filePath(QStringLiteral("access-test.txt"));
    const QByteArray expected = QByteArrayLiteral("Stronghold external storage access test.\n");
    bool writeOk = false;
    {
        QFile output(testFilePath);
        writeOk = output.open(QIODevice::WriteOnly | QIODevice::NewOnly) &&
                  output.write(expected) == expected.size() &&
                  output.flush();
        output.close();
    }

    bool readOk = false;
    if (writeOk) {
        QFile input(testFilePath);
        if (input.open(QIODevice::ReadOnly)) {
            const QByteArray actual = input.readAll();
            readOk = actual == expected && !input.error();
            input.close();
        }
    }

    // Always attempt cleanup, including after a partial write or failed read.
    const bool fileRemoved = !QFileInfo::exists(testFilePath) || QFile::remove(testFilePath);
    const bool directoryRemoved = QDir().rmdir(testDirectoryPath);

    if (!writeOk || !readOk || !fileRemoved || !directoryRemoved) {
        QString reason;
        if (!writeOk)
            reason = QStringLiteral("write");
        else if (!readOk)
            reason = QStringLiteral("read/verification");
        else
            reason = QStringLiteral("cleanup");
        setError(QStringLiteral("External storage test failed during %1.").arg(reason));
        return false;
    }

    return true;
}

} // namespace Stronghold
