/*
 * Private loopback HTTP endpoint and per-client playback state.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include "VideoPlaybackReader.h"

#include <QObject>
#include <QElapsedTimer>
#include <QHash>
#include <QMap>
#include <QSet>
#include <QTimer>
#include <QTcpServer>
#include <QTcpSocket>
#include <atomic>
#include <memory>

namespace Stronghold {

struct ClientState {
    QByteArray request;
    qint64 offset = 0;
    qint64 remaining = 0;
    qint64 socketBytesDrained = 0;
    qint64 lastReportedSocketBytesDrained = 0;
    qint64 lastReportMs = 0;
    // Observe Qt's socket-drain notifications independently of storage reads.
    qint64 bytesWrittenSignalCount = 0;
    qint64 bytesWrittenSignalBytes = 0;
    qint64 bytesWrittenSignalMaxBytes = 0;
    qint64 lastBytesWrittenSignalMs = -1;
    qint64 bytesWrittenSignalGapTotalMs = 0;
    qint64 bytesWrittenSignalGapMaxMs = 0;
    qint64 bytesWrittenSignalGapCount = 0;
    qint64 bytesToWriteMin = -1;
    qint64 bytesToWriteMax = 0;
    qint64 pumpCallbackCount = 0;
    // Measure gaps between successive plaintext batches handed to the local socket.
    qint64 lastDataWriteMs = -1;
    qint64 dataWriteGapTotalMs = 0;
    qint64 dataWriteGapMaxMs = 0;
    qint64 dataWriteGapCount = 0;
    // Per-report-window timings help separate storage/decryption cost from
    // socket back-pressure without logging every media chunk.
    qint64 decryptTimeMs = 0;
    qint64 decryptBytes = 0;
    qint64 decryptMaxMs = 0;
    qint64 decryptCalls = 0;
    qint64 writeTimeMs = 0;
    qint64 writeMaxMs = 0;
    qint64 pumpTimeMs = 0;
    qint64 pumpMaxMs = 0;
    qint64 queueHighWaterMs = 0;
    qint64 lastPumpMs = 0;
    bool lastQueueHigh = false;
    QElapsedTimer transferTimer;
    QTimer *responseInactivityTimer = nullptr;
    bool headersSent = false;
    // At most four authenticated 1 MiB records may be pending or cached
    // for this client. Cached plaintext is released (and wiped by its
    // owner) as soon as it has been handed to the socket.
    qint64 nextReadOffset = 0;
    qint64 nextReadRemaining = 0;
    QSet<qint64> pendingReadOffsets;
    QMap<qint64, std::shared_ptr<PlaybackPlaintext>> readyRanges;
    qint64 cachedPlaintextBytes = 0;
    // Shared with queued/running range workers; disconnect prevents obsolete work.
    std::shared_ptr<std::atomic_bool> cancellation =
        std::make_shared<std::atomic_bool>(false);
    // Bytes already handed to the socket from the first ready range. This
    // lets the server drain in bounded writes without dropping a plaintext tail.
    qint64 readyRangeBytesSent = 0;
    bool socketBackpressured = false;
    // Adaptive window: estimate socket-drain and decrypt throughput. This is a
    // transport-rate proxy, not application-level media consumption; socket
    // pressure and cached plaintext impose the hard bounds.
    int adaptivePrefetchRecords = 2;
    qint64 lastPrefetchAdjustmentMs = 0;
    double estimatedSocketDrainBps = 0.0;
    qint64 targetBufferMs = 1500;
    // Cumulative decrypt time and matching rolling-rate sample baselines.
    // The report-window decrypt counters above may be reset for diagnostics;
    // these totals remain monotonic for scheduler measurements.
    qint64 totalDecryptTimeMs = 0;
    qint64 lastRateSampleMs = 0;
    qint64 lastRateSampleSocketBytesDrained = 0;
    qint64 lastRateSampleDecryptBytes = 0;
    qint64 lastRateSampleDecryptTimeMs = 0;
};

/**
 * Owns the loopback listener and bounded client/session state shared by
 * encrypted video playback and the in-memory video preview pipeline.
 */
class VideoPlaybackServer final : public QObject
{
    Q_OBJECT

public:
    explicit VideoPlaybackServer(QObject *parent = nullptr);

    QTcpServer *server() { return &m_server; }
    QHash<QTcpSocket *, ClientState> &clients() { return m_clients; }
    bool listen(const QHostAddress &address, quint16 port);
    quint16 serverPort() const;
    void stop();
    void processRequest(QTcpSocket *socket, const QByteArray &expectedPath,
                        const QByteArray &mimeType, qint64 totalSize);

signals:
    void clientReadyRead(QTcpSocket *socket);
    void clientBytesWritten(QTcpSocket *socket, qint64 bytes);
    void clientDisconnected(QTcpSocket *socket);
    void clientResponseReady(QTcpSocket *socket);

private:
    void acceptPendingConnections();
    QTcpServer m_server;
    QHash<QTcpSocket *, ClientState> m_clients;
};

} // namespace Stronghold
