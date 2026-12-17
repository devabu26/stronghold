/*
 * Dedicated authenticated range reader for encrypted video playback.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include "CryptoManager.h"

#include <QByteArray>
#include <QHash>
#include <QList>
#include <QMutex>
#include <QThreadPool>
#include <QTcpSocket>
#include <QString>
#include <atomic>
#include <functional>
#include <memory>

namespace Stronghold {

class PlaybackPlaintext final
{
public:
    QByteArray bytes;
    qint64 elapsedMs = 0;
    ~PlaybackPlaintext();
};

/**
 * Owns the bounded worker pool used to authenticate and decrypt video ranges.
 * Workers own independent guarded key copies and never access QObjects except
 * to return an opaque socket identity to the completion callback.
 */
class VideoPlaybackReader final
{
public:
    using Completion = std::function<void(
        QTcpSocket *, quint64, qint64,
        const std::shared_ptr<PlaybackPlaintext> &, const QString &)>;

    void setMaxThreadCount(int count);
    void readRange(const QString &vaultPath, const QString &fileId,
                   qint64 fileSize, qint64 offset, qint64 length,
                   quint64 generation, QTcpSocket *socket,
                   std::shared_ptr<std::atomic_bool> cancellation, SecureKey key,
                   Completion completion, int priority = 0);
    // Mark a client obsolete and remove its not-yet-started tasks from the
    // pools. Running authenticated reads observe the same cancellation token.
    void cancel(const std::shared_ptr<std::atomic_bool> &cancellation);
    void waitForDone();

private:
    struct QueuedTask {
        QRunnable *task = nullptr;
        QThreadPool *pool = nullptr;
    };
    void taskStarted(const std::shared_ptr<std::atomic_bool> &cancellation,
                     QRunnable *task);

    QMutex m_taskMutex;
    QHash<const std::atomic_bool *, QList<QueuedTask>> m_queuedTasks;
    QThreadPool m_workers;
    QThreadPool m_urgentWorkers;
};

} // namespace Stronghold
