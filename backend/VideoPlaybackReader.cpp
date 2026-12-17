/*
 * Dedicated authenticated range reader for encrypted video playback.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "VideoPlaybackReader.h"

#include "VaultStorage.h"

#include <QElapsedTimer>
#include <QRunnable>
#include <sodium.h>
#include <utility>

namespace Stronghold {

PlaybackPlaintext::~PlaybackPlaintext()
{
    if (!bytes.isEmpty())
        sodium_memzero(bytes.data(), static_cast<size_t>(bytes.size()));
}

namespace {

class PlaybackRangeTask final : public QRunnable
{
public:
    PlaybackRangeTask(QString vaultPath, QString fileId, qint64 fileSize,
                      qint64 offset, qint64 length, quint64 generation,
                      QTcpSocket *socket,
                      std::shared_ptr<std::atomic_bool> cancellation,
                      SecureKey key, VideoPlaybackReader::Completion completion,
                      std::function<void(QRunnable *)> onStarted)
        : m_vaultPath(std::move(vaultPath)), m_fileId(std::move(fileId)),
          m_fileSize(fileSize), m_offset(offset), m_length(length),
          m_generation(generation), m_socket(socket),
          m_cancellation(std::move(cancellation)), m_key(std::move(key)),
          m_completion(std::move(completion)), m_onStarted(std::move(onStarted))
    {
        setAutoDelete(true);
    }

    void run() override
    {
        // Remove the task from the queued registry before doing any work.
        // cancel() can then safely distinguish queued tasks from active reads.
        if (m_onStarted)
            m_onStarted(this);
        if (m_cancellation && m_cancellation->load(std::memory_order_acquire))
            return;
        auto plaintext = std::make_shared<PlaybackPlaintext>();
        QString error;
        QElapsedTimer timer;
        timer.start();
        VaultStorage storage(m_vaultPath);
        const bool ok = storage.readFileRangeKnownSize(
            m_key, m_fileId, m_fileSize, m_offset, m_length,
            &plaintext->bytes, &error);
        plaintext->elapsedMs = timer.elapsed();
        if (m_cancellation && m_cancellation->load(std::memory_order_acquire)) {
            // A disconnect/seek can race the authenticated read. Wipe the
            // result immediately instead of retaining plaintext until the
            // shared completion owner is eventually destroyed.
            if (!plaintext->bytes.isEmpty()) {
                sodium_memzero(plaintext->bytes.data(),
                               static_cast<size_t>(plaintext->bytes.size()));
                plaintext->bytes.clear();
            }
            return;
        }
        if (!ok || plaintext->bytes.size() != m_length) {
            if (error.isEmpty())
                error = QStringLiteral("The authenticated playback range was incomplete.");
            if (!plaintext->bytes.isEmpty())
                sodium_memzero(plaintext->bytes.data(),
                               static_cast<size_t>(plaintext->bytes.size()));
            plaintext->bytes.clear();
        }
        // m_key is destroyed with this task, wiping the worker's guarded copy.
        m_completion(m_socket, m_generation, m_offset, plaintext, error);
    }

private:
    QString m_vaultPath;
    QString m_fileId;
    qint64 m_fileSize = 0;
    qint64 m_offset = 0;
    qint64 m_length = 0;
    quint64 m_generation = 0;
    QTcpSocket *m_socket = nullptr; // Identity only; never dereferenced by the worker.
    std::shared_ptr<std::atomic_bool> m_cancellation;
    SecureKey m_key;
    VideoPlaybackReader::Completion m_completion;
    std::function<void(QRunnable *)> m_onStarted;
};

} // namespace

void VideoPlaybackReader::setMaxThreadCount(int count)
{
    m_workers.setMaxThreadCount(qMax(1, count));
    // Keep workers warm across short pauses between HTTP range bursts, but
    // release them after inactivity because this pool outlives a playback session.
    m_workers.setExpiryTimeout(120000);
    // Reserve one worker for the HTTP range currently blocking playback.
    // Speculative ranges cannot consume this worker.
    m_urgentWorkers.setMaxThreadCount(1);
    m_urgentWorkers.setExpiryTimeout(120000);
}

void VideoPlaybackReader::readRange(
    const QString &vaultPath, const QString &fileId, qint64 fileSize,
    qint64 offset, qint64 length, quint64 generation, QTcpSocket *socket,
    std::shared_ptr<std::atomic_bool> cancellation, SecureKey key,
    Completion completion, int priority)
{
    const auto cancellationIdentity = cancellation;
    QThreadPool *pool = priority >= 10 ? &m_urgentWorkers : &m_workers;
    auto onStarted = [this, cancellationIdentity](QRunnable *started) {
        taskStarted(cancellationIdentity, started);
    };
    auto *task = new PlaybackRangeTask(
        vaultPath, fileId, fileSize, offset, length, generation, socket,
        std::move(cancellation), std::move(key), std::move(completion),
        std::move(onStarted));
    {
        QMutexLocker locker(&m_taskMutex);
        m_queuedTasks[cancellationIdentity.get()].append({task, pool});
    }
    pool->start(task, priority);
}

void VideoPlaybackReader::taskStarted(
    const std::shared_ptr<std::atomic_bool> &cancellation, QRunnable *task)
{
    if (!cancellation || !task)
        return;
    QMutexLocker locker(&m_taskMutex);
    auto it = m_queuedTasks.find(cancellation.get());
    if (it == m_queuedTasks.end())
        return;
    for (auto taskIt = it->begin(); taskIt != it->end(); ++taskIt) {
        if (taskIt->task == task) {
            it->erase(taskIt);
            break;
        }
    }
    if (it->isEmpty())
        m_queuedTasks.erase(it);
}

void VideoPlaybackReader::cancel(
    const std::shared_ptr<std::atomic_bool> &cancellation)
{
    if (!cancellation)
        return;
    cancellation->store(true, std::memory_order_release);
    QMutexLocker locker(&m_taskMutex);
    auto it = m_queuedTasks.find(cancellation.get());
    if (it == m_queuedTasks.end())
        return;
    for (auto taskIt = it->begin(); taskIt != it->end();) {
        if (taskIt->pool && taskIt->task &&
            taskIt->pool->tryTake(taskIt->task)) {
            // tryTake() succeeded, so the pool will not auto-delete this
            // runnable. Destroying it now also releases its guarded key copy.
            delete taskIt->task;
            taskIt = it->erase(taskIt);
        } else {
            // It has started (or is starting and will unregister itself).
            ++taskIt;
        }
    }
    if (it->isEmpty())
        m_queuedTasks.erase(it);
}

void VideoPlaybackReader::waitForDone()
{
    m_urgentWorkers.waitForDone();
    m_workers.waitForDone();
}

} // namespace Stronghold
