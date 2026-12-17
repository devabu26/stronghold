/*
 * Private loopback HTTP endpoint and per-client playback state.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "VideoPlaybackServer.h"

#include <QTimer>

namespace Stronghold {

VideoPlaybackServer::VideoPlaybackServer(QObject *parent)
    : QObject(parent)
{
    m_server.setMaxPendingConnections(4);
    connect(&m_server, &QTcpServer::newConnection,
            this, &VideoPlaybackServer::acceptPendingConnections);
}

bool VideoPlaybackServer::listen(const QHostAddress &address, quint16 port)
{
    return m_server.listen(address, port);
}

quint16 VideoPlaybackServer::serverPort() const
{
    return m_server.serverPort();
}

void VideoPlaybackServer::acceptPendingConnections()
{
    while (m_server.hasPendingConnections()) {
        QTcpSocket *socket = m_server.nextPendingConnection();
        if (!socket)
            continue;

        if (m_clients.size() >= 4) {
            socket->abort();
            socket->deleteLater();
            continue;
        }

        socket->setReadBufferSize(16384);
        ClientState clientState;
        clientState.transferTimer.start();
        clientState.responseInactivityTimer = new QTimer(socket);
        clientState.responseInactivityTimer->setSingleShot(true);
        clientState.responseInactivityTimer->setInterval(30000);
        connect(clientState.responseInactivityTimer, &QTimer::timeout,
                this, [this, socket]() {
            const auto client = m_clients.constFind(socket);
            if (client == m_clients.constEnd() || !client->headersSent)
                return;
            // A paused media backend may legitimately stop requesting
            // bytes while the socket queue is empty. Only treat inactivity as
            // a stall when work is outstanding or queued data cannot drain.
            if (client->pendingReadOffsets.isEmpty() &&
                client->readyRanges.isEmpty() && socket->bytesToWrite() <= 0)
                return;
            if (client->remaining <= 0 && socket->bytesToWrite() <= 0)
                return;
            qWarning() << "Stronghold video: aborting stalled HTTP response"
                       << "remaining" << client->remaining
                       << "queued" << socket->bytesToWrite();
            socket->abort();
        });
        m_clients.insert(socket, clientState);

        connect(socket, &QTcpSocket::readyRead, this,
                [this, socket]() { emit clientReadyRead(socket); });
        connect(socket, &QTcpSocket::bytesWritten, this,
                [this, socket](qint64 bytes) {
            const auto client = m_clients.find(socket);
            if (client != m_clients.end() &&
                client->responseInactivityTimer && client->headersSent &&
                (client->remaining > 0 || socket->bytesToWrite() > 0)) {
                client->responseInactivityTimer->start();
            }
            emit clientBytesWritten(socket, bytes);
        });
        connect(socket, &QTcpSocket::disconnected, this, [this, socket]() {
            auto client = m_clients.find(socket);
            if (client != m_clients.end() && client->cancellation)
                client->cancellation->store(true, std::memory_order_release);
            emit clientDisconnected(socket);
            m_clients.remove(socket);
            socket->deleteLater();
        });

        // Do not let an incomplete local request hold a client slot forever.
        QTimer::singleShot(5000, socket, [this, socket]() {
            const auto client = m_clients.constFind(socket);
            if (client != m_clients.constEnd() && !client->headersSent)
                socket->abort();
        });
    }
}


void VideoPlaybackServer::processRequest(
    QTcpSocket *socket, const QByteArray &expectedPath,
    const QByteArray &mimeType, qint64 totalSize)
{
    auto it = m_clients.find(socket);
    if (it == m_clients.end() || it->headersSent ||
        socket->state() != QAbstractSocket::ConnectedState)
        return;

    it->request.append(socket->readAll());
    if (it->request.size() > 16384) {
        socket->write("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        socket->disconnectFromHost();
        return;
    }

    const int headerEnd = it->request.indexOf("\r\n\r\n");
    if (headerEnd < 0)
        return;

    const QByteArray requestLine = it->request.left(it->request.indexOf("\r\n"));
    const QList<QByteArray> requestParts = requestLine.split(' ');
    QByteArray rangeHeader;
    bool hasRangeHeader = false;
    bool duplicateRangeHeader = false;
    const QList<QByteArray> requestHeaders =
        it->request.left(headerEnd).split('\n');
    for (int headerIndex = 1; headerIndex < requestHeaders.size(); ++headerIndex) {
        const QByteArray header = requestHeaders.at(headerIndex).trimmed();
        const int colon = header.indexOf(':');
        if (colon <= 0)
            continue;
        if (header.left(colon).trimmed().compare("range", Qt::CaseInsensitive) != 0)
            continue;
        if (hasRangeHeader) {
            duplicateRangeHeader = true;
            break;
        }
        hasRangeHeader = true;
        rangeHeader = header.mid(colon + 1).trimmed();
    }
    qInfo() << "Stronghold video: HTTP request" << requestLine
            << "range" << (rangeHeader.isEmpty()
                ? QByteArray("<none>") : rangeHeader)
            << "socket" << socket->state() << "queued" << socket->bytesToWrite();
    if (requestParts.size() != 3 ||
        (requestParts.at(0) != "GET" && requestParts.at(0) != "HEAD")) {
        socket->write("HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        socket->disconnectFromHost();
        return;
    }

    if (requestParts.at(1) != expectedPath || expectedPath.isEmpty() ||
        totalSize <= 0) {
        socket->write("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        socket->disconnectFromHost();
        return;
    }

    qint64 firstByte = 0;
    qint64 lastByte = totalSize - 1;
    bool partial = false;
    bool invalidRange = duplicateRangeHeader;

    // Parse the single Range header exactly once. Multiple Range headers and
    // multi-range requests are deliberately rejected: this endpoint only
    // supports one contiguous byte interval per media request.
    if (hasRangeHeader && !invalidRange) {
        const QByteArray range = rangeHeader.trimmed();
        if (range.left(6).compare("bytes=", Qt::CaseInsensitive) != 0 ||
            range.contains(',')) {
            invalidRange = true;
        } else {
            const QByteArray spec = range.mid(6);
            const int dash = spec.indexOf('-');
            if (dash < 0 || spec.indexOf('-', dash + 1) >= 0) {
                invalidRange = true;
            } else {
                const QByteArray left = spec.left(dash).trimmed();
                const QByteArray right = spec.mid(dash + 1).trimmed();
                bool ok = false;
                if (left.isEmpty()) {
                    const qint64 suffixLength = right.toLongLong(&ok);
                    if (!ok || suffixLength <= 0) {
                        invalidRange = true;
                    } else {
                        firstByte = qMax<qint64>(0, totalSize - suffixLength);
                    }
                } else {
                    firstByte = left.toLongLong(&ok);
                    if (!ok || firstByte < 0 || firstByte >= totalSize) {
                        invalidRange = true;
                    } else if (!right.isEmpty()) {
                        lastByte = right.toLongLong(&ok);
                        if (!ok || lastByte < firstByte) {
                            invalidRange = true;
                        } else {
                            lastByte = qMin(lastByte, totalSize - 1);
                        }
                    }
                }
                partial = !invalidRange;
            }
        }
    }

    if (invalidRange) {
        const QByteArray response =
            "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */"
            + QByteArray::number(totalSize)
            + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        socket->write(response);
        socket->disconnectFromHost();
        return;
    }

    const qint64 contentLength = lastByte - firstByte + 1;
    QByteArray response = partial
        ? QByteArray("HTTP/1.1 206 Partial Content\r\n")
        : QByteArray("HTTP/1.1 200 OK\r\n");
    response += "Content-Type: " + mimeType + "\r\n";
    response += "Content-Length: " + QByteArray::number(contentLength) + "\r\n";
    response += "Accept-Ranges: bytes\r\n";
    if (partial) {
        response += "Content-Range: bytes " + QByteArray::number(firstByte)
            + "-" + QByteArray::number(lastByte) + "/"
            + QByteArray::number(totalSize) + "\r\n";
    }
    response += "Cache-Control: no-store\r\nConnection: close\r\n\r\n";
    qInfo() << "Stronghold video: HTTP response"
            << (partial ? 206 : 200)
            << "offset" << firstByte << "bytes" << contentLength
            << "total" << totalSize;
    socket->write(response);

    it->headersSent = true;
    // Once response headers are sent, require observable socket progress.
    // The timer is refreshed by bytesWritten and does not count a paused
    // decoder as stalled while it is still draining already-queued data.
    if (it->responseInactivityTimer && requestParts.at(0) != "HEAD")
        it->responseInactivityTimer->start();
    it->offset = firstByte;
    it->remaining = requestParts.at(0) == "HEAD" ? 0 : contentLength;
    it->nextReadOffset = firstByte;
    it->nextReadRemaining = it->remaining;
    it->pendingReadOffsets.clear();
    it->readyRanges.clear();
    it->cachedPlaintextBytes = 0;
    if (it->remaining == 0)
        socket->disconnectFromHost();
    else
        emit clientResponseReady(socket);
}

void VideoPlaybackServer::stop()
{
    m_server.close();
    const QList<QTcpSocket *> sockets = m_clients.keys();
    // Stop queued/running range workers before dropping the client state.
    // Workers retain the shared token, so this remains safe after removal.
    for (auto it = m_clients.begin(); it != m_clients.end(); ++it) {
        if (it->cancellation)
            it->cancellation->store(true, std::memory_order_release);
    }
    // Clearing client state releases all shared plaintext owners. Their
    // destructors wipe cached decrypted ranges before sockets are discarded.
    m_clients.clear();
    for (QTcpSocket *socket : sockets) {
        if (socket) {
            socket->abort();
            socket->deleteLater();
        }
    }
}

} // namespace Stronghold
