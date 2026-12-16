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
        m_clients.insert(socket, clientState);

        connect(socket, &QTcpSocket::readyRead, this,
                [this, socket]() { emit clientReadyRead(socket); });
        connect(socket, &QTcpSocket::bytesWritten, this,
                [this, socket](qint64 bytes) {
            emit clientBytesWritten(socket, bytes);
        });
        connect(socket, &QTcpSocket::disconnected, this, [this, socket]() {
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
    const QList<QByteArray> requestHeaders =
        it->request.left(headerEnd).split('\n');
    for (const QByteArray &rawHeader : requestHeaders) {
        const QByteArray header = rawHeader.trimmed();
        if (header.toLower().startsWith("range:")) {
            rangeHeader = header.mid(header.indexOf(':') + 1).trimmed();
            break;
        }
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
    bool invalidRange = false;
    const QList<QByteArray> headerLines =
        it->request.left(headerEnd).split('\n');
    for (const QByteArray &rawLine : headerLines) {
        const QByteArray line = rawLine.trimmed();
        if (!line.toLower().startsWith("range:"))
            continue;
        const QByteArray range = line.mid(line.indexOf(':') + 1).trimmed();
        if (!range.startsWith("bytes=") || range.contains(',')) {
            invalidRange = true;
            break;
        }
        const QByteArray spec = range.mid(6);
        const int dash = spec.indexOf('-');
        if (dash < 0) {
            invalidRange = true;
            break;
        }
        const QByteArray left = spec.left(dash).trimmed();
        const QByteArray right = spec.mid(dash + 1).trimmed();
        bool ok = false;
        if (left.isEmpty()) {
            const qint64 suffixLength = right.toLongLong(&ok);
            if (!ok || suffixLength <= 0) {
                invalidRange = true;
                break;
            }
            firstByte = qMax<qint64>(0, totalSize - suffixLength);
        } else {
            firstByte = left.toLongLong(&ok);
            if (!ok || firstByte < 0 || firstByte >= totalSize) {
                invalidRange = true;
                break;
            }
            if (!right.isEmpty()) {
                lastByte = right.toLongLong(&ok);
                if (!ok || lastByte < firstByte) {
                    invalidRange = true;
                    break;
                }
            }
            lastByte = qMin(lastByte, totalSize - 1);
        }
        partial = true;
        break;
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
