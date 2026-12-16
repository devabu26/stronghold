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
