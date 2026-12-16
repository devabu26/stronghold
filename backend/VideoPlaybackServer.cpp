/*
 * Private loopback HTTP endpoint and per-client playback state.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "VideoPlaybackServer.h"

namespace Stronghold {

VideoPlaybackServer::VideoPlaybackServer(QObject *parent)
    : QObject(parent)
{
    m_server.setMaxPendingConnections(4);
}

bool VideoPlaybackServer::listen(const QHostAddress &address, quint16 port)
{
    return m_server.listen(address, port);
}

quint16 VideoPlaybackServer::serverPort() const
{
    return m_server.serverPort();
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
