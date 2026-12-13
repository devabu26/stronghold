/*
 * Copyright (C) 2026  madabu
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or\n * (at your option) any later version.\n * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * stronghold is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include <QGuiApplication>
#include <QCoreApplication>
#include <QUrl>
#include <QString>
#include <QQuickView>
#include <QQmlContext>
#include <QTimer>
#include <QElapsedTimer>
#include <QDebug>

#include "backend/VaultManager.h"

int main(int argc, char *argv[])
{
    // Use Qt Quick's threaded render loop so scene-graph synchronization and
    // GPU command submission do not run on the GUI thread. The basic loop
    // serializes both jobs on the GUI thread and can make input, timers, and
    // playback updates compete with rendering on slower devices.
    //
    // Set this before QGuiApplication is constructed: Qt selects and creates
    // its render loop during application/window initialization. If the
    // platform plugin cannot support the threaded loop, Qt may fall back.
    qputenv("QSG_RENDER_LOOP", QByteArrayLiteral("threaded"));
    // Ask Qt Quick to report the graphics adaptation and render-loop choice.
    // This is diagnostic only and does not change the selected rendering path.
    qputenv("QSG_INFO", QByteArrayLiteral("1"));

    qInfo() << "Stronghold render: requested loop"
            << qgetenv("QSG_RENDER_LOOP")
            << "QSG_INFO" << qgetenv("QSG_INFO");

    QGuiApplication app(argc, argv);
    // Qt may normalize or replace environment settings during platform setup.
    // QSG_INFO's startup messages remain the authoritative loop-selection log.
    qInfo() << "Stronghold render: post-application environment"
            << "QSG_RENDER_LOOP" << qgetenv("QSG_RENDER_LOOP");
    app.setApplicationName("stronghold.madabu");
    app.setApplicationVersion(QStringLiteral(STRONGHOLD_VERSION));

    // Keep the vault key owner in the C++ layer. QML receives only the
    // controller's narrow invokable API and read-only status properties.
    Stronghold::VaultManager vaultManager;

    // Content Hub temporarily backgrounds Stronghold while a transfer is
    // active. Keep the vault unlocked for the entire hand-off, including while
    // the destination app is receiving or saving the exported files. QML clears
    // this flag only when the transfer completes or is cancelled. If Stronghold
    // is still in the background at that point, lock the vault immediately.
    QObject::connect(&app, &QGuiApplication::applicationStateChanged,
                     &vaultManager, [&vaultManager](Qt::ApplicationState state) {
        if (state != Qt::ApplicationActive &&
            !vaultManager.externalTransferActive()) {
            vaultManager.lockVault();
        }
    });

    QObject::connect(&vaultManager, &Stronghold::VaultManager::externalTransferActiveChanged,
                     &vaultManager, [&app, &vaultManager]() {
        if (!vaultManager.externalTransferActive() &&
            app.applicationState() != Qt::ApplicationActive) {
            vaultManager.lockVault();
        }
    });

    QQuickView view;
    view.rootContext()->setContextProperty("VaultManager", &vaultManager);
    view.setSource(QUrl("qrc:/Landing.qml"));
    view.setResizeMode(QQuickView::SizeRootObjectToView);
    view.show();

    // Measure completed Qt Quick window frames independently of the video
    // decoder. frameSwapped is emitted after the scene graph submits a frame,
    // so this gives us the UI/render-loop cadence without touching video data.
    QElapsedTimer renderClock;
    QElapsedTimer renderReportClock;
    qint64 renderedFrames = 0;
    qint64 totalFrameGapMs = 0;
    qint64 maximumFrameGapMs = 0;
    qint64 lastFrameMs = -1;
    renderClock.start();
    renderReportClock.start();

    QObject::connect(&view, &QQuickWindow::frameSwapped, &view, [&]() {
        const qint64 now = renderClock.elapsed();
        if (lastFrameMs >= 0) {
            const qint64 gap = now - lastFrameMs;
            totalFrameGapMs += gap;
            maximumFrameGapMs = qMax(maximumFrameGapMs, gap);
        }
        lastFrameMs = now;
        ++renderedFrames;
    });

    // Report once per second, keeping diagnostics out of the per-frame path.
    QTimer renderReportTimer;
    renderReportTimer.setInterval(1000);
    QObject::connect(&renderReportTimer, &QTimer::timeout, &view, [&]() {
        if (!view.isVisible())
            return;

        const qint64 elapsed = qMax<qint64>(1, renderReportClock.elapsed());
        const qint64 averageGap = renderedFrames > 1
            ? totalFrameGapMs / (renderedFrames - 1) : 0;
        const qreal dpr = view.devicePixelRatio();

        qInfo() << "Stronghold render: Qt Quick frames"
                << renderedFrames
                << "fps" << (renderedFrames * 1000 / elapsed)
                << "gap avg/max ms" << averageGap << maximumFrameGapMs
                << "window" << view.width() << "x" << view.height()
                << "device pixels" << qRound(view.width() * dpr)
                << "x" << qRound(view.height() * dpr)
                << "dpr" << dpr
                << "exposed" << view.isExposed()
                << "render loop" << qgetenv("QSG_RENDER_LOOP");

        renderedFrames = 0;
        totalFrameGapMs = 0;
        maximumFrameGapMs = 0;
        renderReportClock.restart();
    });
    renderReportTimer.start();

    return app.exec();
}
