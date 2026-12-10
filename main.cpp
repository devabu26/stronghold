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

#include "backend/VaultManager.h"

int main(int argc, char *argv[])
{
    QGuiApplication app(argc, argv);
    app.setApplicationName("stronghold.madabu");

    // Keep the vault key owner in the C++ layer. QML receives only the
    // controller's narrow invokable API and read-only status properties.
    Stronghold::VaultManager vaultManager;

    // Lock immediately when Stronghold leaves the foreground.
    QObject::connect(&app, &QGuiApplication::applicationStateChanged,
                     &vaultManager, [&vaultManager](Qt::ApplicationState state) {
        if (state != Qt::ApplicationActive && !vaultManager.externalTransferActive())
            vaultManager.lockVault();
    });

    QObject::connect(&vaultManager, &Stronghold::VaultManager::externalTransferActiveChanged,
                     &vaultManager, [&app, &vaultManager]() {
        if (!vaultManager.externalTransferActive() &&
            app.applicationState() != Qt::ApplicationActive)
            vaultManager.lockVault();
    });

    QQuickView view;
    view.rootContext()->setContextProperty("VaultManager", &vaultManager);
    view.setSource(QUrl("qrc:/Landing.qml"));
    view.setResizeMode(QQuickView::SizeRootObjectToView);
    view.show();

    return app.exec();
}
