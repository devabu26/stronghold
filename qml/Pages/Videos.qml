/*
 * Videos library page.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import QtQuick 2.7
import QtQuick.Layouts 1.3
import "../Components" as Components

Components.StoredFileList {
    id: root
    title: i18n.tr("Your videos")
    property var folders: []
    property string currentFolderId: ""
    property string currentFolderName: ""
    mediaType: "videos"
    folders: root.folders
    currentFolderId: root.currentFolderId
    currentFolderName: root.currentFolderName
    emptyText: i18n.tr("No videos yet. Tap + to choose videos.")
}
