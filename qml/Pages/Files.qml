/*
 * Files library page.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import QtQuick 2.7
import QtQuick.Layouts 1.3
import "../Components" as Components

Components.StoredFileList {
    id: root
    title: i18n.tr("Your files")
    folders: root.folders
    currentFolderId: root.currentFolderId
    currentFolderName: root.currentFolderName
    emptyText: i18n.tr("No files yet. Tap + to choose documents or other files.")
}
