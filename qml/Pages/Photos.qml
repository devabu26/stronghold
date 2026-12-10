/*
 * Photos library page.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import QtQuick 2.7
import QtQuick.Layouts 1.3
import "../Components" as Components

Components.StoredFileList {
    id: root
    title: i18n.tr("Your photos")
    mediaType: "photos"
    emptyText: i18n.tr("No photos yet. Tap + to choose photos from your gallery.")
}
