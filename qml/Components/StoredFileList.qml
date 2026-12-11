/*
 * Shared encrypted-file list presentation.
 * Copyright (C) 2026 madabu
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

import QtQuick 2.7
import Lomiri.Components 1.3
import QtQuick.Layouts 1.3

ColumnLayout {
    id: root

    property string title: ""
    property string emptyText: ""
    property string importMessage: ""
    property var files: []
    property var folders: []
    property var allFolders: []
    property string currentFolderId: ""
    property string currentFolderName: ""
    property string mediaType: "files"
    property var videoPreviews: ({})
    property var documentPreviews: ({})
    property string selectedObjectId: ""
    property string selectedObjectType: ""
    property var selectedObjects: []

    signal deleteRequested(string fileId, string fileName)
    signal folderOpened(string folderId, string folderName)
    signal createFolderRequested(string folderName, string parentFolderId)
    signal moveRequested(string fileId)
    signal deleteFolderRequested(string folderId, string folderName)
    signal objectSelected(string objectType, string objectId, string objectName)
    signal fileActivated(string fileId, string fileName, string mimeType)

    function isVideoFile(file) {
        return file.category === "Videos" ||
               (file.mimeType && file.mimeType.indexOf("video/") === 0)
    }

    function isPhotoFile(file) {
        return file.category === "Photos" ||
               (file.mimeType && file.mimeType.indexOf("image/") === 0)
    }

    function isPdfFile(file) {
        return (file.mimeType && file.mimeType.toLowerCase() === "application/pdf") ||
               (file.name && file.name.toLowerCase().slice(-4) === ".pdf")
    }

    function isTextFile(file) {
        var suffix = file.name ? file.name.toLowerCase().split(".").pop() : ""
        var supported = ["txt", "text", "log", "md", "markdown", "csv", "tsv",
                         "json", "xml", "yaml", "yml", "ini", "conf", "cfg",
                         "html", "htm", "css", "js", "qml", "sh", "py", "c",
                         "h", "cpp", "hpp", "rs", "sql", "toml"]
        var mime = file.mimeType ? file.mimeType.toLowerCase() : ""
        return mime.indexOf("text/") === 0 ||
               mime === "application/json" || mime === "application/xml" ||
               mime === "application/javascript" ||
               supported.indexOf(suffix) >= 0
    }

    function isSelected(objectType, objectId) {
        for (var i = 0; i < root.selectedObjects.length; ++i) {
            if (root.selectedObjects[i].type === objectType &&
                    root.selectedObjects[i].id === objectId)
                return true
        }
        return false
    }

    spacing: units.gu(2)

    Label {
        Layout.fillWidth: true
        text: root.title
        fontSize: "x-large"
    }

    Label {
        Layout.fillWidth: true
        visible: root.currentFolderName.length > 0
        text: i18n.tr("Inside") + ": " + root.currentFolderName
        opacity: 0.7
    }

    GridView {
        id: folderGrid
        Layout.fillWidth: true
        Layout.preferredHeight: count === 0 ? 0 : contentHeight
        interactive: false
        clip: false
        cellWidth: Math.max(1, width / 2)
        cellHeight: units.gu(7)
        model: root.folders
        delegate: Rectangle {
            width: folderGrid.cellWidth - units.gu(1)
            height: units.gu(6)
            radius: units.gu(1)
            color: theme.palette.normal.base
            border.width: root.isSelected("folder", modelData.id) ? units.dp(3) : 1
            border.color: root.isSelected("folder", modelData.id) ? "#1687ff"
                          : theme.palette.normal.baseText

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: units.gu(1)
                anchors.rightMargin: units.gu(1)
                Label {
                    Layout.fillWidth: true
                    text: "▰  " + modelData.name
                    elide: Text.ElideRight
                }
            }

            MouseArea {
                anchors.fill: parent
                property bool longPressTriggered: false
                onPressed: longPressTriggered = false
                onPressAndHold: {
                    longPressTriggered = true
                    root.objectSelected("folder", modelData.id, modelData.name)
                }
                onClicked: {
                    if (longPressTriggered)
                        return
                    if (root.selectedObjects.length > 0)
                        root.objectSelected("folder", modelData.id, modelData.name)
                    else
                        root.folderOpened(modelData.id, modelData.name)
                }
            }
        }
    }

    property bool statusMessageFading: false

    Label {
        id: statusMessage
        Layout.fillWidth: true
        visible: opacity > 0
        wrapMode: Text.WordWrap
        text: root.importMessage
        color: root.importMessage === VaultManager.lastError && VaultManager.lastError.length > 0
               ? theme.palette.normal.negative : theme.palette.normal.positive
        opacity: root.importMessage.length > 0 && !root.statusMessageFading ? 1 : 0

        Behavior on opacity {
            NumberAnimation {
                duration: 1400
                easing.type: Easing.OutCubic
            }
        }
    }

    // Keep feedback readable, then fade it out before clearing its text.
    Timer {
        id: statusMessageTimer
        interval: 5000
        repeat: false
        onTriggered: root.statusMessageFading = true
    }

    Timer {
        id: clearStatusMessageTimer
        interval: 1500
        repeat: false
        onTriggered: root.importMessage = ""
    }

    onStatusMessageFadingChanged: {
        if (root.statusMessageFading)
            clearStatusMessageTimer.restart()
        else
            clearStatusMessageTimer.stop()
    }

    onImportMessageChanged: {
        if (root.importMessage.length > 0) {
            root.statusMessageFading = false
            statusMessageTimer.restart()
        } else {
            root.statusMessageFading = false
            statusMessageTimer.stop()
            clearStatusMessageTimer.stop()
        }
    }

    Label {
        Layout.fillWidth: true
        visible: root.files.length === 0 && root.folders.length === 0
        wrapMode: Text.WordWrap
        opacity: 0.7
        text: root.emptyText
    }

    Connections {
        target: VaultManager
        onUnlockedChanged: {
            if (!VaultManager.unlocked) {
                root.videoPreviews = ({})
                root.documentPreviews = ({})
                return
            }

            // Rebuild transient previews after unlock; never retain decrypted
            // document thumbnails across a vault lock.
            for (var i = 0; i < root.files.length; ++i) {
                var file = root.files[i]
                if (root.mediaType === "videos" || root.mediaType === "all") {
                    if (root.mediaType === "videos" || root.isVideoFile(file))
                        VaultManager.requestVideoPreview(file.id)
                }
                if (root.isPdfFile(file) || root.isTextFile(file)) {
                    var preview = VaultManager.previewDocument(file.id)
                    if (preview.length > 0) {
                        var updated = {}
                        for (var key in root.documentPreviews)
                            updated[key] = root.documentPreviews[key]
                        updated[file.id] = preview
                        root.documentPreviews = updated
                    }
                }
            }
        }
        onVideoPreviewReady: {
            var updated = {}
            for (var key in root.videoPreviews)
                updated[key] = root.videoPreviews[key]
            if (dataUrl.length > 0)
                updated[fileId] = dataUrl
            else
                delete updated[fileId]
            root.videoPreviews = updated
        }
    }

    GridView {
        id: mediaGrid
        Layout.fillWidth: true
        Layout.preferredHeight: count === 0 ? 0 : contentHeight
        interactive: false
        clip: false
        cellWidth: Math.max(1, width / 2)
        cellHeight: units.gu(25)
        model: root.files

        delegate: Rectangle {
            width: mediaGrid.cellWidth - units.gu(1)
            height: mediaGrid.cellHeight - units.gu(1)
            radius: units.gu(1)
            color: theme.palette.normal.base
            border.width: root.isSelected("file", modelData.id) ? units.dp(3) : 1
            border.color: root.isSelected("file", modelData.id) ? "#1687ff"
                          : theme.palette.normal.baseText

            Column {
                anchors.fill: parent
                anchors.margins: units.gu(1)
                spacing: units.gu(0.7)

                Item {
                    width: parent.width
                    height: units.gu(15)

                    Image {
                        id: photoThumbnail
                        anchors.fill: parent
                        visible: (root.mediaType === "photos" ||
                                  (root.mediaType === "all" && root.isPhotoFile(modelData))) &&
                                 source.toString().length > 0
                        source: (root.mediaType === "photos" ||
                                 (root.mediaType === "all" && root.isPhotoFile(modelData))) &&
                                VaultManager.unlocked
                                ? VaultManager.previewImage(modelData.id) : ""
                        fillMode: Image.PreserveAspectFit
                        asynchronous: false
                        cache: false
                    }

                    Image {
                        id: videoThumbnail
                        anchors.fill: parent
                        visible: (root.mediaType === "videos" ||
                                  (root.mediaType === "all" && root.isVideoFile(modelData))) &&
                                 root.videoPreviews[modelData.id] !== undefined &&
                                 root.videoPreviews[modelData.id].length > 0
                        source: VaultManager.unlocked && visible
                                ? root.videoPreviews[modelData.id] : ""
                        fillMode: Image.PreserveAspectFit
                        asynchronous: true
                        cache: false
                    }

                    Image {
                        id: documentThumbnail
                        anchors.fill: parent
                        visible: (root.isPdfFile(modelData) || root.isTextFile(modelData)) &&
                                 root.documentPreviews[modelData.id] !== undefined &&
                                 root.documentPreviews[modelData.id].length > 0
                        source: VaultManager.unlocked && visible
                                ? root.documentPreviews[modelData.id] : ""
                        fillMode: Image.PreserveAspectFit
                        asynchronous: true
                        cache: false
                    }

                    Rectangle {
                        anchors.fill: parent
                        visible: !photoThumbnail.visible && !videoThumbnail.visible &&
                                 !documentThumbnail.visible
                        color: theme.palette.normal.background
                        radius: units.gu(1)

                        Icon {
                            anchors.centerIn: parent
                            width: units.gu(6)
                            height: units.gu(6)
                            name: root.isVideoFile(modelData) ? "media-playback-start" :
                                  root.isPhotoFile(modelData) ? "image" : "document"
                            color: theme.palette.normal.baseText
                        }
                        Label {
                            anchors.horizontalCenter: parent.horizontalCenter
                            anchors.bottom: parent.bottom
                            anchors.bottomMargin: units.gu(1)
                            text: root.isVideoFile(modelData)
                                  ? i18n.tr("Video preview")
                                  : root.isPdfFile(modelData) ? i18n.tr("PDF document")
                                  : root.isTextFile(modelData) ? i18n.tr("Text document")
                                  : i18n.tr("Preview unavailable")
                            opacity: 0.7
                            fontSize: "small"
                        }
                    }

                    Component.onCompleted: {
                        if (root.mediaType === "videos" ||
                                (root.mediaType === "all" && root.isVideoFile(modelData)))
                            VaultManager.requestVideoPreview(modelData.id)
                        if ((root.isPdfFile(modelData) || root.isTextFile(modelData)) &&
                                VaultManager.unlocked) {
                            var preview = VaultManager.previewDocument(modelData.id)
                            if (preview.length > 0) {
                                var updated = {}
                                for (var key in root.documentPreviews)
                                    updated[key] = root.documentPreviews[key]
                                updated[modelData.id] = preview
                                root.documentPreviews = updated
                            }
                        }
                    }
                }

                Label {
                    width: parent.width
                    text: modelData.name
                    font.bold: true
                    elide: Text.ElideMiddle
                }
                Label {
                    width: parent.width
                    text: Number(modelData.size).toLocaleString() + " " + i18n.tr("bytes")
                    opacity: 0.7
                    fontSize: "small"
                    elide: Text.ElideRight
                }
            }

            // Keep the activation/long-press surface above the thumbnail,
            // icon and labels so taps on the visible icon also open the item.
            MouseArea {
                anchors.fill: parent
                z: 10
                property bool longPressTriggered: false
                onPressed: longPressTriggered = false
                onPressAndHold: {
                    longPressTriggered = true
                    root.objectSelected("file", modelData.id, modelData.name)
                }
                onClicked: {
                    if (longPressTriggered)
                        return
                    if (root.selectedObjects.length > 0) {
                        root.objectSelected("file", modelData.id, modelData.name)
                    } else if (root.isPhotoFile(modelData) ||
                               root.isVideoFile(modelData) ||
                               root.isPdfFile(modelData)) {
                        root.fileActivated(modelData.id, modelData.name,
                                            modelData.mimeType)
                    }
                }
            }
        }
    }
}
