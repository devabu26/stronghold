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

    signal deleteRequested(string fileId, string fileName)
    signal folderOpened(string folderId, string folderName)
    signal createFolderRequested(string folderName, string parentFolderId)
    signal moveRequested(string fileId)
    signal deleteFolderRequested(string folderId, string folderName)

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
        delegate: Item {
            width: folderGrid.cellWidth - units.gu(1)
            height: units.gu(6)

            RowLayout {
                anchors.fill: parent
                spacing: units.gu(0.5)

                Button {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    text: "▰  " + modelData.name
                    onClicked: root.folderOpened(modelData.id, modelData.name)
                }
                Button {
                    Layout.preferredWidth: units.gu(6)
                    Layout.fillHeight: true
                    text: "×"
                    accessibility.name: i18n.tr("Delete folder") + " " + modelData.name
                    color: theme.palette.normal.negative
                    onClicked: root.deleteFolderRequested(modelData.id, modelData.name)
                }
            }
        }
    }

    Label {
        Layout.fillWidth: true
        visible: root.importMessage.length > 0
        wrapMode: Text.WordWrap
        text: root.importMessage
        color: theme.palette.normal.positive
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
            } else if (root.mediaType === "videos") {
                for (var i = 0; i < root.files.length; ++i)
                    VaultManager.requestVideoPreview(root.files[i].id)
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
            border.width: 1
            border.color: theme.palette.normal.baseText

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
                        visible: root.mediaType === "photos" && source.toString().length > 0
                        source: root.mediaType === "photos" && VaultManager.unlocked
                                ? VaultManager.previewImage(modelData.id) : ""
                        fillMode: Image.PreserveAspectFit
                        asynchronous: false
                        cache: false
                    }

                    Image {
                        id: videoThumbnail
                        anchors.fill: parent
                        visible: root.mediaType === "videos" &&
                                 root.videoPreviews[modelData.id] !== undefined &&
                                 root.videoPreviews[modelData.id].length > 0
                        source: VaultManager.unlocked && visible
                                ? root.videoPreviews[modelData.id] : ""
                        fillMode: Image.PreserveAspectFit
                        asynchronous: true
                        cache: false
                    }

                    Rectangle {
                        anchors.fill: parent
                        visible: !photoThumbnail.visible && !videoThumbnail.visible
                        color: theme.palette.normal.background
                        radius: units.gu(1)

                        Icon {
                            anchors.centerIn: parent
                            width: units.gu(6)
                            height: units.gu(6)
                            name: root.mediaType === "videos" ? "media-playback-start" : "document"
                            color: theme.palette.normal.baseText
                        }
                        Label {
                            anchors.horizontalCenter: parent.horizontalCenter
                            anchors.bottom: parent.bottom
                            anchors.bottomMargin: units.gu(1)
                            text: root.mediaType === "videos"
                                  ? i18n.tr("Video preview")
                                  : i18n.tr("Preview unavailable")
                            opacity: 0.7
                            fontSize: "small"
                        }
                    }

                    Component.onCompleted: {
                        if (root.mediaType === "videos")
                            VaultManager.requestVideoPreview(modelData.id)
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
                Button {
                    width: parent.width
                    text: i18n.tr("Move to folder")
                    onClicked: root.moveRequested(modelData.id)
                }
                Button {
                    width: parent.width
                    text: i18n.tr("Delete file")
                    color: theme.palette.normal.negative
                    onClicked: root.deleteRequested(modelData.id, modelData.name)
                }
            }
        }
    }
}
