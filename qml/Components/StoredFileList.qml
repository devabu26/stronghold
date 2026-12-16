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
    // Suspend background thumbnail scheduling while a full-screen video plays.
    property bool previewSuspended: false
    property var videoPreviews: ({})
    property var photoPreviews: ({})
    property var documentPreviews: ({})
    // Viewport coordinates are supplied by the containing library Flickable.
    property real viewportTop: 0
    property real viewportHeight: 0
    property real viewportOffset: 0
    property var pendingPreviewTasks: []
    property int nextPreviewTask: 0
    property var completedPreviewKeys: ({})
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

    // Split the All view into stable media groups without changing the
    // category-specific pages or the underlying file records.
    function filesForKind(category) {
        var matching = []
        for (var i = 0; i < root.files.length; ++i) {
            var file = root.files[i]
            if (category === "Photos" && root.isPhotoFile(file))
                matching.push(file)
            else if (category === "Videos" && root.isVideoFile(file))
                matching.push(file)
            else if (category === "Documents" &&
                     !root.isPhotoFile(file) && !root.isVideoFile(file))
                matching.push(file)
        }
        return matching
    }

    function isSelected(objectType, objectId) {
        for (var i = 0; i < root.selectedObjects.length; ++i) {
            if (root.selectedObjects[i].type === objectType &&
                    root.selectedObjects[i].id === objectId)
                return true
        }
        return false
    }

    // Present file sizes in a compact, readable form instead of raw bytes.
    function formatFileSize(byteCount) {
        // Some Qt/QML numeric values arrive as locale-formatted strings
        // (for example, "1,50375e+06"). Normalize the decimal separator
        // before parsing so the value is not mistaken for zero or NaN.
        var rawSize = String(byteCount).trim().replace(",", ".")
        var parsedSize = parseFloat(rawSize)
        if (!isFinite(parsedSize) || parsedSize < 0)
            parsedSize = 0

        var size = parsedSize
        var units = ["B", "KB", "MB", "GB", "TB"]
        var unitIndex = 0
        while (size >= 1024 && unitIndex < units.length - 1) {
            size /= 1024
            unitIndex++
        }

        var digits = unitIndex === 0 ? 0 : (size >= 10 ? 1 : 2)
        return size.toFixed(digits) + " " + units[unitIndex]
    }

    // Debounce scroll/layout changes so fast swipes do not rebuild the
    // preview schedule for every individual contentY notification.
    function schedulePreviewQueueUpdate() {
        previewQueueUpdateTimer.restart()
    }

    function previewTaskKey(task) {
        return task.kind + ":" + task.id
    }

    // Keep every preview in the backlog, but sort work into visible, near,
    // and off-screen tiers. Near means within one viewport in either direction.
    function rebuildPreviewQueue() {
        if (!root.visible || !VaultManager.unlocked || root.previewSuspended) {
            previewQueueTimer.stop()
            return
        }

        var visibleTasks = []
        var nearTasks = []
        var offscreenTasks = []
        // Category pages use the single grid; All uses the first grouped grid
        // as the scheduling origin while keeping all preview jobs in one queue.
        var activeGrid = root.mediaType === "all" ? mediaGrid : singleMediaGrid
        var gridTop = root.viewportOffset + activeGrid.y
        var viewTop = root.viewportTop
        var viewBottom = viewTop + Math.max(0, root.viewportHeight)
        var nearTop = viewTop - Math.max(1, root.viewportHeight)
        var nearBottom = viewBottom + Math.max(1, root.viewportHeight)

        for (var i = 0; i < root.files.length; ++i) {
            var file = root.files[i]
            var kind = ""
            if ((root.mediaType === "photos" || root.mediaType === "all") &&
                    root.isPhotoFile(file))
                kind = "photo"
            else if ((root.mediaType === "videos" || root.mediaType === "all") &&
                     root.isVideoFile(file))
                kind = "video"
            else if (root.isPdfFile(file) || root.isTextFile(file))
                kind = "document"
            if (kind.length === 0)
                continue

            var task = { id: file.id, kind: kind, index: i, distance: 0 }
            var rowTop = gridTop + Math.floor(i / 2) * activeGrid.cellHeight
            var rowBottom = rowTop + activeGrid.cellHeight
            var tier = 2
            if (rowBottom > viewTop && rowTop < viewBottom) {
                tier = 0
            } else if (rowBottom > nearTop && rowTop < nearBottom) {
                tier = 1
                task.distance = rowBottom <= viewTop
                        ? viewTop - rowBottom : rowTop - viewBottom
            } else {
                task.distance = rowBottom <= viewTop
                        ? viewTop - rowBottom : rowTop - viewBottom
            }

            var key = previewTaskKey(task)
            var done = completedPreviewKeys[key] === true
            if (kind === "photo")
                done = done || root.photoPreviews[file.id] !== undefined
            else if (kind === "document")
                done = done || root.documentPreviews[file.id] !== undefined
            else
                done = done || root.videoPreviews[file.id] !== undefined
            if (done)
                continue

            if (tier === 0)
                visibleTasks.push(task)
            else if (tier === 1)
                nearTasks.push(task)
            else
                offscreenTasks.push(task)
        }

        // Keep near/off-screen work closest to the viewport first, retaining
        // original file order for items at the same distance.
        var byDistance = function(a, b) {
            if (a.distance !== b.distance)
                return a.distance - b.distance
            return a.index - b.index
        }
        nearTasks.sort(byDistance)
        offscreenTasks.sort(byDistance)

        root.pendingPreviewTasks = visibleTasks.concat(nearTasks).concat(offscreenTasks)
        root.nextPreviewTask = 0

        // The video decoder has its own asynchronous queue. Keep that queue in
        // the same order and submit new requests as the shared scheduler runs.
        var videoOrder = []
        for (var j = 0; j < root.pendingPreviewTasks.length; ++j) {
            if (root.pendingPreviewTasks[j].kind === "video")
                videoOrder.push(root.pendingPreviewTasks[j].id)
        }
        VaultManager.prioritizeVideoPreviews(videoOrder)
        previewQueueTimer.restart()
    }

    // Submit one task per timer turn. Photo/document decoding uses bounded
    // workers, while video posters retain their separate single-decoder queue.
    function processNextPreviewTask() {
        if (!root.visible || !VaultManager.unlocked || root.previewSuspended) {
            previewQueueTimer.stop()
            return
        }
        if (root.nextPreviewTask >= root.pendingPreviewTasks.length) {
            previewQueueTimer.stop()
            return
        }

        var task = root.pendingPreviewTasks[root.nextPreviewTask++]
        var key = previewTaskKey(task)
        if (task.kind === "video") {
            VaultManager.requestVideoPreview(task.id)
        } else if (task.kind === "photo" || task.kind === "document") {
            // Decryption and image/PDF/text rendering run on bounded workers.
            // Mark the attempt now; completion arrives through filePreviewReady.
            if (VaultManager.requestFilePreview(task.id, task.kind))
                root.completedPreviewKeys[key] = true
        }
    }

    Timer {
        id: previewQueueUpdateTimer
        interval: 90
        repeat: false
        onTriggered: root.rebuildPreviewQueue()
    }

    Timer {
        id: previewQueueTimer
        interval: 20
        repeat: true
        onTriggered: root.processNextPreviewTask()
    }

    onVisibleChanged: root.schedulePreviewQueueUpdate()
    onPreviewSuspendedChanged: {
        if (root.previewSuspended) {
            // Stop submitting new thumbnail work; already-running decode jobs
            // may finish safely and their results remain cached for later.
            previewQueueTimer.stop()
            previewQueueUpdateTimer.stop()
        } else {
            root.schedulePreviewQueueUpdate()
        }
    }
    onFilesChanged: root.schedulePreviewQueueUpdate()
    onMediaTypeChanged: root.schedulePreviewQueueUpdate()
    onViewportTopChanged: root.schedulePreviewQueueUpdate()
    onViewportHeightChanged: root.schedulePreviewQueueUpdate()
    onViewportOffsetChanged: root.schedulePreviewQueueUpdate()

    Component.onCompleted: root.schedulePreviewQueueUpdate()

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
            radius: units.gu(1.5)
            color: theme.palette.normal.base
            border.width: root.isSelected("folder", modelData.id) ? units.dp(2) : 0
            border.color: root.isSelected("folder", modelData.id) ? "#1687ff" : "transparent"

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: units.gu(1)
                anchors.rightMargin: units.gu(1)
                spacing: units.gu(1)

                // Use flat, separate fills for the folder tab and front panel.
                // The narrow top strip supplies the highlight; the outline keeps
                // the folder shape distinct without gradients or heavy shading.
                Item {
                    id: folderGlyph
                    Layout.preferredWidth: units.gu(3.5)
                    Layout.preferredHeight: units.gu(3.5)

                    property color folderTint: modelData.color && modelData.color.length > 0
                                               ? modelData.color : theme.palette.normal.baseText
                    property color folderBackground: Qt.lighter(folderTint, 1.18)
                    property color folderEdge: Qt.darker(folderTint, 1.3)

                    // Full-width rear tab with the familiar stepped folder
                    // silhouette: a short flat crown, a rounded sloping shoulder,
                    // then a long level edge leading into the right-hand corner.
                    Canvas {
                        id: folderRearTab
                        x: units.gu(0.15)
                        y: units.gu(0.38)
                        width: units.gu(3.15)
                        height: units.gu(1.15)
                        antialiasing: true

                        onPaint: {
                            var ctx = getContext("2d")
                            ctx.clearRect(0, 0, width, height)
                            ctx.beginPath()
                            ctx.moveTo(units.gu(0.34), units.gu(0.04))
                            ctx.lineTo(units.gu(1.02), units.gu(0.04))
                            ctx.quadraticCurveTo(units.gu(1.22), units.gu(0.04),
                                                 units.gu(1.36), units.gu(0.20))
                            ctx.lineTo(units.gu(1.66), units.gu(0.53))
                            ctx.quadraticCurveTo(units.gu(1.78), units.gu(0.66),
                                                 units.gu(1.96), units.gu(0.66))
                            ctx.lineTo(width - units.gu(0.30), units.gu(0.66))
                            ctx.quadraticCurveTo(width, units.gu(0.66),
                                                 width, units.gu(0.94))
                            ctx.lineTo(width, height)
                            ctx.lineTo(0, height)
                            ctx.lineTo(0, units.gu(0.38))
                            ctx.quadraticCurveTo(0, units.gu(0.04),
                                                 units.gu(0.34), units.gu(0.04))
                            ctx.closePath()
                            ctx.fillStyle = folderGlyph.folderBackground
                            ctx.fill()
                            ctx.lineWidth = units.dp(1)
                            ctx.strokeStyle = folderGlyph.folderEdge
                            ctx.lineJoin = "round"
                            ctx.lineCap = "round"
                            ctx.stroke()
                        }

                        Connections {
                            target: folderGlyph
                            onFolderTintChanged: folderRearTab.requestPaint()
                        }
                    }

                    // Foreground panel uses the selected folder colour.
                    Rectangle {
                        x: units.gu(0.15)
                        y: units.gu(1.05)
                        width: units.gu(3.15)
                        height: units.gu(2.15)
                        radius: units.gu(0.3)
                        color: folderGlyph.folderTint
                        border.width: units.dp(1)
                        border.color: folderGlyph.folderEdge

                        // A restrained colour bar along the top edge.
                        Rectangle {
                            x: units.gu(0.18)
                            y: units.gu(0.12)
                            width: parent.width - units.gu(0.36)
                            height: units.dp(2)
                            radius: units.dp(1)
                            color: folderGlyph.folderBackground
                        }
                    }
                }

                Label {
                    Layout.fillWidth: true
                    text: modelData.name
                    elide: Text.ElideRight
                    font.weight: Font.Medium
                }

                Icon {
                    Layout.preferredWidth: units.gu(2)
                    Layout.preferredHeight: units.gu(2)
                    name: "go-next"
                    color: theme.palette.normal.baseText
                    opacity: 0.55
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
                previewQueueTimer.stop()
                previewQueueUpdateTimer.stop()
                root.videoPreviews = ({})
                root.photoPreviews = ({})
                root.documentPreviews = ({})
                root.completedPreviewKeys = ({})
                root.pendingPreviewTasks = []
                root.nextPreviewTask = 0
                return
            }

            // Rebuild the queue in viewport order after unlock. Decrypted
            // previews are discarded on lock and regenerated on demand.
            root.completedPreviewKeys = ({})
            root.schedulePreviewQueueUpdate()
        }
        onFilePreviewReady: {
            if (kind !== "photo" && kind !== "document")
                return
            var updated = {}
            var current = kind === "photo" ? root.photoPreviews : root.documentPreviews
            for (var key in current)
                updated[key] = current[key]
            if (dataUrl.length > 0)
                updated[fileId] = dataUrl
            else
                delete updated[fileId]
            if (kind === "photo")
                root.photoPreviews = updated
            else
                root.documentPreviews = updated
            // Retry tasks deferred by the bounded backend queue.
            root.schedulePreviewQueueUpdate()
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

            // A failed preview is still a completed attempt. Do not retry it
            // on every scroll event; a vault unlock starts a fresh schedule.
            var completed = {}
            for (var completedKey in root.completedPreviewKeys)
                completed[completedKey] = root.completedPreviewKeys[completedKey]
            completed["video:" + fileId] = true
            root.completedPreviewKeys = completed
        }
    }

    // Reuse one card implementation across the grouped All view and the
    // existing single-grid category pages, keeping selection and activation identical.
    Component {
        id: fileCardDelegate
        Rectangle {
            width: (root.mediaType === "all" ? mediaGrid.cellWidth : singleMediaGrid.cellWidth) - units.gu(1)
            height: mediaGrid.cellHeight - units.gu(1)
            radius: units.gu(1.5)
            color: theme.palette.normal.base
            border.width: root.isSelected("file", modelData.id) ? units.dp(2) : 0
            border.color: root.isSelected("file", modelData.id) ? "#1687ff" : "transparent"

            Column {
                anchors.fill: parent
                anchors.margins: units.gu(1)
                spacing: units.gu(0.7)

                Item {
                    width: parent.width
                    height: units.gu(15)

                    // Keep a quiet, consistent backdrop behind every preview.
                    Rectangle {
                        anchors.fill: parent
                        radius: units.gu(1)
                        color: theme.palette.normal.background
                    }

                    Image {
                        id: photoThumbnail
                        anchors.fill: parent
                        visible: (root.mediaType === "photos" ||
                                  (root.mediaType === "all" && root.isPhotoFile(modelData))) &&
                                 source.toString().length > 0
                        source: VaultManager.unlocked &&
                                root.photoPreviews[modelData.id] !== undefined
                                ? root.photoPreviews[modelData.id] : ""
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

                    // Preview generation is centrally scheduled by viewport priority.
                }

                Label {
                    width: parent.width
                    text: modelData.name
                    font.bold: true
                    elide: Text.ElideMiddle
                }
                Label {
                    width: parent.width
                    text: root.formatFileSize(modelData.size)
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

    Label {
        Layout.fillWidth: true
        visible: root.mediaType === "all" && root.filesForKind("Photos").length > 0
        text: i18n.tr("Photos")
        fontSize: "large"
        font.weight: Font.DemiBold
    }

    GridView {
        id: mediaGrid
        Layout.fillWidth: true
        Layout.preferredHeight: count === 0 ? 0 : Math.ceil(count / 2) * cellHeight
        visible: root.mediaType === "all"
        interactive: false
        clip: false
        cellWidth: Math.max(1, width / 2)
        cellHeight: units.gu(25)
        model: root.filesForKind("Photos")
        delegate: fileCardDelegate
    }

    Label {
        Layout.fillWidth: true
        visible: root.mediaType === "all" && root.filesForKind("Videos").length > 0
        text: i18n.tr("Videos")
        fontSize: "large"
        font.weight: Font.DemiBold
    }

    GridView {
        id: videosGrid
        Layout.fillWidth: true
        Layout.preferredHeight: count === 0 ? 0 : Math.ceil(count / 2) * cellHeight
        visible: root.mediaType === "all"
        interactive: false
        clip: false
        cellWidth: Math.max(1, width / 2)
        cellHeight: units.gu(25)
        model: root.filesForKind("Videos")
        delegate: fileCardDelegate
    }

    Label {
        Layout.fillWidth: true
        visible: root.mediaType === "all" && root.filesForKind("Documents").length > 0
        text: i18n.tr("Documents")
        fontSize: "large"
        font.weight: Font.DemiBold
    }

    GridView {
        id: documentsGrid
        Layout.fillWidth: true
        Layout.preferredHeight: count === 0 ? 0 : Math.ceil(count / 2) * cellHeight
        visible: root.mediaType === "all"
        interactive: false
        clip: false
        cellWidth: Math.max(1, width / 2)
        cellHeight: units.gu(25)
        model: root.filesForKind("Documents")
        delegate: fileCardDelegate
    }

    GridView {
        id: singleMediaGrid
        Layout.fillWidth: true
        Layout.preferredHeight: count === 0 ? 0 : Math.ceil(count / 2) * cellHeight
        visible: root.mediaType !== "all"
        interactive: false
        clip: false
        cellWidth: Math.max(1, width / 2)
        cellHeight: units.gu(25)
        model: root.files
        delegate: fileCardDelegate
    }

}
